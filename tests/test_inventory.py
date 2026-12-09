"""qualys-inventory: local CSAM software index, throttled sync worker, HTTP API."""

import io
import json
import threading
import urllib.request
from email.message import Message
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError

import pytest

import qualys.api as api
from qualys.inventory import sync as sync_mod
from qualys.inventory.exposure import exposure, index_status
from qualys.inventory.service import make_handler
from qualys.inventory.store import Store, parse_asset
from qualys.inventory.sync import InventorySync, RateLimited, Throttle, csam_search_page


def _asset(aid, host, software=(), os_name="Windows Server 2019", ip="10.0.0.1"):
    return {"assetId": aid, "dnsHostName": host, "address": ip, "hostId": f"h{aid}",
            "operatingSystem": {"osName": os_name}, "lastModifiedDate": "2026-12-01T00:00:00Z",
            "softwareListData": {"software": [
                {"fullName": n, "productName": n, "version": v, "update": f"{v}.1", "publisher": p,
                 "discoverySources": ["Cloud Agent", "Scanner"]} for n, v, p in software]}}


@pytest.fixture
def store(tmp_path):
    return Store(str(tmp_path / "inv.sqlite"))


class FakeClock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


# ---- store --------------------------------------------------------------------------------
def test_parse_asset_flattens_software():
    row, sws = parse_asset(_asset(1, "srv1", [("TeamViewer", "15.40", "TeamViewer Germany")]))
    assert row["asset_id"] == "1" and row["hostname"] == "srv1" and row["os"] == "Windows Server 2019"
    assert sws == [{"name": "TeamViewer", "product": "TeamViewer", "publisher": "TeamViewer Germany",
                    "version": "15.40", "build": "15.40.1", "sources": "Cloud Agent|Scanner"}]


def test_upsert_replaces_software_list(store):
    store.upsert_assets([_asset(1, "srv1", [("TeamViewer", "15.40", "TV"), ("7-Zip", "19.00", "Igor")])])
    assert len(store.search_software("teamviewer")) == 1
    store.upsert_assets([_asset(1, "srv1", [("7-Zip", "23.01", "Igor")])])  # TeamViewer uninstalled
    assert store.search_software("teamviewer") == []
    rows = store.search_software("7-zip")
    assert len(rows) == 1 and rows[0][9] == "23.01"
    assert store.counts()["assets"] == 1 and store.counts()["installs"] == 1


def test_search_is_case_insensitive_and_like_safe(store):
    store.upsert_assets([_asset(1, "a", [("Microsoft .NET Framework 4.8", "4.8", "Microsoft")]),
                         _asset(2, "b", [("Notepad++", "8.6", "Don Ho")])])
    assert len(store.search_software(".net framework")) == 1
    assert store.search_software("100%") == []
    assert len(store.search_os("windows server")) == 2


def test_prune_removes_assets_missing_from_full_sync(store):
    store.upsert_assets([_asset(1, "old", [("X", "1", "")])])
    con = store._connect()
    con.execute("UPDATE assets SET synced_at='2000-01-01T00:00:00Z'")
    con.commit()
    con.close()
    store.upsert_assets([_asset(2, "new", [("X", "1", "")])])
    assert store.prune_not_synced_since("2020-01-01T00:00:00Z") == 1
    assert [r[2] for r in store.search_software("x")] == ["new"]


# ---- exposure on the index ------------------------------------------------------------------
def test_exposure_matches_software_exposure_format(store):
    store.upsert_assets([_asset(1, "srv1", [("TeamViewer", "15.40", "TeamViewer Germany GmbH")]),
                         _asset(2, "srv2", [("TeamViewer Host", "15.51", "TeamViewer Germany GmbH")], ip="10.0.0.2"),
                         _asset(3, "srv3", [("7-Zip", "19.00", "Igor Pavlov")])])
    store.set_meta(initial_complete=True, last_incremental_at="2026-12-09T08:00:00Z")
    res = exposure(store, [{"name": "TeamViewer", "vendor": "TeamViewer", "label": "TV"}], include_os=False)
    assert res["source"] == "index" and res["indexComplete"] is True
    assert res["inventoryAsOf"] == "2026-12-09T08:00:00Z"
    p = res["products"][0]
    assert p["label"] == "TV" and p["assetCount"] == 2 and p["softwareMatchCount"] == 2 and p["complete"]
    assert [a["hostname"] for a in p["assets"]] == ["srv1", "srv2"]
    m = p["assets"][0]["matches"][0]
    assert m == {"source": "software", "name": "TeamViewer", "product": "TeamViewer", "version": "15.40",
                 "build": "15.40.1", "publisher": "TeamViewer Germany GmbH",
                 "discoverySources": ["Cloud Agent", "Scanner"], "term": "teamviewer", "vendorMatch": True}
    assert p["assets"][0]["lastSeen"] == "2026-12-01"
    assert res["summary"]["uniqueAssets"] == 2 and res["summary"]["incomplete"] == []


def test_exposure_aliases_dedupe_and_os_and_truncation(store):
    store.upsert_assets([_asset(i, f"h{i:02d}", [("VMware Tools", "12", "VMware")]) for i in range(5)])
    store.set_meta(initial_complete=True)
    res = exposure(store, [{"name": "VMware Tools", "aliases": ["vmware tools", "Windows Server"]}], max_assets=2)
    p = res["products"][0]
    assert p["terms"] == ["VMware Tools", "Windows Server"]
    assert p["assetCount"] == 5 and p["osMatchCount"] == 5 and len(p["assets"]) == 2 and p["assetsTruncated"]
    assert {m["source"] for m in p["assets"][0]["matches"]} == {"software", "os"}


def test_exposure_flags_incomplete_index_and_bad_terms(store):
    res = exposure(store, ["ab", {"name": "TeamViewer"}])
    assert res["indexComplete"] is False
    assert any("still loading" in e for e in res["summary"]["errors"])
    assert res["products"][0]["complete"] is False and res["products"][0]["errors"]
    assert res["summary"]["incomplete"] == ["ab", "TeamViewer"]


# ---- throttle -----------------------------------------------------------------------------
def test_throttle_own_budget_waits_for_window():
    clk, stop = FakeClock(), threading.Event()
    t = Throttle(3, 0, stop, clock=clk, sleep=clk.sleep)
    for _ in range(3):
        assert t.before_call()
    start = clk.t
    assert t.before_call()
    assert clk.t - start >= 3600 - 1
    assert t.calls_last_hour() <= 3


def test_throttle_respects_server_reserve_and_reset():
    clk, stop = FakeClock(), threading.Event()
    t = Throttle(0, 100, stop, clock=clk, sleep=clk.sleep)
    t.after_response({"X-RateLimit-Remaining": "100", "X-RateLimit-ToWait-Sec": "1200"})
    start = clk.t
    assert t.before_call()
    assert clk.t - start >= 1200 and t.remaining is None


def test_throttle_stops():
    clk, stop = FakeClock(), threading.Event()
    t = Throttle(1, 0, stop, clock=clk, sleep=lambda s: stop.set())
    assert t.before_call()
    assert t.before_call() is False


# ---- CSAM page call -------------------------------------------------------------------------
class _Resp(io.BytesIO):
    def __init__(self, obj, headers):
        super().__init__(json.dumps(obj).encode())
        self.headers = headers

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _http_error(code, headers):
    m = Message()
    for k, v in headers.items():
        m[k] = v
    return HTTPError("u", code, "x", m, io.BytesIO(b""))


def test_csam_search_page_reads_rate_headers(monkeypatch):
    monkeypatch.setattr(api, "get_bearer_token", lambda: "tok")
    monkeypatch.setattr(api, "GATEWAY_URL", "https://gw")
    seen = []

    def opener(req, timeout):
        seen.append(req)
        return _Resp({"assetListData": {"asset": [{"assetId": 9}, {"assetId": 5}]}, "hasMore": 1, "lastSeenAssetId": 9},
                     {"X-RateLimit-Remaining": "250"})

    t = Throttle(0, 0, threading.Event())
    page, more, cursor = csam_search_page(t, [], last_id=4, opener=opener)
    assert len(page) == 2 and more and cursor == 9 and t.remaining == 250
    assert "lastSeenAssetId=4" in seen[0].full_url and "pageSize=100" in seen[0].full_url
    assert seen[0].get_header("Authorization") == "Bearer tok"


def test_csam_search_page_429_raises(monkeypatch):
    monkeypatch.setattr(api, "get_bearer_token", lambda: "tok")
    monkeypatch.setattr(api, "GATEWAY_URL", "https://gw")

    def opener(req, timeout):
        raise _http_error(429, {"X-RateLimit-ToWait-Sec": "600"})

    t = Throttle(0, 0, threading.Event())
    with pytest.raises(RateLimited):
        csam_search_page(t, [], opener=opener)
    assert t.remaining == 0


def test_next_cursor_uses_response_field_not_last_asset():
    # real CSAM behaviour: page not ordered by id, response carries lastSeenAssetId = highest id
    page = [{"assetId": 3947447}, {"assetId": 4252984}, {"assetId": 3761247}]
    assert api.csam_next_cursor({"lastSeenAssetId": 4252984}, page) == 4252984
    assert api.csam_next_cursor({}, page) == 4252984            # fallback: highest id, not the last one
    assert api.csam_next_cursor({"lastSeenAssetId": 7}, page, previous=7) is None  # no progress -> stop
    assert api.csam_next_cursor({}, []) is None


# ---- sync worker ----------------------------------------------------------------------------
class FakeSearch:
    def __init__(self, pages_by_filter, fail_after=None):
        self.pages = pages_by_filter
        self.calls = []
        self.fail_after = fail_after

    def __call__(self, filters, last):
        key = filters[0]["field"] if filters else "all"
        self.calls.append((key, last, filters))
        if self.fail_after is not None and len(self.calls) > self.fail_after:
            raise RuntimeError("boom")
        pages = self.pages[key]
        idx = 0 if last is None else next(i + 1 for i, p in enumerate(pages) if p and max(a["assetId"] for a in p) == last)
        return pages[idx], idx < len(pages) - 1, max(a["assetId"] for a in pages[idx])


def test_full_pass_is_resumable_then_incremental(store, monkeypatch):
    pages = {"all": [[_asset(1, "a", [("X", "1", "")])], [_asset(2, "b", [("X", "1", "")])],
                     [_asset(3, "c", [("X", "1", "")])]]}
    s = InventorySync(store, throttle=Throttle(0, 0, threading.Event(), sleep=lambda s: None),
                      search_page=FakeSearch(pages, fail_after=2))
    kind, res = s.run_once()
    assert kind == "full" and res is None and "boom" in store.get_meta("last_error")
    assert store.get_meta("full_cursor") == 2 and not store.get_meta("initial_complete")

    fs = FakeSearch(pages)
    s.search_page = fs
    kind, (done, finished) = s.run_once()
    assert finished and done == 3 and fs.calls[0][1] == 2  # resumed after asset 2
    assert store.get_meta("initial_complete") and store.counts()["assets"] == 3
    assert s.run_once() is None  # nothing due yet

    fs2 = FakeSearch({sync_mod.INCREMENTAL_FIELD: [[_asset(3, "c", [("Y", "2", "")])]]})
    s.search_page = fs2
    s.trigger.set()
    kind, (done, finished) = s.run_once()
    assert kind == "incremental" and done == 1 and finished
    assert fs2.calls[0][2][0]["operator"] == "GREATER"
    assert len(store.search_software("y")) == 1 and store.search_software("x")[-1][2] == "b"


# ---- HTTP API -----------------------------------------------------------------------------
@pytest.fixture
def server(store):
    store.upsert_assets([_asset(1, "srv1", [("TeamViewer", "15.40", "TeamViewer")])])
    store.set_meta(initial_complete=True)
    sync = InventorySync(store, throttle=Throttle(100, 100, threading.Event()), search_page=lambda f, l: ([], False, None))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(store, sync, "secret"))
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", sync
    httpd.shutdown()


def _call(url, method="GET", body=None, token="secret"):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except HTTPError as e:
        return e.code, json.loads(e.read())


def test_http_auth_required(server):
    base, _ = server
    assert _call(base + "/status", token=None)[0] == 401
    assert _call(base + "/status", token="wrong")[0] == 401


def test_http_status_and_exposure_and_sync(server):
    base, sync = server
    code, st = _call(base + "/status")
    assert code == 200 and st["assets"] == 1 and st["indexComplete"] and st["maxCallsPerHour"] == 100
    code, res = _call(base + "/exposure", "POST", {"products": [{"name": "TeamViewer"}], "include_os": False})
    assert code == 200 and res["products"][0]["assetCount"] == 1
    assert _call(base + "/exposure", "POST", {"products": "x"})[0] == 400
    code, r = _call(base + "/sync", "POST", {})
    assert code == 202 and sync.trigger.is_set()
    assert _call(base + "/nope")[0] == 404


def test_index_status_reports_progress(store):
    store.set_meta(full_done=1200)
    st = index_status(store)
    assert st["indexComplete"] is False and st["initialLoadProgress"] == 1200
