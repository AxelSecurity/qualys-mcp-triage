"""software_exposure: CSAM software-inventory search by product name (no QID needed)."""

import asyncio
import json
from urllib.parse import parse_qs, urlparse

import qualys.api as api
import qualys.software_exposure as se


def _asset(aid, host, ip="10.0.0.1", os_name="Linux", software=()):
    return {"assetId": aid, "dnsHostName": host, "address": ip, "hostId": f"h{aid}",
            "operatingSystem": {"osName": os_name}, "lastModifiedDate": "2026-12-01T00:00:00Z",
            "softwareListData": {"software": [
                {"fullName": n, "productName": n.replace("VMware ", ""), "version": v, "update": f"{v}.100",
                 "publisher": p, "discoverySources": "Cloud Agent"} for n, v, p in software]}}


class FakeCsam:
    """Serves CSAM search pages keyed by (field, value)."""

    def __init__(self, pages):
        self.pages = pages  # {(field, value): [page1_assets, page2_assets, ...]}
        self.calls = []

    def __call__(self, url, body, timeout=30):
        f = json.loads(body)["filters"][0]
        q = parse_qs(urlparse(url).query)
        self.calls.append({"field": f["field"], "value": f["value"], "op": f["operator"],
                           "fields": q.get("includeFields", [""])[0], "last": q.get("lastSeenAssetId", [None])[0]})
        pages = self.pages.get((f["field"], f["value"]), [[]])
        idx = sum(1 for c in self.calls[:-1] if (c["field"], c["value"]) == (f["field"], f["value"]))
        if idx >= len(pages):
            return {"assetListData": {"asset": []}, "hasMore": False}
        page = pages[idx]
        if page is None or isinstance(page, dict):
            return page  # simulate failure (None) or degraded response (dict)
        return {"assetListData": {"asset": page}, "hasMore": idx < len(pages) - 1}


def _run(monkeypatch, pages, products, **kw):
    fake = FakeCsam(pages)
    monkeypatch.setattr(api, "_csam_request", fake)
    return se.software_exposure(products, **kw), fake


SW, OS = se.SOFTWARE_FIELD, se.OS_FIELD


class TestSoftwareSearch:
    def test_paginates_all_pages_and_keeps_only_matching_entries(self, monkeypatch):
        p1 = [_asset(i, f"sddc{i}.corp", software=[("VMware SDDC Manager", "5.2.1", "VMware"),
                                                  ("OpenSSL", "3.0", "OpenSSL")]) for i in range(1, 101)]
        p2 = [_asset(101, "sddc101.corp", software=[("VMware SDDC Manager", "9.0.1.0", "VMware")])]
        res, fake = _run(monkeypatch, {(SW, "SDDC Manager"): [p1, p2]},
                         [{"name": "SDDC Manager", "vendor": "VMware"}], include_os=False)
        prod = res["products"][0]
        assert prod["complete"] is True
        assert prod["assetCount"] == 101 and res["summary"]["uniqueAssets"] == 101
        assert fake.calls[1]["last"] == "100"  # cursor pagination
        # includeFields must say "software" (response key is softwareListData; asking for that returns null)
        assert "software" in fake.calls[0]["fields"].split(",")
        assert "softwareListData" not in fake.calls[0]["fields"]
        last = next(a for a in prod["assets"] if a["assetId"] == "101")
        assert last["matches"] == [{"source": "software", "name": "VMware SDDC Manager", "product": "SDDC Manager",
                                    "version": "9.0.1.0", "build": "9.0.1.0.100", "publisher": "VMware",
                                    "discoverySources": "Cloud Agent", "term": "sddc manager", "vendorMatch": True}]
        assert all(len(a["matches"]) == 1 for a in prod["assets"])  # OpenSSL dropped

    def test_os_match_for_appliances(self, monkeypatch):
        vc = _asset(7, "vc01.corp", os_name="VMware vCenter Server Appliance 8.0.3 build 24674346")
        res, _ = _run(monkeypatch, {(OS, "vCenter Server"): [[vc]]}, ["vCenter Server"])
        a = res["products"][0]["assets"][0]
        assert a["hostname"] == "vc01.corp" and a["os"].startswith("VMware vCenter Server Appliance")
        assert a["matches"][0]["source"] == "os"
        assert res["products"][0]["osMatchCount"] == 1 and res["products"][0]["softwareMatchCount"] == 0

    def test_dedup_across_aliases_and_sources(self, monkeypatch):
        a = _asset(5, "vc05.corp", os_name="VMware vCenter Server Appliance 8.0",
                   software=[("VMware vCenter Server", "8.0.3", "VMware")])
        res, _ = _run(monkeypatch, {(SW, "vCenter Server"): [[a]], (SW, "VMware vCenter"): [[a]],
                                    (OS, "vCenter Server"): [[a]]},
                      [{"name": "vCenter Server", "aliases": ["VMware vCenter", "vCenter Server"]}])
        prod = res["products"][0]
        assert prod["terms"] == ["vCenter Server", "VMware vCenter"]
        assert prod["assetCount"] == 1
        assert {m["source"] for m in prod["assets"][0]["matches"]} == {"software", "os"}
        assert len([m for m in prod["assets"][0]["matches"] if m["source"] == "software"]) == 1

    def test_server_side_match_without_local_entry_is_kept_and_flagged(self, monkeypatch):
        a = _asset(9, "x.corp", software=[("Something else", "1", "")])
        res, _ = _run(monkeypatch, {(SW, "SDDC Manager"): [[a]]}, ["SDDC Manager"], include_os=False)
        m = res["products"][0]["assets"][0]["matches"][0]
        assert m["name"] is None and "matched by CSAM filter" in m["note"]


class TestFailures:
    def test_failed_page_marks_incomplete_but_keeps_assets(self, monkeypatch):
        p1 = [_asset(1, "a.corp", software=[("SDDC Manager", "5.2", "VMware")])]
        res, _ = _run(monkeypatch, {(SW, "SDDC Manager"): [p1, None]}, ["SDDC Manager"], include_os=False)
        prod = res["products"][0]
        assert prod["complete"] is False and prod["assetCount"] == 1
        assert res["summary"]["incomplete"] == ["SDDC Manager"]
        assert "CSAM request failed" in res["summary"]["errors"][0]

    def test_degraded_response(self, monkeypatch):
        res, _ = _run(monkeypatch, {(SW, "SDDC Manager"): [{"_degraded": True, "_message": "rate limited"}]},
                      ["SDDC Manager"], include_os=False)
        assert res["products"][0]["complete"] is False
        assert "rate limited" in res["products"][0]["errors"][0]

    def test_page_cap_reports_incomplete(self, monkeypatch):
        monkeypatch.setattr(se, "MAX_PAGES_PER_SEARCH", 2)
        pages = [[_asset(i, f"h{i}", software=[("SDDC Manager", "1", "")])] for i in range(5)]
        res, fake = _run(monkeypatch, {(SW, "SDDC Manager"): pages}, ["SDDC Manager"], include_os=False)
        assert len(fake.calls) == 2
        assert res["products"][0]["complete"] is False
        assert "page cap" in res["products"][0]["errors"][0]

    def test_csam_unavailable(self, monkeypatch):
        monkeypatch.setattr(api, "module_available", lambda m: False)
        res, fake = _run(monkeypatch, {}, ["SDDC Manager"])
        assert res["csamAvailable"] is False and fake.calls == []
        assert "not available" in res["summary"]["errors"][0]


class TestInputs:
    def test_short_terms_skipped(self, monkeypatch):
        res, fake = _run(monkeypatch, {}, [{"name": "VC", "aliases": [" "]}])
        assert fake.calls == []
        assert res["products"][0]["complete"] is False

    def test_max_assets_caps_list_not_counts(self, monkeypatch):
        page = [_asset(i, f"h{i:03d}", software=[("SDDC Manager", "1", "")]) for i in range(10)]
        res, _ = _run(monkeypatch, {(SW, "SDDC Manager"): [page]}, ["SDDC Manager"], include_os=False, max_assets=3)
        prod = res["products"][0]
        assert prod["assetCount"] == 10 and len(prod["assets"]) == 3 and prod["assetsTruncated"] is True

    def test_empty_results(self, monkeypatch):
        res, _ = _run(monkeypatch, {}, ["SDDC Manager"])
        prod = res["products"][0]
        assert prod["assetCount"] == 0 and prod["complete"] is True and prod["errors"] == []


def test_tool_registered():
    import qualys_mcp
    from fastmcp import Client

    async def go():
        async with Client(qualys_mcp.mcp) as client:
            return {t.name for t in await client.list_tools()}

    names = asyncio.run(go())
    assert {"cve_impact", "software_exposure"} <= names
