"""Background synchronisation of the CSAM software inventory into the local Store.

- Initial load: every asset with its software list, cursor-paginated and resumable
  (the cursor is persisted, so a restart continues where it stopped).
- Incremental update every INVENTORY_SYNC_HOURS: only assets whose software changed
  (CSAM filter software.lastUpdated GREATER <last run - overlap>).
- Full re-sync every INVENTORY_FULL_RESYNC_DAYS (0 = never) to drop deleted assets.

The Qualys CSAM API allows a fixed number of calls per hour per API user, shared with
qualys-mcp. The worker throttles itself on two limits:
  * its own budget: INVENTORY_MAX_CALLS_PER_HOUR (sliding one-hour window);
  * the server's: it pauses while X-RateLimit-Remaining <= INVENTORY_RESERVE_CALLS,
    so calls stay available for the triage pipeline, and on HTTP 429 it waits
    X-RateLimit-ToWait-Sec.
"""

import json
import os
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError
from urllib.request import Request

from qualys import api
from qualys.inventory.store import now_iso

PAGE_SIZE = 100  # with the software list a page is ~9 MB; 100 is the safe size
FIELDS = "assetId,assetName,address,dnsName,hostId,operatingSystem,software,lastModifiedDate"
INCREMENTAL_FIELD = os.environ.get("INVENTORY_INCREMENTAL_FIELD", "software.lastUpdated")
OVERLAP = timedelta(hours=1)


def _env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


class RateLimited(Exception):
    pass


class Throttle:
    """Own hourly budget + respect for the server's remaining-calls header."""

    def __init__(self, max_per_hour, reserve, stop, clock=time.time, sleep=None):
        self.max_per_hour = max_per_hour
        self.reserve = reserve
        self.stop = stop
        self.clock = clock
        self._sleep = sleep or (lambda s: stop.wait(s))
        self.calls = deque()
        self.remaining = None   # last X-RateLimit-Remaining
        self.reset_at = None    # epoch when the server window frees up (from ToWait)
        self.waiting_reason = None

    def calls_last_hour(self):
        now = self.clock()
        while self.calls and now - self.calls[0] >= 3600:
            self.calls.popleft()
        return len(self.calls)

    def before_call(self):
        while not self.stop.is_set():
            now = self.clock()
            if self.max_per_hour and self.calls_last_hour() >= self.max_per_hour:
                wait = 3600 - (now - self.calls[0]) + 1
                self.waiting_reason = f"own budget of {self.max_per_hour} calls/hour reached"
            elif self.remaining is not None and self.remaining <= self.reserve:
                wait = (self.reset_at - now) if self.reset_at and self.reset_at > now else 300
                self.waiting_reason = f"Qualys remaining calls {self.remaining} <= reserve {self.reserve}"
            else:
                self.waiting_reason = None
                self.calls.append(now)
                return True
            self._sleep(max(1, min(wait, 900)))
            if self.remaining is not None and self.reset_at and self.clock() >= self.reset_at:
                self.remaining = None  # window has reset; the next response refreshes it
        return False

    def after_response(self, headers):
        rem = headers.get("X-RateLimit-Remaining") if headers else None
        wait = headers.get("X-RateLimit-ToWait-Sec") if headers else None
        if rem is not None:
            try:
                self.remaining = int(rem)
            except ValueError:
                pass
        if wait is not None:
            try:
                self.reset_at = self.clock() + float(wait)
            except ValueError:
                pass


def csam_search_page(throttle, filters, last_id=None, opener=None):
    """One CSAM search page. Returns (assets, has_more, next_cursor). Raises RateLimited / RuntimeError."""
    opener = opener or api._open
    url = f"{api.GATEWAY_URL}/rest/2.0/search/am/asset?pageSize={PAGE_SIZE}&includeFields={FIELDS}"
    if last_id:
        url += f"&lastSeenAssetId={last_id}"
    body = json.dumps({"filters": filters}).encode()
    for attempt in range(3):
        if not throttle.before_call():
            raise RuntimeError("stopped")
        req = Request(url, data=body, method="POST")
        token = api.get_bearer_token()
        req.add_header("Authorization", f"Bearer {token}" if token else f"Basic {api.BASIC_AUTH}")
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json")
        req.add_header("X-Requested-With", "qualys-inventory")
        try:
            with opener(req, timeout=180) as resp:
                throttle.after_response(resp.headers)
                raw = resp.read()
                data = json.loads(raw) if raw and raw.strip() else {}
                page = (data.get("assetListData") or {}).get("asset") or []
                cursor = api.csam_next_cursor(data, page, last_id)
                return page, bool(data.get("hasMore")) and bool(page) and cursor is not None, cursor
        except HTTPError as e:
            throttle.after_response(e.headers)
            if e.code == 429:
                throttle.remaining = 0
                raise RateLimited(f"HTTP 429, wait {e.headers.get('X-RateLimit-ToWait-Sec') if e.headers else '?'}s")
            if e.code == 401 and attempt == 0:
                api.BEARER_TOKEN = None  # force a token refresh and retry once
                continue
            if e.code in (502, 503, 504) and attempt < 2:
                throttle._sleep(5 * (attempt + 1))
                continue
            raise RuntimeError(f"CSAM HTTP {e.code}")
    raise RuntimeError("CSAM request failed")


class InventorySync:
    def __init__(self, store, throttle=None, search_page=None, clock=time.time):
        self.store = store
        self.stop = threading.Event()
        self.trigger = threading.Event()
        self.sync_hours = _env_int("INVENTORY_SYNC_HOURS", 4)
        self.full_days = _env_int("INVENTORY_FULL_RESYNC_DAYS", 7)
        self.throttle = throttle or Throttle(_env_int("INVENTORY_MAX_CALLS_PER_HOUR", 100),
                                             _env_int("INVENTORY_RESERVE_CALLS", 100), self.stop)
        self.search_page = search_page or (lambda f, last: csam_search_page(self.throttle, f, last))
        self.clock = clock
        self.state = "idle"
        self.thread = None

    # ---- passes ----------------------------------------------------------------------------
    def _paginate(self, filters, cursor_key=None, progress_key=None):
        last = self.store.get_meta(cursor_key) if cursor_key else None
        done = self.store.get_meta(progress_key, 0) if progress_key else 0
        while not self.stop.is_set():
            page, more, cursor = self.search_page(filters, last)
            done += self.store.upsert_assets(page)
            last = cursor if cursor is not None else last
            if cursor_key:
                self.store.set_meta(**{cursor_key: last, progress_key: done})
            if not more:
                return done, True
        return done, False

    def full_pass(self):
        started = self.store.get_meta("full_started_at")
        if not started or self.store.get_meta("full_cursor") is None:
            started = now_iso()
            self.store.set_meta(full_started_at=started, full_cursor=None, full_done=0)
        self.state = "full"
        done, finished = self._paginate([], "full_cursor", "full_done")
        if finished:
            pruned = self.store.prune_not_synced_since(started)
            self.store.set_meta(initial_complete=True, last_full_complete_at=now_iso(), last_incremental_at=started,
                                full_cursor=None, full_started_at=None, full_done=0, last_pruned=pruned,
                                last_success_at=now_iso(), last_error=None)
        return done, finished

    def incremental_pass(self):
        since = self.store.get_meta("last_incremental_at")
        started = now_iso()
        self.state = "incremental"
        if since:
            ts = (datetime.fromisoformat(since.replace("Z", "+00:00")) - OVERLAP).strftime("%Y-%m-%dT%H:%M:%SZ")
            filters = [{"field": INCREMENTAL_FIELD, "operator": "GREATER", "value": ts}]
        else:
            filters = []
        done, finished = self._paginate(filters)
        if finished:
            self.store.set_meta(last_incremental_at=started, last_incremental_count=done, last_success_at=now_iso(), last_error=None)
        return done, finished

    # ---- scheduling ------------------------------------------------------------------------
    def _due(self):
        if not self.store.get_meta("initial_complete", False):
            return "full"
        if self.full_days:
            last_full = self.store.get_meta("last_full_complete_at")
            if not last_full or datetime.now(timezone.utc) - datetime.fromisoformat(last_full.replace("Z", "+00:00")) >= timedelta(days=self.full_days):
                return "full"
        last_inc = self.store.get_meta("last_incremental_at")
        if self.trigger.is_set() or not last_inc or \
                datetime.now(timezone.utc) - datetime.fromisoformat(last_inc.replace("Z", "+00:00")) >= timedelta(hours=self.sync_hours):
            return "incremental"
        return None

    def run_once(self):
        kind = self._due()
        if not kind:
            return None
        self.trigger.clear()
        try:
            return kind, (self.full_pass() if kind == "full" else self.incremental_pass())
        except RateLimited as e:
            self.store.set_meta(last_error=f"{now_iso()} {e}")
            self.throttle._sleep(60)
        except Exception as e:  # keep the worker alive; the error is visible in /status
            api._log(f"[inventory] sync error: {e}")
            self.store.set_meta(last_error=f"{now_iso()} {str(e)[:300]}")
            self.throttle._sleep(60)
        finally:
            self.state = "idle"
        return kind, None

    def loop(self):
        while not self.stop.is_set():
            r = self.run_once()
            if r is None:
                self.trigger.wait(60)

    def start(self):
        self.thread = threading.Thread(target=self.loop, name="inventory-sync", daemon=True)
        self.thread.start()
        return self.thread
