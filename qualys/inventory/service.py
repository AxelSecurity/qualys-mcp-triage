"""qualys-inventory: local CSAM software-inventory index with a small internal HTTP API.

Runs as its own container (same image as qualys-mcp, different entrypoint):
    entrypoint: ["/app/venv/bin/qualys-inventory"]

Endpoints (Authorization: Bearer <INVENTORY_AUTH_TOKEN or MCP_AUTH_TOKEN>):
    GET  /status    index freshness, size, sync state, API calls used in the last hour
    POST /exposure  {"products": [...], "include_os": true, "max_assets": 0}
                    -> same format as the MCP tool software_exposure, from the local index
    POST /sync      start an incremental update now
"""

import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from qualys import api
from qualys.inventory.exposure import exposure, index_status
from qualys.inventory.store import Store
from qualys.inventory.sync import InventorySync

MAX_BODY = 1_000_000


def make_handler(store, sync, token):
    class Handler(BaseHTTPRequestHandler):
        server_version = "qualys-inventory"

        def log_message(self, fmt, *args):  # route access log to the server log, without query strings
            api._log(f"[inventory] {self.command} {self.path.split('?')[0]} -> {args[1] if len(args) > 1 else ''}")

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self):
            if not token:
                return True
            got = self.headers.get("Authorization", "")
            return hmac.compare_digest(got.encode(), f"Bearer {token}".encode())

        def _status(self):
            st = index_status(store)
            st.update({"syncState": sync.state, "callsLastHour": sync.throttle.calls_last_hour(),
                       "maxCallsPerHour": sync.throttle.max_per_hour, "reserveCalls": sync.throttle.reserve,
                       "qualysRemaining": sync.throttle.remaining, "waitingReason": sync.throttle.waiting_reason,
                       "syncHours": sync.sync_hours, "fullResyncDays": sync.full_days})
            return st

        def do_GET(self):
            if not self._authorized():
                return self._send(401, {"error": "unauthorized"})
            if self.path.split("?")[0] == "/status":
                return self._send(200, self._status())
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self._authorized():
                return self._send(401, {"error": "unauthorized"})
            path = self.path.split("?")[0]
            if path == "/sync":
                sync.trigger.set()
                return self._send(202, {"accepted": True, "syncState": sync.state})
            if path != "/exposure":
                return self._send(404, {"error": "not found"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if n > MAX_BODY:
                    return self._send(413, {"error": "body too large"})
                req = json.loads(self.rfile.read(n) or b"{}")
                products = req.get("products") or []
                if not isinstance(products, list):
                    return self._send(400, {"error": "products must be a list"})
                res = exposure(store, products, bool(req.get("include_os", True)), int(req.get("max_assets") or 0))
                return self._send(200, res)
            except (ValueError, TypeError) as e:
                return self._send(400, {"error": f"bad request: {e}"})

    return Handler


def main():
    if not api.BASE_URL:
        raise EnvironmentError("Qualys platform not configured: set QUALYS_POD (or QUALYS_BASE_URL/QUALYS_GATEWAY_URL).")
    path = os.environ.get("INVENTORY_DB", os.path.join(os.environ.get("INVENTORY_DATA_DIR", "/data/inventory"), "inventory.sqlite"))
    token = os.environ.get("INVENTORY_AUTH_TOKEN") or os.environ.get("MCP_AUTH_TOKEN") or ""
    host = os.environ.get("INVENTORY_HOST", os.environ.get("MCP_HOST", "0.0.0.0"))
    port = int(os.environ.get("INVENTORY_PORT", os.environ.get("MCP_PORT", "8000")))
    store = Store(path)
    sync = InventorySync(store)
    sync.start()
    api._log(f"[inventory] listening on {host}:{port}  db={path}  auth={'bearer' if token else 'none'}  "
             f"sync every {sync.sync_hours}h, max {sync.throttle.max_per_hour} calls/h, reserve {sync.throttle.reserve}")
    ThreadingHTTPServer((host, port), make_handler(store, sync, token)).serve_forever()


if __name__ == "__main__":
    main()
