"""Product search on the local inventory index.

Same input and output format as the MCP tool `software_exposure` (live CSAM), so
callers can switch between the two. Adds the index freshness fields.
"""

from datetime import datetime, timezone

from qualys import api
from qualys.software_exposure import MAX_PRODUCTS, MIN_TERM_LEN, _terms


def index_status(store):
    m = store.get_meta
    as_of = max(filter(None, [m("last_incremental_at"), m("last_full_complete_at")]), default=None)
    return {
        "indexComplete": bool(m("initial_complete", False)),
        "inventoryAsOf": as_of,
        "lastFullCompleteAt": m("last_full_complete_at"),
        "lastIncrementalAt": m("last_incremental_at"),
        "lastIncrementalCount": m("last_incremental_count"),
        "initialLoadProgress": None if m("initial_complete", False) else m("full_done", 0),
        "lastError": m("last_error"),
        **store.counts(),
    }


def _row(r):
    asset_id, host_id, hostname, ip, os_, last_seen = r[:6]
    return {"assetId": asset_id, "hostId": host_id or "", "hostname": hostname or ip or "", "ip": ip or "",
            "os": os_ or "", "lastSeen": api.short_date(last_seen) if last_seen else "", "matches": []}


def exposure(store, products, include_os=True, max_assets=0):
    st = index_status(store)
    result = {
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "csamAvailable": True,
        "source": "index",
        "indexComplete": st["indexComplete"],
        "inventoryAsOf": st["inventoryAsOf"],
        "products": [],
        "summary": {"productCount": 0, "uniqueAssets": 0, "incomplete": [], "errors": []},
    }
    if not st["indexComplete"]:
        result["summary"]["errors"].append(
            f"inventory index still loading ({st['assets']} assets so far): results may be incomplete")
    all_ids = set()
    for spec in list(products or [])[:MAX_PRODUCTS]:
        spec, terms = _terms(spec)
        label = spec.get("label") or spec.get("name") or (terms[0] if terms else "")
        vendor_l = (spec.get("vendor") or "").strip().lower() or None
        entry = {"label": label, "vendor": spec.get("vendor") or None, "terms": terms, "assetCount": 0,
                 "softwareMatchCount": 0, "osMatchCount": 0, "complete": st["indexComplete"], "errors": [], "assets": []}
        if not terms:
            entry["complete"] = False
            entry["errors"].append(f"no usable search term (min {MIN_TERM_LEN} characters)")
            result["summary"]["incomplete"].append(label)
            result["products"].append(entry)
            continue
        rows = {}
        for term in terms:
            tl = term.lower()
            for r in store.search_software(term):
                row = rows.setdefault(r[0], _row(r))
                name, product, publisher, version, build, sources = r[6:12]
                m = {"source": "software", "name": name, "product": product or None, "version": version, "build": build,
                     "publisher": publisher or None, "discoverySources": sources.split("|") if sources else None,
                     "term": next((t.lower() for t in terms if t.lower() in f"{name} {product}".lower()), tl),
                     "vendorMatch": (vendor_l in f"{publisher} {name}".lower()) if vendor_l else None}
                if m not in row["matches"]:
                    row["matches"].append(m)
            if include_os:
                for r in store.search_os(term):
                    row = rows.setdefault(r[0], _row(r))
                    m = {"source": "os", "name": r[4], "version": None, "publisher": None, "term": tl,
                         "vendorMatch": (vendor_l in (r[4] or "").lower()) if vendor_l else None}
                    if m not in row["matches"]:
                        row["matches"].append(m)
        assets = sorted(rows.values(), key=lambda x: (x["hostname"] or x["ip"]).lower())
        entry["assetCount"] = len(assets)
        entry["softwareMatchCount"] = sum(1 for a in assets if any(m["source"] == "software" for m in a["matches"]))
        entry["osMatchCount"] = sum(1 for a in assets if any(m["source"] == "os" for m in a["matches"]))
        entry["assets"] = assets[:max_assets] if max_assets and max_assets > 0 else assets
        entry["assetsTruncated"] = len(entry["assets"]) < len(assets)
        all_ids.update(a["assetId"] for a in assets)
        if not entry["complete"]:
            result["summary"]["incomplete"].append(label)
        result["products"].append(entry)
    if len(products or []) > MAX_PRODUCTS:
        result["summary"]["errors"].append(f"only the first {MAX_PRODUCTS} products were searched")
    result["summary"]["productCount"] = len(result["products"])
    result["summary"]["uniqueAssets"] = len(all_ids)
    return result
