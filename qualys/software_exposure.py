"""Software-inventory exposure (CSAM) by product name — independent of QIDs.

`cve_impact` finds confirmed hosts through VMDR detections, which only exist once
Qualys has released a QID for the CVE *and* the host has been assessed since.
This module answers the earlier question "which assets run this product?" by
searching the CSAM software inventory (and OS names, for appliances such as
"VMware vCenter Server Appliance") with names coming from CVE.org/NVD.

It returns the COMPLETE asset list (cursor pagination, no sampling) with the
installed version of each matching software entry. Version-range comparison is
left to the caller, which already holds the vulnerable ranges from CVE.org/NVD.
Only matching software entries are returned (an asset can have hundreds), so the
payload stays small enough for automation pipelines.
"""

import json
import os
import re
from datetime import datetime, timezone

from qualys import api

# CSAM filter fields. software.name / operatingSystem.name are the fields the
# rest of this server already uses against the live API; overridable per tenant.
SOFTWARE_FIELD = os.environ.get("CSAM_SOFTWARE_FIELD", "software.name")
OS_FIELD = os.environ.get("CSAM_OS_FIELD", "operatingSystem.name")
# NB: the includeFields name is "software" — the response key is "softwareListData".
# Requesting "softwareListData" silently returns softwareListData = null (verified live, EU2).
SEARCH_FIELDS = ("assetId,assetName,address,dnsName,hostId,"
                 "operatingSystem,software,lastModifiedDate")
OS_SEARCH_FIELDS = "assetId,assetName,address,dnsName,hostId,operatingSystem,lastModifiedDate"
PAGE_SIZE = 100
MIN_TERM_LEN = 3
MAX_TERMS_PER_PRODUCT = 6
MAX_PRODUCTS = 50
# Hard cap on pages per search, independent of QUALYS_MAX_PAGES (0 = unlimited).
MAX_PAGES_PER_SEARCH = int(os.environ.get("SOFTWARE_EXPOSURE_MAX_PAGES", "200"))


def _csam_search_all(filters, fields):
    """Cursor-paginate a CSAM search. Returns (assets, complete, error)."""
    body = json.dumps({"filters": filters})
    assets, last_id, pages = [], None, 0
    while True:
        if MAX_PAGES_PER_SEARCH and pages >= MAX_PAGES_PER_SEARCH:
            return assets, False, f"page cap reached ({MAX_PAGES_PER_SEARCH} pages)"
        url = f"{api.GATEWAY_URL}/rest/2.0/search/am/asset?pageSize={PAGE_SIZE}&includeFields={fields}"
        if last_id:
            url += f"&lastSeenAssetId={last_id}"
        with api._CSAM_SEM:
            data = api._csam_request(url, body)
        if data is None:
            return assets, False, "CSAM request failed (see server log; check filter field name)"
        if data.get("_degraded"):
            return assets, False, data.get("_message") or "CSAM degraded"
        page = (data.get("assetListData") or {}).get("asset") or []
        assets.extend(page)
        pages += 1
        if not page or not data.get("hasMore"):
            return assets, True, None
        last_id = api.csam_next_cursor(data, page, last_id)
        if last_id is None:
            return assets, False, "pagination cursor missing or not advancing"


def _terms(product):
    """Search terms for one product spec: name + aliases, de-duplicated."""
    if isinstance(product, str):
        product = {"name": product}
    raw = [product.get("name") or ""] + list(product.get("aliases") or [])
    out, seen = [], set()
    for t in raw:
        t = re.sub(r"\s+", " ", str(t)).strip()
        if len(t) >= MIN_TERM_LEN and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t)
    return product, out[:MAX_TERMS_PER_PRODUCT]


def _sw_name(sw):
    return (sw.get("fullName") or sw.get("productName") or sw.get("name") or "").strip()


def _os_name(asset):
    os_ = asset.get("operatingSystem") or {}
    return (os_.get("osName") or os_.get("name") or os_.get("fullName") or "").strip()


def _asset_row(a):
    return {
        "assetId": str(a.get("assetId", "")),
        "hostId": str(a.get("hostId") or ""),
        "hostname": a.get("dnsHostName") or a.get("dnsName") or a.get("assetName") or "",
        "ip": a.get("address", ""),
        "os": _os_name(a),
        "lastSeen": api.short_date(a.get("lastModifiedDate", "")),
        "matches": [],
    }


def _software_matches(asset, terms_l, vendor_l):
    out = []
    for sw in ((asset.get("softwareListData") or {}).get("software") or []):
        name = _sw_name(sw)
        product = (sw.get("productName") or "").strip()
        low = f"{name} {product}".lower()
        term = next((t for t in terms_l if t in low), None)
        if not term:
            continue
        publisher = (sw.get("publisher") or sw.get("manufacturer") or "").strip()
        out.append({
            "source": "software",
            "name": name,
            "product": product or None,
            "version": str(sw.get("version") or "").strip() or None,
            "build": str(sw.get("update") or "").strip() or None,  # CSAM "update" = full version/build
            "publisher": publisher or None,
            "discoverySources": sw.get("discoverySources") or None,
            "term": term,
            "vendorMatch": (vendor_l in (publisher + " " + name).lower()) if vendor_l else None,
        })
    return out


def software_exposure(products, include_os=True, max_assets=0):
    """Find assets whose CSAM software inventory (or OS name) matches the products.

    products: list of {"name": str, "aliases": [str], "vendor": str, "label": str} or plain strings.
    include_os: also match operatingSystem name (appliances often appear only there).
    max_assets: cap on assets returned per product (0 = all); counts are always complete.
    """
    result = {
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "csamAvailable": True,
        "products": [],
        "summary": {"productCount": 0, "uniqueAssets": 0, "incomplete": [], "errors": []},
    }
    if not api.module_available("csam"):
        result["csamAvailable"] = False
        result["summary"]["errors"].append(
            "CSAM (CyberSecurity Asset Management) is not available on this subscription: "
            "software-based exposure cannot be assessed.")
        return result

    all_ids = set()
    for spec in list(products or [])[:MAX_PRODUCTS]:
        spec, terms = _terms(spec)
        label = spec.get("label") or spec.get("name") or (terms[0] if terms else "")
        entry = {"label": label, "vendor": spec.get("vendor") or None, "terms": terms,
                 "assetCount": 0, "softwareMatchCount": 0, "osMatchCount": 0,
                 "complete": True, "errors": [], "assets": []}
        if not terms:
            entry["complete"] = False
            entry["errors"].append(f"no usable search term (min {MIN_TERM_LEN} characters)")
            result["products"].append(entry)
            continue
        terms_l = [t.lower() for t in terms]
        vendor_l = (spec.get("vendor") or "").strip().lower() or None
        rows = {}

        for term in terms:
            found, complete, err = _csam_search_all(
                [{"field": SOFTWARE_FIELD, "operator": "CONTAINS", "value": term}], SEARCH_FIELDS)
            if err:
                entry["errors"].append(f"software '{term}': {err}")
            entry["complete"] &= complete
            for a in found:
                row = rows.setdefault(str(a.get("assetId", "")), _asset_row(a))
                for m in _software_matches(a, terms_l, vendor_l):
                    if m not in row["matches"]:
                        row["matches"].append(m)

            if include_os:
                found, complete, err = _csam_search_all(
                    [{"field": OS_FIELD, "operator": "CONTAINS", "value": term}], OS_SEARCH_FIELDS)
                if err:
                    entry["errors"].append(f"os '{term}': {err}")
                entry["complete"] &= complete
                for a in found:
                    row = rows.setdefault(str(a.get("assetId", "")), _asset_row(a))
                    os_name = _os_name(a)
                    m = {"source": "os", "name": os_name, "version": None, "publisher": None,
                         "term": term.lower(), "vendorMatch": (vendor_l in os_name.lower()) if vendor_l else None}
                    if os_name and m not in row["matches"]:
                        row["matches"].append(m)

        assets = sorted(rows.values(), key=lambda r: (r["hostname"] or r["ip"]).lower())
        for r in assets:
            # CSAM matched server-side but no entry matched locally (e.g. name only in another field)
            if not r["matches"]:
                r["matches"].append({"source": "software", "name": None, "version": None, "publisher": None,
                                     "term": None, "vendorMatch": None,
                                     "note": "matched by CSAM filter; matching entry not found in softwareListData"})
        entry["assetCount"] = len(assets)
        entry["softwareMatchCount"] = sum(1 for r in assets if any(m["source"] == "software" for m in r["matches"]))
        entry["osMatchCount"] = sum(1 for r in assets if any(m["source"] == "os" for m in r["matches"]))
        entry["assets"] = assets[:max_assets] if max_assets and max_assets > 0 else assets
        entry["assetsTruncated"] = len(entry["assets"]) < len(assets)
        all_ids.update(r["assetId"] for r in assets)
        if not entry["complete"]:
            result["summary"]["incomplete"].append(label)
        result["summary"]["errors"].extend(f"{label}: {e}" for e in entry["errors"])
        result["products"].append(entry)

    if len(products or []) > MAX_PRODUCTS:
        result["summary"]["errors"].append(f"only the first {MAX_PRODUCTS} products were searched")
    result["summary"]["productCount"] = len(result["products"])
    result["summary"]["uniqueAssets"] = len(all_ids)
    return result
