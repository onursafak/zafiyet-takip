"""NVD CVE API 2.0 — yeni yayımlanan CVE'ler."""
import os
import time
import urllib.parse
from datetime import timedelta

import http_util
from model import new_item, add_affected, add_patch, set_severity, iso

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000

PATCH_TAGS = {"Patch": "patch", "Vendor Advisory": "advisory", "Mitigation": "mitigation", "Release Notes": "patch"}


def _cpe_parts(criteria):
    # cpe:2.3:a:vendor:product:version:...
    parts = criteria.split(":")
    if len(parts) < 6:
        return None, None, None
    version = parts[5] if parts[5] not in ("*", "-") else None
    return parts[3], parts[4], version


def _version_text(m, exact):
    segs = []
    if m.get("versionStartIncluding"):
        segs.append(">= " + m["versionStartIncluding"])
    if m.get("versionStartExcluding"):
        segs.append("> " + m["versionStartExcluding"])
    if m.get("versionEndExcluding"):
        segs.append("< " + m["versionEndExcluding"])
    if m.get("versionEndIncluding"):
        segs.append("<= " + m["versionEndIncluding"])
    if not segs and exact:
        segs.append("= " + exact)
    return ", ".join(segs) or None


def _best_metric(metrics):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        lst = metrics.get(key) or []
        if lst:
            primary = next((m for m in lst if m.get("type") == "Primary"), lst[0])
            d = primary["cvssData"]
            return d.get("baseSeverity"), d.get("baseScore"), d.get("vectorString")
    lst = metrics.get("cvssMetricV2") or []
    if lst:
        m = lst[0]
        return m.get("baseSeverity"), m["cvssData"].get("baseScore"), m["cvssData"].get("vectorString")
    return None, None, None


def parse_cve(cve):
    item = new_item(cve["id"])
    item["sources"].append("NVD")
    item["published"] = cve.get("published", "")[:19] + "Z" if cve.get("published") else None
    item["updated"] = cve.get("lastModified", "")[:19] + "Z" if cve.get("lastModified") else None
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), None)
    item["description"] = desc
    sev, score, vector = _best_metric(cve.get("metrics", {}))
    if sev or score is not None:
        set_severity(item, sev, score, vector, force=True)
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in item["cwes"]:
                item["cwes"].append(v)
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                vendor, product, exact = _cpe_parts(m.get("criteria", ""))
                if vendor:
                    add_affected(item, vendor, product, _version_text(m, exact))
    for ref in cve.get("references", []):
        tags = ref.get("tags", [])
        for tag, ptype in PATCH_TAGS.items():
            if tag in tags:
                add_patch(item, ref["url"], None, ptype)
                break
    if cve.get("cisaExploitAdd"):
        item["kev"] = True
        item["exploited"] = True
        item["kev_date_added"] = cve.get("cisaExploitAdd")
        item["kev_due_date"] = cve.get("cisaActionDue")
        item["kev_required_action"] = cve.get("cisaRequiredAction")
    return item


def fetch(start, end, get_json=http_util.get_json):
    """[start, end] aralığında yayımlanan CVE'leri döndürür (en fazla 120 gün)."""
    headers = {}
    key = os.environ.get("NVD_API_KEY")
    if key:
        headers["apiKey"] = key
    items = []
    index = 0
    while True:
        params = {
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "resultsPerPage": PAGE,
            "startIndex": index,
        }
        data = get_json(API + "?" + urllib.parse.urlencode(params), headers)
        for v in data.get("vulnerabilities", []):
            items.append(parse_cve(v["cve"]))
        total = data.get("totalResults", 0)
        index += data.get("resultsPerPage", PAGE) or PAGE
        if index >= total:
            break
        # API anahtarı yoksa 30 sn'de 5 istek sınırı var
        time.sleep(1 if key else 6.5)
    return items


def window(last_run, now, first_run_days, lookback_days):
    days = first_run_days if last_run is None else lookback_days
    return now - timedelta(days=min(days, 119)), now
