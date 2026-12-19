"""GitHub Advisory Database — açık kaynak paket zafiyetleri ve düzeltilmiş sürümler."""
import os
import re
import urllib.parse

import http_util
from model import new_item, add_affected, add_patch, set_severity

API = "https://api.github.com/advisories"
SEV_MAP = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "moderate": "MEDIUM", "low": "LOW"}


def _patched(v):
    fp = v.get("first_patched_version")
    if isinstance(fp, dict):
        return fp.get("identifier")
    return fp


def parse_advisory(a):
    item_id = a.get("cve_id") or a["ghsa_id"]
    item = new_item(item_id)
    item["sources"].append("GitHub Advisory")
    if a.get("cve_id"):
        item["aliases"].append(a["ghsa_id"])
    item["title"] = a.get("summary")
    item["description"] = (a.get("description") or "")[:1500] or None
    item["published"] = a.get("published_at")
    item["updated"] = a.get("updated_at")
    cvss = a.get("cvss") or {}
    score = cvss.get("score")
    sev = SEV_MAP.get((a.get("severity") or "").lower(), "UNKNOWN")
    set_severity(item, sev, score if score else None, cvss.get("vector_string"), force=True)
    for c in a.get("cwes") or []:
        cid = c.get("cwe_id") if isinstance(c, dict) else c
        if cid and cid not in item["cwes"]:
            item["cwes"].append(cid)
    for v in a.get("vulnerabilities") or []:
        pkg = v.get("package") or {}
        eco, name = pkg.get("ecosystem"), pkg.get("name")
        if not name:
            continue
        # paket ekosistemi "üretici" olarak gösterilir (ör. npm, pip)
        add_affected(item, eco, name, v.get("vulnerable_version_range"))
        fixed = _patched(v)
        if fixed:
            entry = {"ecosystem": eco, "package": name, "version": fixed}
            if entry not in item["fixed_versions"]:
                item["fixed_versions"].append(entry)
    add_patch(item, a.get("html_url"), "GitHub Advisory " + a["ghsa_id"], "advisory")
    for ref in a.get("references") or []:
        url = ref if isinstance(ref, str) else ref.get("url")
        if url and re.search(r"/(commit|pull|releases)/", url or ""):
            add_patch(item, url, None, "patch")
    return item


def _next_link(headers):
    link = headers.get("Link") or headers.get("link") or ""
    m = re.search(r'<([^>]+)>;\s*rel="next"', link)
    return m.group(1) if m else None


def fetch(start, adv_type="reviewed", get_json_h=http_util.get_json_with_headers, max_pages=20):
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    params = {
        "type": adv_type,
        "published": ">=" + start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "per_page": 100,
        "sort": "published",
        "direction": "desc",
    }
    url = API + "?" + urllib.parse.urlencode(params)
    items = []
    for _ in range(max_pages):
        data, resp_headers = get_json_h(url, headers)
        items.extend(parse_advisory(a) for a in data)
        url = _next_link(resp_headers)
        if not url:
            break
    return items
