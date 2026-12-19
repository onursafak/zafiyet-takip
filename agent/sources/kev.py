"""CISA Known Exploited Vulnerabilities (aktif istismar edilen zafiyetler) kataloğu."""
from datetime import timedelta

import http_util
from model import new_item, add_affected, add_patch, parse_dt, iso

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def parse_entry(e):
    item = new_item(e["cveID"])
    item["sources"].append("CISA KEV")
    item["title"] = e.get("vulnerabilityName")
    item["description"] = e.get("shortDescription")
    item["kev"] = True
    item["exploited"] = True
    item["kev_date_added"] = e.get("dateAdded")
    item["kev_due_date"] = e.get("dueDate")
    item["kev_required_action"] = e.get("requiredAction")
    item["ransomware"] = (e.get("knownRansomwareCampaignUse") or "").lower() == "known"
    added = parse_dt(e.get("dateAdded"))
    if added:
        item["updated"] = iso(added)
    add_affected(item, e.get("vendorProject"), e.get("product"))
    for cwe in e.get("cwes") or []:
        if cwe not in item["cwes"]:
            item["cwes"].append(cwe)
    # notes alanı ';' ile ayrılmış URL'ler içerir (genellikle üretici bülteni)
    for part in (e.get("notes") or "").split(";"):
        part = part.strip()
        if part.startswith("http"):
            add_patch(item, part, None, "advisory")
    return item


def fetch(now, retention_days, get_json=http_util.get_json):
    data = get_json(URL)
    cutoff = now - timedelta(days=retention_days)
    items = []
    for e in data.get("vulnerabilities", []):
        added = parse_dt(e.get("dateAdded"))
        if added and added >= cutoff:
            items.append(parse_entry(e))
    return items
