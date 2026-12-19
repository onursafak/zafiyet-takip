"""Microsoft Security Response Center (MSRC) CVRF API — aylık güvenlik güncellemeleri ve KB numaraları."""
from datetime import timedelta

import http_util
from model import new_item, add_affected, add_patch, parse_dt, iso

UPDATES = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
SEV_MAP = {"critical": "CRITICAL", "important": "HIGH", "moderate": "MEDIUM", "low": "LOW"}


def _value(x):
    if isinstance(x, dict):
        return x.get("Value")
    return x


def _products(doc):
    names = {}

    def walk(branch):
        for fp in branch.get("FullProductName", []) or []:
            names[fp["ProductID"]] = fp.get("Value")
        for b in branch.get("Branch", []) or []:
            walk(b)
        for fp in branch.get("Items", []) or []:
            walk(fp)

    walk(doc.get("ProductTree", {}) or {})
    return names


def parse_document(doc):
    products = _products(doc)
    release = parse_dt(_value((doc.get("DocumentTracking") or {}).get("CurrentReleaseDate")))
    items = []
    for v in doc.get("Vulnerability", []) or []:
        cve = v.get("CVE")
        if not cve:
            continue
        item = new_item(cve)
        item["sources"].append("Microsoft MSRC")
        item["title"] = _value(v.get("Title"))
        if release:
            item["published"] = iso(release)
            item["updated"] = iso(release)
        worst = "UNKNOWN"
        order = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        for t in v.get("Threats", []) or []:
            desc = (_value(t.get("Description")) or "")
            if t.get("Type") == 3:  # önem derecesi
                sev = SEV_MAP.get(desc.strip().lower())
                if sev and order.index(sev) > order.index(worst):
                    worst = sev
            if t.get("Type") == 1 and "Exploited:Yes" in desc:  # istismar durumu
                item["exploited"] = True
        item["severity"] = worst
        for s in v.get("CVSSScoreSets", []) or []:
            if s.get("BaseScore") is not None:
                item["cvss"] = max(item["cvss"] or 0, float(s["BaseScore"]))
                item["cvss_vector"] = item["cvss_vector"] or s.get("Vector")
        affected_ids = set()
        for st in v.get("ProductStatuses", []) or []:
            affected_ids.update(st.get("ProductID", []) or [])
        for pid in sorted(affected_ids)[:40]:
            if products.get(pid):
                add_affected(item, "Microsoft", products[pid])
        seen_kb = set()
        for r in v.get("Remediations", []) or []:
            desc = (_value(r.get("Description")) or "").strip()
            url = r.get("URL")
            if r.get("Type") == 2:  # Vendor Fix
                if desc.isdigit() and desc not in seen_kb:
                    seen_kb.add(desc)
                    kb_url = url or f"https://support.microsoft.com/help/{desc}"
                    add_patch(item, kb_url, f"KB{desc}", "kb")
                    for pid in (r.get("ProductID") or [])[:1]:
                        if products.get(pid):
                            fv = {"product": products[pid], "version": f"KB{desc}"}
                            if fv not in item["fixed_versions"]:
                                item["fixed_versions"].append(fv)
                elif url:
                    add_patch(item, url, desc or None, "patch")
            elif r.get("Type") == 0 and desc:  # Workaround
                item["workarounds"].append("Geçici çözüm: " + desc[:400])
            elif r.get("Type") == 1 and desc:  # Mitigation
                item["workarounds"].append("Azaltıcı önlem: " + desc[:400])
        add_patch(item, f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}", "MSRC Güvenlik Güncelleştirme Kılavuzu", "advisory")
        items.append(item)
    return items


def fetch(now, months_back=2, get_json=http_util.get_json):
    data = get_json(UPDATES)
    cutoff = now - timedelta(days=31 * months_back)
    docs = []
    for u in data.get("value", []):
        rd = parse_dt(u.get("CurrentReleaseDate") or u.get("InitialReleaseDate"))
        if rd and rd >= cutoff and u.get("CvrfUrl"):
            docs.append(u["CvrfUrl"])
    items = []
    for url in docs:
        items.extend(parse_document(get_json(url)))
    return items
