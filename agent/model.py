"""Ortak veri modeli ve birleştirme kuralları.

Her zafiyet bir sözlüktür (JSON'a doğrudan yazılır). Anahtar CVE kimliğidir;
CVE'si olmayan üretici bültenleri bülten kimliğiyle tutulur.
"""
import re
from datetime import datetime, timezone

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0, "UNKNOWN": -1}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

# Kaynaklarda farklı yazılan üretici adlarını tek isimde topla
VENDOR_ALIASES = {
    "microsoft": "Microsoft",
    "microsoft corporation": "Microsoft",
    "cisco": "Cisco",
    "cisco systems": "Cisco",
    "fortinet": "Fortinet",
    "paloaltonetworks": "Palo Alto Networks",
    "palo alto networks": "Palo Alto Networks",
    "vmware": "VMware",
    "broadcom": "Broadcom",
    "apple": "Apple",
    "google": "Google",
    "oracle": "Oracle",
    "adobe": "Adobe",
    "ivanti": "Ivanti",
    "citrix": "Citrix",
    "f5": "F5",
    "juniper": "Juniper Networks",
    "juniper networks": "Juniper Networks",
    "sonicwall": "SonicWall",
    "atlassian": "Atlassian",
    "linux": "Linux",
    "apache": "Apache",
    "mozilla": "Mozilla",
    "sap": "SAP",
    "ibm": "IBM",
    "redhat": "Red Hat",
    # GitHub Advisory paket ekosistemleri
    "npm": "npm",
    "pip": "PyPI",
    "maven": "Maven",
    "nuget": "NuGet",
    "go": "Go",
    "rubygems": "RubyGems",
    "composer": "Composer (PHP)",
    "rust": "crates.io (Rust)",
    "actions": "GitHub Actions",
    "red hat": "Red Hat",
}


def now_utc():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_dt(value):
    """Kaynaklardaki çeşitli tarih biçimlerini UTC datetime'a çevirir."""
    if not value:
        return None
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        from email.utils import parsedate_to_datetime
        try:
            dt = parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def norm_vendor(name):
    if not name:
        return None
    raw = name.replace("_", " ").strip()
    key = raw.lower()
    if key in VENDOR_ALIASES:
        return VENDOR_ALIASES[key]
    compact = re.sub(r"[^a-z0-9]", "", key)
    if compact in VENDOR_ALIASES:
        return VENDOR_ALIASES[compact]
    return " ".join(w if w.isupper() else w.capitalize() for w in raw.split())


def norm_product(name):
    if not name:
        return None
    return name.replace("_", " ").strip()


def new_item(item_id):
    return {
        "id": item_id,
        "title": None,
        "description": None,
        "summary_tr": None,
        "published": None,
        "updated": None,
        "severity": "UNKNOWN",
        "cvss": None,
        "cvss_vector": None,
        "kev": False,
        "kev_date_added": None,
        "kev_due_date": None,
        "kev_required_action": None,
        "ransomware": False,
        "exploited": False,
        "cwes": [],
        "vendors": [],
        "products": [],
        "affected": [],
        "patches": [],
        "fixed_versions": [],
        "sources": [],
        "aliases": [],
        "workarounds": [],
        "guide": None,
    }


def _add_unique(lst, value):
    if value and value not in lst:
        lst.append(value)


def add_patch(item, url, title, ptype):
    if not url:
        return
    for p in item["patches"]:
        if p["url"] == url:
            # daha anlamlı tür/başlık varsa güncelle
            if ptype == "patch" and p["type"] != "patch":
                p["type"] = "patch"
            return
    item["patches"].append({"title": title or url, "url": url, "type": ptype})


def add_affected(item, vendor, product, versions=None):
    vendor = norm_vendor(vendor)
    product = norm_product(product)
    # aynı ürün farklı yazılmışsa (FortiOS / fortios) ilk yazımı kullan
    if product:
        for p in item["products"]:
            if p.lower() == product.lower():
                product = p
                break
    _add_unique(item["vendors"], vendor)
    _add_unique(item["products"], product)
    entry = {"vendor": vendor, "product": product, "versions": versions}
    if entry in item["affected"]:
        return
    if versions:
        # sürüm bilgisi olmayan aynı ürün kaydının yerine geç
        item["affected"] = [a for a in item["affected"]
                            if not (a["vendor"] == vendor and a["product"] == product and not a["versions"])]
    elif any(a["vendor"] == vendor and a["product"] == product for a in item["affected"]):
        return
    item["affected"].append(entry)


def set_severity(item, severity, score=None, vector=None, force=True):
    severity = (severity or "UNKNOWN").upper()
    if severity not in SEVERITY_ORDER:
        severity = "UNKNOWN"
    item["severity"] = severity
    if score is not None:
        item["cvss"] = round(float(score), 1)
    if vector:
        item["cvss_vector"] = vector


def merge_item(store, partial):
    """Bir kaynaktan gelen kısmi kaydı depodaki kayıtla birleştirir."""
    item = store.get(partial["id"])
    if item is None:
        store[partial["id"]] = partial
        return partial
    for key in ("title", "description", "published", "kev_date_added", "kev_due_date", "kev_required_action"):
        if partial.get(key) and not item.get(key):
            item[key] = partial[key]
    if partial.get("updated") and (not item.get("updated") or partial["updated"] > item["updated"]):
        item["updated"] = partial["updated"]
    if partial.get("cvss") is not None:
        set_severity(item, partial["severity"], partial["cvss"], partial.get("cvss_vector"), force=True)
    elif item.get("cvss") is None and SEVERITY_ORDER[partial["severity"]] > SEVERITY_ORDER[item["severity"]]:
        item["severity"] = partial["severity"]
    for flag in ("kev", "ransomware", "exploited"):
        item[flag] = item.get(flag) or partial.get(flag, False)
    for key in ("cwes", "vendors", "products", "sources", "aliases", "workarounds"):
        for v in partial.get(key, []):
            _add_unique(item[key], v)
    for a in partial.get("affected", []):
        add_affected(item, a["vendor"], a["product"], a["versions"])
    for p in partial.get("patches", []):
        add_patch(item, p["url"], p["title"], p["type"])
    for f in partial.get("fixed_versions", []):
        if f not in item["fixed_versions"]:
            item["fixed_versions"].append(f)
    return item
