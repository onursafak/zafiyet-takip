"""Üretici güvenlik bülteni RSS akışları (Fortinet, Cisco, Palo Alto ...)."""
import hashlib
import html
import re
import xml.etree.ElementTree as ET

import http_util
from model import new_item, add_affected, add_patch, parse_dt, iso, CVE_RE

TAG_RE = re.compile(r"<[^>]+>")
SEV_WORDS = [("critical", "CRITICAL"), ("high", "HIGH"), ("medium", "MEDIUM"), ("moderate", "MEDIUM"), ("low", "LOW")]
CVSS_RE = re.compile(r"CVSS[^0-9]{0,30}(\d{1,2}\.\d)", re.I)


def _text(el, name):
    child = el.find(name)
    if child is None:
        # Atom akışları
        child = el.find("{http://www.w3.org/2005/Atom}" + name)
    if child is None:
        return ""
    if name == "link" and child.get("href"):
        return child.get("href")
    return (child.text or "").strip()


def _clean(s):
    return re.sub(r"\s+", " ", html.unescape(TAG_RE.sub(" ", s or ""))).strip()


def parse_feed(xml_text, feed):
    root = ET.fromstring(xml_text)
    entries = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry")
    out = []
    for e in entries:
        title = _clean(_text(e, "title"))
        link = _text(e, "link") or _text(e, "guid")
        desc = _clean(_text(e, "description") or _text(e, "summary"))
        date = parse_dt(_text(e, "pubDate") or _text(e, "published") or _text(e, "updated"))
        blob = f"{title} {desc}"
        cves = sorted({c.upper() for c in CVE_RE.findall(blob)})
        severity = "UNKNOWN"
        low = blob.lower()
        for word, sev in SEV_WORDS:
            if re.search(r"\b" + word + r"\b", low):
                severity = sev
                break
        m = CVSS_RE.search(blob)
        score = float(m.group(1)) if m else None
        # Başlıktaki ürün adı: "FortiOS - Heap overflow ..." / "Cisco IOS XE Software ..."
        product = title.split(" - ")[0].split(":")[0].strip()[:80] if title else None
        ids = cves or [_advisory_id(link, title, feed)]
        for cid in ids:
            item = new_item(cid)
            item["sources"].append(feed["name"])
            item["title"] = title or None
            item["description"] = desc[:1500] or None
            if date:
                item["published"] = iso(date)
                item["updated"] = iso(date)
            item["severity"] = severity
            if score is not None:
                item["cvss"] = score
            add_affected(item, feed["vendor"], product)
            add_patch(item, link, f"{feed['name']} güvenlik bülteni", "advisory")
            out.append(item)
    return out


def _advisory_id(link, title, feed):
    m = re.search(r"(FG-IR-\d{2}-\d+|PAN-SA-\d{4}-\d+|cisco-sa-[\w-]+)", f"{link} {title}", re.I)
    if m:
        return m.group(1)
    h = hashlib.sha1((link or title).encode()).hexdigest()[:10]
    return f"{feed['name'].upper().replace(' ', '-')}-{h}"


def fetch(feed, get_text=http_util.get_text):
    return parse_feed(get_text(feed["url"]), feed)
