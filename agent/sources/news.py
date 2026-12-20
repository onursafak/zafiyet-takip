"""Siber güvenlik haber ve duyuru RSS/Atom akışları (Bülten > Gündem ve Tehdit istihbaratı).

Zafiyet RSS okuyucusundan (rss.py) farkı: her girdi bir "haber"dir, CVE kaydına
dönüştürülmez. Başlıktaki CVE'ler, üreticiler ve Türkiye ile ilgisi işaretlenir.
"""
import hashlib
import re
import xml.etree.ElementTree as ET

import http_util
from model import parse_dt, iso, CVE_RE, VENDOR_ALIASES, norm_vendor
from sources.rss import _text, _clean

# Türkiye ile ilgili haberleri yakalamak için anahtar kelimeler (küçük harfle aranır)
TURKEY_WORDS = [
    "türkiye", "turkiye", "turkey", "türkei", "turkish", "türk ", "istanbul", "İstanbul", "ankara", "izmir",
    "usom", "btk", "e-devlet", "edevlet", ".gov.tr", ".com.tr",
]
_TR_RE = re.compile("|".join(re.escape(w.lower()) for w in TURKEY_WORDS))

# Haber başlığında aranacak üretici adları (kısa/çok anlamlı olanlar hariç)
_VENDOR_SKIP = {"go", "npm", "pip", "maven", "nuget", "rust", "actions", "composer", "rubygems", "linux", "f5", "sap", "ibm"}
_VENDOR_WORDS = sorted({k for k in VENDOR_ALIASES if k not in _VENDOR_SKIP and len(k) > 3}, key=len, reverse=True)
_VENDOR_RE = re.compile(r"\b(" + "|".join(re.escape(w) for w in _VENDOR_WORDS) + r"|f5|sap|ibm)\b", re.I)


def is_turkey_related(text):
    return bool(_TR_RE.search((text or "").lower()))


def find_vendors(text, extra=None):
    found = []
    for m in _VENDOR_RE.finditer(text or ""):
        v = norm_vendor(m.group(1))
        if v and v not in found:
            found.append(v)
    for name in extra or []:
        if name and re.search(r"\b" + re.escape(name) + r"\b", text or "", re.I) and name not in found:
            found.append(name)
    return found


def news_id(link, title):
    return "N-" + hashlib.sha1((link or title or "").encode("utf-8")).hexdigest()[:12]


def parse_feed(xml_text, feed, extra_vendors=None):
    root = ET.fromstring(xml_text)
    entries = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry")
    out = []
    for e in entries:
        title = _clean(_text(e, "title"))
        link = _text(e, "link") or _text(e, "guid")
        if not title or not link:
            continue
        desc = _clean(_text(e, "description") or _text(e, "summary"))[:1200]
        date = parse_dt(_text(e, "pubDate") or _text(e, "published") or _text(e, "updated"))
        blob = f"{title} {desc}"
        out.append({
            "id": news_id(link, title),
            "kind": feed.get("kind", "news"),
            "source": feed["name"],
            "title": title,
            "description": desc or None,
            "link": link,
            "published": iso(date) if date else None,
            "cves": sorted({c.upper() for c in CVE_RE.findall(blob)})[:10],
            "vendors": find_vendors(blob, extra_vendors),
            "turkey": bool(feed.get("turkey")) or is_turkey_related(blob),
            "title_tr": None,
            "summary_tr": None,
            "priority": None,
            "why_tr": None,
        })
    return out


def fetch(feed, extra_vendors=None, get_text=http_util.get_text):
    return parse_feed(get_text(feed["url"]), feed, extra_vendors)
