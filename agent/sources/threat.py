"""Tehdit istihbaratı kaynakları: ransomware.live, abuse.ch ThreatFox, AlienVault OTX.

CISA tavsiyeleri ve USOM duyuruları RSS olduğu için news.py ile okunur (kind="advisory").
Anahtar gerektiren kaynaklar (ThreatFox: ABUSECH_AUTH_KEY, OTX: OTX_API_KEY) anahtar
yoksa atlanır.
"""
import hashlib
import json
import urllib.request
from collections import Counter

import http_util
from model import parse_dt, iso, CVE_RE
from sources.news import find_vendors, is_turkey_related


def _item(item_id, kind, source, title, desc, link, published, turkey=False, tags=None, count=None, vendors=None, cves=None):
    return {
        "id": item_id, "kind": kind, "source": source, "title": title, "description": desc,
        "link": link, "published": published, "cves": cves or [], "vendors": vendors or [],
        "turkey": turkey, "tags": tags or [], "count": count,
        "title_tr": None, "summary_tr": None, "priority": None, "why_tr": None,
    }


def _hid(*parts):
    return hashlib.sha1("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:12]


# --- ransomware.live (ücretsiz, anahtarsız) ---------------------------------

def parse_ransomware(victims, now, days, country="TR"):
    """Son N günün mağdurlarını döndürür. Türkiye'deki her mağdur ayrı kayıt olur;
    diğerleri fidye yazılımı grubu başına tek özet kayda indirgenir."""
    since = now.timestamp() - days * 86400
    out, per_group, latest = [], Counter(), {}
    for v in victims or []:
        d = parse_dt((v.get("discovered") or v.get("attackdate") or "").replace(" ", "T"))
        if not d or d.timestamp() < since:
            continue
        group = (v.get("group") or v.get("group_name") or "bilinmiyor").strip()
        name = (v.get("victim") or v.get("post_title") or "").strip()
        ctry = (v.get("country") or "").upper()
        if ctry == country:
            out.append(_item(
                "RW-" + _hid(group, name), "ransomware", "ransomware.live",
                f"{group} fidye yazılımı grubu Türkiye'den bir kurumu sızıntı sitesine ekledi: {name}",
                (v.get("description") or v.get("summary") or "")[:800] or None,
                v.get("url") or v.get("post_url") or "https://www.ransomware.live/",
                iso(d), turkey=True, tags=[group, v.get("activity") or ""],
            ))
        else:
            per_group[group] += 1
            latest[group] = max(latest.get(group, d), d)
    for group, n in per_group.most_common(8):
        out.append(_item(
            "RWG-" + _hid(group, now.date().isoformat()), "ransomware", "ransomware.live",
            f"{group}: son {days} günde {n} yeni mağdur",
            None, f"https://www.ransomware.live/group/{group.lower().replace(' ', '')}",
            iso(latest[group]), tags=[group], count=n,
        ))
    return out


def fetch_ransomware(cfg, now, get_json=http_util.get_json):
    data = get_json(cfg.get("url", "https://api.ransomware.live/v2/recentvictims"))
    if isinstance(data, dict):
        data = data.get("victims") or data.get("data") or []
    return parse_ransomware(data, now, cfg.get("days", 3), cfg.get("country", "TR"))


# --- abuse.ch ThreatFox (ücretsiz Auth-Key gerekir) -------------------------

def parse_threatfox(data, now):
    """IOC'leri zararlı yazılım ailesine göre gruplar (tek tek IOC bültende gürültü olur)."""
    rows = data.get("data") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return []
    fam = {}
    for r in rows:
        name = r.get("malware_printable") or r.get("malware") or "Bilinmeyen"
        f = fam.setdefault(name, {"n": 0, "types": Counter(), "tr": False, "last": None, "threat": r.get("threat_type_desc") or r.get("threat_type")})
        f["n"] += 1
        f["types"][r.get("ioc_type") or "?"] += 1
        ioc = str(r.get("ioc") or "")
        if ioc.endswith(".tr") or ".tr:" in ioc or ".tr/" in ioc or is_turkey_related(" ".join(r.get("tags") or [])):
            f["tr"] = True
        d = parse_dt((r.get("first_seen") or "").replace(" UTC", "Z").replace(" ", "T"))
        if d and (f["last"] is None or d > f["last"]):
            f["last"] = d
    out = []
    for name, f in sorted(fam.items(), key=lambda kv: kv[1]["n"], reverse=True)[:10]:
        types = ", ".join(f"{t} ({c})" for t, c in f["types"].most_common(3))
        out.append(_item(
            "TF-" + _hid(name, now.date().isoformat()), "ioc", "ThreatFox",
            f"{name}: son 24 saatte {f['n']} yeni gösterge (IOC)",
            f"Tür: {f['threat'] or '-'}. Gösterge türleri: {types}.",
            f"https://threatfox.abuse.ch/browse/malware/{urllib.request.quote(name)}/",
            iso(f["last"] or now), turkey=f["tr"], tags=[name], count=f["n"],
        ))
    return out


def fetch_threatfox(auth_key, now, post_json=None):
    body = json.dumps({"query": "get_iocs", "days": 1}).encode()
    if post_json:
        return parse_threatfox(post_json(body), now)
    req = urllib.request.Request("https://threatfox-api.abuse.ch/api/v1/", data=body, method="POST",
                                 headers={"Auth-Key": auth_key, "Content-Type": "application/json",
                                          "User-Agent": http_util.USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return parse_threatfox(json.loads(resp.read().decode("utf-8")), now)


# --- AlienVault OTX (isteğe bağlı, ücretsiz anahtar) ------------------------

def parse_otx(data, now, days=2):
    since = now.timestamp() - days * 86400
    out = []
    for p in (data or {}).get("results", [])[:40]:
        d = parse_dt(p.get("modified") or p.get("created"))
        if not d or d.timestamp() < since:
            continue
        name = p.get("name") or ""
        desc = (p.get("description") or "")[:800]
        blob = f"{name} {desc} {' '.join(p.get('tags') or [])}"
        countries = [c.upper() for c in p.get("targeted_countries") or []]
        out.append(_item(
            "OTX-" + str(p.get("id")), "pulse", "AlienVault OTX", name, desc or None,
            f"https://otx.alienvault.com/pulse/{p.get('id')}", iso(d),
            turkey=("TR" in countries or "TURKEY" in countries or is_turkey_related(blob)),
            tags=(p.get("tags") or [])[:6] + [m.get("display_name") for m in p.get("malware_families") or [] if isinstance(m, dict)][:3],
            count=len(p.get("indicators") or []) or None,
            vendors=find_vendors(blob), cves=sorted({c.upper() for c in CVE_RE.findall(blob)})[:10],
        ))
    return out


def fetch_otx(api_key, now, get_json=http_util.get_json):
    data = get_json("https://otx.alienvault.com/api/v1/pulses/subscribed?limit=40", {"X-OTX-API-KEY": api_key})
    return parse_otx(data, now)
