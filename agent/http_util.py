"""Basit HTTP yardımcıları (yalnızca standart kütüphane)."""
import gzip
import json
import time
import urllib.error
import urllib.request

USER_AGENT = "zafiyet-takip-ajani/1.0 (+https://github.com)"


def get_bytes(url, headers=None, timeout=60, retries=3):
    hdrs = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
    hdrs.update(headers or {})
    last_err = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
                if resp.headers.get("Content-Encoding") == "gzip":
                    data = gzip.decompress(data)
                return data, dict(resp.headers)
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code == 404:
                raise
            # 403/429/503: hız sınırı veya geçici hata, bekleyip tekrar dene
            time.sleep(6 * (attempt + 1))
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last_err = e
            time.sleep(3 * (attempt + 1))
    raise last_err


def get_json(url, headers=None, timeout=60):
    h = {"Accept": "application/json"}
    h.update(headers or {})
    data, _ = get_bytes(url, h, timeout)
    return json.loads(data.decode("utf-8"))


def get_json_with_headers(url, headers=None, timeout=60):
    h = {"Accept": "application/json"}
    h.update(headers or {})
    data, resp_headers = get_bytes(url, h, timeout)
    return json.loads(data.decode("utf-8")), resp_headers


def get_text(url, headers=None, timeout=60):
    data, _ = get_bytes(url, headers, timeout)
    return data.decode("utf-8", errors="replace")
