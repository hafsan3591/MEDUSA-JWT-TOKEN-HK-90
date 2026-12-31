#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
jwt_api.py — Self-hosted Free Fire (IND / OB56) JWT token API
=============================================================
Standalone single-file server.  Kisi dusri file/project par depend nahi karta.

Flow (live capture ke hisaab se):
    token:grant  ->  MajorLogin (JWT + session key/iv)  ->  [GetLoginData]

Endpoints
---------
    GET  /api/public/token?uid=<uid>&password=<pwd>[&region=IND][&gld=1]
    POST /api/public/token          JSON body: {"uid": "...", "password": "...", "region": "IND"}
    GET  /api/health

Success (HTTP 200):
    {
      "success": true,
      "token": "<JWT>",
      "jwt": "<JWT>",
      "account_id": "19463643864",
      "lock_region": "IND",
      "region": "IND",
      "nickname": "...",
      "key": "<session key hex>",
      "iv": "<session iv hex>",
      "kts": 1797581058,
      "open_id": "...",
      "access_token": "...",
      "device_id": "02-...",
      "key_index": 0,
      "login_data": { "host": "202.181.78.209", "port": 39698, ... }   # gld=1 par
    }

Failure:
    400 {"success": false, "error": "MISSING_PARAMS" | "TOKEN_GRANT_FAILED" | "NO_TOKEN_IN_RESPONSE", "message": "..."}
    429 {"success": false, "error": "RATE_LIMITED", "message": "...", "retry_after": 60}
    502 {"success": false, "error": "UPSTREAM_ERROR", "message": "..."}

Run:
    python3 jwt_api.py --host 0.0.0.0 --port 8000
    # phir UI me: JWT_API_URL = "http://<host>:8000/api/public/token"

Deps: flask, requests, pycryptodome  (pip install flask requests pycryptodome)
"""

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import random
import re
import threading
import time
import uuid
from datetime import datetime

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from flask import Flask, Response, jsonify, request

try:
    requests.packages.urllib3.disable_warnings()
except Exception:
    pass

# ─────────────────────────────────────────────────────────────────────
# Config (capture + diye gaye config ke mutabik)
# ─────────────────────────────────────────────────────────────────────
CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
APP_ID = 100067
RELEASE_VER = "OB56"
GAME_VERSION = "2.136.4"
GAME_VERSION_CODE = "2019118645"
GA_SV = "1794926872"
UNITY_VERSION = "2018.4.12f1"
UNITY_UA = f"UnityPlayer/{UNITY_VERSION} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"

URL_TOKEN_GRANT = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"
URL_MAJOR_LOGIN = "https://loginbp.ppmainecoonghj.com/MajorLogin"
URL_LIKE_PROFILE = "https://clientbp.freefireind.in/LikeProfile"

REGION_URLS = {
    "IND": {
        "server": "https://loginbp.ppmainecoonghj.com/",
        "client": "https://client.ind.freefiremobile.com/",
        "client_fallbacks": ["https://clientbp.freefireind.in/"],
    },
    "AMERICA": {
        "server": "https://loginbp.ppmainecoonghj.com/",
        "client": "https://client.us.freefiremobile.com/",
    },
    "OTHERS": {
        "server": "https://loginbp.ppmainecoonghj.com/",
        "client": "https://clientbp.ppmainecoonghj.com/",
    },
}

# FF region code -> bucket (all Free Fire servers)
REGION_BUCKET = {
    "IND": "IND", "IN": "IND", "INDIA": "IND",
    "US": "AMERICA", "NA": "AMERICA", "USA": "AMERICA", "AMERICA": "AMERICA",
    "BR": "AMERICA", "SAC": "AMERICA", "CA": "AMERICA", "MX": "AMERICA",
    "AR": "AMERICA", "CO": "AMERICA", "PE": "AMERICA", "CL": "AMERICA",
    "BD": "OTHERS", "ID": "OTHERS", "TH": "OTHERS", "VN": "OTHERS",
    "PK": "OTHERS", "SG": "OTHERS", "MY": "OTHERS", "PH": "OTHERS",
    "ME": "OTHERS", "RU": "OTHERS", "CIS": "OTHERS", "EU": "OTHERS",
    "TW": "OTHERS", "AU": "OTHERS", "NZ": "OTHERS", "JP": "OTHERS",
    "KR": "OTHERS", "AE": "OTHERS", "SA": "OTHERS", "EG": "OTHERS",
}

CLIENT_HOST_FALLBACKS = [
    "https://clientbp.freefireind.in",
    "https://client.ind.freefiremobile.com",
    "https://clientbp.ppmainecoonghj.com",
    "https://client.us.freefiremobile.com",
]

REGION_LANG = {
    "IND": "en", "US": "en", "BR": "pt", "SAC": "es", "BD": "bn", "ID": "id",
    "TH": "th", "VN": "vi", "ME": "ar", "PK": "ur", "SG": "en", "TW": "zh",
    "RU": "ru",
}

# Body AES keys — server rotate karta hai; HTTP 500 = galat key -> agli try.
BODY_KEYS = [
    (b"4>!?DMF*4U+:T$.4", b"tru1*eN!tIC.b}j~"),  # LIVE (Dec 18 2026, verified key_index=1)
    (b"&l87h*%W9j45j$ya", b"Jh7%$ga$yei*tap#"),  # previous
    (b"Yg&tc%DEuh6%Zc^8", b"6oyZDr22E3ychjM%"),  # retired 2026-12-16
]

# Region client-IP pools (payload field 20)
REGION_IP_CIDRS = {
    "IND": ["1.6.0.0/15", "1.38.0.0/15", "14.96.0.0/15", "27.4.0.0/14",
            "27.56.0.0/13", "49.32.0.0/11", "106.51.0.0/16", "117.192.0.0/12",
            "182.64.0.0/11", "203.192.192.0/19", "219.64.0.0/12"],
    "AMERICA": ["3.0.0.0/9", "8.0.0.0/12", "12.0.0.0/10", "24.0.0.0/10",
                "67.0.0.0/10", "72.0.0.0/11", "98.0.0.0/10", "177.0.0.0/13",
                "186.192.0.0/12", "189.0.0.0/11", "200.96.0.0/12"],
    "OTHERS": ["27.147.128.0/17", "36.64.0.0/11", "39.32.0.0/11",
               "1.46.0.0/15", "1.52.0.0/14", "2.88.0.0/13", "31.166.0.0/15",
               "116.12.0.0/14", "113.160.0.0/12", "101.255.0.0/16"],
}

# Real-client device profile (OB56 capture)
REAL_CLIENT_PROFILE = {
    8: 'Android OS 11 / API-30 (RP1A.200720.012/P7UH_JDC)', 9: 'Handheld',
    12: 1080, 13: 2400, 14: '409', 15: 'ARM64 FP ASIMD AES VMH | 3052 | 10',
    16: 4086, 17: 'Adreno (TM) 730', 18: 'OpenGL ES 3.2 v1.r42p1',
    24: 'Handheld', 25: 'Poco M2102J20SG', 57: '1ac4b80ecf0478a44203bf8fac6120f5',
    60: 84552, 61: 72757, 62: 4425, 63: 2992, 64: 72757, 65: 84552,
    66: 72757, 67: 84552, 73: 2,
    74: '/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com74619==/lib/arm64',
    76: 2,
    77: '8f5243298552d35a99f44ee9a6bb3b6f|/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com98409==/base.apk',
    78: 2, 79: 2, 81: '64', 85: 3, 86: 'OpenGLES3', 87: 8191, 88: 4,
    92: 8780, 93: 'android', 95: 111207, 97: 1,
    94: 'dTGvSqQioY7Spebge98lrZ5DcfRsOpJRMeN6AEY6epbS6YzRZ9mJbHYR',
    96: '{"cur_rate":[60,45,90],"support_etc2":true}',
    104: 12780, 105: 1,
    106: 'https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066',
    107: '1.1686d744a88f55b9',
}


# ─────────────────────────────────────────────────────────────────────
# Protobuf helpers
# ─────────────────────────────────────────────────────────────────────
def enc_varint(n):
    if n < 0:
        n &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def pb_field(num, val):
    if isinstance(val, bool):
        return enc_varint((num << 3) | 0) + enc_varint(1 if val else 0)
    if isinstance(val, int):
        return enc_varint((num << 3) | 0) + enc_varint(val)
    if isinstance(val, dict):
        inner = pb_msg(val)
        return enc_varint((num << 3) | 2) + enc_varint(len(inner)) + inner
    if isinstance(val, (str, bytes)):
        raw = val.encode("utf-8") if isinstance(val, str) else val
        return enc_varint((num << 3) | 2) + enc_varint(len(raw)) + raw
    return b""


def pb_msg(fields):
    return b"".join(pb_field(k, v) for k, v in fields.items())


def pb_parse(buf):
    """Flat protobuf decode -> {field_num: int | str | bytes}."""
    out, i, n = {}, 0, len(buf)
    while i < n:
        key, shift = 0, 0
        while i < n:
            b = buf[i]
            i += 1
            key |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        else:
            break
        num, wt = key >> 3, key & 7
        if num == 0:
            break
        if wt == 0:
            v, shift = 0, 0
            while i < n:
                b = buf[i]
                i += 1
                v |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            else:
                break
            out[num] = v
        elif wt == 2:
            ln, shift = 0, 0
            while i < n:
                b = buf[i]
                i += 1
                ln |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            else:
                break
            data = buf[i:i + ln]
            i += ln
            try:
                out[num] = data.decode("utf-8")
            except Exception:
                out[num] = data
        elif wt == 5:
            i += 4
        elif wt == 1:
            i += 8
        else:
            break
    return out


def _parse_resp(content):
    """MajorLogin me 64-byte envelope pehle hota hai; GetLoginData offset 0
    se.  Dono offset try karke jo zyada fields de wo lo."""
    best = {}
    for off in (0, 64):
        buf = content[off:] if off else content
        if not buf:
            continue
        try:
            p = pb_parse(buf)
        except Exception:
            continue
        if len(p) > len(best):
            best = p
    return best


# ─────────────────────────────────────────────────────────────────────
# Small helpers
# ─────────────────────────────────────────────────────────────────────
def norm_region(region):
    r = str(region or "IND").strip().upper()
    if r in ("IN", "INDIA"):
        r = "IND"
    elif r in ("USA", "AMERICA"):
        r = "US"
    elif r in ("MENA", "MIDDLEEAST", "MIDDLE EAST", "UAE"):
        r = "ME"
    elif r in ("EUROPE",):
        r = "EU"
    return r


def region_bucket(region):
    r = norm_region(region)
    return REGION_BUCKET.get(r, "OTHERS")


def server_base_urls(region):
    """MajorLogin hosts — region bucket ke hisaab se (fallback ke saath)."""
    reg = norm_region(region)
    bucket = region_bucket(reg)
    cfg = REGION_URLS.get(bucket) or REGION_URLS["OTHERS"]
    urls = []

    def add(u):
        u = (u or "").rstrip("/")
        if u and u not in urls:
            urls.append(u)

    add(cfg["server"])
    if bucket == "IND":
        add("https://loginbp.ggblueshark.com")
    else:
        add("https://loginbp.ggpolarbear.com")
    add("https://loginbp.ppmainecoonghj.com")
    return urls


def client_base_urls(region):
    """Client hosts (GetLoginData / LikeProfile) — region ke hisaab se."""
    reg = norm_region(region)
    bucket = region_bucket(reg)
    cfg = REGION_URLS.get(bucket) or REGION_URLS["OTHERS"]
    urls = []

    def add(u):
        u = (u or "").rstrip("/")
        if u and u not in urls:
            urls.append(u)

    if bucket == "IND":
        add("https://clientbp.freefireind.in")
        add("https://client.ind.freefiremobile.com")
    elif bucket == "AMERICA":
        add("https://client.us.freefiremobile.com")
    else:
        add("https://clientbp.ppmainecoonghj.com")
    add(cfg["client"])
    for fb in cfg.get("client_fallbacks", []):
        add(fb)
    for fb in CLIENT_HOST_FALLBACKS:
        add(fb)
    return urls


def region_lang(region):
    return REGION_LANG.get(norm_region(region), "en")


def pick_client_ip(region, seed=None):
    bucket = region_bucket(region)
    cidrs = REGION_IP_CIDRS.get(bucket) or REGION_IP_CIDRS["IND"]
    rng = random.Random(seed) if seed is not None else random
    try:
        net = ipaddress.ip_network(rng.choice(cidrs), strict=False)
        total = 2 ** (32 - net.prefixlen)
        return str(net.network_address + rng.randint(1, max(total - 2, 1)))
    except Exception:
        return "1.6.0.1"


def mksdk_ua(region):
    return (f"GarenaMSDK/4.0.44(Poco M2102J20SG ;Android 12;{region_lang(region)};"
            f"{norm_region(region)};app 2.136.1 2019118645;)")


def device_identity(uid):
    """Har uid ka stable + unique device identity (anti-link)."""
    s = str(uid).strip()

    def h(salt, n):
        return hashlib.sha256(f"{salt}|{s}".encode()).hexdigest()[:n]

    tok = f"{h('inst8', 8)}-{h('inst12', 12)}"
    gaid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"gaid.{s}"))
    dev_id = "02-" + str(uuid.uuid5(uuid.NAMESPACE_DNS, f"dev.{s}"))
    return {
        "_device_id": dev_id,
        19: f"Google|{gaid}",
        57: h("sig", 32),
        74: (f"/data/app/~~{tok}==/"
             f"com.garena.game.ffi-com74619==/lib/arm64"),
        77: (f"{h('apk', 32)}|/data/app/~~{tok}==/"
             f"com.garena.game.ffi-com98409==/base.apk"),
        94: h("tok56a", 28) + h("tok56b", 28),
        107: "1." + h("ver", 16),
    }


def build_login_fields(open_id, access_token, region="IND", uid=None):
    reg = norm_region(region)
    ip_seed = f"{uid}|{reg}" if uid is not None else None
    f = dict(REAL_CLIENT_PROFILE)
    if uid is not None:
        f.update({k: v for k, v in device_identity(uid).items()
                  if isinstance(k, int)})
    f.update({
        3: str(datetime.now())[:-7],
        4: 'free fire',
        5: 4,
        7: GAME_VERSION,
        10: 'Vi India',
        11: 'CarrierDataNetwork',
        19: (device_identity(uid)[19] if uid is not None
             else f'Google|{uuid.uuid4()}'),
        20: pick_client_ip(reg, seed=ip_seed),
        21: region_lang(reg),
        22: str(open_id),
        23: '4',
        26: reg,
        29: str(access_token),
        30: 1,
        41: 'Vi India',
        42: 'CarrierDataNetwork',
        83: GAME_VERSION_CODE,
        88: 4,
        99: '4',
        100: '4',
    })
    return f


def _jwt_payload(jwt):
    try:
        part = jwt.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except Exception:
        return {}


def _as_text(v):
    if isinstance(v, (bytes, bytearray)):
        try:
            return v.decode("utf-8", "ignore")
        except Exception:
            return ""
    return v if isinstance(v, str) else ""


def _as_key16(v):
    """Response field 22/23 (session key/iv) -> 16 bytes."""
    if isinstance(v, (bytes, bytearray)):
        b = bytes(v)
    elif isinstance(v, str):
        b = None
        if len(v) == 32:
            try:
                b = bytes.fromhex(v)
            except ValueError:
                b = None
        if b is None:
            b = v.encode("utf-8", "ignore")
    else:
        b = b""
    return b if len(b) == 16 else b""


# ─────────────────────────────────────────────────────────────────────
# Login steps
# ─────────────────────────────────────────────────────────────────────
class GrantRejected(Exception):
    """Credentials / token:grant ne account reject kiya (permanent)."""


class UpstreamError(Exception):
    """Network / server / parsing problem (temporary)."""


class RateLimited(Exception):
    """Garena ne 429 / error_too_many_requests diya — thoda ruk ke retry."""

    def __init__(self, msg, retry_after=60):
        super().__init__(msg)
        self.retry_after = int(retry_after or 60)


# Successful login ka short cache (uid+password key par) — UI bar-bar
# same account check kare to token:grant baar-baar hit na ho (429 se bachne ke liye).
_CACHE = {}
_CACHE_LOCK = threading.Lock()
_CACHE_TTL = 120  # seconds (CLI --cache-ttl se badal sakte hain)
_UID_LOCKS = {}
_UID_LOCKS_LOCK = threading.Lock()


def _uid_lock(key):
    with _UID_LOCKS_LOCK:
        lk = _UID_LOCKS.get(key)
        if lk is None:
            lk = threading.Lock()
            _UID_LOCKS[key] = lk
        return lk


def _cache_key(uid, password):
    ph = hashlib.sha256(str(password).encode()).hexdigest()[:16]
    return f"{str(uid).strip()}|{ph}"


def _cache_get(key, with_gld):
    with _CACHE_LOCK:
        ent = _CACHE.get(key)
        if not ent:
            return None
        exp, res = ent
        if exp < time.time():
            _CACHE.pop(key, None)
            return None
    if with_gld and "login_data" not in res:
        return None
    return dict(res)


def _cache_put(key, res):
    with _CACHE_LOCK:
        _CACHE[key] = (time.time() + _CACHE_TTL, dict(res))


def token_grant(uid, password, region="IND", proxy=None):
    """uid + password -> (open_id, access_token, device_id)."""
    uid_s = str(uid).strip()
    dev_id = device_identity(uid_s)["_device_id"]
    try:
        uid_val = int(uid_s)
    except ValueError:
        uid_val = uid_s
    payload = json.dumps({
        "client_id": APP_ID,
        "client_secret": CLIENT_SECRET,
        "client_type": 2,
        "device_id": dev_id,
        "password": str(password),
        "response_type": "token",
        "uid": uid_val,
    }, separators=(",", ":"))
    sig = hmac.new(CLIENT_SECRET.encode(), payload.encode(),
                   hashlib.sha256).hexdigest()
    headers = {
        "Connection": "Keep-Alive",
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "Content-Type": "application/json; charset=utf-8",
        "Host": "100067.connect.garena.com",
        "User-Agent": mksdk_ua(region),
        "Authorization": f"Signature {sig}",
    }
    proxies = None
    if proxy:
        p = proxy if "://" in proxy else "http://" + proxy
        proxies = {"http": p, "https": p}
    try:
        r = requests.post(URL_TOKEN_GRANT, headers=headers, data=payload,
                          proxies=proxies, timeout=15, verify=False)
    except requests.RequestException as e:
        raise UpstreamError(f"token:grant network: {e}")
    if r.status_code == 429:
        ra = r.headers.get("Retry-After") or 60
        try:
            ra = int(ra)
        except Exception:
            ra = 60
        raise RateLimited(f"token:grant HTTP 429: {(r.text or '')[:200]}",
                          retry_after=ra)
    if r.status_code in (400, 401, 403):
        raise GrantRejected(f"token:grant HTTP {r.status_code}: "
                            f"{(r.text or '')[:200]}")
    if r.status_code != 200:
        raise UpstreamError(f"token:grant HTTP {r.status_code}: "
                            f"{(r.text or '')[:200]}")
    try:
        j = r.json()
    except Exception:
        raise UpstreamError(f"token:grant bad JSON: {r.text[:200]}")
    if j.get("code") == 1006 or j.get("error") == "error_too_many_requests":
        raise RateLimited(f"token:grant api_{j.get('code')}: "
                          f"{json.dumps(j)[:200]}", retry_after=60)
    if j.get("code") != 0:
        raise GrantRejected(f"token:grant api_{j.get('code')}: "
                            f"{json.dumps(j)[:200]}")
    data = j.get("data") or {}
    oid = data.get("open_id")
    at = data.get("access_token")
    if not oid or not at:
        raise UpstreamError(f"token:grant missing data: {json.dumps(j)[:200]}")
    return str(oid), str(at), dev_id


def encrypt_body(proto_bytes, idx=0):
    k, iv = BODY_KEYS[idx % len(BODY_KEYS)]
    return AES.new(k, AES.MODE_CBC, iv).encrypt(pad(proto_bytes, 16))


def _post_rotating(url, proto_bytes, headers, proxies=None, timeout=20):
    """Body key rotation: HTTP 500 = wrong key -> next key."""
    last = None
    for idx in range(len(BODY_KEYS)):
        body = encrypt_body(proto_bytes, idx)
        try:
            r = requests.post(url, headers=headers, data=body,
                              proxies=proxies, timeout=timeout, verify=False)
        except requests.RequestException as e:
            raise UpstreamError(f"POST {url} network: {e}")
        if r.status_code != 500:
            return r, idx
        last = (r, idx)
    return last


def _unity_headers(bearer, region="IND"):
    # Capture ke exact headers (UnityPlayer UA, X-GA, OB56)
    return {
        "User-Agent": UNITY_UA,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-GA-SV": str(int(time.time())),
        "Authorization": f"Bearer {bearer}",
        "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VER,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": UNITY_VERSION,
        "Connection": "Keep-Alive",
    }


def major_login(open_id, access_token, region="IND", uid=None,
                proxy=None):
    """MajorLogin (all server buckets) -> dict(jwt, key, iv, account_id, kts, key_index)."""
    reg = norm_region(region)
    fields = build_login_fields(open_id, access_token, reg, uid=uid)
    headers = _unity_headers(access_token, reg)
    proxies = None
    if proxy:
        p = proxy if "://" in proxy else "http://" + proxy
        proxies = {"http": p, "https": p}

    urls = [u + "/MajorLogin" for u in server_base_urls(reg)]
    r = None
    key_idx = 0
    last_err = None
    for url in urls:
        try:
            r, key_idx = _post_rotating(url, pb_msg(fields), headers,
                                        proxies=proxies, timeout=20)
        except UpstreamError as e:
            last_err = str(e)
            r = None
            continue
        if r.status_code == 429:
            raise RateLimited(f"MajorLogin HTTP 429: {(r.text or '')[:160]}",
                              retry_after=60)
        if r.status_code == 200:
            break
        last_err = (f"MajorLogin HTTP {r.status_code} ({url}): "
                    f"{(r.text or '')[:160]}")
        r = None
    if r is None:
        raise UpstreamError(last_err or "MajorLogin failed")

    raw = r.content
    jwt = ""
    resp = {}
    for off in (64, 0):
        if len(raw) <= off:
            continue
        chunk = raw[off:]
        try:
            resp = pb_parse(chunk)
        except Exception:
            continue
        cand = _as_text(resp.get(8))
        if cand.startswith("eyJ") and cand.count(".") == 2:
            jwt = cand
            break
        m = re.search(rb"eyJ[A-Za-z0-9_\-.=]+", chunk)
        if m:
            cand = m.group().decode()
            if cand.count(".") == 2:
                h, p, s = cand.split(".")
                try:
                    alg = json.loads(base64.urlsafe_b64decode(
                        h + "==")).get("alg", "")
                except Exception:
                    alg = ""
                if alg.upper().startswith("HS") and len(s) > 43:
                    cand = f"{h}.{p}.{s[:43]}"
                jwt = cand
                break
    if not jwt:
        raise UpstreamError("MajorLogin: JWT response me nahi mila")
    key = _as_key16(resp.get(22))
    iv = _as_key16(resp.get(23))
    pl = _jwt_payload(jwt)
    try:
        acc = str(pl.get("account_id") or resp.get(1) or "")
    except Exception:
        acc = str(resp.get(1) or "")
    try:
        kts = int(resp.get(21) or 0) or int(time.time())
    except Exception:
        kts = int(time.time())
    return {
        "jwt": jwt,
        "key": key,
        "iv": iv,
        "account_id": acc,
        "lock_region": str(pl.get("lock_region") or ""),
        "nickname_jwt": str(pl.get("nickname") or ""),
        "kts": kts,
        "key_index": key_idx,
        "payload": pl,
    }


_IPPORT_RE = re.compile(rb"(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})")


def _valid_addr(s):
    m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})$", s or "")
    if not m:
        return False
    try:
        ipaddress.ip_address(m.group(1))
        p = int(m.group(2))
        return 1 <= p <= 65535
    except Exception:
        return False


def get_login_data(jwt, open_id, access_token, region="IND", uid=None,
                   proxy=None):
    """GetLoginData -> online host/port + region/nickname."""
    reg = norm_region(region)
    urls = [u + "/GetLoginData" for u in client_base_urls(reg)]

    fields = build_login_fields(open_id, access_token, reg, uid=uid)
    proto = pb_msg(fields)
    headers = _unity_headers(jwt, reg)
    proxies = None
    if proxy:
        p = proxy if "://" in proxy else "http://" + proxy
        proxies = {"http": p, "https": p}

    last_err = None
    for url in urls:
        try:
            r, key_idx = _post_rotating(url, proto, headers,
                                        proxies=proxies, timeout=15)
        except UpstreamError as e:
            last_err = str(e)
            continue
        if r.status_code != 200:
            last_err = f"GetLoginData HTTP {r.status_code}: {(r.text or '')[:160]}"
            continue
        raw = r.content
        resp = _parse_resp(raw)
        addrs = []
        for k in (14, 32, 16):
            a = _as_text(resp.get(k))
            if a and _valid_addr(a) and a not in addrs:
                addrs.append(a)
        online = addrs[0] if addrs else ""
        if not online:
            m = _IPPORT_RE.search(raw)
            if m:
                cand = m.group().decode()
                if _valid_addr(cand):
                    online = cand
                    addrs = [cand]
        if not online:
            last_err = "GetLoginData: online ip:port nahi mila"
            continue
        host, _, port = online.rpartition(":")
        try:
            reg_out = norm_region(_as_text(resp.get(3)) or reg)
        except Exception:
            reg_out = reg
        return {
            "ok": True,
            "key_index": key_idx,
            "host": host,
            "port": int(port),
            "online": online,
            "addrs": addrs,
            "region": reg_out,
            "nickname": _as_text(resp.get(4)),
            "account_id": str(resp.get(1) or ""),
            "size": len(raw),
        }
    raise UpstreamError(last_err or "GetLoginData failed")


def do_login(uid, password, region="IND", with_gld=True, proxy=None):
    """Pura flow: token:grant -> MajorLogin -> [GetLoginData]."""
    reg = norm_region(region)
    uid_s = str(uid).strip()
    ckey = _cache_key(uid_s, password) if proxy is None else None
    if ckey:
        cached = _cache_get(ckey, with_gld)
        if cached is not None:
            cached["cached"] = True
            return cached
    lk = _uid_lock(ckey) if ckey else None
    if lk:
        lk.acquire()
    try:
        if ckey:
            cached = _cache_get(ckey, with_gld)
            if cached is not None:
                cached["cached"] = True
                return cached
        out = _do_login_uncached(uid, password, reg, with_gld, proxy)
        if ckey and out.get("success"):
            _cache_put(ckey, out)
        return out
    finally:
        if lk:
            lk.release()


def _do_login_uncached(uid, password, reg, with_gld, proxy):
    open_id, access_token, device_id = token_grant(
        uid, password, region=reg, proxy=proxy)
    major = major_login(open_id, access_token, region=reg, uid=uid,
                        proxy=proxy)
    out = {
        "success": True,
        "token": major["jwt"],
        "jwt": major["jwt"],
        "account_id": major["account_id"],
        "lock_region": major["lock_region"] or reg,
        "region": reg,
        "nickname": major["nickname_jwt"],
        "key": major["key"].hex(),
        "iv": major["iv"].hex(),
        "session_key": major["key"].hex(),
        "session_iv": major["iv"].hex(),
        "kts": major["kts"],
        "open_id": open_id,
        "access_token": access_token,
        "device_id": device_id,
        "key_index": major["key_index"],
        "jwt_payload": major["payload"],
    }
    if with_gld:
        try:
            gld = get_login_data(major["jwt"], open_id, access_token,
                                 region=reg, uid=uid, proxy=proxy)
            out["login_data"] = gld
            out["host"] = gld["host"]
            out["port"] = gld["port"]
            if gld.get("region"):
                out["region"] = gld["region"]
            if gld.get("nickname"):
                out["nickname"] = gld["nickname"]
        except UpstreamError as e:
            out["login_data_error"] = str(e)
    return out


def like_profile(jwt, target_uid, region="IND", count=1, delay=0.25,
                 proxy=None):
    """LikeProfile — target player ke profile par like bhejo.

    Request plaintext (capture se verified, 16-byte AES block):
        field 1 (varint) = target account/player UID
        field 2 (string) = region ("IND")
    AES body key/iv wahi rotating BODY_KEYS. HTTP 200 (empty body) = success.
    """
    reg = norm_region(region)
    try:
        tgt = int(str(target_uid).strip())
    except Exception:
        raise ValueError("target uid numeric hona chahiye")
    if tgt <= 0:
        raise ValueError("target uid positive hona chahiye")
    count = max(1, min(50, int(count or 1)))
    urls = [u + "/LikeProfile" for u in client_base_urls(reg)]
    proto = pb_msg({1: tgt, 2: reg})
    proxies = None
    if proxy:
        p = proxy if "://" in proxy else "http://" + proxy
        proxies = {"http": p, "https": p}
    headers = _unity_headers(jwt, reg)
    results = []
    ok_n = 0
    url = urls[0]
    for i in range(count):
        got = None
        last_err = None
        for try_url in ([url] if ok_n else urls):
            try:
                r, key_idx = _post_rotating(try_url, proto, headers,
                                            proxies=proxies, timeout=15)
            except UpstreamError as e:
                last_err = str(e)
                continue
            if r.status_code == 429:
                raise RateLimited(
                    f"LikeProfile HTTP 429: {(r.text or '')[:160]}",
                    retry_after=60)
            if r.status_code != 200:
                last_err = (f"LikeProfile HTTP {r.status_code} ({try_url}): "
                            f"{(r.text or '')[:160]}")
                continue
            url = try_url
            got = (r, key_idx)
            break
        if got is None:
            raise UpstreamError(last_err or "LikeProfile failed")
        r, key_idx = got
        ok_n += 1
        results.append({
            "status": r.status_code,
            "size": len(r.content),
            "key_index": key_idx,
        })
        if i + 1 < count:
            time.sleep(max(0.0, float(delay)))
    return {
        "ok": ok_n,
        "target": tgt,
        "region": reg,
        "url": url,
        "responses": results,
    }


# ─────────────────────────────────────────────────────────────────────
# Flask app
# ─────────────────────────────────────────────────────────────────────
app = Flask(__name__)


def _add_cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return resp


@app.after_request
def _after(resp):
    return _add_cors(resp)


@app.route("/api/health", methods=["GET"])
@app.route("/health", methods=["GET"])
def api_health():
    return jsonify({
        "status": "ok",
        "service": "jwt-api",
        "release": RELEASE_VER,
        "time": int(time.time()),
    })


@app.route("/api/public/servers", methods=["GET"])
def api_servers():
    samples = {"IND": "IND", "AMERICA": "US", "OTHERS": "BD"}
    buckets = {}
    for b, sample in samples.items():
        cbase = client_base_urls(sample)
        buckets[b] = {
            "login": server_base_urls(sample),
            "client": cbase,
            "like": [u + "/LikeProfile" for u in cbase],
        }
    return jsonify({
        "success": True,
        "servers": buckets,
        "regions": sorted(REGION_BUCKET.keys()),
    })


@app.route("/api/public/token", methods=["GET", "POST", "OPTIONS"])
def api_token():
    if request.method == "OPTIONS":
        return ("", 204)
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        uid = body.get("uid") or body.get("userid") or body.get("user")
        password = body.get("password") or body.get("pwd") or body.get("pass")
        region = body.get("region") or request.args.get("region") or "IND"
        gld = body.get("gld", request.args.get("gld", "1"))
        proxy = body.get("proxy") or request.args.get("proxy")
    else:
        uid = request.args.get("uid") or request.args.get("userid")
        password = request.args.get("password") or request.args.get("pwd")
        region = request.args.get("region") or "IND"
        gld = request.args.get("gld", "1")
        proxy = request.args.get("proxy")

    if not uid or not password:
        return jsonify({
            "success": False,
            "error": "MISSING_PARAMS",
            "message": "uid aur password dono chahiye",
        }), 400
    with_gld = str(gld).strip().lower() not in ("0", "false", "no", "off")
    t0 = time.time()
    try:
        res = do_login(str(uid).strip(), str(password), region=region,
                       with_gld=with_gld, proxy=proxy)
    except GrantRejected as e:
        return jsonify({
            "success": False,
            "error": "TOKEN_GRANT_FAILED",
            "message": str(e)[:300],
            "elapsed": round(time.time() - t0, 2),
        }), 400
    except RateLimited as e:
        ra = int(getattr(e, "retry_after", 60) or 60)
        resp = jsonify({
            "success": False,
            "error": "RATE_LIMITED",
            "message": str(e)[:300],
            "retry_after": ra,
            "elapsed": round(time.time() - t0, 2),
        })
        resp.status_code = 429
        resp.headers["Retry-After"] = str(ra)
        return resp
    except UpstreamError as e:
        msg = str(e)
        if "MajorLogin" in msg and "JWT" in msg:
            return jsonify({
                "success": False,
                "error": "NO_TOKEN_IN_RESPONSE",
                "message": msg[:300],
                "elapsed": round(time.time() - t0, 2),
            }), 400
        return jsonify({
            "success": False,
            "error": "UPSTREAM_ERROR",
            "message": msg[:300],
            "elapsed": round(time.time() - t0, 2),
        }), 502
    except Exception as e:
        return jsonify({
            "success": False,
            "error": "INTERNAL_ERROR",
            "message": str(e)[:300],
            "elapsed": round(time.time() - t0, 2),
        }), 500
    res["elapsed"] = round(time.time() - t0, 2)
    return jsonify(res), 200


@app.route("/api/public/like", methods=["GET", "POST", "OPTIONS"])
def api_like():
    """Profile like (LikeProfile).

    GET/POST params (query ya JSON):
        target  (required) — jise like karna hai uska account/player UID
        jwt     — seedha JWT token (optional; iske bina uid+password se login)
        uid, password — sender account (jwt na diya ho to)
        region  — default IND (ya JWT ka lock_region)
        count   — kitne like bhejne hain, 1..50 (default 1)
        delay   — do like ke beech seconds (default 0.25)
    """
    if request.method == "OPTIONS":
        return ("", 204)
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        def pick(*names):
            for n in names:
                if body.get(n) not in (None, ""):
                    return body.get(n)
                if request.args.get(n) not in (None, ""):
                    return request.args.get(n)
            return None
    else:
        def pick(*names):
            for n in names:
                v = request.args.get(n)
                if v not in (None, ""):
                    return v
            return None

    target = pick("target", "target_uid", "to", "uid_to_like", "player")
    jwt = pick("jwt", "token")
    uid = pick("uid", "userid", "user")
    password = pick("password", "pwd", "pass")
    region = pick("region")
    count = pick("count") or 1
    delay = pick("delay")
    if delay is None:
        delay = 0.25
    proxy = pick("proxy")

    if not target:
        return jsonify({
            "success": False,
            "error": "MISSING_PARAMS",
            "message": "target UID chahiye",
        }), 400
    try:
        tgt = int(str(target).strip())
        if tgt <= 0:
            raise ValueError
    except Exception:
        return jsonify({
            "success": False,
            "error": "BAD_TARGET",
            "message": "target numeric UID hona chahiye",
        }), 400
    try:
        count = max(1, min(50, int(count)))
    except Exception:
        count = 1
    try:
        delay = max(0.0, min(5.0, float(delay)))
    except Exception:
        delay = 0.25

    t0 = time.time()
    if not jwt:
        if not uid or not password:
            return jsonify({
                "success": False,
                "error": "MISSING_PARAMS",
                "message": "jwt ya uid+password chahiye",
            }), 400
        try:
            sess = do_login(str(uid).strip(), str(password), region=region or "IND",
                            with_gld=False, proxy=proxy)
            jwt = sess["jwt"]
            if not region:
                region = sess.get("region")
        except GrantRejected as e:
            return jsonify({
                "success": False,
                "error": "TOKEN_GRANT_FAILED",
                "message": str(e)[:300],
                "elapsed": round(time.time() - t0, 2),
            }), 400
        except RateLimited as e:
            ra = int(getattr(e, "retry_after", 60) or 60)
            resp = jsonify({
                "success": False,
                "error": "RATE_LIMITED",
                "message": str(e)[:300],
                "retry_after": ra,
                "elapsed": round(time.time() - t0, 2),
            })
            resp.status_code = 429
            resp.headers["Retry-After"] = str(ra)
            return resp
        except UpstreamError as e:
            return jsonify({
                "success": False,
                "error": "UPSTREAM_ERROR",
                "message": str(e)[:300],
                "elapsed": round(time.time() - t0, 2),
            }), 502

    if not region:
        region = _jwt_payload(jwt).get("lock_region") or "IND"
    region = norm_region(region)

    try:
        res = like_profile(jwt, tgt, region=region, count=count,
                           delay=delay, proxy=proxy)
    except ValueError as e:
        return jsonify({
            "success": False,
            "error": "BAD_TARGET",
            "message": str(e)[:300],
            "elapsed": round(time.time() - t0, 2),
        }), 400
    except RateLimited as e:
        ra = int(getattr(e, "retry_after", 60) or 60)
        resp = jsonify({
            "success": False,
            "error": "RATE_LIMITED",
            "message": str(e)[:300],
            "retry_after": ra,
            "elapsed": round(time.time() - t0, 2),
        })
        resp.status_code = 429
        resp.headers["Retry-After"] = str(ra)
        return resp
    except UpstreamError as e:
        msg = str(e)
        code = 502
        err = "UPSTREAM_ERROR"
        return jsonify({
            "success": False,
            "error": err,
            "message": msg[:300],
            "elapsed": round(time.time() - t0, 2),
        }), code
    except Exception as e:
        return jsonify({
            "success": False,
            "error": "INTERNAL_ERROR",
            "message": str(e)[:300],
            "elapsed": round(time.time() - t0, 2),
        }), 500

    return jsonify({
        "success": True,
        "liked": res["ok"],
        "target": res["target"],
        "region": res["region"],
        "responses": res["responses"],
        "elapsed": round(time.time() - t0, 2),
    }), 200


_TEST_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>JWT API Test</title>
<style>
  body{font-family:system-ui,Segoe UI,Roboto,sans-serif;margin:16px;background:#0f172a;color:#e2e8f0}
  h2{margin:0 0 14px;font-size:19px}
  form{display:grid;gap:10px;max-width:520px}
  label{display:grid;gap:4px;font-size:13px;color:#94a3b8}
  input[type=text],input[type=password],input:not([type]){padding:11px;border-radius:8px;border:1px solid #334155;background:#1e293b;color:#e2e8f0;font-size:15px}
  .row{display:flex;gap:10px}.row label{flex:1}
  .chk{display:flex;align-items:center;gap:8px;color:#94a3b8;font-size:14px}
  button{padding:12px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-size:15px;font-weight:600}
  button:active{background:#1d4ed8}
  pre{margin-top:16px;padding:12px;border-radius:8px;background:#020617;border:1px solid #334155;white-space:pre-wrap;word-break:break-all;font-size:12.5px;line-height:1.5}
</style>
</head>
<body>
<h2>Free Fire JWT API &mdash; Test</h2>
<form id="f">
  <div class="row">
    <label>UID<input id="uid" autocomplete="off" inputmode="numeric" required></label>
    <label>Region<input id="region" value="IND" autocomplete="off"></label>
  </div>
  <label>Password<input id="pwd" type="password" autocomplete="off" required></label>
  <label class="chk"><input type="checkbox" id="gld"> GetLoginData bhi chalao (host / port / nickname)</label>
  <button type="submit">Get JWT</button>
</form>
<h2 style="margin-top:22px">Like Profile (LikeProfile)</h2>
<form id="lf">
  <div class="row">
    <label>Target UID (jise like karna hai)<input id="target" inputmode="numeric" autocomplete="off" required></label>
    <label>Count<input id="count" value="1" inputmode="numeric"></label>
  </div>
  <button type="submit" style="background:#16a34a">Send Like</button>
</form>
<pre id="out">Ready. UID + password daal ke Get JWT dabao.</pre>
<script>
document.getElementById('f').addEventListener('submit', async function (e) {
  e.preventDefault();
  var out = document.getElementById('out');
  out.textContent = 'Loading...';
  try {
    var r = await fetch('/api/public/token', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        uid: document.getElementById('uid').value.trim(),
        password: document.getElementById('pwd').value.trim(),
        region: (document.getElementById('region').value.trim() || 'IND'),
        gld: document.getElementById('gld').checked ? 1 : 0
      })
    });
    var j = await r.json();
    out.textContent = 'HTTP ' + r.status + '\\n' + JSON.stringify(j, null, 2);
  } catch (err) {
    out.textContent = 'Error: ' + err;
  }
});
document.getElementById('lf').addEventListener('submit', async function (e) {
  e.preventDefault();
  var out = document.getElementById('out');
  out.textContent = 'Liking...';
  try {
    var r = await fetch('/api/public/like', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        uid: document.getElementById('uid').value.trim(),
        password: document.getElementById('pwd').value.trim(),
        region: (document.getElementById('region').value.trim() || 'IND'),
        target: document.getElementById('target').value.trim(),
        count: parseInt(document.getElementById('count').value, 10) || 1
      })
    });
    var j = await r.json();
    out.textContent = 'HTTP ' + r.status + '\\n' + JSON.stringify(j, null, 2);
  } catch (err) {
    out.textContent = 'Error: ' + err;
  }
});
</script>
</body>
</html>"""


@app.route("/test", methods=["GET"])
def test_page():
    return Response(_TEST_HTML, mimetype="text/html")


@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "service": "Free Fire JWT API",
        "usage": {
            "GET": "/api/public/token?uid=<uid>&password=<pwd>&region=IND&gld=1",
            "POST": "/api/public/token  {\"uid\":\"...\",\"password\":\"...\"}",
            "LIKE": "/api/public/like  {\"uid\":\"...\",\"password\":\"...\",\"target\":\"<target_uid>\"} (ya jwt + target)",
            "servers": "/api/public/servers  (supported regions + hosts)",
            "test_page": "/test  (Chrome me kholo)",
            "health": "/api/health  (ya /health)",
        },
    })


def main():
    ap = argparse.ArgumentParser(description="Free Fire JWT API server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--cache-ttl", type=int, default=120,
                    help="successful login cache seconds (0 = off)")
    ap.add_argument("--debug", action="store_true")
    args = ap.parse_args()
    global _CACHE_TTL
    _CACHE_TTL = max(0, int(args.cache_ttl))
    app.run(host=args.host, port=args.port, debug=args.debug, threaded=True)


if __name__ == "__main__":
    main()
