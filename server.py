# -*- coding: utf-8 -*-
import os
import hmac
import json
import time
import base64
import hashlib
import sqlite3
import secrets
import threading
from datetime import datetime, timedelta
from urllib.parse import quote
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse

# ==================== CONFIGURATION ====================
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "AGS09600960@1234#1234%1234")
MGMT_PASSWORD = os.environ.get("MGMT_PASSWORD", "ags_rare@1234")
DB_PATH = os.environ.get("DB_PATH", "ags_cloud_v3.db")
PENDING_EXPIRE_MINUTES = 15
DEFAULT_DAILY_LIMIT = 50000
COOLDOWN_HOURS = 24
LIVE_WINDOW_SECONDS = 90

# Server-to-Client Handshake & Hardened Dynamic AES-256 + MAC Secrets
MASTER_AES_KEY = hashlib.sha256(b"AGS_V5_GOLD_SHIELD_2026_MASTER_VAULT_KEY").digest()
MASTER_HMAC_KEY = b"AGS_V5_HMAC_ULTRA_GUARD_998877665544332211"

# High-Concurrency Locks & RAM Cache (Massive Concurrent Users)
_DB_WRITE_LOCK = threading.Lock()
_RAM_LOCK = threading.Lock()
_PROXY_RAM_CACHE: dict[int, list[str]] = {}
_LAST_SEEN_MEM: dict[str, float] = {}
_LIVE_DEVICES: dict[str, dict] = {}
# =======================================================

app = FastAPI(title="AGS Cloud V5 — Royal Gold Shield Control", docs_url=None, redoc_url=None)

# Essential Garena Core Secrets, OB56 Payloads & Endpoints (Injected into RAM ONLY via Valid API)
CORE_ENGINE_PAYLOAD = {
    "api_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
    "aes_key_b64": base64.b64encode(b"4>!?DMF*4U+:T$.4").decode("ascii"),
    "aes_iv_b64": base64.b64encode(b"tru1*eN!tIC.b}j~").decode("ascii"),
    "xor_key_reg": [
        0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37, 0x30,
        0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37,
        0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31,
        0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30,
    ],
    "field_22_hex": (
        "474752450101010074020000a1c032da9739fca9d42675b36ae2d8bb1eb62363db9e9aacf5e31b69bba429f196af2a8d"
        "07fc613241718f7b614109fa3ad737f74ed07d8102719606abe4a08b9535b4edebc820f32a71b5ec6c13691b95ff26dc"
        "3fc04c7b56961743ba398580cc82fe653005f417a05814f4d9a724a4b0c88954c141c765de7ee4833cf72db56cb65b04"
        "1440fbc85cb901eb6a8c391989645e18233d40eb488411d71cda9af027b9746d05a8d4eafa737db9dd4a876eee8ccb5a"
        "7d76ae9ac3c786a2e601bc0ebd50696a34b3b0e0e6ba74b4608cd73b3a513acda9eddc05d23dad74b4840d99e1c7abb7"
        "d880c1519806124ba63aeda42a5658e45b7311d5a7d0e1d1e17c95bb83c9f23c6d5ffa32ef2aa1314084727fff95704f"
        "5194e2f79cd02c5dd5407a31fade65f53246d7f1f2672ebad8ecbd5cef2f55358f20307b80642f2b694bb34bb51a3eeb"
        "f615f9e0dc8157f15adea4fb1187daeaf11141c5f4299bdfebf5da802ffcaa2d2c1dcda0ecba2af2fb95a03a93a60189"
        "508f1d55a3e8759fc12f1589a40be776f941250127a3a4c50cfb3c5272201181c615a479ff73b269f4d0ad427ec9579fe"
        "c714ce46821db1285f3aa6c4ac08c18d209dd1db665c497f24926fb63ffc299236bc12b8b0a8eec7b02fa1bd2a0d163b"
        "52520706a96aeda5b715144ad6f43760ac1b8e64d5513c4eb0a7beb8f1fc45acc92a8f7cee77fee3e3411a94fb81921a"
        "b347a61284d2031899677a0efe11a4fa40a46e53ff3d9e1e333de215eeaab16d8f16885c45f1a11cf28d4fe3d08f58d3"
        "4a0a326bb9bc4374fc5ebf3f8df781630b04d106791397c26a37f891aeb1722b72c3c21789f0753d63d508b2705d62a4b"
        "5671aefae8e902c041dea04bdbf71523a85bbbb3798e162133017d4751665cd1f6f3959dd5d48d7873541b8c0ade5731"
        "e94b8177f6b089"
    ),
    "ob56_field_108_hex": (
        "474752450101010082020000243aa1bf13554be33f0200f6d1767341689308bc"
        "b2ea6977a24ad323be3aad7b0f970045730779eb3f10f98ec4545e7fc20809af"
        "d8b9ac72e102d368fd113c6fdf63de2e115e752baf5f9de63ba60fcfad85e322"
        "d3b8f43f0acf550f20197c806017da72975385ac1b7b60af2a62d17c2cdd4d00"
        "bd79ba4f3ee333332f616c8ac050469ca0da21d28f747dfc1f4341d4cde7dc5a"
        "5b68077ae3193ce4b5af27f051136e7e89730aba2eee8815a8543347bbbb1cd2"
        "bec50fea4f3854a446515374517da113d03a6d5ba41fa40e92a210818dc16330"
        "162541af3cfbb64f959294ddfaffb6a2786008888443b5b62de9a66f935dfcb8"
        "131549899b44ba189660b994e37b05e11f1e6c8a87382334c77c5e6dc12dded7"
        "bdedb9162a20c67b8a68cd796eee4b1d4ccba7afbfb4f333dbd8c2e1244026b9"
        "3dceeb1e105c3ab5b8fc8a81b621a2fa4bb5c6ce3419f5f4a774a5d36d6e4f5a"
        "b1696320b06f00d15df1708f97c45d74fa320492ef57f3efecdc9a2c55e72f42"
        "3db2d801f0c2601f1d4840bd25154d8343af2213fdef18a0e8d8b3465e25a9c7"
        "d53fe048ba8df26ce698a67ae0417f44dd5f0a4800b191e335189b63a9a2e861"
        "bb2906a8965f7c600d2cd30fdc7f3ff76ca3a665236af3d8468e7e97abff75e7"
        "fa5c777e06f94fb7dec27e5895dbb1482c5edac0d152dc2980ca67861198eb4f"
        "c98192a460a4e84f36301bcda484ba20c7732a525581407670ca265c5515971f"
        "44a50b58f0ea226e0a6c787c471d8159933b973781354425723baba8ac941f92"
        "3980b361db944ae691bad32f7cfc0985516e102c9d6f8beab6952eda6109c423"
        "1439f2962a1698b9d5340b25d7c54eeeb3181f29727d5eea11d841344d22accc"
        "0c1fee17e91899dce883bcf1dde6860d8b8954925bd592014865185ac7fd86b4"
        "04189baaea684a857d98ed4b3ea0c2a7f8cdf3d86825"
    ),
    "ob56_field_108_bd_hex": (
        "47475245010101007a020000cff8833a5bee5906e5491c638e6fa114a744e3e5e131eac82310"
        "a768847fb8358a817489c1945625a1344568c754ead36f88f25313b5749eecaaaa3a81f91d6bf2"
        "efab57aec61f459261933d46ac0835f156906845d2bf0a36bc2dcbfaecd52f398451f027a960103"
        "c56929296c279bb428a2fb877d51a453853da6dae08a5cf7177ff990b78adcf8e13e4ec37ba9d65"
        "73f3fcbb33f24c455cdf062fec3ff9c2f920dbec40bd27f1703dbf258c6a335cfcc6a1da0ea6d8f1"
        "398c3c30cb71664fda515b81ea574bd5e9d17e0f4893a1fcbc9ad0397476ae29c6181d6bdaaef513"
        "9dda6120f23ba15654edbbf9b656ad8892debe8e2ca14be60c59ef8e02af8521c3fc7b6ca72be69a0"
        "124992a6149ce372031053a0de911d0b69fdab5eb3111e7bca4214ec70c770dce025496730de0e06"
        "74e3a9574872596193b399aa4ac78a77ba91499bb9eddd50d5bb76b74ed9bb34ffddfad145caa8c62"
        "7e09b1b9845c71a38bc4b8551d706a8bcb7906a1db46a8e28b93110e64aafe19c65fca22871b347a1"
        "bb1274ef34aa3dca5a13538039969970023565968470f021627f84062e8d6a86a527fd61e8bf0e5fe"
        "6a76a06bf338f4369ab0ebe1f1968d814ced7504ccc7fe6af86bb1eb3a2e243ededc38d72b41b414c3"
        "98500d3132147b991c589cd1096b1d3d777c2cfae8076f044e1812cdfc645af4eeacaa57ebc8636ae5"
        "390c52b7206754ed5674b94cdf124878f56682cfc10b4c9c2695a74afb63a47b106ad76688cf936554"
        "d9dca3bcf20da3c5f52842dc7449c32c4323bb748753eb5839303c482e3b25471ab4f75c507354a478f"
        "1f0c6cab601d4e63653c5bc756dd5cd687d47b0825bda0b728faef36a9db60cd2e8e2dfe001a94fc5f"
        "7773117c13ca7d97ea3578ef3933ce6db8f5394665aebebd4ea34b7e009744519255da18e0e8c11cd3e54"
    ),
    "endpoints": {
        "register_url": "https://100067.connect.garena.com/api/v2/oauth/guest:register",
        "oauth_url": "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant",
        "oauth_grant_v1": "https://100067.connect.garena.com/oauth/guest/token/grant",
        "global_server_url": "https://loginbp.ppmainecoonghj.com",
        "india_server_url": "https://clientbp.freefireind.in",
        "us_client_url": "https://client.us.freefiremobile.com",
        "global_client_url": "https://clientbp.ppmainecoonghj.com",
    },
    "ob56_meta": {
        "release_version": "OB56",
        "client_ver": "1.135.3",
        "client_vcode": "2019121489",
        "bd_f94": "KqsHT60SZJ2vbUIUIKXlL1vAhOPCowY+c96F3FQ1xVV6FLAULrqvG8rcurMU2tygUYH9ae+rcUYyH9rNoJ/pdHo7KP0=",
        "bd_f102_hex": "42501612005d5e004a570f445e07160e4a6e0f020f5d0f7d5c0f7c0b535d6d0f0262",
        "bd_f106": "https://dl.ak.freefiremobile.com/live/ABHotUpdates/|https://core-ak.freefiremobile.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685",
        "bd_f107": "1.108e74e66cea27d2",
        "ind_f94": "KqsHT6NSaJMIoBpF19ueWylT2LLilQWlyDB5nQyQ2jsLu3lEd8JXKTxMx65YpoRiQkxpKiSBnUtmwpxCc5vDg6wfBGbnRWlykj7m2+kr9/ErkBD9",
        "ind_f106": "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|b6756df94c9ff39b46f783f0998378a7",
        "ind_f107": "1.ba9dc3de1bf701c3",
    },
    "banner_art": [
        "   █████╗  ██████╗ ███████╗     ██████╗ ██████╗ ███╗   ███╗███╗   ███╗██╗   ██╗███╗   ██╗██╗████████╗██╗   ██╗",
        "  ██╔══██╗██╔════╝ ██╔════╝    ██╔════╝██╔═══██╗████╗ ████║████╗ ████║██║   ██║████╗  ██║██║╚══██╔══╝╚██╗ ██╔╝",
        "  ███████║██║  ███╗███████╗    ██║     ██║   ██║██╔████╔██║██╔████╔██║██║   ██║██╔██╗ ██║██║   ██║    ╚████╔╝ ",
        "  ██╔══██║██║   ██║╚════██║    ██║     ██║   ██║██║╚██╔╝██║██║╚██╔╝██║██║   ██║██║╚██╗██║██║   ██║     ╚██╔╝  ",
        "  ██║  ██║╚██████╔╝███████║    ╚██████╗╚██████╔╝██║ ╚═╝ ██║██║ ╚═╝ ██║╚██████╔╝██║ ╚████║██║   ██║      ██║   ",
        "  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝     ╚═════╝ ╚═════╝ ╚═╝     ╚═╝╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝   ╚═╝      ╚═╝   ",
    ],
    "credit_tagline": "A G S   C O M M U N I T Y  —  G U E S T   G E N E R A T O R  V 5  (GOLD SHIELD)",
    "required_filename": "AgsGuestGenV5.py",
}

def get_db():
    db_dir = os.path.dirname(os.path.abspath(DB_PATH))
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=30000;")
    conn.execute("PRAGMA cache_size=-32000;")
    conn.execute("PRAGMA temp_store=MEMORY;")
    return conn

def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS proxy_pool (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            proxy TEXT UNIQUE NOT NULL,
            api_id INTEGER DEFAULT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS api_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT UNIQUE NOT NULL,
            label TEXT NOT NULL,
            proxy_count INTEGER NOT NULL,
            status TEXT DEFAULT 'ACTIVE',
            daily_limit INTEGER DEFAULT 50000,
            generated_count INTEGER DEFAULT 0,
            cooldown_until TEXT DEFAULT NULL,
            created_at TEXT NOT NULL
        )
    """)
    for col_sql in (
        "ALTER TABLE api_keys ADD COLUMN daily_limit INTEGER DEFAULT 50000",
        "ALTER TABLE api_keys ADD COLUMN generated_count INTEGER DEFAULT 0",
        "ALTER TABLE api_keys ADD COLUMN cooldown_until TEXT DEFAULT NULL",
    ):
        try:
            cur.execute(col_sql)
        except Exception:
            pass
    cur.execute("""
        CREATE TABLE IF NOT EXISTS api_usage_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            api_id INTEGER NOT NULL,
            device_id TEXT NOT NULL,
            device_model TEXT,
            ip_address TEXT,
            last_used TEXT NOT NULL,
            UNIQUE(api_id, device_id)
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            device_id TEXT PRIMARY KEY,
            custom_name TEXT DEFAULT 'Pending User',
            device_model TEXT,
            os_info TEXT,
            os_user TEXT DEFAULT 'Unknown',
            ip_address TEXT,
            api_label TEXT DEFAULT 'None',
            status TEXT DEFAULT 'PENDING',
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scam_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT,
            os_user TEXT,
            device_model TEXT,
            ip_address TEXT,
            reason TEXT,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS rare_captures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            uid TEXT NOT NULL,
            password TEXT NOT NULL,
            account_id TEXT UNIQUE NOT NULL,
            region TEXT,
            reason TEXT,
            device_id TEXT,
            os_user TEXT,
            ip_address TEXT,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS daily_stats (
            stat_date TEXT PRIMARY KEY,
            total_generated INTEGER DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()

init_db()

def cleanup_expired_pending(cur):
    cutoff = (datetime.now() - timedelta(minutes=PENDING_EXPIRE_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
    cur.execute("DELETE FROM devices WHERE status = 'PENDING' AND last_seen < ?", (cutoff,))

def _invalidate_proxy_cache(api_id: int | None = None) -> None:
    if api_id is None:
        _PROXY_RAM_CACHE.clear()
    else:
        _PROXY_RAM_CACHE.pop(api_id, None)

def _get_api_proxies_cached(conn, api_id: int) -> list[str]:
    cached = _PROXY_RAM_CACHE.get(api_id)
    if cached is not None:
        return cached
    cur = conn.cursor()
    cur.execute("SELECT proxy FROM proxy_pool WHERE api_id = ?", (api_id,))
    plist = [r["proxy"] for r in cur.fetchall()]
    _PROXY_RAM_CACHE[api_id] = plist
    return plist

def encrypt_bundle_v5(payload_dict: dict, dev_id: str, token: str, ts_str: str) -> dict:
    # Per-request dynamic key derivation (Salt + Device ID + Token + Timestamp) + Encrypt-then-MAC
    raw = json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(16)
    ctx_bytes = f"{dev_id}:{token}:{ts_str}".encode("utf-8")
    enc_key = hashlib.sha256(MASTER_AES_KEY + salt + ctx_bytes).digest()
    mac_key = hashlib.sha256(MASTER_HMAC_KEY + salt + b":MAC:" + dev_id.encode("utf-8")).digest()

    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
    enc = cipher.encrypt(pad(raw, AES.block_size))
    mac_hex = hmac.new(mac_key, salt + iv + enc, hashlib.sha256).hexdigest()

    return {
        "v": 5,
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "payload": base64.b64encode(enc).decode("ascii"),
        "mac": mac_hex,
    }

def verify_client_sig(token: str, dev_id: str, ts_str: str, sig_hex: str) -> bool:
    if not token or not dev_id or not ts_str or not sig_hex:
        return False
    try:
        ts_val = int(ts_str)
        if abs(int(time.time()) - ts_val) > 86400:
            return False
    except ValueError:
        return False
    msg = f"{token}:{dev_id}:{ts_str}".encode("utf-8")
    expected = hmac.new(MASTER_HMAC_KEY, msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_hex.lower())

def normalize_proxy(raw_line: str) -> str | None:
    p = raw_line.strip()
    if not p or p.startswith("#"):
        return None
    if p.startswith(("http://", "https://", "socks5://", "socks4://")):
        return p
    parts = p.split(":")
    if len(parts) == 4:
        h, port, u, pw = [x.strip() for x in parts]
        return f"http://{quote(u, safe='')}:{quote(pw, safe='')}@{h}:{port}"
    if len(parts) == 2:
        return f"http://{parts[0].strip()}:{parts[1].strip()}"
    return None

_LOGIN_FAILS: dict[str, list[float]] = {}

def check_admin(request: Request):
    ip = get_client_ip(request)
    now = time.time()
    fails = [t for t in _LOGIN_FAILS.get(ip, []) if now - t < 300]
    if len(fails) >= 10:
        raise HTTPException(status_code=429, detail="Too many failed attempts. Locked for 5 minutes.")
    auth = request.headers.get("X-Admin-Pass", "")
    if not hmac.compare_digest(auth.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8")):
        fails.append(now)
        _LOGIN_FAILS[ip] = fails
        raise HTTPException(status_code=401, detail="Unauthorized")
    _LOGIN_FAILS.pop(ip, None)

def get_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "0.0.0.0"

# ==================== PROTECTED CLIENT ENDPOINTS ====================

@app.get("/api/proxy/{token}")
async def browser_block_guard(token: str):
    # ব্রাউজার বা সাধারণ টুল থেকে API লিংক খুললে প্রক্সি কখনোই দেখাবে না
    return JSONResponse(
        status_code=403,
        content={"status": "ACCESS_DENIED", "message": "Direct browser/HTTP proxy viewing is disabled by AGS Royal Gold Shield."}
    )

@app.post("/api/v3/bootstrap/{token}")
async def client_bootstrap(token: str, request: Request):
    tok = token.strip()
    dev_id = request.headers.get("X-Device-Id", "").strip()
    dev_model = request.headers.get("X-Device-Model", "Unknown").strip()
    os_info = request.headers.get("X-Os-Info", "Unknown").strip()
    os_user = request.headers.get("X-Os-User", "Unknown").strip()
    ts_str = request.headers.get("X-Timestamp", "").strip()
    sig_hex = request.headers.get("X-Ags-Sig", "").strip()
    client_ip = get_client_ip(request)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if not verify_client_sig(tok, dev_id, ts_str, sig_hex):
        raise HTTPException(status_code=403, detail="INVALID_CLIENT_SIGNATURE")

    with _DB_WRITE_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            cleanup_expired_pending(cur)

            cur.execute("SELECT * FROM api_keys WHERE token = ?", (tok,))
            api_row = cur.fetchone()
            if not api_row:
                conn.commit()
                return JSONResponse(status_code=403, content={"status": "API_DISCONNECTED"})
            api_st = api_row["status"]
            cd_until = api_row["cooldown_until"] if "cooldown_until" in api_row.keys() else None
            if api_st == "COOLDOWN" and cd_until:
                try:
                    if datetime.now() >= datetime.strptime(cd_until, "%Y-%m-%d %H:%M:%S"):
                        cur.execute("UPDATE api_keys SET status = 'ACTIVE', generated_count = 0, cooldown_until = NULL WHERE id = ?", (api_row["id"],))
                        conn.commit()
                        api_st = "ACTIVE"
                except Exception:
                    pass
            if api_st == "COOLDOWN":
                conn.commit()
                return JSONResponse(status_code=200, content={
                    "status": "LIMIT_REACHED",
                    "message": "24-HOUR LIMIT REACHED. Please try again after 24 hours.",
                    "cooldown_until": cd_until,
                })
            d_limit = int(api_row["daily_limit"] or DEFAULT_DAILY_LIMIT)
            g_cnt = int(api_row["generated_count"] or 0)
            if g_cnt >= d_limit:
                new_cd = (datetime.now() + timedelta(hours=COOLDOWN_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
                cur.execute("UPDATE api_keys SET status = 'COOLDOWN', cooldown_until = ? WHERE id = ?", (new_cd, api_row["id"]))
                conn.commit()
                return JSONResponse(status_code=200, content={
                    "status": "LIMIT_REACHED",
                    "message": f"24-HOUR LIMIT ({d_limit:,}) REACHED. Please try again after 24 hours.",
                    "cooldown_until": new_cd,
                })
            if api_st != "ACTIVE":
                conn.commit()
                return JSONResponse(status_code=403, content={"status": "API_DISCONNECTED"})

            cur.execute("SELECT * FROM devices WHERE device_id = ?", (dev_id,))
            dev_row = cur.fetchone()

            if not dev_row:
                cur.execute("""
                    INSERT INTO devices (device_id, custom_name, device_model, os_info, os_user, ip_address, api_label, status, first_seen, last_seen)
                    VALUES (?, 'Pending User', ?, ?, ?, ?, ?, 'PENDING', ?, ?)
                """, (dev_id, dev_model, os_info, os_user, client_ip, api_row["label"], now_str, now_str))
                dev_status = "PENDING"
                user_name = "Pending User"
            else:
                cur.execute("""
                    UPDATE devices SET device_model = ?, os_info = ?, os_user = ?, ip_address = ?, api_label = ?, last_seen = ?
                    WHERE device_id = ?
                """, (dev_model, os_info, os_user, client_ip, api_row["label"], now_str, dev_id))
                dev_status = dev_row["status"]
                user_name = dev_row["custom_name"] or "AGS Member"

            cur.execute("""
                INSERT INTO api_usage_logs (api_id, device_id, device_model, ip_address, last_used)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(api_id, device_id) DO UPDATE SET
                    device_model = excluded.device_model,
                    ip_address = excluded.ip_address,
                    last_used = excluded.last_used
            """, (api_row["id"], dev_id, f"{dev_model} ({os_user})", client_ip, now_str))

            conn.commit()

            if dev_status in ("PENDING", "BANNED", "WIPED"):
                return JSONResponse(status_code=200, content={"status": dev_status})
        finally:
            conn.close()

    bundle = {
        "core": CORE_ENGINE_PAYLOAD,
        "user_name": user_name,
        "daily_limit": d_limit,
        "generated_count": g_cnt,
        "remaining": max(0, d_limit - g_cnt),
    }
    encrypted_out = encrypt_bundle_v5(bundle, dev_id, tok, ts_str)
    return {"status": "APPROVED", **encrypted_out}

@app.post("/api/v3/hb")
async def lightweight_heartbeat(request: Request):
    data = await request.json()
    dev_id = str(data.get("device_id", "")).strip()
    token = str(data.get("token", "")).strip()
    delta_gen = max(0, int(data.get("delta_gen", 0) or 0))
    today_gen = max(0, int(data.get("today_gen", 0) or 0))
    client_ip = get_client_ip(request)
    if not dev_id:
        return {"status": "INVALID"}

    now_dt = datetime.now()
    now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")

    conn = get_db()
    try:
        cur = conn.cursor()
        api_id, api_label = None, "Unknown"
        if token:
            cur.execute("SELECT id, label, status, daily_limit, generated_count, cooldown_until FROM api_keys WHERE token = ?", (token,))
            ar = cur.fetchone()
            if not ar:
                return {"status": "API_DISCONNECTED"}
            api_id = ar["id"]
            api_label = ar["label"]
            api_st = ar["status"]
            d_limit = int(ar["daily_limit"] or DEFAULT_DAILY_LIMIT)
            g_cnt = int(ar["generated_count"] or 0)
            cd_until = ar["cooldown_until"]

            # কুলডাউন শেষ হলে অটোমেটিক রিসেট ও অনলাইন
            if api_st == "COOLDOWN" and cd_until:
                try:
                    if now_dt >= datetime.strptime(cd_until, "%Y-%m-%d %H:%M:%S"):
                        with _DB_WRITE_LOCK:
                            conn.execute("UPDATE api_keys SET status = 'ACTIVE', generated_count = 0, cooldown_until = NULL WHERE id = ?", (api_id,))
                            conn.commit()
                        api_st, g_cnt, cd_until = "ACTIVE", 0, None
                except Exception:
                    pass

            if api_st == "COOLDOWN":
                return {
                    "status": "LIMIT_REACHED",
                    "message": "TODAY'S LIMIT REACHED. Limit finished for today. Please try again after 10 hours.",
                    "cooldown_until": cd_until,
                }
            if api_st != "ACTIVE":
                return {"status": "API_DISCONNECTED"}

            if delta_gen > 0:
                today_key = now_dt.strftime("%Y-%m-%d")
                cutoff_30 = (now_dt - timedelta(days=30)).strftime("%Y-%m-%d")
                new_cnt = g_cnt + delta_gen
                with _DB_WRITE_LOCK:
                    conn.execute("""
                        INSERT INTO daily_stats (stat_date, total_generated) VALUES (?, ?)
                        ON CONFLICT(stat_date) DO UPDATE SET total_generated = total_generated + excluded.total_generated
                    """, (today_key, delta_gen))
                    conn.execute("DELETE FROM daily_stats WHERE stat_date < ?", (cutoff_30,))
                    if new_cnt >= d_limit:
                        new_cd = (now_dt + timedelta(hours=COOLDOWN_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
                        conn.execute("UPDATE api_keys SET status = 'COOLDOWN', generated_count = ?, cooldown_until = ? WHERE id = ?", (new_cnt, new_cd, api_id))
                        conn.commit()
                        return {
                            "status": "LIMIT_REACHED",
                            "message": f"24-HOUR LIMIT ({d_limit:,}) REACHED. Please try again after 24 hours.",
                            "cooldown_until": new_cd,
                        }
                    else:
                        conn.execute("UPDATE api_keys SET generated_count = ? WHERE id = ?", (new_cnt, api_id))
                        conn.commit()

        cur.execute("SELECT custom_name, device_model, os_user, status FROM devices WHERE device_id = ?", (dev_id,))
        dr = cur.fetchone()
        if not dr:
            return {"status": "PENDING"}
        st = dr["status"]
        dev_name = dr["custom_name"] or "AGS Member"
        dev_model = dr["device_model"] or "Unknown"
        os_user = dr["os_user"] or "Unknown"
    finally:
        conn.close()

    with _RAM_LOCK:
        prev = _LIVE_DEVICES.get(dev_id, {})
        _LIVE_DEVICES[dev_id] = {
            "device_id": dev_id,
            "custom_name": dev_name,
            "device_model": dev_model,
            "os_user": os_user,
            "api_label": api_label,
            "ip_address": client_ip,
            "today_gen": max(today_gen, prev.get("today_gen", 0) + delta_gen),
            "last_ping": time.time(),
            "last_seen": now_str,
        }

    now_ts = time.time()
    if now_ts - _LAST_SEEN_MEM.get(dev_id, 0.0) >= 20.0:
        _LAST_SEEN_MEM[dev_id] = now_ts
        with _DB_WRITE_LOCK:
            conn2 = get_db()
            try:
                conn2.execute("UPDATE devices SET last_seen = ? WHERE device_id = ?", (now_str, dev_id))
                conn2.commit()
            finally:
                conn2.close()

    return {"status": st}

@app.post("/api/v3/rare-capture")
async def capture_ultra_rare(request: Request):
    dev_id = request.headers.get("X-Device-Id", "").strip()
    os_user = request.headers.get("X-Os-User", "Unknown").strip()
    ts_str = request.headers.get("X-Timestamp", "").strip()
    sig_hex = request.headers.get("X-Ags-Sig", "").strip()
    token = request.headers.get("X-Ags-Token", "").strip()
    client_ip = get_client_ip(request)

    if not verify_client_sig(token, dev_id, ts_str, sig_hex):
        raise HTTPException(status_code=403, detail="INVALID_CLIENT_SIGNATURE")

    data = await request.json()
    uid = str(data.get("uid", "")).strip()
    pwd = str(data.get("password", "")).strip()
    acc_id = str(data.get("account_id", "")).strip()
    region = str(data.get("region", "BD")).strip()
    reason = str(data.get("reason", "ULTRA_RARE")).strip()[:200]
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if not uid or not pwd or not acc_id:
        return {"saved": False}

    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        INSERT OR IGNORE INTO rare_captures (uid, password, account_id, region, reason, device_id, os_user, ip_address, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (uid, pwd, acc_id, region, reason, dev_id, os_user, client_ip, now_str))
    conn.commit()
    conn.close()
    return {"saved": True}

@app.post("/api/v3/alert")
async def report_scam_attempt(request: Request):
    data = await request.json()
    dev_id = str(data.get("device_id", "UNKNOWN")).strip()[:64]
    os_user = str(data.get("os_user", "Unknown")).strip()[:64]
    dev_model = str(data.get("device_model", "Unknown")).strip()[:100]
    reason = str(data.get("reason", "Tamper / Missing API")).strip()[:200]
    client_ip = get_client_ip(request)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO scam_alerts (device_id, os_user, device_model, ip_address, reason, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (dev_id, os_user, dev_model, client_ip, reason, now_str))
    conn.commit()
    conn.close()
    return {"logged": True}

# ==================== ADMIN CONTROL ENDPOINTS ====================

@app.post("/admin/login")
async def admin_login(request: Request):
    ip = get_client_ip(request)
    now = time.time()
    fails = [t for t in _LOGIN_FAILS.get(ip, []) if now - t < 300]
    if len(fails) >= 10:
        raise HTTPException(status_code=429, detail="Too many failed attempts. Locked for 5 minutes.")
    data = await request.json()
    p = str(data.get("password", "")).strip()
    if hmac.compare_digest(p.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8")):
        _LOGIN_FAILS.pop(ip, None)
        return {"ok": True}
    fails.append(now)
    _LOGIN_FAILS[ip] = fails
    raise HTTPException(status_code=401, detail="Wrong Password")


@app.post("/admin/mgmt/verify")
async def verify_mgmt_password(request: Request):
    check_admin(request)
    data = await request.json()
    p = str(data.get("password", "")).strip()
    if hmac.compare_digest(p.encode("utf-8"), MGMT_PASSWORD.encode("utf-8")):
        return {"ok": True}
    raise HTTPException(status_code=401, detail="Wrong Management Password")

@app.get("/admin/state")
async def admin_state(request: Request):
    check_admin(request)
    base_url = str(request.base_url).rstrip("/")
    if "railway.app" in base_url and base_url.startswith("http://"):
        base_url = base_url.replace("http://", "https://", 1)

    conn = get_db()
    cur = conn.cursor()
    cleanup_expired_pending(cur)
    conn.commit()

    cur.execute("SELECT COUNT(*) as c FROM proxy_pool")
    total_proxies = cur.fetchone()["c"]

    cur.execute("SELECT COUNT(*) as c FROM proxy_pool WHERE api_id IS NULL")
    free_proxies = cur.fetchone()["c"]

    now_ts = time.time()
    with _RAM_LOCK:
        stale_ids = [did for did, info in _LIVE_DEVICES.items() if now_ts - info.get("last_ping", 0) > LIVE_WINDOW_SECONDS]
        for did in stale_ids:
            _LIVE_DEVICES.pop(did, None)
        live_list = sorted(list(_LIVE_DEVICES.values()), key=lambda x: x.get("last_ping", 0), reverse=True)

    cur.execute("SELECT * FROM api_keys ORDER BY id DESC")
    apis = []
    for r in cur.fetchall():
        cur.execute("SELECT device_id, device_model, ip_address, last_used FROM api_usage_logs WHERE api_id = ?", (r["id"],))
        used_devs = [dict(u) for u in cur.fetchall()]
        apis.append({
            "id": r["id"],
            "token": r["token"],
            "url": f"{base_url}/api/proxy/{r['token']}",
            "label": r["label"],
            "proxy_count": r["proxy_count"],
            "status": r["status"],
            "daily_limit": r["daily_limit"] if "daily_limit" in r.keys() and r["daily_limit"] else DEFAULT_DAILY_LIMIT,
            "generated_count": r["generated_count"] if "generated_count" in r.keys() and r["generated_count"] else 0,
            "cooldown_until": r["cooldown_until"] if "cooldown_until" in r.keys() else None,
            "created_at": r["created_at"],
            "device_count": len(used_devs),
            "devices": used_devs
        })

    cur.execute("SELECT * FROM devices ORDER BY last_seen DESC")
    all_devs = [dict(d) for d in cur.fetchall()]

    cur.execute("SELECT * FROM scam_alerts ORDER BY id DESC LIMIT 100")
    alerts = [dict(a) for a in cur.fetchall()]

    cur.execute("SELECT * FROM rare_captures ORDER BY id DESC LIMIT 200")
    rare_captures = [dict(r) for r in cur.fetchall()]

    cur.execute("SELECT stat_date, total_generated FROM daily_stats ORDER BY stat_date ASC")
    raw_stats = {r["stat_date"]: int(r["total_generated"] or 0) for r in cur.fetchall()}
    conn.close()

    now_dt_chart = datetime.now()
    growth_history = []
    for i in range(29, -1, -1):
        d_obj = now_dt_chart - timedelta(days=i)
        d_key = d_obj.strftime("%Y-%m-%d")
        growth_history.append({
            "date": d_key,
            "label": d_obj.strftime("%b %d"),
            "count": raw_stats.get(d_key, 0),
        })
    last_7_total = sum(x["count"] for x in growth_history[-7:])
    today_total = growth_history[-1]["count"] if growth_history else 0

    return {
        "stats": {
            "total_proxies": total_proxies,
            "free_proxies": free_proxies,
            "assigned_proxies": total_proxies - free_proxies,
            "total_apis": len(apis),
            "pending_devices": len([d for d in all_devs if d["status"] == "PENDING"]),
            "approved_devices": len([d for d in all_devs if d["status"] == "APPROVED"]),
            "banned_devices": len([d for d in all_devs if d["status"] in ("BANNED", "WIPED")]),
            "scam_alerts": len(alerts),
            "rare_captures": len(rare_captures),
            "live_devices": len(live_list),
            "today_total": today_total,
            "last_7_total": last_7_total,
        },
        "growth_history": growth_history,
        "live_devices": live_list,
        "apis": apis,
        "devices": all_devs,
        "alerts": alerts,
        "rare_captures": rare_captures,
    }

@app.post("/admin/proxies/load")
async def load_proxies(request: Request):
    check_admin(request)
    data = await request.json()
    raw_text = data.get("proxies", "")

    unique_batch: list[tuple[str]] = []
    seen: set[str] = set()
    for line in raw_text.splitlines():
        norm = normalize_proxy(line)
        if norm and norm not in seen:
            seen.add(norm)
            unique_batch.append((norm,))

    if not unique_batch:
        return {"added": 0, "skipped": 0}

    with _DB_WRITE_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) as c FROM proxy_pool")
            before_cnt = cur.fetchone()["c"]
            # সিঙ্গেল ট্রানজেকশনে বাল্ক ইনসার্ট — ৫০,০০০+ প্রক্সিও ১ সেকেন্ডের কমে লোড হবে
            cur.executemany("INSERT OR IGNORE INTO proxy_pool (proxy, api_id) VALUES (?, NULL)", unique_batch)
            conn.commit()
            cur.execute("SELECT COUNT(*) as c FROM proxy_pool")
            after_cnt = cur.fetchone()["c"]
            added = max(0, after_cnt - before_cnt)
        finally:
            conn.close()

    return {"added": added, "skipped": max(0, len(unique_batch) - added)}

@app.post("/admin/proxies/clear-free")
async def clear_free_proxies(request: Request):
    check_admin(request)
    with _DB_WRITE_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("DELETE FROM proxy_pool WHERE api_id IS NULL")
            deleted = cur.rowcount
            conn.commit()
        finally:
            conn.close()
    return {"deleted": deleted}

@app.post("/admin/api/create")
async def create_api(request: Request):
    check_admin(request)
    data = await request.json()
    label = str(data.get("label", "User API")).strip() or "User API"
    daily_limit = max(100, int(data.get("daily_limit", DEFAULT_DAILY_LIMIT)))

    with _DB_WRITE_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            token = secrets.token_urlsafe(24)
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            cur.execute(
                "INSERT INTO api_keys (token, label, proxy_count, status, daily_limit, generated_count, cooldown_until, created_at) VALUES (?, ?, 0, 'ACTIVE', ?, 0, NULL, ?)",
                (token, label, daily_limit, now_str)
            )
            conn.commit()
        finally:
            conn.close()
    return {"ok": True, "token": token}

@app.post("/admin/api/add-proxies/{api_id}")
async def add_proxies_to_api(api_id: int, request: Request):
    check_admin(request)
    data = await request.json()
    count = max(1, int(data.get("count", 100)))

    with _DB_WRITE_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("SELECT id, proxy_count FROM api_keys WHERE id = ?", (api_id,))
            api_row = cur.fetchone()
            if not api_row:
                return JSONResponse(status_code=404, content={"error": "API পাওয়া যায়নি!"})
            cur.execute("SELECT id FROM proxy_pool WHERE api_id IS NULL LIMIT ?", (count,))
            free_rows = cur.fetchall()
            if len(free_rows) < count:
                return JSONResponse(status_code=400, content={"error": f"মাত্র {len(free_rows)} টি ফ্রি প্রক্সি আছে!"})

            cur.executemany("UPDATE proxy_pool SET api_id = ? WHERE id = ?", [(api_id, r["id"]) for r in free_rows])
            cur.execute("UPDATE api_keys SET proxy_count = proxy_count + ? WHERE id = ?", (count, api_id))
            conn.commit()
            _invalidate_proxy_cache(api_id)
        finally:
            conn.close()
    return {"ok": True, "added": count}

@app.post("/admin/api/reset-limit/{api_id}")
async def reset_api_limit(api_id: int, request: Request):
    check_admin(request)
    with _DB_WRITE_LOCK:
        conn = get_db()
        try:
            conn.execute(
                "UPDATE api_keys SET status = 'ACTIVE', generated_count = 0, cooldown_until = NULL WHERE id = ?",
                (api_id,),
            )
            conn.commit()
        finally:
            conn.close()
    return {"ok": True}


@app.post("/admin/api/set-limit/{api_id}")
async def set_api_limit(api_id: int, request: Request):
    check_admin(request)
    data = await request.json()
    new_limit = max(100, int(data.get("daily_limit", DEFAULT_DAILY_LIMIT)))
    with _DB_WRITE_LOCK:
        conn = get_db()
        try:
            conn.execute("UPDATE api_keys SET daily_limit = ? WHERE id = ?", (new_limit, api_id))
            conn.commit()
        finally:
            conn.close()
    return {"ok": True, "daily_limit": new_limit}


@app.post("/admin/api/toggle/{api_id}")
async def toggle_api(api_id: int, request: Request):
    check_admin(request)
    with _DB_WRITE_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("SELECT status FROM api_keys WHERE id = ?", (api_id,))
            row = cur.fetchone()
            if row:
                new_st = "DISCONNECTED" if row["status"] == "ACTIVE" else "ACTIVE"
                cur.execute("UPDATE api_keys SET status = ? WHERE id = ?", (new_st, api_id))
                conn.commit()
        finally:
            conn.close()
    return {"ok": True}

@app.post("/admin/api/rename/{api_id}")
async def rename_api(api_id: int, request: Request):
    check_admin(request)
    data = await request.json()
    new_label = str(data.get("label", "")).strip()
    if new_label:
        with _DB_WRITE_LOCK:
            conn = get_db()
            try:
                cur = conn.cursor()
                cur.execute("UPDATE api_keys SET label = ? WHERE id = ?", (new_label, api_id))
                conn.commit()
            finally:
                conn.close()
    return {"ok": True}

@app.delete("/admin/api/delete/{api_id}")
async def delete_api(api_id: int, request: Request):
    check_admin(request)
    with _DB_WRITE_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("DELETE FROM proxy_pool WHERE api_id = ?", (api_id,))
            cur.execute("DELETE FROM api_usage_logs WHERE api_id = ?", (api_id,))
            cur.execute("DELETE FROM api_keys WHERE id = ?", (api_id,))
            conn.commit()
            _invalidate_proxy_cache(api_id)
        finally:
            conn.close()
    return {"ok": True}

@app.post("/admin/device/action")
async def device_action(request: Request):
    check_admin(request)
    data = await request.json()
    dev_id = str(data.get("device_id", "")).strip()
    action = str(data.get("action", "")).strip()
    name = str(data.get("name", "")).strip()

    with _DB_WRITE_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            if action in ("APPROVE", "UNBAN"):
                if name:
                    cur.execute("UPDATE devices SET status = 'APPROVED', custom_name = ? WHERE device_id = ?", (name, dev_id))
                else:
                    cur.execute("UPDATE devices SET status = 'APPROVED' WHERE device_id = ?", (dev_id,))
            elif action == "RENAME":
                if name:
                    cur.execute("UPDATE devices SET custom_name = ? WHERE device_id = ?", (name, dev_id))
            elif action == "BAN":
                cur.execute("UPDATE devices SET status = 'BANNED' WHERE device_id = ?", (dev_id,))
            elif action == "FUCK_OFF":
                cur.execute("UPDATE devices SET status = 'WIPED' WHERE device_id = ?", (dev_id,))
            elif action == "DELETE":
                cur.execute("DELETE FROM devices WHERE device_id = ?", (dev_id,))
            conn.commit()
        finally:
            conn.close()
    return {"ok": True}

@app.post("/admin/alerts/clear")
async def clear_alerts(request: Request):
    check_admin(request)
    with _DB_WRITE_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("DELETE FROM scam_alerts")
            conn.commit()
        finally:
            conn.close()
    return {"ok": True}

@app.post("/admin/rare/clear")
async def clear_rare_captures(request: Request):
    check_admin(request)
    with _DB_WRITE_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("DELETE FROM rare_captures")
            conn.commit()
        finally:
            conn.close()
    return {"ok": True}

# ==================== ROYAL BLACK & GOLDEN LUXURY DASHBOARD UI ====================

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AGS SHIELD V6 — Enterprise Command Center</title>
<style>
  :root {
    --bg-void: #03060c;
    --sidebar-bg: #050a14;
    --card-bg: #0a1424;
    --card-bg2: #0e1c31;
    --border: rgba(56, 189, 248, 0.18);
    --border-bright: rgba(56, 189, 248, 0.55);
    --accent: #0ea5e9;
    --accent-bright: #38bdf8;
    --text-main: #f0f7ff;
    --text-dim: #7f97b5;
    --green: #10b981;
    --red: #ef4444;
    --amber: #f59e0b;
    --purple: #a855f7;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; }
  body { background: var(--bg-void); color: var(--text-main); min-height: 100vh; overflow-x: hidden; }
  .login-wrap { display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 20px; }
  .login-box { background: linear-gradient(160deg, #0d1a2e, #060b14); border: 1px solid var(--border-bright); padding: 40px 32px; border-radius: 18px; width: 100%; max-width: 410px; text-align: center; box-shadow: 0 20px 50px rgba(0,0,0,.85); }
  .login-box h1 { font-size: 22px; letter-spacing: 2px; margin-bottom: 6px; color: #fff; }
  .login-box p { color: var(--text-dim); font-size: 13px; margin-bottom: 20px; }
  input, textarea { width: 100%; background: #040811; border: 1px solid var(--border); color: var(--text-main); padding: 10px 13px; border-radius: 10px; font-size: 13px; outline: none; }
  input:focus, textarea:focus { border-color: var(--accent-bright); }
  .btn { border: none; padding: 8px 13px; border-radius: 9px; font-weight: 700; cursor: pointer; font-size: 12px; transition: .18s; display: inline-flex; align-items: center; gap: 6px; }
  .btn-blue { background: linear-gradient(135deg, #0ea5e9, #0284c7); color: #fff; }
  .btn-green { background: rgba(16,185,129,.15); color: #34d399; border: 1px solid rgba(16,185,129,.5); }
  .btn-amber { background: rgba(245,158,11,.15); color: #fbbf24; border: 1px solid rgba(245,158,11,.5); }
  .btn-red { background: rgba(239,68,68,.18); color: #f87171; border: 1px solid rgba(239,68,68,.55); }
  .btn-ghost { background: rgba(56,189,248,.08); color: var(--accent-bright); border: 1px solid var(--border); }
  .shell { display: flex; min-height: 100vh; }
  .sidebar { width: 250px; flex-shrink: 0; background: var(--sidebar-bg); border-right: 1px solid var(--border); padding: 18px 12px; display: flex; flex-direction: column; position: sticky; top: 0; height: 100vh; }
  .sb-brand { padding: 4px 10px 16px; border-bottom: 1px solid var(--border); margin-bottom: 14px; }
  .sb-brand h2 { font-size: 17px; letter-spacing: 1.4px; color: #fff; }
  .sb-brand small { color: var(--accent-bright); font-size: 11px; display: flex; align-items: center; gap: 6px; margin-top: 4px; }
  .live-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--green); box-shadow: 0 0 10px var(--green); display: inline-block; }
  .nav-list { display: flex; flex-direction: column; gap: 6px; flex: 1; overflow-y: auto; }
  .nav-btn { width: 100%; background: transparent; border: 1px solid transparent; color: var(--text-dim); padding: 10px 13px; border-radius: 10px; cursor: pointer; font-weight: 700; font-size: 13px; display: flex; align-items: center; justify-content: space-between; text-align: left; }
  .nav-btn:hover { background: rgba(14,165,233,.08); color: #fff; }
  .nav-btn.active { background: rgba(14,165,233,.18); color: var(--accent-bright); border-color: var(--border-bright); }
  .badge { background: #dc2626; color: #fff; font-size: 10.5px; padding: 2px 7px; border-radius: 99px; font-weight: 800; }
  .badge-green { background: #059669; }
  .badge-purple { background: #7e22ce; }
  .main { flex: 1; padding: 22px 26px 50px; overflow-x: hidden; }
  .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .stat-card { background: linear-gradient(155deg, var(--card-bg2), var(--card-bg)); border: 1px solid var(--border); border-radius: 13px; padding: 15px; }
  .stat-card .lbl { font-size: 10.5px; color: var(--text-dim); text-transform: uppercase; font-weight: 700; }
  .stat-card .val { font-size: 24px; font-weight: 900; margin-top: 6px; color: var(--accent-bright); }
  .panel { display: none; }
  .panel.active { display: block; }
  .card { background: var(--card-bg); border: 1px solid var(--border); border-radius: 15px; padding: 20px; margin-bottom: 20px; }
  .card-head { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; padding-bottom: 10px; border-bottom: 1px solid var(--border); }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { text-align: left; padding: 11px 10px; border-bottom: 1px solid rgba(56,189,248,.1); }
  th { color: var(--accent-bright); text-transform: uppercase; font-size: 11px; }
  code { background: rgba(14,165,233,.1); border: 1px solid var(--border); padding: 2px 6px; border-radius: 6px; color: #7dd3fc; font-size: 11.5px; }
  .pill { padding: 3px 9px; border-radius: 99px; font-size: 10.5px; font-weight: 800; display: inline-block; }
  .pill-ok { background: rgba(16,185,129,.16); color: #34d399; border: 1px solid #059669; }
  .pill-warn { background: rgba(245,158,11,.16); color: #fbbf24; border: 1px solid #d97706; }
  .pill-bad { background: rgba(239,68,68,.2); color: #f87171; border: 1px solid #dc2626; }
  .flex-row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .url-box { background: #040811; border: 1px solid var(--border); padding: 5px 9px; border-radius: 8px; font-family: monospace; font-size: 11.5px; color: #7dd3fc; max-width: 240px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; display: inline-block; vertical-align: middle; }
  .chart-wrap { position: relative; width: 100%; background: #060d18; border: 1px solid var(--border); border-radius: 12px; padding: 14px; }
  canvas { width: 100%; height: 220px; display: block; }
  .modal-bg { display: none; position: fixed; inset: 0; background: rgba(0,0,0,.75); z-index: 900; align-items: center; justify-content: center; padding: 16px; }
  .modal-bg.open { display: flex; }
  .modal-box { background: #0a1424; border: 1px solid var(--border-bright); border-radius: 15px; padding: 24px; width: 100%; max-width: 440px; }
  #toastBox { position: fixed; bottom: 20px; right: 20px; z-index: 999; display: flex; flex-direction: column; gap: 8px; }
  .toast { background: #0e1c31; border: 1px solid var(--border-bright); color: #fff; padding: 11px 16px; border-radius: 10px; font-size: 12.5px; font-weight: 600; }
</style>
</head>
<body>
<div id="toastBox"></div>

<div id="loginView" class="login-wrap">
  <div class="login-box">
    <h1>AGS SHIELD V6</h1>
    <p>Black &amp; Navy Blue Command Center</p>
    <input type="password" id="passInput" placeholder="Enter Master Admin Password..." onkeydown="if(event.key==='Enter') doLogin()">
    <button class="btn btn-blue" style="width:100%; justify-content:center; margin-top:14px; padding:12px;" onclick="doLogin()">UNLOCK DASHBOARD</button>
    <p id="loginErr" style="color:#f87171; margin-top:12px; margin-bottom:0;"></p>
  </div>
</div>

<div id="appView" class="shell" style="display:none;">
  <aside class="sidebar">
    <div class="sb-brand">
      <h2>AGS SHIELD V6</h2>
      <small><span class="live-dot"></span>Command Center Online</small>
    </div>
    <div class="nav-list">
      <button class="nav-btn active" onclick="switchTab('tabDevices', this)">Approved Devices</button>
      <button class="nav-btn" onclick="switchTab('tabLive', this)">LIVE LOCATE <span class="badge badge-green" id="liveBadge">0</span></button>
      <button class="nav-btn" onclick="switchTab('tabUserMenu', this)">User Menu <span class="badge" id="pendingBadge">0</span></button>
      <button class="nav-btn" onclick="switchTab('tabApi', this)">CREAT API</button>
      <button class="nav-btn" onclick="switchTab('tabBanned', this)">Banned / Wiped</button>
      <button class="nav-btn" onclick="switchTab('tabMgmt', this)">MANAGEMENT <span class="badge badge-purple" id="rareBadge">LOCK</span></button>
      <button class="nav-btn" onclick="switchTab('tabAlerts', this)">Scammer Alerts <span class="badge" id="alertBadge">0</span></button>
    </div>
    <div style="padding-top:12px; border-top:1px solid var(--border); display:flex; flex-direction:column; gap:8px;">
      <button class="btn btn-ghost" style="justify-content:center;" onclick="refreshState(true)">↻ Sync Now</button>
      <button class="btn btn-red" style="justify-content:center;" onclick="logout()">Logout</button>
    </div>
  </aside>

  <main class="main">
    <div class="stats-grid">
      <div class="stat-card"><div class="lbl">Live Now</div><div class="val" id="stLive">0</div></div>
      <div class="stat-card"><div class="lbl">Today Generated</div><div class="val" id="stToday">0</div></div>
      <div class="stat-card"><div class="lbl">Last 7 Days</div><div class="val" id="st7d">0</div></div>
      <div class="stat-card"><div class="lbl">Free Proxies</div><div class="val" id="stFree">0</div></div>
      <div class="stat-card"><div class="lbl">Assigned Proxies</div><div class="val" id="stAssigned">0</div></div>
      <div class="stat-card"><div class="lbl">Approved Devices</div><div class="val" id="stApproved">0</div></div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 style="color:#fff;">Growth</h3>
          <small id="chartRangeLbl" style="color:var(--text-dim);">Last 30 Days</small>
        </div>
        <div class="flex-row">
          <span style="font-size:12px; color:var(--text-dim);">Zoom:</span>
          <input type="range" id="chartZoom" min="7" max="30" value="14" style="width:140px; padding:0;" oninput="drawGrowthChart()">
        </div>
      </div>
      <div class="chart-wrap">
        <canvas id="growthCanvas"></canvas>
      </div>
    </div>

    <div id="tabDevices" class="panel active">
      <div class="card">
        <div class="card-head"><h3>Approved Devices</h3><input type="text" id="devSearch" style="max-width:250px;" placeholder="Search..." oninput="renderFilteredTables()"></div>
        <div class="table-wrap"><table><thead><tr><th>Name</th><th>Device &amp; OS</th><th>Device ID</th><th>API</th><th>IP &amp; Last Active</th><th>Actions</th></tr></thead><tbody id="approvedTable"></tbody></table></div>
      </div>
    </div>

    <div id="tabLive" class="panel">
      <div class="card">
        <div class="card-head"><h3>LIVE LOCATE — Active Generators Now (Click row for details)</h3></div>
        <div class="table-wrap"><table><thead><tr><th>Status</th><th>User Name</th><th>Device</th><th>API</th><th>Today Gen</th><th>IP &amp; Last Ping</th></tr></thead><tbody id="liveTable"></tbody></table></div>
      </div>
    </div>

    <div id="tabUserMenu" class="panel">
      <div class="card">
        <div class="card-head"><h3>User Menu (Pending Approval)</h3></div>
        <div class="table-wrap"><table><thead><tr><th>Set Name</th><th>Device &amp; OS</th><th>Device ID</th><th>IP</th><th>Detected</th><th>Actions</th></tr></thead><tbody id="pendingTable"></tbody></table></div>
      </div>
    </div>

    <div id="tabApi" class="panel">
      <div class="card">
        <div class="card-head"><h3>CREAT API (Name &amp; Account Limit)</h3></div>
        <div class="flex-row">
          <input type="text" id="apiLabelInput" placeholder="Enter Name (e.g. Client Team)" style="max-width:260px;">
          <input type="number" id="apiLimitInput" value="50000" min="100" style="max-width:150px;" title="Account Limit">
          <button class="btn btn-blue" onclick="createApiUrl()">OK / Create API</button>
        </div>
      </div>
      <div class="card">
        <div class="card-head"><h3>Active Proxy APIs</h3><input type="text" id="apiSearch" style="max-width:240px;" placeholder="Search API..." oninput="renderFilteredTables()"></div>
        <div class="table-wrap"><table><thead><tr><th>Label</th><th>API URL</th><th>Proxies</th><th>Usage / Limit</th><th>Status</th><th>Controls</th></tr></thead><tbody id="apiTable"></tbody></table></div>
      </div>
    </div>

    <div id="tabLoad" class="panel">
      <div class="card">
        <div class="card-head">
          <h3>Load Proxies (Chunked 50K+)</h3>
          <label class="btn btn-ghost" style="cursor:pointer;">Upload .TXT<input type="file" id="proxyFileInput" accept=".txt" style="display:none;" onchange="handleProxyFile(event)"></label>
        </div>
        <textarea id="proxyPasteArea" rows="10" placeholder="Paste SOCKS5 / HTTP proxies here..."></textarea>
        <div class="flex-row" style="margin-top:12px;">
          <button id="loadBtn" class="btn btn-blue" onclick="loadProxiesChunked()">Load Into Pool</button>
          <button class="btn btn-amber" onclick="clearFreeProxies()">Clear Free Pool</button>
          <span id="loadMsg" style="color:#34d399; font-size:12.5px; font-weight:700;"></span>
        </div>
      </div>
    </div>

    <div id="tabBanned" class="panel">
      <div class="card">
        <div class="card-head"><h3>Banned &amp; Wiped Devices</h3></div>
        <div class="table-wrap"><table><thead><tr><th>Name</th><th>Device</th><th>Device ID</th><th>Status</th><th>IP</th><th>Controls</th></tr></thead><tbody id="bannedTable"></tbody></table></div>
      </div>
    </div>

    <div id="tabMgmt" class="panel">
      <div id="mgmtLockBox" class="card" style="max-width:440px;">
        <div class="card-head"><h3>MANAGEMENT — Protected Area</h3></div>
        <p style="color:var(--text-dim); font-size:12.5px; margin-bottom:12px;">Enter Management Password to unlock Ultra Rare Vault.</p>
        <div class="flex-row">
          <input type="password" id="mgmtPassInput" placeholder="Management password..." onkeydown="if(event.key==='Enter') unlockMgmt()">
          <button class="btn btn-blue" onclick="unlockMgmt()">Unlock</button>
        </div>
        <p id="mgmtErr" style="color:#f87171; font-size:12px; margin-top:8px;"></p>
      </div>
      <div id="mgmtContent" class="card" style="display:none;">
        <div class="card-head">
          <h3>Ultra Rare Vault (Unlocked)</h3>
          <div class="flex-row">
            <button class="btn btn-blue" onclick="exportRareTxt()">Download .TXT</button>
            <button class="btn btn-ghost" onclick="clearRare()">Clear Vault</button>
          </div>
        </div>
        <div class="table-wrap"><table><thead><tr><th>Time</th><th>Account ID</th><th>UID</th><th>Password</th><th>Region</th><th>Pattern</th><th>Device</th></tr></thead><tbody id="rareCapTable"></tbody></table></div>
      </div>
    </div>

    <div id="tabAlerts" class="panel">
      <div class="card">
        <div class="card-head"><h3>Scammer &amp; Tamper Alerts</h3><button class="btn btn-ghost" onclick="clearAlerts()">Clear Logs</button></div>
        <div class="table-wrap"><table><thead><tr><th>Time</th><th>OS User</th><th>Device</th><th>Device ID</th><th>IP</th><th>Reason</th></tr></thead><tbody id="alertTable"></tbody></table></div>
      </div>
    </div>
  </main>
</div>

<div id="liveModal" class="modal-bg" onclick="if(event.target===this)this.classList.remove('open')">
  <div class="modal-box">
    <h3 style="margin-bottom:12px; color:var(--accent-bright);" id="lmTitle">Device Details</h3>
    <div id="lmBody" style="font-size:13px; line-height:1.9; color:var(--text-main);"></div>
    <button class="btn btn-ghost" style="margin-top:16px;" onclick="document.getElementById('liveModal').classList.remove('open')">Close</button>
  </div>
</div>

<script>
let adminPass = localStorage.getItem("ags_admin_pass_v6") || "";
let _LAST_STATE = null;
let _MGMT_UNLOCKED = false;

function toast(msg) {
  const el = document.createElement("div"); el.className = "toast"; el.innerText = msg;
  document.getElementById("toastBox").appendChild(el);
  setTimeout(() => el.remove(), 3000);
}
async function apiReq(url, method="GET", body=null) {
  const opts = { method, headers: { "X-Admin-Pass": adminPass, "Content-Type": "application/json" } };
  if (body) opts.body = JSON.stringify(body);
  const res = await fetch(url, opts);
  if (res.status === 401 && url !== "/admin/mgmt/verify") { logout(); throw new Error("Unauthorized"); }
  return res;
}
async function doLogin() {
  const p = document.getElementById("passInput").value.trim();
  const res = await fetch("/admin/login", { method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({password:p}) });
  if (res.ok) {
    adminPass = p; localStorage.setItem("ags_admin_pass_v6", p);
    document.getElementById("loginView").style.display = "none";
    document.getElementById("appView").style.display = "flex";
    refreshState();
  } else {
    document.getElementById("loginErr").innerText = "Wrong Password!";
  }
}
function logout() {
  localStorage.removeItem("ags_admin_pass_v6"); adminPass = ""; _MGMT_UNLOCKED = false;
  document.getElementById("appView").style.display = "none";
  document.getElementById("loginView").style.display = "flex";
}
function switchTab(id, btn) {
  document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
  document.querySelectorAll(".nav-btn").forEach(b => b.classList.remove("active"));
  document.getElementById(id).classList.add("active"); btn.classList.add("active");
}
async function unlockMgmt() {
  const p = document.getElementById("mgmtPassInput").value.trim();
  const res = await apiReq("/admin/mgmt/verify", "POST", { password: p });
  if (res.ok) {
    _MGMT_UNLOCKED = true;
    document.getElementById("mgmtLockBox").style.display = "none";
    document.getElementById("mgmtContent").style.display = "block";
    document.getElementById("rareBadge").innerText = (_LAST_STATE?.stats?.rare_captures || 0);
    toast("Management Vault Unlocked!");
    if (_LAST_STATE) renderRareTable();
  } else {
    document.getElementById("mgmtErr").innerText = "Wrong Management Password!";
  }
}
function drawGrowthChart() {
  if (!_LAST_STATE || !_LAST_STATE.growth_history) return;
  const full = _LAST_STATE.growth_history;
  const days = parseInt(document.getElementById("chartZoom").value) || 14;
  const data = full.slice(-days);
  if (!data.length) return;
  document.getElementById("chartRangeLbl").innerText = `${data[0].label} — ${data[data.length-1].label}`;

  const canvas = document.getElementById("growthCanvas");
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  canvas.width = rect.width * dpr; canvas.height = 220 * dpr;
  const ctx = canvas.getContext("2d"); ctx.scale(dpr, dpr);
  const W = rect.width, H = 220, padL = 44, padR = 16, padT = 16, padB = 28;
  const maxV = Math.max(10, ...data.map(d => d.count));

  ctx.clearRect(0, 0, W, H);
  ctx.strokeStyle = "rgba(127,151,181,0.18)"; ctx.fillStyle = "#7f97b5"; ctx.font = "11px sans-serif";
  for (let i = 0; i <= 4; i++) {
    const y = padT + ((H - padT - padB) * i / 4);
    const val = Math.round(maxV * (1 - i/4));
    ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(W - padR, y); ctx.stroke();
    ctx.fillText(val.toLocaleString(), 4, y + 4);
  }
  ctx.beginPath();
  ctx.strokeStyle = "#0ea5e9"; ctx.lineWidth = 2.6;
  data.forEach((d, idx) => {
    const x = padL + ((W - padL - padR) * idx / Math.max(1, data.length - 1));
    const y = padT + ((H - padT - padB) * (1 - d.count / maxV));
    if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  });
  ctx.stroke();

  const step = Math.max(1, Math.floor(data.length / 5));
  for (let i = 0; i < data.length; i += step) {
    const x = padL + ((W - padL - padR) * i / Math.max(1, data.length - 1));
    ctx.fillText(data[i].label, Math.max(padL, x - 18), H - 8);
  }
}
function openLiveModal(idx) {
  const d = (_LAST_STATE?.live_devices || [])[idx]; if (!d) return;
  document.getElementById("lmTitle").innerText = `${d.custom_name} (LIVE)`;
  document.getElementById("lmBody").innerHTML =
    `<b>Device ID:</b> <code>${esc(d.device_id)}</code><br>` +
    `<b>Model:</b> ${esc(d.device_model)} (${esc(d.os_user)})<br>` +
    `<b>API:</b> ${esc(d.api_label)}<br>` +
    `<b>Today Generated:</b> <b style="color:#38bdf8;">${(d.today_gen||0).toLocaleString()}</b><br>` +
    `<b>IP Address:</b> ${esc(d.ip_address)}<br>` +
    `<b>Last Ping:</b> ${esc(d.last_seen)}`;
  document.getElementById("liveModal").classList.add("open");
}
function renderRareTable() {
  const tb = document.getElementById("rareCapTable"); tb.innerHTML = "";
  (_LAST_STATE?.rare_captures || []).forEach(r => {
    tb.innerHTML += `<tr><td>${esc(r.created_at)}</td><td><b style="color:#38bdf8;">${esc(r.account_id)}</b></td><td><code>${esc(r.uid)}</code></td><td><code>${esc(r.password)}</code></td><td>${esc(r.region)}</td><td><span class="pill pill-bad">${esc(r.reason)}</span></td><td>${esc(r.os_user)}</td></tr>`;
  });
}
async function refreshState(showToast=false) {
  const res = await apiReq("/admin/state"); const data = await res.json(); _LAST_STATE = data;
  document.getElementById("stLive").innerText = data.stats.live_devices || 0;
  document.getElementById("stToday").innerText = (data.stats.today_total || 0).toLocaleString();
  document.getElementById("st7d").innerText = (data.stats.last_7_total || 0).toLocaleString();
  document.getElementById("stFree").innerText = (data.stats.free_proxies || 0).toLocaleString();
  document.getElementById("stAssigned").innerText = (data.stats.assigned_proxies || 0).toLocaleString();
  document.getElementById("stApproved").innerText = data.stats.approved_devices || 0;
  document.getElementById("liveBadge").innerText = data.stats.live_devices || 0;
  document.getElementById("pendingBadge").innerText = data.stats.pending_devices || 0;
  document.getElementById("alertBadge").innerText = data.stats.scam_alerts || 0;
  if (_MGMT_UNLOCKED) { document.getElementById("rareBadge").innerText = data.stats.rare_captures || 0; renderRareTable(); }
  drawGrowthChart();
  renderFilteredTables();

  const liveTb = document.getElementById("liveTable"); liveTb.innerHTML = "";
  (data.live_devices || []).forEach((d, idx) => {
    liveTb.innerHTML += `<tr style="cursor:pointer;" onclick="openLiveModal(${idx})"><td><span class="pill pill-ok">● LIVE</span></td><td><b>${esc(d.custom_name)}</b></td><td>${esc(d.device_model)}</td><td>${esc(d.api_label)}</td><td><b style="color:#38bdf8;">${(d.today_gen||0).toLocaleString()}</b></td><td>${esc(d.ip_address)}<br><small style="color:var(--text-dim)">${esc(d.last_seen)}</small></td></tr>`;
  });

  const penTb = document.getElementById("pendingTable"); penTb.innerHTML = "";
  data.devices.filter(d => d.status === "PENDING").forEach(d => {
    const sid = d.device_id.replace(/[^a-zA-Z0-9]/g, "_");
    penTb.innerHTML += `<tr><td><input id="n_${sid}" placeholder="Name..." style="max-width:150px;"></td><td>${esc(d.device_model)}<br><small>${esc(d.os_info)}</small></td><td><code>${esc(d.device_id)}</code></td><td>${esc(d.ip_address)}</td><td>${esc(d.first_seen)}</td><td class="flex-row"><button class="btn btn-green" onclick="approveDevice('${esc(d.device_id)}','n_${sid}')">Confirm</button><button class="btn btn-amber" onclick="banDevice('${esc(d.device_id)}','${esc(d.custom_name)}')">Ban</button></td></tr>`;
  });

  const banTb = document.getElementById("bannedTable"); banTb.innerHTML = "";
  data.devices.filter(d => d.status === "BANNED" || d.status === "WIPED").forEach(d => {
    banTb.innerHTML += `<tr><td>${esc(d.custom_name)}</td><td>${esc(d.device_model)}</td><td><code>${esc(d.device_id)}</code></td><td><span class="pill pill-bad">${esc(d.status)}</span></td><td>${esc(d.ip_address)}</td><td class="flex-row"><button class="btn btn-green" onclick="unbanDevice('${esc(d.device_id)}')">Unban</button><button class="btn btn-ghost" onclick="deleteDevice('${esc(d.device_id)}')">Delete</button></td></tr>`;
  });

  const alTb = document.getElementById("alertTable"); alTb.innerHTML = "";
  data.alerts.forEach(a => {
    alTb.innerHTML += `<tr><td>${esc(a.created_at)}</td><td>${esc(a.os_user)}</td><td>${esc(a.device_model)}</td><td><code>${esc(a.device_id)}</code></td><td>${esc(a.ip_address)}</td><td><span class="pill pill-bad">${esc(a.reason)}</span></td></tr>`;
  });
  if (showToast) toast("Synced!");
}
function renderFilteredTables() {
  if (!_LAST_STATE) return;
  const dq = (document.getElementById("devSearch")?.value || "").toLowerCase();
  const aq = (document.getElementById("apiSearch")?.value || "").toLowerCase();
  const appTb = document.getElementById("approvedTable"); appTb.innerHTML = "";
  _LAST_STATE.devices.filter(d => d.status === "APPROVED" && `${d.custom_name} ${d.device_id} ${d.api_label}`.toLowerCase().includes(dq)).forEach(d => {
    appTb.innerHTML += `<tr><td><b>${esc(d.custom_name)}</b></td><td>${esc(d.device_model)}<br><small style="color:var(--text-dim)">${esc(d.os_info)}</small></td><td><code>${esc(d.device_id)}</code></td><td>${esc(d.api_label)}</td><td>${esc(d.ip_address)}<br><small style="color:var(--text-dim)">${esc(d.last_seen)}</small></td><td class="flex-row"><button class="btn btn-ghost" onclick="renameDevice('${esc(d.device_id)}','${esc(d.custom_name)}')">Rename</button><button class="btn btn-amber" onclick="banDevice('${esc(d.device_id)}','${esc(d.custom_name)}')">Ban</button><button class="btn btn-red" onclick="fuckOffDevice('${esc(d.device_id)}','${esc(d.custom_name)}')">Wipe</button></td></tr>`;
  });
  const apiTb = document.getElementById("apiTable"); apiTb.innerHTML = "";
  _LAST_STATE.apis.filter(a => `${a.label} ${a.url}`.toLowerCase().includes(aq)).forEach(a => {
    const stCls = a.status === "ACTIVE" ? "pill-ok" : (a.status === "COOLDOWN" ? "pill-warn" : "pill-bad");
    apiTb.innerHTML += `<tr><td><b>${esc(a.label)}</b></td><td><span class="url-box">${esc(a.url)}</span> <button class="btn btn-ghost" onclick="copyUrl('${esc(a.url)}')">Copy</button></td><td>${(a.proxy_count||0).toLocaleString()}</td><td><b>${(a.generated_count||0).toLocaleString()}</b> / ${(a.daily_limit||50000).toLocaleString()}</td><td><span class="pill ${stCls}">${esc(a.status)}</span></td><td class="flex-row"><button class="btn btn-green" onclick="resetApiLimit(${a.id})">Reset Limit</button><button class="btn btn-amber" onclick="toggleApi(${a.id})">${a.status==="ACTIVE"?"Off":"On"}</button><button class="btn btn-red" onclick="deleteApi(${a.id})">Delete</button></td></tr>`;
  });
}
function handleProxyFile(ev) {
  const f = ev.target.files[0]; if (!f) return;
  const r = new FileReader(); r.onload = e => { document.getElementById("proxyPasteArea").value = e.target.result; toast("File loaded!"); }; r.readAsText(f);
}
async function loadProxiesChunked() {
  const lines = document.getElementById("proxyPasteArea").value.split(/\r?\n/).map(l=>l.trim()).filter(l=>l&&!l.startsWith("#"));
  if (!lines.length) return toast("Paste proxies first!");
  let added = 0;
  for (let i = 0; i < lines.length; i += 1500) {
    const res = await apiReq("/admin/proxies/load", "POST", { proxies: lines.slice(i, i+1500).join("\n") });
    const d = await res.json(); added += (d.added || 0);
  }
  document.getElementById("proxyPasteArea").value = "";
  document.getElementById("loadMsg").innerText = `Added ${added.toLocaleString()} proxies!`;
  refreshState();
}
async function clearFreeProxies() { if (!confirm("Clear free proxies?")) return; await apiReq("/admin/proxies/clear-free", "POST"); refreshState(); }
async function createApiUrl() {
  const label = document.getElementById("apiLabelInput").value.trim() || "User API";
  const daily_limit = parseInt(document.getElementById("apiLimitInput").value) || 50000;
  const res = await apiReq("/admin/api/create", "POST", { label, daily_limit });
  const d = await res.json(); if (!res.ok) return alert(d.error || "Error");
  document.getElementById("apiLabelInput").value = ""; toast("API Created!"); refreshState();
}
async function resetApiLimit(id) { await apiReq(`/admin/api/reset-limit/${id}`, "POST"); toast("Limit Reset & API Online!"); refreshState(); }
async function toggleApi(id) { await apiReq(`/admin/api/toggle/${id}`, "POST"); refreshState(); }
async function deleteApi(id) { if (!confirm("Delete API?")) return; await apiReq(`/admin/api/delete/${id}`, "DELETE"); refreshState(); }
async function approveDevice(id, inp) { const name = document.getElementById(inp).value.trim() || "Approved User"; await apiReq("/admin/device/action", "POST", { device_id:id, action:"APPROVE", name }); refreshState(); }
async function unbanDevice(id) { await apiReq("/admin/device/action", "POST", { device_id:id, action:"UNBAN" }); refreshState(); }
async function banDevice(id, n) { if (!confirm(`Ban ${n}?`)) return; await apiReq("/admin/device/action", "POST", { device_id:id, action:"BAN" }); refreshState(); }
async function renameDevice(id, oldN) { const name = prompt("New name:", oldN); if (name) { await apiReq("/admin/device/action", "POST", { device_id:id, action:"RENAME", name }); refreshState(); } }
async function fuckOffDevice(id, n) { if (!confirm(`Wipe ${n}?`)) return; await apiReq("/admin/device/action", "POST", { device_id:id, action:"FUCK_OFF" }); refreshState(); }
async function deleteDevice(id) { await apiReq("/admin/device/action", "POST", { device_id:id, action:"DELETE" }); refreshState(); }
async function clearAlerts() { await apiReq("/admin/alerts/clear", "POST"); refreshState(); }
async function clearRare() { if (!confirm("Clear Ultra Rare Vault?")) return; await apiReq("/admin/rare/clear", "POST"); refreshState(); }
function exportRareTxt() {
  const list = _LAST_STATE?.rare_captures || []; if (!list.length) return toast("Empty!");
  const blob = new Blob([list.map(r=>`ACC:${r.account_id} | UID:${r.uid} | PASS:${r.password} | REG:${r.region} | ${r.reason}`).join("\n")], {type:"text/plain"});
  const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = "AGS_Ultra_Rare.txt"; a.click();
}
function copyUrl(u) { navigator.clipboard.writeText(u); toast("API URL Copied!"); }
function esc(s) { return String(s||"").replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m])); }
if (adminPass) { apiReq("/admin/state").then(r => { if (r.ok) { document.getElementById("loginView").style.display="none"; document.getElementById("appView").style.display="flex"; refreshState(); } }).catch(()=>{}); }
setInterval(() => { if (adminPass && document.getElementById("appView").style.display === "flex") refreshState(); }, 8000);
</script>
</body>
</html>
"""

@app.get("/", response_class=HTMLResponse)
async def serve_dashboard():
    return DASHBOARD_HTML