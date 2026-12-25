import hashlib
import os
import re
import secrets
import time
import urllib.parse
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Header, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from database import init_db, get_db
from jwt_utils import encode_token, decode_token
import rate_limiter as rl
from api_v1 import router as api_v1_router
from oauth_routes import router as oauth_router
from ai_delivery import router as ai_router, init_ai_db
from mcp_remote import router as mcp_metadata_router, remote_app, mcp

# OAuth credentials (set in .env)
GITHUB_CLIENT_ID     = os.environ.get("GITHUB_CLIENT_ID", "")
GITHUB_CLIENT_SECRET = os.environ.get("GITHUB_CLIENT_SECRET", "")
GOOGLE_CLIENT_ID     = os.environ.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")

BASE_URL = os.environ.get("BASE_URL", "https://login.nex11.me")  # for OAuth callback URIs

ph = PasswordHasher()

TOKEN_EXPIRE_MINUTES = int(os.environ.get("TOKEN_EXPIRE_MINUTES", 10080))  # 7 days

# 優惠碼從環境變數讀取，逗號分隔，不區分大小寫
PROMO_CODES: set[str] = {
    c.strip().lower()
    for c in os.environ.get("PROMO_CODES", "").split(",")
    if c.strip()
}

# AI 服務必須允許（OAuth consent flow）
_AI_CORS_ORIGINS = [
    "https://alarm.nex11.me",
    "https://login.nex11.me",
    "https://chatgpt.com",
    "https://claude.ai",
]

_env_origins = [o.strip() for o in os.environ.get("AUTH_CORS_ORIGINS", ",".join([
    "http://localhost:5000",
    "http://localhost:5001",
    "http://localhost:5173",
    "https://cybersecurity.nex11.me",
    "https://yh11011.github.io",
])).split(",") if o.strip()]

CORS_ORIGINS = list(dict.fromkeys(_env_origins + _AI_CORS_ORIGINS))  # deduplicated, ordered


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    await init_ai_db()
    async with mcp.session_manager.run():
        yield


app = FastAPI(
    title="NexAlarm API",
    description="REST API for NexAlarm — alarm management with OAuth 2.0 support",
    version="1.0.0",
    lifespan=lifespan,
    # Hide internal error details in production
    docs_url="/docs",
    redoc_url="/redoc",
)
app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")

# ─── CORS（必須在其他 middleware 之前）────────────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "MCP-Protocol-Version", "Mcp-Session-Id", "Last-Event-ID"],
    expose_headers=["Mcp-Session-Id", "WWW-Authenticate"],
)

# ─── Security middleware ──────────────────────────────────────────────────────
_MAX_BODY = 10 * 1024  # 10 KB for auth endpoints
_MAX_SYNC_BODY = 128 * 1024  # 128 KB for /alarms/sync and /mcp (multi-date & shift schedules)
_LARGE_BODY_PATHS = ("/alarms/sync", "/mcp")


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    ip = (request.client.host if request.client else "unknown")

    # 1. IP block check (after repeated 401/403)
    if rl.is_ip_blocked(ip):
        return JSONResponse(
            status_code=429,
            content={"detail": "Too many failed requests. Please try again later."},
            headers={"Retry-After": "900", "X-Content-Type-Options": "nosniff"},
        )

    # 2. Request body size guard (Content-Length header)
    cl = request.headers.get("content-length")
    max_body = _MAX_SYNC_BODY if any(request.url.path.startswith(p) for p in _LARGE_BODY_PATHS) else _MAX_BODY
    if cl and int(cl) > max_body:
        return JSONResponse(
            status_code=413,
            content={"detail": f"Request body too large (max {max_body // 1024} KB)"},
            headers={"X-Content-Type-Options": "nosniff"},
        )

    response = await call_next(request)

    # 3. Track consecutive auth failures for IP blocking
    if response.status_code in (401, 403):
        rl.record_auth_error(ip)
    elif response.status_code < 400:
        rl.clear_auth_errors(ip)

    # 4. Security headers on every response
    response.headers["X-Content-Type-Options"]  = "nosniff"
    response.headers["X-Frame-Options"]         = "DENY"
    response.headers["Referrer-Policy"]         = "strict-origin-when-cross-origin"

    return response


# ─── Include routers ──────────────────────────────────────────────────────────
app.include_router(api_v1_router)
app.include_router(oauth_router)
app.include_router(ai_router)
app.include_router(mcp_metadata_router)


# ---------- helpers ----------

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _is_email(value: str) -> bool:
    return bool(EMAIL_RE.match(value))


def _user_to_dict(row) -> dict:
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "display_name": row["display_name"],
        "created_at": row["created_at"],
        "is_premium": bool(row["is_premium"]) if "is_premium" in row.keys() else False,
    }


# ---------- request / response models ----------

class AuthRequest(BaseModel):
    username_or_email: str
    password: str
    display_name: str | None = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: dict


class PromoRequest(BaseModel):
    code: str


# ---------- routes ----------

@app.get("/", response_class=HTMLResponse)
async def root():
    html = (Path(__file__).parent / "static" / "index.html").read_text(encoding="utf-8")
    return HTMLResponse(content=html)


@app.get("/ai-setup", response_class=HTMLResponse)
async def ai_setup():
    html = (Path(__file__).parent / "static" / "ai-setup.html").read_text(encoding="utf-8")
    return HTMLResponse(content=html)


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard():
    html = (Path(__file__).parent / "static" / "dashboard.html").read_text(encoding="utf-8")
    return HTMLResponse(content=html)


@app.get("/ai-connect", response_class=HTMLResponse)
async def ai_connect():
    html = (Path(__file__).parent / "static" / "ai-connect.html").read_text(encoding="utf-8")
    return HTMLResponse(content=html)


# ─── AI Connect Token（讓使用者從登入態一鍵生成 NexAlarm OAuth Token）────────

_INTERNAL_CLIENT_ID = "nxai_internal_aiconnect"


async def _ensure_internal_client():
    """確保 oauth_clients 裡有一筆內部佔位記錄（INSERT OR IGNORE）"""
    db = await get_db()
    try:
        await db.execute(
            "INSERT OR IGNORE INTO oauth_clients "
            "(client_id, client_secret_hash, client_name, redirect_uris) "
            "VALUES (?, ?, ?, ?)",
            (_INTERNAL_CLIENT_ID, "", "NexAlarm AI Connect（內部）", "[]"),
        )
        await db.commit()
    finally:
        await db.close()


@app.post("/ai-connect/token")
async def ai_connect_issue_token(authorization: str = Header(None)):
    """
    使用者用自己的 JWT 呼叫此端點，取得一把 NexAlarm OAuth Access Token（nxai_…）。
    Token 可直接貼到 Claude Desktop / ChatGPT Actions 等工具，用來呼叫 /api/v1/alarms。
    """
    user_id = _require_auth(authorization)
    await _ensure_internal_client()

    raw = "nxai_" + secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw.encode()).hexdigest()
    now_ms = int(time.time() * 1000)
    expires_at = now_ms + 90 * 24 * 60 * 60 * 1000  # 90 天

    db = await get_db()
    try:
        await db.execute(
            "INSERT INTO oauth_tokens "
            "(token_hash, client_id, user_id, scope, expires_at, revoked) "
            "VALUES (?, ?, ?, ?, ?, 0)",
            (token_hash, _INTERNAL_CLIENT_ID, user_id, "alarm:read alarm:write", expires_at),
        )
        await db.commit()
    finally:
        await db.close()

    return {
        "access_token": raw,
        "token_type": "Bearer",
        "expires_at": expires_at,
        "scope": "alarm:read alarm:write",
    }


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/promo/validate")
async def validate_promo(req: PromoRequest):
    """驗證優惠碼（不記錄使用次數，純驗證）"""
    if not req.code.strip():
        raise HTTPException(400, "code is required")
    if req.code.strip().lower() in PROMO_CODES:
        return {"valid": True}
    raise HTTPException(400, "Invalid promo code")


@app.post("/promo/redeem")
async def redeem_promo(req: PromoRequest, authorization: str = Header(None)):
    """驗證優惠碼並將帳號升級為 Premium（需登入）"""
    user_id = _require_auth(authorization)
    if not req.code.strip():
        raise HTTPException(400, "code is required")
    if req.code.strip().lower() not in PROMO_CODES:
        raise HTTPException(400, "Invalid promo code")
    db = await get_db()
    try:
        await db.execute("UPDATE users SET is_premium = 1 WHERE id = ?", (user_id,))
        await db.commit()
        return {"success": True, "is_premium": True}
    finally:
        await db.close()


@app.post("/premium/activate")
async def activate_premium(authorization: str = Header(None)):
    """將帳號標記為 Premium（Google Play 購買後呼叫，需登入）"""
    user_id = _require_auth(authorization)
    db = await get_db()
    try:
        await db.execute("UPDATE users SET is_premium = 1 WHERE id = ?", (user_id,))
        await db.commit()
        return {"success": True, "is_premium": True}
    finally:
        await db.close()


@app.post("/register", response_model=TokenResponse)
async def register(req: AuthRequest):
    identifier = req.username_or_email.strip()
    if not identifier:
        raise HTTPException(400, "username_or_email is required")
    if len(req.password) < 8:
        raise HTTPException(400, "password must be at least 8 characters")

    is_email = _is_email(identifier)

    if is_email:
        if len(identifier) > 254:
            raise HTTPException(400, "email too long")
        username_val, email_val = None, identifier.lower()
    else:
        if len(identifier) < 2 or len(identifier) > 30:
            raise HTTPException(400, "username must be 2-30 characters")
        username_val, email_val = identifier, None

    pw_hash = ph.hash(req.password)

    db = await get_db()
    try:
        # Check uniqueness before insert for a clearer error message
        if is_email:
            async with db.execute("SELECT id FROM users WHERE email = ?", (email_val,)) as cur:
                if await cur.fetchone():
                    raise HTTPException(409, "email already registered")
        else:
            async with db.execute("SELECT id FROM users WHERE username = ? COLLATE NOCASE", (username_val,)) as cur:
                if await cur.fetchone():
                    raise HTTPException(409, "username already taken")

        await db.execute(
            "INSERT INTO users (username, email, password_hash, display_name) VALUES (?, ?, ?, ?)",
            (username_val, email_val, pw_hash, req.display_name),
        )
        await db.commit()

        async with db.execute(
            "SELECT * FROM users WHERE " + ("email = ?" if is_email else "username = ? COLLATE NOCASE"),
            (email_val if is_email else username_val,),
        ) as cur:
            row = await cur.fetchone()

        user = _user_to_dict(row)
        token = encode_token(user, TOKEN_EXPIRE_MINUTES)
        return TokenResponse(access_token=token, user=user)
    finally:
        await db.close()


@app.post("/login", response_model=TokenResponse)
async def login(req: AuthRequest):
    identifier = req.username_or_email.strip()
    if not identifier:
        raise HTTPException(400, "username_or_email is required")

    is_email = _is_email(identifier)

    db = await get_db()
    try:
        if is_email:
            async with db.execute("SELECT * FROM users WHERE email = ?", (identifier.lower(),)) as cur:
                row = await cur.fetchone()
        else:
            async with db.execute("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (identifier,)) as cur:
                row = await cur.fetchone()

        if not row:
            raise HTTPException(401, "Invalid credentials")

        try:
            ph.verify(row["password_hash"], req.password)
        except VerifyMismatchError:
            raise HTTPException(401, "Invalid credentials")

        # Rehash if needed (Argon2 parameter upgrade)
        if ph.check_needs_rehash(row["password_hash"]):
            new_hash = ph.hash(req.password)
            await db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, row["id"]))
            await db.commit()

        user = _user_to_dict(row)
        token = encode_token(user, TOKEN_EXPIRE_MINUTES)
        return TokenResponse(access_token=token, user=user)
    finally:
        await db.close()


@app.get("/me")
async def me(authorization: str = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing or invalid Authorization header")
    token = authorization.split(" ", 1)[1].strip()
    try:
        payload = decode_token(token)
    except Exception:
        raise HTTPException(401, "Invalid or expired token")

    db = await get_db()
    try:
        async with db.execute("SELECT * FROM users WHERE id = ?", (int(payload["sub"]),)) as cur:
            row = await cur.fetchone()
        if not row:
            raise HTTPException(404, "User not found")
        return _user_to_dict(row)
    finally:
        await db.close()


@app.post("/logout")
async def logout():
    # JWT is stateless; client must discard the token
    return {"message": "logged out"}


# ─────────────────────────────────────────────
# 鬧鐘同步 API
# ─────────────────────────────────────────────

def _require_auth(authorization: str | None) -> int:
    """從 Authorization header 解析 user_id，失敗拋 401"""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing or invalid Authorization header")
    token = authorization.split(" ", 1)[1].strip()
    try:
        payload = decode_token(token)
        return int(payload["sub"])
    except Exception:
        raise HTTPException(401, "Invalid or expired token")


class AlarmSyncItem(BaseModel):
    client_id: str
    data: dict
    updated_at: int   # Unix ms
    is_deleted: bool = False


class FolderSyncItem(BaseModel):
    client_id: str
    data: dict
    updated_at: int   # Unix ms
    is_deleted: bool = False


class AlarmSyncRequest(BaseModel):
    capabilities: int = 1
    alarms: list[AlarmSyncItem]
    folders: list[FolderSyncItem] = []


async def _require_premium(user_id: int):
    """確認使用者為 Premium，否則拋 403"""
    db = await get_db()
    try:
        async with db.execute("SELECT is_premium FROM users WHERE id = ?", (user_id,)) as cur:
            row = await cur.fetchone()
        if not row or not row["is_premium"]:
            raise HTTPException(403, "Cloud sync is a Premium feature. Please upgrade to continue.")
    finally:
        await db.close()


@app.get("/alarms")
async def get_alarms(authorization: str = Header(None)):
    """取得使用者所有未刪除的鬧鐘（Premium 限定）"""
    user_id = _require_auth(authorization)
    await _require_premium(user_id)
    db = await get_db()
    try:
        async with db.execute(
            "SELECT client_id, data, updated_at FROM synced_alarms WHERE user_id = ? AND is_deleted = 0",
            (user_id,)
        ) as cur:
            rows = await cur.fetchall()
        return {"alarms": [
            {"client_id": r["client_id"], "data": r["data"], "updated_at": r["updated_at"]}
            for r in rows if not json.loads(r["data"]).get("scheduledDate")
        ]}
    finally:
        await db.close()


@app.post("/alarms/sync")
async def sync_alarms(req: AlarmSyncRequest, authorization: str = Header(None)):
    """
    雙向同步：last-write-wins（依 updated_at 時間戳記決定）（Premium 限定）
    - 收到客戶端鬧鐘：若比伺服器版本新 → 更新伺服器
    - 回傳伺服器上全部鬧鐘（包含軟刪除）供客戶端應用
    """
    import json
    user_id = _require_auth(authorization)
    await _require_premium(user_id)
    db = await get_db()
    try:
        if req.capabilities >= 3 and req.folders:
            for folder in req.folders:
                async with db.execute(
                    "SELECT updated_at, data FROM synced_folders WHERE user_id = ? AND client_id = ?",
                    (user_id, folder.client_id)
                ) as cur:
                    existing_folder = await cur.fetchone()
                folder_data = dict(folder.data)
                if existing_folder is not None and req.capabilities < 4 and not folder.is_deleted:
                    existing_fdata = json.loads(existing_folder["data"])
                    for protected_key in ("autoScheduleEnabled", "autoScheduleMode", "autoActiveDays", "autoActiveDates"):
                        if protected_key in existing_fdata and protected_key not in folder_data:
                            folder_data[protected_key] = existing_fdata[protected_key]
                folder_json = json.dumps(folder_data, ensure_ascii=False)
                if existing_folder is None:
                    await db.execute(
                        "INSERT INTO synced_folders (user_id, client_id, data, updated_at, is_deleted) VALUES (?,?,?,?,?)",
                        (user_id, folder.client_id, folder_json, folder.updated_at, int(folder.is_deleted))
                    )
                elif folder.updated_at > existing_folder["updated_at"]:
                    await db.execute(
                        "UPDATE synced_folders SET data=?, updated_at=?, is_deleted=? WHERE user_id=? AND client_id=?",
                        (folder_json, folder.updated_at, int(folder.is_deleted), user_id, folder.client_id)
                    )

        for item in req.alarms:
            # 查詢伺服器現有版本
            async with db.execute(
                "SELECT updated_at, data FROM synced_alarms WHERE user_id = ? AND client_id = ?",
                (user_id, item.client_id)
            ) as cur:
                existing = await cur.fetchone()

            item_data = dict(item.data)
            if existing is not None and not item.is_deleted:
                existing_data = json.loads(existing["data"])
                if req.capabilities < 3:
                    if existing_data.get("folderClientId") and "folderClientId" not in item_data:
                        item_data["folderClientId"] = existing_data["folderClientId"]
                if req.capabilities < 4:
                    existing_dates = existing_data.get("scheduledDates") or []
                    if existing_dates and "scheduledDates" not in item_data:
                        # Only preserve multi-date array if legacy client kept the schedule as dated
                        # (did not switch to repeatDays and did not clear/alter scheduledDate away from existing_dates).
                        legacy_single = item_data.get("scheduledDate")
                        if not item_data.get("repeatDays") and legacy_single in existing_dates:
                            item_data["scheduledDates"] = existing_dates
                        else:
                            item_data["scheduledDates"] = [legacy_single] if legacy_single else []

            data_json = json.dumps(item_data, ensure_ascii=False)

            if existing is None:
                # 新增
                await db.execute(
                    "INSERT INTO synced_alarms (user_id, client_id, data, updated_at, is_deleted) VALUES (?,?,?,?,?)",
                    (user_id, item.client_id, data_json, item.updated_at, int(item.is_deleted))
                )
            elif req.capabilities < 2 and (json.loads(existing["data"]).get("scheduledDate") or json.loads(existing["data"]).get("scheduledDates")):
                continue  # old apps cannot edit dated alarms without losing their date
            elif item.updated_at > existing["updated_at"]:
                # 客戶端比較新 → 覆蓋伺服器
                await db.execute(
                    "UPDATE synced_alarms SET data=?, updated_at=?, is_deleted=? WHERE user_id=? AND client_id=?",
                    (data_json, item.updated_at, int(item.is_deleted), user_id, item.client_id)
                )
            # 否則伺服器版本較新，保留伺服器版本

        await db.commit()

        # 回傳伺服器全部鬧鐘（包含軟刪除，讓客戶端知道哪些要刪）
        async with db.execute(
            "SELECT client_id, data, updated_at, is_deleted FROM synced_alarms WHERE user_id = ?",
            (user_id,)
        ) as cur:
            rows = await cur.fetchall()

        response = {"alarms": [
            {
                "client_id": r["client_id"],
                "data": json.loads(r["data"]),
                "updated_at": r["updated_at"],
                "is_deleted": bool(r["is_deleted"])
            }
            for r in rows if req.capabilities >= 2 or not json.loads(r["data"]).get("scheduledDate")
        ]}
        if req.capabilities >= 3:
            async with db.execute(
                "SELECT client_id, data, updated_at, is_deleted FROM synced_folders WHERE user_id = ?",
                (user_id,)
            ) as cur:
                folder_rows = await cur.fetchall()
            response["folders"] = [
                {
                    "client_id": fr["client_id"],
                    "data": json.loads(fr["data"]),
                    "updated_at": fr["updated_at"],
                    "is_deleted": bool(fr["is_deleted"])
                }
                for fr in folder_rows
            ]
        return response
    finally:
        await db.close()


# ─────────────────────────────────────────────
# OAuth 輔助函數
# ─────────────────────────────────────────────

def _oauth_redirect_url(token: str, next_url: str) -> str:
    """登入成功後的前端跳轉 URL（帶 token）"""
    base = f"{BASE_URL}/"
    params = {"token": token}
    if next_url:
        params["next"] = next_url
    return base + "?" + urllib.parse.urlencode(params)


async def _upsert_oauth_user(provider: str, provider_id: str, email: str | None,
                              display_name: str | None, username_hint: str) -> dict:
    """找到或建立 OAuth 使用者，回傳 user dict"""
    db = await get_db()
    try:
        # 先用 oauth_provider + oauth_id 查
        async with db.execute(
            "SELECT * FROM users WHERE oauth_provider = ? AND oauth_id = ?",
            (provider, provider_id)
        ) as cur:
            row = await cur.fetchone()

        if row:
            return _user_to_dict(row)

        # 沒有 → 嘗試用 email 找現有帳號
        if email:
            async with db.execute("SELECT * FROM users WHERE email = ?", (email.lower(),)) as cur:
                row = await cur.fetchone()
            if row:
                # 綁定 OAuth 到現有帳號
                await db.execute(
                    "UPDATE users SET oauth_provider=?, oauth_id=? WHERE id=?",
                    (provider, provider_id, row["id"])
                )
                await db.commit()
                return _user_to_dict(row)

        # 新建帳號：產生不重複的 username
        base_name = re.sub(r"[^a-z0-9_]", "", username_hint.lower())[:20] or provider
        username = base_name
        suffix = 1
        while True:
            async with db.execute(
                "SELECT id FROM users WHERE username = ? COLLATE NOCASE", (username,)
            ) as cur:
                if not await cur.fetchone():
                    break
            username = f"{base_name}{suffix}"
            suffix += 1

        await db.execute(
            "INSERT INTO users (username, email, password_hash, display_name, oauth_provider, oauth_id) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (username, email.lower() if email else None, "", display_name or username_hint, provider, provider_id)
        )
        await db.commit()
        async with db.execute("SELECT * FROM users WHERE username = ?", (username,)) as cur:
            row = await cur.fetchone()
        return _user_to_dict(row)
    finally:
        await db.close()


# ─────────────────────────────────────────────
# GitHub OAuth
# ─────────────────────────────────────────────

@app.get("/auth/github")
async def github_login(
    origin: str = Query(default=""),
    next: str = Query(default="")
):
    if not GITHUB_CLIENT_ID:
        raise HTTPException(501, "GitHub OAuth not configured")
    state = secrets.token_urlsafe(16)
    # encode next + origin into state (simple pipe-separated)
    state_data = urllib.parse.quote(f"{state}|{next}|{origin}")
    callback = f"{BASE_URL}/auth/github/callback"
    url = (
        "https://github.com/login/oauth/authorize"
        f"?client_id={GITHUB_CLIENT_ID}"
        f"&redirect_uri={urllib.parse.quote(callback)}"
        f"&scope=user:email"
        f"&state={state_data}"
    )
    return RedirectResponse(url)


@app.get("/auth/github/callback")
async def github_callback(code: str = Query(...), state: str = Query(default="")):
    if not GITHUB_CLIENT_ID:
        raise HTTPException(501, "GitHub OAuth not configured")
    try:
        # Decode state
        decoded = urllib.parse.unquote(state)
        parts = decoded.split("|", 2)
        next_url = parts[1] if len(parts) > 1 else ""

        # Exchange code for token
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                "https://github.com/login/oauth/access_token",
                json={"client_id": GITHUB_CLIENT_ID, "client_secret": GITHUB_CLIENT_SECRET, "code": code},
                headers={"Accept": "application/json"},
                timeout=15,
            )
            token_data = resp.json()
            access_token = token_data.get("access_token")
            if not access_token:
                raise HTTPException(400, "GitHub OAuth failed")

            # Get user info
            user_resp = await client.get(
                "https://api.github.com/user",
                headers={"Authorization": f"Bearer {access_token}", "Accept": "application/vnd.github+json"},
                timeout=15,
            )
            gh_user = user_resp.json()

            # Get primary email
            email_resp = await client.get(
                "https://api.github.com/user/emails",
                headers={"Authorization": f"Bearer {access_token}", "Accept": "application/vnd.github+json"},
                timeout=15,
            )
            emails = email_resp.json() if email_resp.status_code == 200 else []
            primary_email = next(
                (e["email"] for e in emails if isinstance(e, dict) and e.get("primary") and e.get("verified")),
                gh_user.get("email")
            )

        user = await _upsert_oauth_user(
            provider="github",
            provider_id=str(gh_user["id"]),
            email=primary_email,
            display_name=gh_user.get("name") or gh_user.get("login"),
            username_hint=gh_user.get("login", "user"),
        )
        jwt = encode_token(user, TOKEN_EXPIRE_MINUTES)
        return RedirectResponse(_oauth_redirect_url(jwt, next_url))
    except HTTPException:
        raise
    except Exception as e:
        return RedirectResponse(f"{BASE_URL}/?error=github_failed")


# ─────────────────────────────────────────────
# Google OAuth
# ─────────────────────────────────────────────

@app.get("/auth/google")
async def google_login(
    origin: str = Query(default=""),
    next: str = Query(default="")
):
    if not GOOGLE_CLIENT_ID:
        raise HTTPException(501, "Google OAuth not configured")
    state = urllib.parse.quote(f"{secrets.token_urlsafe(16)}|{next}|{origin}")
    callback = f"{BASE_URL}/auth/google/callback"
    url = (
        "https://accounts.google.com/o/oauth2/v2/auth"
        f"?client_id={GOOGLE_CLIENT_ID}"
        f"&redirect_uri={urllib.parse.quote(callback)}"
        f"&response_type=code"
        f"&scope=openid%20email%20profile"
        f"&state={state}"
        f"&access_type=offline"
    )
    return RedirectResponse(url)


@app.get("/auth/google/callback")
async def google_callback(code: str = Query(...), state: str = Query(default="")):
    if not GOOGLE_CLIENT_ID:
        raise HTTPException(501, "Google OAuth not configured")
    try:
        decoded = urllib.parse.unquote(state)
        parts = decoded.split("|", 2)
        next_url = parts[1] if len(parts) > 1 else ""

        callback = f"{BASE_URL}/auth/google/callback"
        async with httpx.AsyncClient() as client:
            token_resp = await client.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "client_id": GOOGLE_CLIENT_ID,
                    "client_secret": GOOGLE_CLIENT_SECRET,
                    "code": code,
                    "redirect_uri": callback,
                    "grant_type": "authorization_code",
                },
                timeout=15,
            )
            token_data = token_resp.json()
            access_token = token_data.get("access_token")
            if not access_token:
                raise HTTPException(400, "Google OAuth failed")

            userinfo_resp = await client.get(
                "https://www.googleapis.com/oauth2/v2/userinfo",
                headers={"Authorization": f"Bearer {access_token}"},
                timeout=15,
            )
            guser = userinfo_resp.json()

        user = await _upsert_oauth_user(
            provider="google",
            provider_id=str(guser["id"]),
            email=guser.get("email"),
            display_name=guser.get("name"),
            username_hint=re.sub(r"[^a-z0-9]", "", (guser.get("email", "user").split("@")[0]).lower()) or "user",
        )
        jwt = encode_token(user, TOKEN_EXPIRE_MINUTES)
        return RedirectResponse(_oauth_redirect_url(jwt, next_url))
    except HTTPException:
        raise
    except Exception:
        return RedirectResponse(f"{BASE_URL}/?error=google_failed")


# ─────────────────────────────────────────────
# AI 友善的鬧鐘 CRUD API（供 AI tool use / MCP 使用）
# ─────────────────────────────────────────────

import uuid


class AlarmCreateRequest(BaseModel):
    title: str
    hour: int
    minute: int
    repeat_days: list[int] = []   # 1=Mon…7=Sun，空=單次
    vibrate_only: bool = False
    snooze_enabled: bool = True
    volume: int = 80              # 0–100


class AlarmUpdateRequest(BaseModel):
    title: str | None = None
    hour: int | None = None
    minute: int | None = None
    repeat_days: list[int] | None = None
    is_enabled: bool | None = None
    vibrate_only: bool | None = None
    snooze_enabled: bool | None = None
    volume: int | None = None


def _alarm_to_response(client_id: str, data: dict, updated_at: int) -> dict:
    return {
        "client_id": client_id,
        "title": data.get("title", ""),
        "hour": data.get("hour", 0),
        "minute": data.get("minute", 0),
        "is_enabled": data.get("isEnabled", True),
        "repeat_days": data.get("repeatDays", []),
        "vibrate_only": data.get("vibrateOnly", False),
        "snooze_enabled": data.get("snoozeEnabled", True),
        "volume": data.get("alarmVolume", 80),
        "updated_at": updated_at,
        "time_label": f"{data.get('hour',0):02d}:{data.get('minute',0):02d}",
    }


@app.get("/api/alarms", summary="列出所有鬧鐘", tags=["AI Alarm API"])
async def api_list_alarms(authorization: str = Header(None)):
    """取得目前使用者的所有已啟用鬧鐘列表。"""
    import json
    user_id = _require_auth(authorization)
    db = await get_db()
    try:
        async with db.execute(
            "SELECT client_id, data, updated_at FROM synced_alarms WHERE user_id=? AND is_deleted=0",
            (user_id,)
        ) as cur:
            rows = await cur.fetchall()
        return {"alarms": [
            _alarm_to_response(r["client_id"], json.loads(r["data"]), r["updated_at"])
            for r in rows
        ]}
    finally:
        await db.close()


@app.post("/api/alarms", summary="新增鬧鐘", tags=["AI Alarm API"])
async def api_create_alarm(req: AlarmCreateRequest, authorization: str = Header(None)):
    """
    新增一個鬧鐘。
    - repeat_days: 留空 = 單次鬧鐘；填入 [1,2,3,4,5] = 週一到週五重複
    - hour/minute: 24 小時制
    """
    import json
    user_id = _require_auth(authorization)
    client_id = str(uuid.uuid4())
    now = int(time.time() * 1000)
    data = {
        "title": req.title,
        "hour": req.hour,
        "minute": req.minute,
        "isEnabled": True,
        "repeatDays": req.repeat_days,
        "vibrateOnly": req.vibrate_only,
        "snoozeEnabled": req.snooze_enabled,
        "alarmVolume": req.volume,
        "clientId": client_id,
        "updatedAt": now,
    }
    db = await get_db()
    try:
        await db.execute(
            "INSERT INTO synced_alarms (user_id, client_id, data, updated_at, is_deleted) VALUES (?,?,?,?,0)",
            (user_id, client_id, json.dumps(data, ensure_ascii=False), now)
        )
        await db.commit()
        return {"alarm": _alarm_to_response(client_id, data, now), "message": f"鬧鐘「{req.title}」已新增"}
    finally:
        await db.close()


@app.put("/api/alarms/{client_id}", summary="更新鬧鐘", tags=["AI Alarm API"])
async def api_update_alarm(client_id: str, req: AlarmUpdateRequest, authorization: str = Header(None)):
    """更新指定鬧鐘的任意欄位（只傳要改的欄位即可）。"""
    import json
    user_id = _require_auth(authorization)
    db = await get_db()
    try:
        async with db.execute(
            "SELECT data, updated_at FROM synced_alarms WHERE user_id=? AND client_id=? AND is_deleted=0",
            (user_id, client_id)
        ) as cur:
            row = await cur.fetchone()
        if not row:
            raise HTTPException(404, "Alarm not found")

        data = json.loads(row["data"])
        if req.title       is not None: data["title"]        = req.title
        if req.hour        is not None: data["hour"]         = req.hour
        if req.minute      is not None: data["minute"]       = req.minute
        if req.repeat_days is not None: data["repeatDays"]   = req.repeat_days
        if req.is_enabled  is not None: data["isEnabled"]    = req.is_enabled
        if req.vibrate_only is not None: data["vibrateOnly"] = req.vibrate_only
        if req.snooze_enabled is not None: data["snoozeEnabled"] = req.snooze_enabled
        if req.volume      is not None: data["alarmVolume"]  = req.volume

        now = int(time.time() * 1000)
        data["updatedAt"] = now
        await db.execute(
            "UPDATE synced_alarms SET data=?, updated_at=? WHERE user_id=? AND client_id=?",
            (json.dumps(data, ensure_ascii=False), now, user_id, client_id)
        )
        await db.commit()
        return {"alarm": _alarm_to_response(client_id, data, now), "message": "鬧鐘已更新"}
    finally:
        await db.close()


@app.delete("/api/alarms/{client_id}", summary="刪除鬧鐘", tags=["AI Alarm API"])
async def api_delete_alarm(client_id: str, authorization: str = Header(None)):
    """刪除指定的鬧鐘。"""
    user_id = _require_auth(authorization)
    db = await get_db()
    try:
        async with db.execute(
            "SELECT id FROM synced_alarms WHERE user_id=? AND client_id=? AND is_deleted=0",
            (user_id, client_id)
        ) as cur:
            if not await cur.fetchone():
                raise HTTPException(404, "Alarm not found")
        now = int(time.time() * 1000)
        await db.execute(
            "UPDATE synced_alarms SET is_deleted=1, updated_at=? WHERE user_id=? AND client_id=?",
            (now, user_id, client_id)
        )
        await db.commit()
        return {"message": "鬧鐘已刪除", "client_id": client_id}
    finally:
        await db.close()


@app.patch("/api/alarms/{client_id}/toggle", summary="開啟/關閉鬧鐘", tags=["AI Alarm API"])
async def api_toggle_alarm(client_id: str, authorization: str = Header(None)):
    """切換鬧鐘的啟用狀態。"""
    import json
    user_id = _require_auth(authorization)
    db = await get_db()
    try:
        async with db.execute(
            "SELECT data FROM synced_alarms WHERE user_id=? AND client_id=? AND is_deleted=0",
            (user_id, client_id)
        ) as cur:
            row = await cur.fetchone()
        if not row:
            raise HTTPException(404, "Alarm not found")
        data = json.loads(row["data"])
        data["isEnabled"] = not data.get("isEnabled", True)
        now = int(time.time() * 1000)
        data["updatedAt"] = now
        await db.execute(
            "UPDATE synced_alarms SET data=?, updated_at=? WHERE user_id=? AND client_id=?",
            (json.dumps(data, ensure_ascii=False), now, user_id, client_id)
        )
        await db.commit()
        status = "已開啟" if data["isEnabled"] else "已關閉"
        return {"alarm": _alarm_to_response(client_id, data, now), "message": f"鬧鐘{status}"}
    finally:
        await db.close()


# ─────────────────────────────────────────────
# AI 帳號綁定 & Chat (BYOK - Bring Your Own Key)
# ─────────────────────────────────────────────

import json
from cryptography.fernet import Fernet

# 取得加密金鑰（32 bytes hex → 44 bytes base64）
_AI_KEY_ENCRYPTION_SECRET = os.environ.get("AI_KEY_ENCRYPTION_SECRET", "")
if not _AI_KEY_ENCRYPTION_SECRET:
    raise RuntimeError("AI_KEY_ENCRYPTION_SECRET environment variable is required")
try:
    # 將 hex 轉為 bytes，再轉成 base64 給 Fernet
    import base64
    _secret_bytes = bytes.fromhex(_AI_KEY_ENCRYPTION_SECRET)
    if len(_secret_bytes) != 32:
        raise ValueError("Secret must be exactly 32 bytes (64 hex chars)")
    # Fernet 需要 32 bytes 的金鑰，用 base64 編碼
    _cipher_key = base64.urlsafe_b64encode(_secret_bytes)
    _cipher = Fernet(_cipher_key)
except Exception as e:
    raise RuntimeError(f"Failed to initialize encryption cipher: {e}")


def _encrypt_api_key(plain_key: str) -> str:
    """加密 API key（回傳 base64 encoded token）"""
    return _cipher.encrypt(plain_key.encode()).decode()


def _decrypt_api_key(encrypted: str) -> str:
    """解密 API key"""
    return _cipher.decrypt(encrypted.encode()).decode()


def _preview_api_key(api_key: str) -> str:
    """顯示 key 的預覽（末 4 碼）"""
    if len(api_key) <= 4:
        return api_key
    return f"{api_key[:10]}...{api_key[-4:]}"


class AiKeyBindRequest(BaseModel):
    provider: str  # 'groq' | 'openai' | 'anthropic' | 'gemini'
    api_key: str


async def _validate_ai_key(provider: str, api_key: str) -> bool:
    """驗證 API key 是否有效（做一次小測試呼叫）"""
    try:
        if provider == "groq":
            from openai import OpenAI
            client = OpenAI(api_key=api_key, base_url="https://api.groq.com/openai/v1")
            # 嘗試列出模型
            models = client.models.list()
            return True
        elif provider == "openai":
            from openai import OpenAI
            client = OpenAI(api_key=api_key)
            models = client.models.list()
            return True
        elif provider == "anthropic":
            from anthropic import Anthropic
            client = Anthropic(api_key=api_key)
            # Anthropic 無 list models 端點，就簡單驗證 client 建立
            return True
        elif provider == "gemini":
            import google.generativeai as genai
            genai.configure(api_key=api_key)
            # 嘗試獲取模型列表
            genai.list_tuned_models()
            return True
    except Exception as e:
        print(f"[AI Key Validation] {provider} key validation failed: {e}")
        return False
    return False


@app.post("/ai-key/bind", summary="綁定 AI API key", tags=["AI BYOK"])
async def bind_ai_key(req: AiKeyBindRequest, authorization: str = Header(None)):
    """
    綁定使用者的 AI 服務 API key。
    - 驗證 key 有效性
    - 加密後儲存在資料庫
    """
    user_id = _require_auth(authorization)
    provider = req.provider.lower().strip()
    api_key = req.api_key.strip()

    if not api_key:
        raise HTTPException(400, "API key cannot be empty")
    if provider not in ["groq", "openai", "anthropic", "gemini"]:
        raise HTTPException(400, "Unsupported provider. Choose from: groq, openai, anthropic, gemini")

    # 驗證 key
    if not await _validate_ai_key(provider, api_key):
        raise HTTPException(400, f"Invalid {provider} API key. Please check and try again.")

    # 加密並儲存
    encrypted_key = _encrypt_api_key(api_key)
    db = await get_db()
    try:
        # UPSERT
        await db.execute(
            "INSERT INTO user_ai_keys (user_id, provider, api_key_encrypted) VALUES (?,?,?) "
            "ON CONFLICT(user_id, provider) DO UPDATE SET api_key_encrypted=?, updated_at=datetime('now')",
            (user_id, provider, encrypted_key, encrypted_key)
        )
        await db.commit()
        return {
            "success": True,
            "provider": provider,
            "key_preview": _preview_api_key(api_key)
        }
    finally:
        await db.close()


@app.get("/ai-key/status", summary="查詢綁定狀態", tags=["AI BYOK"])
async def get_ai_key_status(authorization: str = Header(None)):
    """取得使用者已綁定的 AI 服務列表（僅顯示 preview，不顯示完整 key）"""
    user_id = _require_auth(authorization)
    db = await get_db()
    try:
        async with db.execute(
            "SELECT provider, api_key_encrypted FROM user_ai_keys WHERE user_id=?",
            (user_id,)
        ) as cur:
            rows = await cur.fetchall()

        bindings = []
        for row in rows:
            try:
                decrypted_key = _decrypt_api_key(row["api_key_encrypted"])
                bindings.append({
                    "provider": row["provider"],
                    "key_preview": _preview_api_key(decrypted_key)
                })
            except Exception:
                # Key 解密失敗（可能是金鑰不一致）
                pass

        return {"bindings": bindings}
    finally:
        await db.close()


@app.delete("/ai-key/{provider}", summary="解除 AI 綁定", tags=["AI BYOK"])
async def unbind_ai_key(provider: str, authorization: str = Header(None)):
    """解除特定 AI 服務的綁定"""
    user_id = _require_auth(authorization)
    provider = provider.lower().strip()

    if provider not in ["groq", "openai", "anthropic", "gemini"]:
        raise HTTPException(400, "Invalid provider")

    db = await get_db()
    try:
        await db.execute(
            "DELETE FROM user_ai_keys WHERE user_id=? AND provider=?",
            (user_id, provider)
        )
        await db.commit()
        return {"success": True, "message": f"{provider} binding removed"}
    finally:
        await db.close()


class ChatRequest(BaseModel):
    message: str


async def _call_ai_service(provider: str, api_key: str, user_alarms: list, user_message: str) -> dict:
    """
    根據服務商呼叫不同的 AI 介面。
    回傳 { "tool_name": "create_alarm" | "delete_alarm" | "list_alarms", "params": {...}, "reply": "..." }
    """

    # 共用的 tool 定義
    alarm_tools_openai_format = [
        {
            "type": "function",
            "function": {
                "name": "create_alarm",
                "description": "建立新鬧鐘。當使用者說『叫我』、『提醒我』、『設定鬧鐘』時使用。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "title": {"type": "string", "description": "鬧鐘標題"},
                        "hour": {"type": "integer", "description": "小時 0-23"},
                        "minute": {"type": "integer", "description": "分鐘 0-59"},
                        "is_recurring": {"type": "boolean", "description": "是否重複", "default": False},
                        "repeat_days": {
                            "type": "array",
                            "items": {"type": "integer", "enum": [1,2,3,4,5,6,7]},
                            "description": "重複日：1=週一...7=週日",
                            "default": []
                        }
                    },
                    "required": ["title", "hour", "minute"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "delete_alarm",
                "description": "刪除鬧鐘。當使用者說『取消鬧鐘』、『刪除X點的鬧鐘』時使用。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "client_id": {"type": "string", "description": "鬧鐘的 client_id（若已知）"},
                        "hour": {"type": "integer", "description": "若不知 client_id，用時間比對"},
                        "minute": {"type": "integer", "description": "分鐘"}
                    }
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "list_alarms",
                "description": "列出所有鬧鐘。當使用者問『我有哪些鬧鐘』時使用。",
                "parameters": {"type": "object", "properties": {}}
            }
        }
    ]

    alarm_tools_anthropic_format = [
        {
            "name": "create_alarm",
            "description": "建立新鬧鐘。當使用者說『叫我』、『提醒我』、『設定鬧鐘』時使用。",
            "input_schema": {
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "鬧鐘標題"},
                    "hour": {"type": "integer", "description": "小時 0-23"},
                    "minute": {"type": "integer", "description": "分鐘 0-59"},
                    "is_recurring": {"type": "boolean", "description": "是否重複", "default": False},
                    "repeat_days": {
                        "type": "array",
                        "items": {"type": "integer", "enum": [1,2,3,4,5,6,7]},
                        "description": "重複日：1=週一...7=週日",
                        "default": []
                    }
                },
                "required": ["title", "hour", "minute"]
            }
        },
        {
            "name": "delete_alarm",
            "description": "刪除鬧鐘。當使用者說『取消鬧鐘』、『刪除X點的鬧鐘』時使用。",
            "input_schema": {
                "type": "object",
                "properties": {
                    "client_id": {"type": "string", "description": "鬧鐘的 client_id（若已知）"},
                    "hour": {"type": "integer", "description": "若不知 client_id，用時間比對"},
                    "minute": {"type": "integer", "description": "分鐘"}
                }
            }
        },
        {
            "name": "list_alarms",
            "description": "列出所有鬧鐘。當使用者問『我有哪些鬧鐘』時使用。",
            "input_schema": {"type": "object", "properties": {}}
        }
    ]

    alarms_context = "\n".join([
        f"- {a['title']} @ {a['time_label']} (client_id: {a['client_id']})"
        for a in user_alarms
    ]) if user_alarms else "（無鬧鐘）"

    system_prompt = f"""你是一個 AI 鬧鐘助理。
使用者目前的鬧鐘列表：
{alarms_context}

當使用者要求與鬧鐘相關的操作時，總是使用提供的 tools 來執行。
回覆簡短、友善的中文訊息。"""

    try:
        if provider == "groq":
            from openai import OpenAI
            client = OpenAI(api_key=api_key, base_url="https://api.groq.com/openai/v1")
            response = client.chat.completions.create(
                model="mixtral-8x7b-32768",
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_message}
                ],
                tools=alarm_tools_openai_format,
                tool_choice="required"
            )

            tool_call = response.choices[0].message.tool_calls[0]
            tool_name = tool_call.function.name
            tool_params = json.loads(tool_call.function.arguments)

            return {
                "tool_name": tool_name,
                "params": tool_params,
                "reply": "已執行您的請求"
            }

        elif provider == "openai":
            from openai import OpenAI
            client = OpenAI(api_key=api_key)
            response = client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_message}
                ],
                tools=alarm_tools_openai_format,
                tool_choice="required"
            )

            tool_call = response.choices[0].message.tool_calls[0]
            tool_name = tool_call.function.name
            tool_params = json.loads(tool_call.function.arguments)

            return {
                "tool_name": tool_name,
                "params": tool_params,
                "reply": "已執行您的請求"
            }

        elif provider == "anthropic":
            from anthropic import Anthropic
            client = Anthropic(api_key=api_key)
            response = client.messages.create(
                model="claude-haiku-4-5-20251001",
                max_tokens=1024,
                system=system_prompt,
                tools=alarm_tools_anthropic_format,
                tool_choice={"type": "any"},
                messages=[{"role": "user", "content": user_message}]
            )

            tool_use = None
            text_reply = ""
            for block in response.content:
                if block.type == "tool_use":
                    tool_use = block
                elif block.type == "text":
                    text_reply = block.text

            if not tool_use:
                raise ValueError("Anthropic did not return a tool call")

            return {
                "tool_name": tool_use.name,
                "params": tool_use.input,
                "reply": text_reply or "已執行您的請求"
            }

        elif provider == "gemini":
            import google.generativeai as genai
            genai.configure(api_key=api_key)

            alarm_tools_gemini = [
                {
                    "name": "create_alarm",
                    "description": "建立新鬧鐘。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "title": {"type": "string"},
                            "hour": {"type": "integer"},
                            "minute": {"type": "integer"},
                            "is_recurring": {"type": "boolean", "default": False},
                            "repeat_days": {"type": "array", "items": {"type": "integer"}, "default": []}
                        },
                        "required": ["title", "hour", "minute"]
                    }
                },
                {
                    "name": "delete_alarm",
                    "description": "刪除鬧鐘。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "client_id": {"type": "string"},
                            "hour": {"type": "integer"},
                            "minute": {"type": "integer"}
                        }
                    }
                },
                {
                    "name": "list_alarms",
                    "description": "列出所有鬧鐘。",
                    "parameters": {"type": "object", "properties": {}}
                }
            ]

            model = genai.GenerativeModel(
                "gemini-2.5-flash",
                tools=alarm_tools_gemini,
                system_instruction=system_prompt
            )

            response = model.generate_content(user_message)

            # Gemini 的 function calling 結構不同
            if response.candidates and response.candidates[0].content.parts:
                for part in response.candidates[0].content.parts:
                    if hasattr(part, "function_call"):
                        return {
                            "tool_name": part.function_call.name,
                            "params": part.function_call.args if hasattr(part.function_call, 'args') else {},
                            "reply": "已執行您的請求"
                        }

            raise ValueError("Gemini did not return a function call")

    except Exception as e:
        print(f"[AI Service Error] {provider}: {e}")
        raise HTTPException(500, f"AI service error: {str(e)}")


@app.post("/chat", summary="AI 鬧鐘助手對話", tags=["AI Chat"])
async def chat_with_ai(req: ChatRequest, authorization: str = Header(None)):
    """
    與 AI 對話管理鬧鐘。使用者綁定的 AI service 會解析自然語言，
    自動建立/刪除/列出鬧鐘。
    """
    user_id = _require_auth(authorization)

    # 查詢使用者綁定的 AI service
    db = await get_db()
    try:
        async with db.execute(
            "SELECT provider, api_key_encrypted FROM user_ai_keys WHERE user_id=? LIMIT 1",
            (user_id,)
        ) as cur:
            ai_binding = await cur.fetchone()

        if not ai_binding:
            raise HTTPException(400, "No AI service bound. Please bind an AI service first.")

        provider = ai_binding["provider"]
        try:
            api_key = _decrypt_api_key(ai_binding["api_key_encrypted"])
        except Exception:
            raise HTTPException(500, "Failed to decrypt API key")

        # 讀取使用者現有鬧鐘作為上下文
        async with db.execute(
            "SELECT client_id, data, updated_at FROM synced_alarms WHERE user_id=? AND is_deleted=0",
            (user_id,)
        ) as cur:
            alarm_rows = await cur.fetchall()

        user_alarms = [
            _alarm_to_response(r["client_id"], json.loads(r["data"]), r["updated_at"])
            for r in alarm_rows
        ]

    finally:
        await db.close()

    # 呼叫 AI service
    ai_result = await _call_ai_service(provider, api_key, user_alarms, req.message)

    tool_name = ai_result["tool_name"]
    tool_params = ai_result["params"]

    # 執行 tool
    if tool_name == "create_alarm":
        # 新增鬧鐘
        client_id = str(uuid.uuid4())
        now = int(time.time() * 1000)
        data = {
            "title": tool_params.get("title", "鬧鐘"),
            "hour": tool_params.get("hour", 7),
            "minute": tool_params.get("minute", 0),
            "isEnabled": True,
            "repeatDays": tool_params.get("repeat_days", []),
            "vibrateOnly": False,
            "snoozeEnabled": True,
            "alarmVolume": 80,
            "clientId": client_id,
            "updatedAt": now,
        }

        db = await get_db()
        try:
            await db.execute(
                "INSERT INTO synced_alarms (user_id, client_id, data, updated_at, is_deleted) VALUES (?,?,?,?,0)",
                (user_id, client_id, json.dumps(data, ensure_ascii=False), now)
            )
            await db.commit()
        finally:
            await db.close()

        time_label = f"{data['hour']:02d}:{data['minute']:02d}"
        reply = f"已為您設定 {time_label} 的鬧鐘『{data['title']}』"
        if data["repeatDays"]:
            days_cn = {1: "一", 2: "二", 3: "三", 4: "四", 5: "五", 6: "六", 7: "日"}
            days_str = "、".join(days_cn.get(d, str(d)) for d in sorted(data["repeatDays"]))
            reply += f"（每週 {days_str}）"

        return {"reply": reply, "action": "create_alarm", "alarm": _alarm_to_response(client_id, data, now)}

    elif tool_name == "delete_alarm":
        # 刪除鬧鐘
        client_id = tool_params.get("client_id")
        hour = tool_params.get("hour")
        minute = tool_params.get("minute")

        db = await get_db()
        try:
            # 若沒有 client_id，用 hour+minute 查詢
            if client_id:
                async with db.execute(
                    "SELECT client_id FROM synced_alarms WHERE user_id=? AND client_id=? AND is_deleted=0",
                    (user_id, client_id)
                ) as cur:
                    row = await cur.fetchone()
                if row:
                    client_id = row["client_id"]
                else:
                    raise HTTPException(404, "鬧鐘不存在")
            else:
                # 按時間查詢
                async with db.execute(
                    "SELECT client_id, data FROM synced_alarms WHERE user_id=? AND is_deleted=0",
                    (user_id,)
                ) as cur:
                    rows = await cur.fetchall()

                for row in rows:
                    data = json.loads(row["data"])
                    if data.get("hour") == hour and data.get("minute") == minute:
                        client_id = row["client_id"]
                        break

                if not client_id:
                    raise HTTPException(404, "找不到該時間的鬧鐘")

            now = int(time.time() * 1000)
            await db.execute(
                "UPDATE synced_alarms SET is_deleted=1, updated_at=? WHERE user_id=? AND client_id=?",
                (now, user_id, client_id)
            )
            await db.commit()
        finally:
            await db.close()

        return {"reply": "已刪除該鬧鐘", "action": "delete_alarm", "client_id": client_id}

    elif tool_name == "list_alarms":
        # 列出鬧鐘
        reply = "您目前的鬧鐘列表：\n"
        if user_alarms:
            for alarm in user_alarms:
                reply += f"- {alarm['time_label']} 《{alarm['title']}》\n"
        else:
            reply = "您目前沒有設定任何鬧鐘。"

        return {"reply": reply, "action": "list_alarms", "alarms": user_alarms}

    else:
        raise HTTPException(500, f"Unknown tool: {tool_name}")


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 9000))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=True)

# Keep the MCP mount last so existing account/API routes retain precedence.
app.mount("/", remote_app)
