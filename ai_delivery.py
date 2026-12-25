"""Account-scoped AI operations and durable per-device delivery receipts."""
import asyncio
import hashlib
import json
import logging
import os
import re
import time
import uuid
import calendar
from datetime import date

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field
from database import get_db
from jwt_utils import decode_token
from api_v1 import _resolve_token_with_scope
from rate_limiter import check_token_rate

log = logging.getLogger(__name__)
BASE = os.environ.get("BASE_URL", "https://login.nex11.me").rstrip("/")
RESOURCE = BASE + "/mcp"
router = APIRouter()

SQL = """
CREATE TABLE IF NOT EXISTS synced_folders (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 client_id TEXT NOT NULL,
 data TEXT NOT NULL DEFAULT '{}',
 updated_at INTEGER NOT NULL DEFAULT 0,
 is_deleted INTEGER NOT NULL DEFAULT 0,
 UNIQUE(user_id, client_id)
);
CREATE INDEX IF NOT EXISTS idx_synced_folders_user ON synced_folders(user_id);
CREATE TABLE IF NOT EXISTS device_schedule_status (
 device_id TEXT NOT NULL, client_id TEXT NOT NULL, version INTEGER NOT NULL,
 status TEXT NOT NULL, trigger_at INTEGER, timezone TEXT NOT NULL,
 reason TEXT, reported_at INTEGER NOT NULL, received_at INTEGER NOT NULL,
 PRIMARY KEY(device_id, client_id)
);
CREATE TABLE IF NOT EXISTS ai_devices (
 device_id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
 name TEXT NOT NULL, fcm_token TEXT NOT NULL DEFAULT '', timezone TEXT NOT NULL,
 capabilities INTEGER NOT NULL DEFAULT 1, active INTEGER NOT NULL DEFAULT 1,
 last_seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_operations (
 operation_id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
 client_id TEXT NOT NULL, version INTEGER NOT NULL, action TEXT NOT NULL,
 payload TEXT NOT NULL, idempotency_key TEXT, request_hash TEXT NOT NULL,
 created_at INTEGER NOT NULL, UNIQUE(user_id, idempotency_key)
);
CREATE TABLE IF NOT EXISTS ai_receipts (
 operation_id TEXT NOT NULL REFERENCES ai_operations(operation_id),
 device_id TEXT NOT NULL REFERENCES ai_devices(device_id), status TEXT NOT NULL DEFAULT 'pending',
 trigger_at INTEGER, timezone TEXT, reason TEXT, updated_at INTEGER NOT NULL,
 PRIMARY KEY(operation_id, device_id)
);
CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
 token_hash TEXT PRIMARY KEY, access_hash TEXT NOT NULL, client_id TEXT NOT NULL,
 user_id INTEGER NOT NULL, scope TEXT NOT NULL, resource TEXT NOT NULL,
 expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
);
"""

async def init_ai_db():
    db = await get_db()
    try:
        await db.executescript(SQL)
        for table in ("oauth_codes", "oauth_tokens"):
            cols = await (await db.execute(f"PRAGMA table_info({table})")).fetchall()
            if "resource" not in {r["name"] for r in cols}:
                await db.execute(f"ALTER TABLE {table} ADD COLUMN resource TEXT NOT NULL DEFAULT ''")
        cols = {r['name'] for r in await (await db.execute('PRAGMA table_info(ai_devices)')).fetchall()}
        for column, declaration in [('app_version', "TEXT NOT NULL DEFAULT ''"), ('app_version_code', 'INTEGER NOT NULL DEFAULT 0')]:
            if column not in cols:
                await db.execute(f'ALTER TABLE ai_devices ADD COLUMN {column} {declaration}')
        await db.commit()
    finally:
        await db.close()

async def premium(user_id):
    db = await get_db()
    try:
        row = await (await db.execute("SELECT is_premium FROM users WHERE id=?", (user_id,))).fetchone()
        if not row or not row["is_premium"]:
            raise HTTPException(403, "Premium required for AI integration")
    finally:
        await db.close()

async def identity(authorization, scope):
    uid, token = await _resolve_token_with_scope(authorization, scope)
    await premium(uid)
    allowed, retry = check_token_rate(token + ":mcp", 60)
    if not allowed:
        raise HTTPException(429, "Rate limit exceeded", headers={"Retry-After": str(retry)})
    return uid

async def mobile_identity(authorization):
    try:
        if not authorization or not authorization.startswith("Bearer "):
            raise ValueError()
        return int(decode_token(authorization[7:])["sub"])
    except Exception:
        raise HTTPException(401, "Unauthorized")

async def push_devices(devices):
    """Best effort hint only. Credentials use ADC; never expose payload or token."""
    if not devices:
        return
    try:
        import firebase_admin
        from firebase_admin import messaging
        try:
            firebase_admin.get_app()
        except ValueError:
            firebase_admin.initialize_app()
        for device in devices:
            if not device["fcm_token"]:
                continue
            try:
                await asyncio.to_thread(messaging.send, messaging.Message(
                    token=device["fcm_token"], data={"type": "alarm_sync"},
                    android=messaging.AndroidConfig(priority="high", ttl=__import__('datetime').timedelta(minutes=5))))
            except messaging.UnregisteredError:
                db = await get_db()
                try:
                    await db.execute("UPDATE ai_devices SET active=0 WHERE device_id=? AND fcm_token=?",
                                     (device["device_id"], device["fcm_token"]))
                    await db.commit()
                finally:
                    await db.close()
            except Exception:
                log.warning("AI delivery push failed; operation remains pending")
    except Exception:
        log.warning("FCM credentials unavailable; operation remains pending")

FIELDS = {
    "title": "title",
    "hour": "hour",
    "minute": "minute",
    "repeat_days": "repeatDays",
    "date": "scheduledDate",
    "dates": "scheduledDates",
    "is_enabled": "isEnabled",
    "snooze_enabled": "snoozeEnabled",
    "snooze_delay": "snoozeDelay",
    "max_snooze_count": "maxSnoozeCount",
    "keep_after_ringing": "keepAfterRinging",
    "vibrate_only": "vibrateOnly",
    "volume": "volume",
    "group_id": "folderClientId",
}

COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")


def _normalize_iso_dates(values, *, field_name="dates", max_count=366):
    if values is None:
        return []
    if not isinstance(values, list):
        raise HTTPException(400, f"{field_name} must be a list of YYYY-MM-DD strings")
    if len(values) > max_count:
        raise HTTPException(400, f"{field_name} supports at most {max_count} dates")
    normalized = set()
    for raw in values:
        if not isinstance(raw, str):
            raise HTTPException(400, f"Each item in {field_name} must be YYYY-MM-DD")
        try:
            parsed = date.fromisoformat(raw)
            if parsed.isoformat() != raw:
                raise ValueError()
        except (ValueError, TypeError):
            raise HTTPException(400, f"Each item in {field_name} must be YYYY-MM-DD")
        normalized.add(parsed.isoformat())
    return sorted(normalized)


def default_alarm_data():
    return {
        "title": "",
        "isEnabled": True,
        "repeatDays": [],
        "scheduledDate": None,
        "scheduledDates": [],
        "volume": 80,
        "snoozeEnabled": True,
        "snoozeDelay": 10,
        "maxSnoozeCount": 3,
        "vibrateOnly": False,
        "keepAfterRinging": False,
        "folderId": None,
        "folderClientId": None,
    }


def default_folder_data():
    return {
        "name": "",
        "emoji": "📁",
        "color": "#1A73E8",
        "isEnabled": True,
        "autoScheduleEnabled": False,
        "autoScheduleMode": "weekdays",
        "autoActiveDays": [],
        "autoActiveDates": [],
    }


def validate_folder(data):
    name = data.get("name")
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 50:
        raise HTTPException(400, "Group name must be 1 to 50 non-blank characters")
    data["name"] = name.strip()
    emoji = data.get("emoji", "📁")
    if not isinstance(emoji, str) or not emoji.strip() or len(emoji.strip()) > 16:
        raise HTTPException(400, "Group emoji must be 1 to 16 characters")
    data["emoji"] = emoji.strip()
    color = data.get("color", "#1A73E8")
    if not isinstance(color, str) or not COLOR_RE.match(color):
        raise HTTPException(400, "Group color must be a #RRGGBB hex string")
    data["color"] = color.upper()
    if type(data.get("isEnabled", True)) is not bool:
        raise HTTPException(400, "Invalid group is_enabled")
    data["isEnabled"] = data.get("isEnabled", True)

    auto_enabled = data.get("autoScheduleEnabled", False)
    if type(auto_enabled) is not bool:
        raise HTTPException(400, "Invalid group auto_schedule_enabled")
    data["autoScheduleEnabled"] = auto_enabled

    auto_mode = data.get("autoScheduleMode", "weekdays")
    if auto_mode not in ("weekdays", "dates"):
        raise HTTPException(400, "auto_schedule_mode must be 'weekdays' or 'dates'")
    data["autoScheduleMode"] = auto_mode

    auto_days = data.get("autoActiveDays", [])
    if not isinstance(auto_days, list) or len(auto_days) > 7 or any(type(d) is not int or not 1 <= d <= 7 for d in auto_days):
        raise HTTPException(400, "auto_active_days must contain weekdays 1-7")
    data["autoActiveDays"] = sorted(set(auto_days))

    auto_dates = _normalize_iso_dates(data.get("autoActiveDates", []), field_name="auto_active_dates")
    data["autoActiveDates"] = auto_dates

    if auto_enabled:
        if auto_mode == "dates" and not auto_dates:
            raise HTTPException(400, "auto_active_dates cannot be empty when auto_schedule_mode is 'dates'")
        if auto_mode == "weekdays" and not data["autoActiveDays"]:
            raise HTTPException(400, "auto_active_days cannot be empty when auto_schedule_mode is 'weekdays'")


def validate(data):
    if not isinstance(data.get("title", ""), str) or len(data.get("title", "")) > 100:
        raise HTTPException(400, "Title must be at most 100 characters")
    for k, minimum, maximum, default in (
        ("hour", 0, 23, None),
        ("minute", 0, 59, None),
        ("volume", 0, 100, 80),
        ("snoozeDelay", 1, 60, 10),
        ("maxSnoozeCount", 0, 10, 3),
    ):
        v = data.get(k, default)
        if type(v) is not int or not minimum <= v <= maximum:
            raise HTTPException(400, f"Invalid {k}")
        data[k] = v
    days = data.get("repeatDays", [])
    if not isinstance(days, list) or len(days) > 7 or any(type(d) is not int or not 1 <= d <= 7 for d in days) or len(set(days)) != len(days):
        raise HTTPException(400, "repeat_days must contain unique weekdays 1-7")

    single_date = data.get("scheduledDate")
    if single_date is not None:
        try:
            parsed = date.fromisoformat(single_date)
            if parsed.isoformat() != single_date:
                raise ValueError()
        except (ValueError, TypeError):
            raise HTTPException(400, "date must be YYYY-MM-DD")

    raw_dates = data.get("scheduledDates")
    if raw_dates is not None:
        normalized_dates = _normalize_iso_dates(raw_dates, field_name="dates")
    elif single_date is not None:
        normalized_dates = [single_date]
    else:
        normalized_dates = []

    if single_date is not None and not normalized_dates:
        normalized_dates = [single_date]

    if normalized_dates:
        if days:
            raise HTTPException(400, "date/dates and repeat_days are mutually exclusive")
        data["scheduledDates"] = normalized_dates
        today_iso = date.today().isoformat()
        next_or_last = next((d for d in normalized_dates if d >= today_iso), normalized_dates[-1])
        data["scheduledDate"] = next_or_last
    else:
        data["scheduledDates"] = []
        data["scheduledDate"] = None

    for key in ("isEnabled", "snoozeEnabled", "vibrateOnly", "keepAfterRinging"):
        if key not in data:
            data[key] = default_alarm_data()[key]
        if type(data.get(key)) is not bool:
            raise HTTPException(400, f"Invalid {key}")
    group_id = data.get("folderClientId")
    if group_id is not None and (not isinstance(group_id, str) or not group_id.strip() or len(group_id) > 100):
        raise HTTPException(400, "Invalid group_id")
    data["isRecurring"] = bool(days)
    data["timePolicy"] = "device_local"


async def _load_active_folders(db, user_id):
    rows = await (await db.execute(
        "SELECT client_id, data, updated_at, is_deleted FROM synced_folders WHERE user_id=? AND is_deleted=0 ORDER BY updated_at DESC",
        (user_id,),
    )).fetchall()
    result = {}
    for r in rows:
        result[r["client_id"]] = {"client_id": r["client_id"], "data": json.loads(r["data"]), "updated_at": r["updated_at"], "is_deleted": False}
    return result


async def _load_all_folders(db, user_id):
    rows = await (await db.execute(
        "SELECT client_id, data, updated_at, is_deleted FROM synced_folders WHERE user_id=?",
        (user_id,),
    )).fetchall()
    return {
        r["client_id"]: {
            "client_id": r["client_id"],
            "data": json.loads(r["data"]),
            "updated_at": r["updated_at"],
            "is_deleted": bool(r["is_deleted"]),
        }
        for r in rows
    }


def _resolve_group_from_map(folders_map, group_id=None, group_name=None, required=True):
    if group_id is not None:
        folder = folders_map.get(group_id)
        if not folder or folder["is_deleted"]:
            raise HTTPException(404, f"Group not found: {group_id}")
        return folder
    if group_name is not None:
        target = group_name.strip().casefold()
        matches = [f for f in folders_map.values() if not f["is_deleted"] and f["data"].get("name", "").strip().casefold() == target]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise HTTPException(409, f"Multiple groups match name '{group_name}'; specify group_id")
        if required:
            raise HTTPException(404, f"Group not found: {group_name}")
        return None
    if required:
        raise HTTPException(400, "Provide group_id or group_name")
    return None


def _alarm_effective_state(alarm_data, alarm_deleted, alarm_updated_at, folders_map):
    if alarm_deleted:
        return False, alarm_updated_at, None
    group_id = alarm_data.get("folderClientId")
    folder = folders_map.get(group_id) if group_id else None
    if folder and not folder["is_deleted"]:
        folder_enabled = bool(folder["data"].get("isEnabled", True))
        eff_ver = max(alarm_updated_at, folder["updated_at"])
        return bool(alarm_data.get("isEnabled", True)) and folder_enabled, eff_ver, folder
    return bool(alarm_data.get("isEnabled", True)), alarm_updated_at, None


async def _push_with_timeout(devices):
    try:
        await asyncio.wait_for(push_devices(devices), timeout=5)
    except TimeoutError:
        log.warning("FCM push timed out; operation remains pending")


async def _check_idempotency(db, user_id, idempotency_key, fingerprint):
    if not idempotency_key:
        return None
    existing = await (await db.execute(
        "SELECT operation_id, request_hash FROM ai_operations WHERE user_id=? AND idempotency_key=?",
        (user_id, idempotency_key),
    )).fetchone()
    if existing:
        if existing["request_hash"] != fingerprint:
            raise HTTPException(409, "Idempotency key already used for different arguments")
        return existing["operation_id"]
    return None


async def _record_operation_and_receipts(db, user_id, primary_cid, version, action, payload, idempotency_key, fingerprint, min_capability, requires_date_cap=False):
    op = str(uuid.uuid4())
    await db.execute(
        "INSERT INTO ai_operations VALUES (?,?,?,?,?,?,?,?,?)",
        (op, user_id, primary_cid, version, action, json.dumps(payload, ensure_ascii=False), idempotency_key, fingerprint, version),
    )
    devices = await (await db.execute("SELECT * FROM ai_devices WHERE user_id=? AND active=1", (user_id,))).fetchall()
    for device in devices:
        cap = device["capabilities"]
        if cap < min_capability:
            if min_capability >= 4:
                reason = "App update required for multi-date / calendar shift scheduling"
            elif min_capability >= 3:
                reason = "App update required for group/batch operations"
            else:
                reason = "App update required for dated alarms"
            receipt_status = "failed"
        elif requires_date_cap and cap < 2:
            reason = "App update required for dated alarms"
            receipt_status = "failed"
        else:
            reason = None
            receipt_status = "pending"
        await db.execute(
            "INSERT INTO ai_receipts(operation_id,device_id,status,reason,updated_at) VALUES (?,?,?,?,?)",
            (op, device["device_id"], receipt_status, reason, version),
        )
    return op, devices


def _apply_alarm_fields(data, arguments, folders_map, *, is_create=False):
    if "group_id" in arguments and "group_name" in arguments and arguments["group_id"] is not None and arguments["group_name"] is not None:
        raise HTTPException(400, "Specify either group_id or group_name, not both")
    if "date" in arguments and "dates" in arguments and arguments["date"] is not None and arguments["dates"] is not None:
        raise HTTPException(400, "Specify either date or dates, not both")
    dated_changed_to_non_empty = False
    for k, v in arguments.items():
        if k == "group_name":
            if v is None:
                data["folderClientId"] = None
            else:
                folder = _resolve_group_from_map(folders_map, group_name=v, required=True)
                data["folderClientId"] = folder["client_id"]
            continue
        if k not in FIELDS:
            raise HTTPException(400, f"Unsupported field: {k}")
        if k == "group_id" and v is not None:
            _resolve_group_from_map(folders_map, group_id=v, required=True)
        if k == "date":
            data["scheduledDate"] = v
            data["scheduledDates"] = [v] if v else []
            dated_changed_to_non_empty = bool(v)
            continue
        if k == "dates":
            if v is None:
                data["scheduledDates"] = []
                data["scheduledDate"] = None
            else:
                data["scheduledDates"] = v
                data["scheduledDate"] = None
                dated_changed_to_non_empty = bool(v)
            continue
        data[FIELDS[k]] = v
    # Default dated alarms to keepAfterRinging=True only on creation or when explicitly assigning date(s),
    # so update_alarm does not overwrite a user's explicit keep_after_ringing=False.
    if "keep_after_ringing" not in arguments and (is_create or dated_changed_to_non_empty) and (data.get("scheduledDate") or data.get("scheduledDates")):
        data["keepAfterRinging"] = True


async def mutate(user_id, action, arguments, client_id=None, idempotency_key=None):
    await premium(user_id)
    fingerprint = hashlib.sha256(json.dumps([action, client_id, arguments], sort_keys=True).encode()).hexdigest()
    db = await get_db()
    devices = []
    try:
        await db.execute("BEGIN IMMEDIATE")
        dup = await _check_idempotency(db, user_id, idempotency_key, fingerprint)
        if dup:
            return dup
        folders_map = await _load_active_folders(db, user_id)
        row = None
        if action != "create":
            row = await (await db.execute("SELECT * FROM synced_alarms WHERE user_id=? AND client_id=? AND is_deleted=0", (user_id, client_id))).fetchone()
            if not row:
                raise HTTPException(404, "Alarm not found")
        data = json.loads(row["data"]) if row else default_alarm_data()
        _apply_alarm_fields(data, arguments, folders_map, is_create=(action == "create"))
        if action != "delete":
            validate(data)
        now = max(int(time.time() * 1000), (row["updated_at"] + 1) if row else 0)
        cid = client_id or str(uuid.uuid4())
        data.setdefault("createdAt", now)
        if action == "create":
            await db.execute("INSERT INTO synced_alarms(user_id,client_id,data,updated_at,is_deleted) VALUES (?,?,?,?,0)", (user_id, cid, json.dumps(data, ensure_ascii=False), now))
        else:
            await db.execute("UPDATE synced_alarms SET data=?,updated_at=?,is_deleted=? WHERE user_id=? AND client_id=?", (json.dumps(data, ensure_ascii=False), now, int(action == "delete"), user_id, cid))
        group_linked = bool(data.get("folderClientId")) or bool(row and json.loads(row["data"]).get("folderClientId"))
        multi_date = len(data.get("scheduledDates") or []) > 1
        min_cap = 4 if multi_date else (3 if group_linked else (2 if data.get("scheduledDate") else 1))
        payload = {"client_id": cid, "data": data, "updated_at": now, "is_deleted": action == "delete"}
        op, devices = await _record_operation_and_receipts(
            db, user_id, cid, now, action, payload, idempotency_key, fingerprint,
            min_capability=min_cap, requires_date_cap=bool(data.get("scheduledDate") or data.get("scheduledDates")),
        )
        await db.commit()
    finally:
        await db.close()
    await _push_with_timeout(devices)
    log.info("AI operation created: %s targets=%d", op, len(devices))
    return op


def _compute_bundle_expected_mode(db_folders_map, bundle_folders, bundle_alarms, affected_alarm_rows):
    # Groups with autoScheduleEnabled evaluate on-device in each phone's local timezone (may be scheduled or cancelled today).
    for bf in bundle_folders:
        if not bf.get("is_deleted") and bf.get("data", {}).get("autoScheduleEnabled"):
            return "auto"
    for a in (*bundle_alarms, *affected_alarm_rows):
        if a.get("is_deleted"):
            continue
        gid = a.get("data", {}).get("folderClientId")
        folder = db_folders_map.get(gid) if gid else None
        if folder and not folder.get("is_deleted") and folder.get("data", {}).get("autoScheduleEnabled"):
            return "auto"
    active_count = 0
    cancel_count = 0
    seen = set()
    for a in bundle_alarms:
        seen.add(a["client_id"])
        eff, _, _ = _alarm_effective_state(a["data"], a["is_deleted"], a["updated_at"], db_folders_map)
        if eff:
            active_count += 1
        else:
            cancel_count += 1
    for a in affected_alarm_rows:
        if a["client_id"] in seen:
            continue
        seen.add(a["client_id"])
        eff, _, _ = _alarm_effective_state(a["data"], a["is_deleted"], a["updated_at"], db_folders_map)
        if eff:
            active_count += 1
        else:
            cancel_count += 1
    if active_count > 0:
        return "schedule"
    if cancel_count > 0:
        return "cancel"
    return "sync"


async def create_alarms_batch(user_id, alarms_specs, idempotency_key=None):
    await premium(user_id)
    if not alarms_specs or len(alarms_specs) > 31:
        raise HTTPException(400, "alarms must contain 1 to 31 items")
    fingerprint = hashlib.sha256(json.dumps(["create_alarms", alarms_specs], sort_keys=True).encode()).hexdigest()
    db = await get_db()
    devices = []
    try:
        await db.execute("BEGIN IMMEDIATE")
        dup = await _check_idempotency(db, user_id, idempotency_key, fingerprint)
        if dup:
            return dup
        folders_map = await _load_active_folders(db, user_id)
        now = int(time.time() * 1000)
        bundle_alarms = []
        requires_date = False
        requires_cap4 = False
        for spec in alarms_specs:
            data = default_alarm_data()
            _apply_alarm_fields(data, spec, folders_map, is_create=True)
            validate(data)
            requires_date = requires_date or bool(data.get("scheduledDate") or data.get("scheduledDates"))
            requires_cap4 = requires_cap4 or len(data.get("scheduledDates") or []) > 1
            cid = str(uuid.uuid4())
            data["createdAt"] = now
            await db.execute(
                "INSERT INTO synced_alarms(user_id,client_id,data,updated_at,is_deleted) VALUES (?,?,?,?,0)",
                (user_id, cid, json.dumps(data, ensure_ascii=False), now),
            )
            bundle_alarms.append({"client_id": cid, "data": data, "updated_at": now, "is_deleted": False})
        expected_mode = _compute_bundle_expected_mode(folders_map, [], bundle_alarms, [])
        payload = {
            "kind": "bundle",
            "folders": [],
            "alarms": bundle_alarms,
            "expected_mode": expected_mode,
        }
        op, devices = await _record_operation_and_receipts(
            db, user_id, bundle_alarms[0]["client_id"], now, "create_alarms", payload,
            idempotency_key, fingerprint, min_capability=4 if requires_cap4 else 3, requires_date_cap=requires_date,
        )
        await db.commit()
    finally:
        await db.close()
    await _push_with_timeout(devices)
    return op


async def cancel_alarms_op(user_id, client_ids=None, group_id=None, group_name=None, idempotency_key=None):
    """Non-destructive cancellation: disables alarms (isEnabled=False) and/or disables a group master switch."""
    await premium(user_id)
    client_ids = list(dict.fromkeys(client_ids or []))
    if not client_ids and group_id is None and group_name is None:
        raise HTTPException(400, "Provide client_ids, group_id, or group_name to cancel")
    if len(client_ids) > 30:
        raise HTTPException(400, "At most 30 alarms can be cancelled in one call")
    fingerprint = hashlib.sha256(json.dumps(["cancel_alarms", client_ids, group_id, group_name], sort_keys=True).encode()).hexdigest()
    db = await get_db()
    devices = []
    try:
        await db.execute("BEGIN IMMEDIATE")
        dup = await _check_idempotency(db, user_id, idempotency_key, fingerprint)
        if dup:
            return dup
        folders_map = await _load_active_folders(db, user_id)
        now = int(time.time() * 1000)
        bundle_folders = []
        bundle_alarms = []
        affected_from_group = []

        if group_id is not None or group_name is not None:
            folder = _resolve_group_from_map(folders_map, group_id=group_id, group_name=group_name, required=True)
            fdata = dict(folder["data"])
            fdata["isEnabled"] = False
            now = max(now, folder["updated_at"] + 1)
            await db.execute(
                "UPDATE synced_folders SET data=?, updated_at=? WHERE user_id=? AND client_id=?",
                (json.dumps(fdata, ensure_ascii=False), now, user_id, folder["client_id"]),
            )
            folder["data"] = fdata
            folder["updated_at"] = now
            bundle_folders.append({"client_id": folder["client_id"], "data": fdata, "updated_at": now, "is_deleted": False})
            rows = await (await db.execute("SELECT client_id, data, updated_at, is_deleted FROM synced_alarms WHERE user_id=? AND is_deleted=0", (user_id,))).fetchall()
            for r in rows:
                ad = json.loads(r["data"])
                if ad.get("folderClientId") == folder["client_id"]:
                    affected_from_group.append({"client_id": r["client_id"], "data": ad, "updated_at": r["updated_at"], "is_deleted": False})

        for cid in client_ids:
            row = await (await db.execute("SELECT * FROM synced_alarms WHERE user_id=? AND client_id=? AND is_deleted=0", (user_id, cid))).fetchone()
            if not row:
                raise HTTPException(404, f"Alarm not found: {cid}")
            data = json.loads(row["data"])
            data["isEnabled"] = False
            ver = max(now, row["updated_at"] + 1)
            now = max(now, ver)
            await db.execute(
                "UPDATE synced_alarms SET data=?, updated_at=? WHERE user_id=? AND client_id=?",
                (json.dumps(data, ensure_ascii=False), ver, user_id, cid),
            )
            bundle_alarms.append({"client_id": cid, "data": data, "updated_at": ver, "is_deleted": False})

        # Single plain alarm without group can remain capabilities>=2 compatible.
        if not bundle_folders and len(bundle_alarms) == 1 and not bundle_alarms[0]["data"].get("folderClientId"):
            item = bundle_alarms[0]
            op, devices = await _record_operation_and_receipts(
                db, user_id, item["client_id"], item["updated_at"], "update", item,
                idempotency_key, fingerprint, min_capability=2 if item["data"].get("scheduledDate") else 1,
                requires_date_cap=bool(item["data"].get("scheduledDate")),
            )
        else:
            expected_mode = _compute_bundle_expected_mode(folders_map, bundle_folders, bundle_alarms, affected_from_group)
            primary_cid = bundle_folders[0]["client_id"] if bundle_folders else bundle_alarms[0]["client_id"]
            payload = {
                "kind": "bundle",
                "folders": bundle_folders,
                "alarms": bundle_alarms,
                "expected_mode": expected_mode,
            }
            op, devices = await _record_operation_and_receipts(
                db, user_id, primary_cid, now, "cancel_alarms", payload,
                idempotency_key, fingerprint, min_capability=3,
            )
        await db.commit()
    finally:
        await db.close()
    await _push_with_timeout(devices)
    return op


async def delete_alarms_batch(user_id, client_ids, idempotency_key=None):
    await premium(user_id)
    client_ids = list(dict.fromkeys(client_ids or []))
    if not client_ids or len(client_ids) > 20:
        raise HTTPException(400, "client_ids must contain 1 to 20 alarm IDs")
    if len(client_ids) == 1:
        return await mutate(user_id, "delete", {}, client_ids[0], idempotency_key)
    fingerprint = hashlib.sha256(json.dumps(["delete_alarms", client_ids], sort_keys=True).encode()).hexdigest()
    db = await get_db()
    devices = []
    try:
        await db.execute("BEGIN IMMEDIATE")
        dup = await _check_idempotency(db, user_id, idempotency_key, fingerprint)
        if dup:
            return dup
        now = int(time.time() * 1000)
        bundle_alarms = []
        for cid in client_ids:
            row = await (await db.execute("SELECT * FROM synced_alarms WHERE user_id=? AND client_id=? AND is_deleted=0", (user_id, cid))).fetchone()
            if not row:
                raise HTTPException(404, f"Alarm not found: {cid}")
            data = json.loads(row["data"])
            ver = max(now, row["updated_at"] + 1)
            now = max(now, ver)
            await db.execute(
                "UPDATE synced_alarms SET data=?, updated_at=?, is_deleted=1 WHERE user_id=? AND client_id=?",
                (json.dumps(data, ensure_ascii=False), ver, user_id, cid),
            )
            bundle_alarms.append({"client_id": cid, "data": data, "updated_at": ver, "is_deleted": True})
        payload = {
            "kind": "bundle",
            "folders": [],
            "alarms": bundle_alarms,
            "expected_mode": "cancel",
        }
        op, devices = await _record_operation_and_receipts(
            db, user_id, bundle_alarms[0]["client_id"], now, "delete_alarms", payload,
            idempotency_key, fingerprint, min_capability=3,
        )
        await db.commit()
    finally:
        await db.close()
    await _push_with_timeout(devices)
    return op


def _merge_group_alarm_spec(defaults, item):
    merged = dict(defaults or {})
    # Handle date/dates vs repeat_days override cleanly so group defaults or stale alarm fields don't collide.
    if (item.get("date") is not None or item.get("dates") is not None) and "repeat_days" not in item:
        merged["repeat_days"] = []
        if item.get("dates") is not None:
            merged.pop("date", None)
        elif item.get("date") is not None:
            merged.pop("dates", None)
    elif item.get("repeat_days") and "date" not in item and "dates" not in item:
        merged["date"] = None
        merged.pop("dates", None)
    for k, v in item.items():
        if k == "client_id":
            continue
        merged[k] = v
    if (merged.get("date") is not None or merged.get("dates") is not None) and "repeat_days" not in merged:
        merged["repeat_days"] = []
    elif merged.get("repeat_days") and "date" not in merged and "dates" not in merged:
        merged["date"] = None
    return merged


async def setup_alarm_group_op(
    user_id,
    name,
    alarms=None,
    *,
    group_id=None,
    emoji=None,
    color=None,
    is_enabled=None,
    auto_schedule_enabled=None,
    auto_schedule_mode=None,
    auto_active_days=None,
    auto_active_dates=None,
    defaults=None,
    unlisted_action="keep",
    idempotency_key=None,
):
    await premium(user_id)
    if unlisted_action not in ("keep", "disable", "delete"):
        raise HTTPException(400, "unlisted_action must be 'keep', 'disable', or 'delete'")
    alarms = alarms or []
    if len(alarms) > 30:
        raise HTTPException(400, "A group setup supports at most 30 alarms per call")
    seen_times = set()
    for spec in alarms:
        hm = (spec.get("hour"), spec.get("minute"))
        if hm in seen_times:
            raise HTTPException(400, f"Duplicate alarm time {hm[0]:02d}:{hm[1]:02d} within the same group")
        seen_times.add(hm)
    req_obj = [
        "setup_alarm_group", name, group_id, emoji, color, is_enabled,
        auto_schedule_enabled, auto_schedule_mode, auto_active_days, auto_active_dates,
        defaults, alarms, unlisted_action,
    ]
    fingerprint = hashlib.sha256(json.dumps(req_obj, sort_keys=True).encode()).hexdigest()
    db = await get_db()
    devices = []
    try:
        await db.execute("BEGIN IMMEDIATE")
        dup = await _check_idempotency(db, user_id, idempotency_key, fingerprint)
        if dup:
            return dup
        folders_map = await _load_active_folders(db, user_id)
        existing_folder = _resolve_group_from_map(folders_map, group_id=group_id, group_name=name if group_id is None else None, required=group_id is not None)
        now = int(time.time() * 1000)
        if existing_folder:
            gid = existing_folder["client_id"]
            fdata = dict(existing_folder["data"])
            now = max(now, existing_folder["updated_at"] + 1)
        else:
            gid = str(uuid.uuid4())
            fdata = default_folder_data()
            fdata["createdAt"] = now
        fdata["name"] = name
        if emoji is not None:
            fdata["emoji"] = emoji
        if color is not None:
            fdata["color"] = color
        if is_enabled is not None:
            fdata["isEnabled"] = is_enabled
        if auto_schedule_enabled is not None:
            fdata["autoScheduleEnabled"] = auto_schedule_enabled
        if auto_schedule_mode is not None:
            fdata["autoScheduleMode"] = auto_schedule_mode
        if auto_active_days is not None:
            fdata["autoActiveDays"] = auto_active_days
            if auto_schedule_mode is None and auto_active_dates is None and auto_active_days:
                fdata["autoScheduleMode"] = "weekdays"
        if auto_active_dates is not None:
            fdata["autoActiveDates"] = auto_active_dates
            if auto_schedule_mode is None and auto_active_dates:
                fdata["autoScheduleMode"] = "dates"
            if auto_schedule_enabled is None and auto_active_dates:
                fdata["autoScheduleEnabled"] = True
        validate_folder(fdata)
        # Ensure unique active group name (case-insensitive)
        name_key = fdata["name"].casefold()
        for other_id, other in folders_map.items():
            if other_id != gid and other["data"].get("name", "").strip().casefold() == name_key:
                raise HTTPException(409, f"Group named '{fdata['name']}' already exists")
        if existing_folder:
            await db.execute(
                "UPDATE synced_folders SET data=?, updated_at=?, is_deleted=0 WHERE user_id=? AND client_id=?",
                (json.dumps(fdata, ensure_ascii=False), now, user_id, gid),
            )
        else:
            await db.execute(
                "INSERT INTO synced_folders(user_id,client_id,data,updated_at,is_deleted) VALUES (?,?,?,?,0)",
                (user_id, gid, json.dumps(fdata, ensure_ascii=False), now),
            )
        folders_map[gid] = {"client_id": gid, "data": fdata, "updated_at": now, "is_deleted": False}
        bundle_folders = [{"client_id": gid, "data": fdata, "updated_at": now, "is_deleted": False}]

        # Load existing active alarms in this group for matching / unlisted handling
        existing_rows = await (await db.execute(
            "SELECT client_id, data, updated_at FROM synced_alarms WHERE user_id=? AND is_deleted=0",
            (user_id,),
        )).fetchall()
        all_active_by_id = {r["client_id"]: (json.loads(r["data"]), r["updated_at"]) for r in existing_rows}
        group_existing = [
            (r["client_id"], json.loads(r["data"]), r["updated_at"])
            for r in existing_rows
            if json.loads(r["data"]).get("folderClientId") == gid
        ]
        matched_ids = set()
        bundle_alarms = []
        requires_date = False

        for spec in alarms:
            merged = _merge_group_alarm_spec(defaults, spec)
            explicit_cid = spec.get("client_id")
            target_cid = None
            base_data = None
            prev_ver = 0
            if explicit_cid:
                if explicit_cid not in all_active_by_id:
                    raise HTTPException(404, f"Alarm not found: {explicit_cid}")
                target_cid = explicit_cid
                base_data, prev_ver = dict(all_active_by_id[explicit_cid][0]), all_active_by_id[explicit_cid][1]
            else:
                for ecid, edata, ever in group_existing:
                    if ecid not in matched_ids and edata.get("hour") == merged.get("hour") and edata.get("minute") == merged.get("minute"):
                        target_cid = ecid
                        base_data, prev_ver = dict(edata), ever
                        break
            data = base_data if base_data is not None else default_alarm_data()
            _apply_alarm_fields(data, merged, folders_map, is_create=(base_data is None))
            data["folderClientId"] = gid
            validate(data)
            requires_date = requires_date or bool(data.get("scheduledDate"))
            ver = max(now, prev_ver + 1)
            now = max(now, ver)
            if target_cid is None:
                target_cid = str(uuid.uuid4())
                data["createdAt"] = ver
                await db.execute(
                    "INSERT INTO synced_alarms(user_id,client_id,data,updated_at,is_deleted) VALUES (?,?,?,?,0)",
                    (user_id, target_cid, json.dumps(data, ensure_ascii=False), ver),
                )
            else:
                await db.execute(
                    "UPDATE synced_alarms SET data=?, updated_at=?, is_deleted=0 WHERE user_id=? AND client_id=?",
                    (json.dumps(data, ensure_ascii=False), ver, user_id, target_cid),
                )
            matched_ids.add(target_cid)
            bundle_alarms.append({"client_id": target_cid, "data": data, "updated_at": ver, "is_deleted": False})

        untouched_group_alarms = []
        for ecid, edata, ever in group_existing:
            if ecid in matched_ids:
                continue
            if unlisted_action == "keep":
                untouched_group_alarms.append({"client_id": ecid, "data": edata, "updated_at": ever, "is_deleted": False})
            elif unlisted_action == "disable":
                updated = dict(edata)
                updated["isEnabled"] = False
                ver = max(now, ever + 1)
                now = max(now, ver)
                await db.execute(
                    "UPDATE synced_alarms SET data=?, updated_at=? WHERE user_id=? AND client_id=?",
                    (json.dumps(updated, ensure_ascii=False), ver, user_id, ecid),
                )
                bundle_alarms.append({"client_id": ecid, "data": updated, "updated_at": ver, "is_deleted": False})
            elif unlisted_action == "delete":
                ver = max(now, ever + 1)
                now = max(now, ver)
                await db.execute(
                    "UPDATE synced_alarms SET updated_at=?, is_deleted=1 WHERE user_id=? AND client_id=?",
                    (ver, user_id, ecid),
                )
                bundle_alarms.append({"client_id": ecid, "data": edata, "updated_at": ver, "is_deleted": True})

        expected_mode = _compute_bundle_expected_mode(folders_map, bundle_folders, bundle_alarms, untouched_group_alarms)
        payload = {
            "kind": "bundle",
            "group_id": gid,
            "folders": bundle_folders,
            "alarms": bundle_alarms,
            "expected_mode": expected_mode,
        }
        requires_cap4 = (
            (fdata.get("autoScheduleEnabled") and fdata.get("autoScheduleMode") == "dates")
            or any(len(a["data"].get("scheduledDates") or []) > 1 for a in bundle_alarms)
        )
        op, devices = await _record_operation_and_receipts(
            db, user_id, gid, now, "setup_alarm_group", payload,
            idempotency_key, fingerprint, min_capability=4 if requires_cap4 else 3, requires_date_cap=requires_date,
        )
        await db.commit()
    finally:
        await db.close()
    await _push_with_timeout(devices)
    return op


async def update_group_op(user_id, *, group_id=None, group_name=None, changes=None, idempotency_key=None):
    await premium(user_id)
    changes = changes or {}
    allowed = {
        "name", "emoji", "color", "is_enabled",
        "auto_schedule_enabled", "auto_schedule_mode", "auto_active_days", "auto_active_dates",
    }
    unknown = set(changes) - allowed
    if unknown:
        raise HTTPException(400, f"Unsupported group field(s): {', '.join(sorted(unknown))}")
    if not changes:
        raise HTTPException(400, "Provide at least one group field to update")
    fingerprint = hashlib.sha256(json.dumps(["update_group", group_id, group_name, changes], sort_keys=True).encode()).hexdigest()
    db = await get_db()
    devices = []
    try:
        await db.execute("BEGIN IMMEDIATE")
        dup = await _check_idempotency(db, user_id, idempotency_key, fingerprint)
        if dup:
            return dup
        folders_map = await _load_active_folders(db, user_id)
        folder = _resolve_group_from_map(folders_map, group_id=group_id, group_name=group_name, required=True)
        gid = folder["client_id"]
        fdata = dict(folder["data"])
        if "name" in changes:
            fdata["name"] = changes["name"]
        if "emoji" in changes:
            fdata["emoji"] = changes["emoji"]
        if "color" in changes:
            fdata["color"] = changes["color"]
        if "is_enabled" in changes:
            fdata["isEnabled"] = changes["is_enabled"]
        if "auto_schedule_enabled" in changes:
            fdata["autoScheduleEnabled"] = changes["auto_schedule_enabled"]
        if "auto_schedule_mode" in changes:
            fdata["autoScheduleMode"] = changes["auto_schedule_mode"]
        if "auto_active_days" in changes:
            fdata["autoActiveDays"] = changes["auto_active_days"]
        if "auto_active_dates" in changes:
            fdata["autoActiveDates"] = changes["auto_active_dates"]
        validate_folder(fdata)
        name_key = fdata["name"].casefold()
        for other_id, other in folders_map.items():
            if other_id != gid and other["data"].get("name", "").strip().casefold() == name_key:
                raise HTTPException(409, f"Group named '{fdata['name']}' already exists")
        now = max(int(time.time() * 1000), folder["updated_at"] + 1)
        await db.execute(
            "UPDATE synced_folders SET data=?, updated_at=? WHERE user_id=? AND client_id=?",
            (json.dumps(fdata, ensure_ascii=False), now, user_id, gid),
        )
        folders_map[gid] = {"client_id": gid, "data": fdata, "updated_at": now, "is_deleted": False}
        bundle_folders = [{"client_id": gid, "data": fdata, "updated_at": now, "is_deleted": False}]
        rows = await (await db.execute("SELECT client_id, data, updated_at FROM synced_alarms WHERE user_id=? AND is_deleted=0", (user_id,))).fetchall()
        affected_alarms = [
            {"client_id": r["client_id"], "data": json.loads(r["data"]), "updated_at": r["updated_at"], "is_deleted": False}
            for r in rows
            if json.loads(r["data"]).get("folderClientId") == gid
        ]
        expected_mode = _compute_bundle_expected_mode(folders_map, bundle_folders, [], affected_alarms)
        payload = {
            "kind": "bundle",
            "group_id": gid,
            "folders": bundle_folders,
            "alarms": [],
            "expected_mode": expected_mode,
        }
        requires_cap4 = fdata.get("autoScheduleMode") == "dates" and bool(fdata.get("autoActiveDates"))
        op, devices = await _record_operation_and_receipts(
            db, user_id, gid, now, "update_group", payload,
            idempotency_key, fingerprint, min_capability=4 if requires_cap4 else 3,
        )
        await db.commit()
    finally:
        await db.close()
    await _push_with_timeout(devices)
    return op


async def set_group_schedule_dates_op(
    user_id,
    *,
    group_id=None,
    group_name=None,
    dates=None,
    operation="replace_range",
    range_start=None,
    range_end=None,
    idempotency_key=None,
):
    await premium(user_id)
    if operation not in ("replace_range", "merge", "remove", "replace_all"):
        raise HTTPException(400, "operation must be 'replace_range', 'merge', 'remove', or 'replace_all'")
    incoming = _normalize_iso_dates(dates or [], field_name="dates")
    if operation in ("merge", "remove") and not incoming:
        raise HTTPException(400, f"dates cannot be empty for operation='{operation}'")
    if range_start is not None:
        range_start = _normalize_iso_dates([range_start], field_name="range_start")[0]
    if range_end is not None:
        range_end = _normalize_iso_dates([range_end], field_name="range_end")[0]
    if range_start and range_end and range_start > range_end:
        raise HTTPException(400, "range_start must be on or before range_end")
    if operation == "replace_range" and not incoming and not (range_start and range_end):
        raise HTTPException(400, "replace_range requires dates or both range_start and range_end")

    req_obj = ["set_group_schedule_dates", group_id, group_name, incoming, operation, range_start, range_end]
    fingerprint = hashlib.sha256(json.dumps(req_obj, sort_keys=True).encode()).hexdigest()
    db = await get_db()
    devices = []
    try:
        await db.execute("BEGIN IMMEDIATE")
        dup = await _check_idempotency(db, user_id, idempotency_key, fingerprint)
        if dup:
            return dup
        folders_map = await _load_active_folders(db, user_id)
        folder = _resolve_group_from_map(folders_map, group_id=group_id, group_name=group_name, required=True)
        gid = folder["client_id"]
        fdata = dict(folder["data"])
        existing_dates = _normalize_iso_dates(fdata.get("autoActiveDates", []), field_name="auto_active_dates")

        if operation == "replace_all":
            next_dates = incoming
        elif operation == "merge":
            next_dates = sorted(set(existing_dates) | set(incoming))
        elif operation == "remove":
            next_dates = sorted(set(existing_dates) - set(incoming))
        else:
            # replace_range: preserve historical/other months outside [eff_start, eff_end]
            if range_start and range_end:
                eff_start, eff_end = range_start, range_end
            else:
                first_d = date.fromisoformat(incoming[0])
                last_d = date.fromisoformat(incoming[-1])
                eff_start = range_start or date(first_d.year, first_d.month, 1).isoformat()
                last_day = calendar.monthrange(last_d.year, last_d.month)[1]
                eff_end = range_end or date(last_d.year, last_d.month, last_day).isoformat()
            if eff_start > eff_end:
                raise HTTPException(400, "Computed replacement range is invalid (range_start > range_end)")
            if any(d < eff_start or d > eff_end for d in incoming):
                raise HTTPException(400, "All dates must fall within [range_start, range_end] for replace_range")
            preserved = [d for d in existing_dates if d < eff_start or d > eff_end]
            next_dates = sorted(set(preserved) | set(incoming))

        fdata["autoScheduleMode"] = "dates"
        fdata["autoActiveDates"] = next_dates
        fdata["autoScheduleEnabled"] = bool(next_dates)
        if not next_dates:
            # Avoid leaving an emptied shift group always-on when all dates are cleared
            fdata["isEnabled"] = False
        validate_folder(fdata)

        now = max(int(time.time() * 1000), folder["updated_at"] + 1)
        await db.execute(
            "UPDATE synced_folders SET data=?, updated_at=? WHERE user_id=? AND client_id=?",
            (json.dumps(fdata, ensure_ascii=False), now, user_id, gid),
        )
        folders_map[gid] = {"client_id": gid, "data": fdata, "updated_at": now, "is_deleted": False}
        bundle_folders = [{"client_id": gid, "data": fdata, "updated_at": now, "is_deleted": False}]
        rows = await (await db.execute("SELECT client_id, data, updated_at FROM synced_alarms WHERE user_id=? AND is_deleted=0", (user_id,))).fetchall()
        affected_alarms = [
            {"client_id": r["client_id"], "data": json.loads(r["data"]), "updated_at": r["updated_at"], "is_deleted": False}
            for r in rows
            if json.loads(r["data"]).get("folderClientId") == gid
        ]
        expected_mode = _compute_bundle_expected_mode(folders_map, bundle_folders, [], affected_alarms)
        payload = {
            "kind": "bundle",
            "group_id": gid,
            "folders": bundle_folders,
            "alarms": [],
            "expected_mode": expected_mode,
        }
        op, devices = await _record_operation_and_receipts(
            db, user_id, gid, now, "set_group_schedule_dates", payload,
            idempotency_key, fingerprint, min_capability=4,
        )
        await db.commit()
    finally:
        await db.close()
    await _push_with_timeout(devices)
    return op


async def delete_group_op(user_id, *, group_id=None, group_name=None, delete_alarms=False, idempotency_key=None):
    await premium(user_id)
    fingerprint = hashlib.sha256(json.dumps(["delete_group", group_id, group_name, bool(delete_alarms)], sort_keys=True).encode()).hexdigest()
    db = await get_db()
    devices = []
    try:
        await db.execute("BEGIN IMMEDIATE")
        dup = await _check_idempotency(db, user_id, idempotency_key, fingerprint)
        if dup:
            return dup
        folders_map = await _load_active_folders(db, user_id)
        folder = _resolve_group_from_map(folders_map, group_id=group_id, group_name=group_name, required=True)
        gid = folder["client_id"]
        now = max(int(time.time() * 1000), folder["updated_at"] + 1)
        await db.execute(
            "UPDATE synced_folders SET updated_at=?, is_deleted=1 WHERE user_id=? AND client_id=?",
            (now, user_id, gid),
        )
        folders_map[gid] = {"client_id": gid, "data": folder["data"], "updated_at": now, "is_deleted": True}
        bundle_folders = [{"client_id": gid, "data": folder["data"], "updated_at": now, "is_deleted": True}]

        rows = await (await db.execute("SELECT client_id, data, updated_at FROM synced_alarms WHERE user_id=? AND is_deleted=0", (user_id,))).fetchall()
        bundle_alarms = []
        for r in rows:
            ad = json.loads(r["data"])
            if ad.get("folderClientId") != gid:
                continue
            ver = max(now, r["updated_at"] + 1)
            now = max(now, ver)
            if delete_alarms:
                await db.execute(
                    "UPDATE synced_alarms SET updated_at=?, is_deleted=1 WHERE user_id=? AND client_id=?",
                    (ver, user_id, r["client_id"]),
                )
                bundle_alarms.append({"client_id": r["client_id"], "data": ad, "updated_at": ver, "is_deleted": True})
            else:
                ad["folderClientId"] = None
                ad["folderId"] = None
                await db.execute(
                    "UPDATE synced_alarms SET data=?, updated_at=? WHERE user_id=? AND client_id=?",
                    (json.dumps(ad, ensure_ascii=False), ver, user_id, r["client_id"]),
                )
                bundle_alarms.append({"client_id": r["client_id"], "data": ad, "updated_at": ver, "is_deleted": False})
        expected_mode = _compute_bundle_expected_mode(folders_map, bundle_folders, bundle_alarms, [])
        payload = {
            "kind": "bundle",
            "group_id": gid,
            "folders": bundle_folders,
            "alarms": bundle_alarms,
            "expected_mode": expected_mode,
        }
        op, devices = await _record_operation_and_receipts(
            db, user_id, gid, now, "delete_group", payload,
            idempotency_key, fingerprint, min_capability=3,
        )
        await db.commit()
    finally:
        await db.close()
    await _push_with_timeout(devices)
    return op


async def status(user_id, operation_id):
    db = await get_db()
    try:
        op = await (await db.execute("SELECT * FROM ai_operations WHERE user_id=? AND operation_id=?", (user_id, operation_id))).fetchone()
        if not op:
            raise HTTPException(404, "Operation not found")
        rows = await (await db.execute("SELECT r.device_id,d.name,r.status,r.trigger_at,r.timezone,r.reason FROM ai_receipts r JOIN ai_devices d USING(device_id) WHERE operation_id=?", (operation_id,))).fetchall()
        devices = [dict(r) for r in rows]
        complete = bool(devices) and all(d["status"] in ("scheduled", "cancelled", "synced") for d in devices)
        payload = json.loads(op["payload"])
        result = {
            "operation_id": operation_id,
            "client_id": op["client_id"],
            "action": op["action"],
            "version": op["version"],
            "complete": complete,
            "devices": devices,
            "message": "All target devices confirmed" if complete else "Not fully confirmed; check per-device status" if devices else "No registered phones; open the updated app while signed in",
        }
        if payload.get("kind") == "bundle":
            if payload.get("group_id"):
                result["group_id"] = payload["group_id"]
            if payload.get("folders"):
                result["folders"] = [
                    {"group_id": f["client_id"], **f["data"], "is_deleted": f["is_deleted"]}
                    for f in payload["folders"]
                ]
            if payload.get("alarms"):
                result["alarms"] = [
                    {
                        "client_id": a["client_id"],
                        "title": a["data"].get("title", ""),
                        "hour": a["data"].get("hour"),
                        "minute": a["data"].get("minute"),
                        "is_enabled": a["data"].get("isEnabled", True),
                        "group_id": a["data"].get("folderClientId"),
                        "is_deleted": a["is_deleted"],
                    }
                    for a in payload["alarms"]
                ]
        return result
    finally:
        await db.close()

async def wait_status(user_id, op, seconds=20):
    end = time.monotonic()+seconds
    while True:
        result = await status(user_id,op)
        if not result["devices"] or all(d["status"] != "pending" for d in result["devices"]) or time.monotonic()>=end:
            return result
        await asyncio.sleep(.5)

class Device(BaseModel):
    device_id: str = Field(min_length=32,max_length=64)
    name: str = Field(min_length=1,max_length=100)
    fcm_token: str = Field(default="",max_length=4096)
    timezone: str = Field(min_length=1,max_length=100)
    capabilities: int = Field(default=2, ge=1, le=4)
    app_version: str = Field(default="",max_length=100)
    app_version_code: int = Field(default=0,ge=0)

@router.post("/api/v1/devices/register")
async def register_device(req: Device, authorization: str = Header(None)):
    uid = await mobile_identity(authorization)
    await premium(uid)
    db = await get_db()
    try:
        old = await (await db.execute("SELECT user_id FROM ai_devices WHERE device_id=?",(req.device_id,))).fetchone()
        if old and old["user_id"] != uid:
            raise HTTPException(409,"Device belongs to another account; use a new registration ID")
        if req.fcm_token:
            stale_rows = await (await db.execute(
                "SELECT device_id FROM ai_devices WHERE user_id=? AND fcm_token=? AND device_id!=? AND active=1",
                (uid, req.fcm_token, req.device_id),
            )).fetchall()
            if stale_rows:
                stale_ids = [r["device_id"] for r in stale_rows]
                placeholders = ",".join("?" for _ in stale_ids)
                await db.execute(
                    f"UPDATE ai_devices SET active=0,fcm_token='' WHERE user_id=? AND device_id IN ({placeholders})",
                    (uid, *stale_ids),
                )
                await db.execute(
                    f"UPDATE ai_receipts SET status='failed',reason='Replaced by newer registration' "
                    f"WHERE status='pending' AND device_id IN ({placeholders}) "
                    f"AND operation_id IN (SELECT operation_id FROM ai_operations WHERE user_id=?)",
                    (*stale_ids, uid),
                )
        await db.execute("INSERT INTO ai_devices(device_id,user_id,name,fcm_token,timezone,capabilities,active,last_seen) VALUES (?,?,?,?,?,?,1,?) ON CONFLICT(device_id) DO UPDATE SET name=excluded.name,fcm_token=excluded.fcm_token,timezone=excluded.timezone,capabilities=excluded.capabilities,active=1,last_seen=excluded.last_seen",(req.device_id,uid,req.name,req.fcm_token,req.timezone,req.capabilities,int(time.time()*1000)))
        await db.commit()
        await db.execute('UPDATE ai_devices SET app_version=?,app_version_code=? WHERE device_id=? AND user_id=?', (req.app_version,req.app_version_code,req.device_id,uid))
        await db.commit()
        return {"registered":True}
    finally:
        await db.close()

@router.post("/api/v1/devices/{device_id}/unregister")
async def unregister_device(device_id: str, authorization: str = Header(None)):
    uid = await mobile_identity(authorization)
    db = await get_db()
    try:
        await db.execute("UPDATE ai_devices SET active=0,fcm_token='' WHERE device_id=? AND user_id=?",(device_id,uid))
        await db.execute("UPDATE ai_receipts SET status='failed',reason='Device signed out' WHERE device_id=? AND status='pending' AND operation_id IN (SELECT operation_id FROM ai_operations WHERE user_id=?)",(device_id,uid))
        await db.commit()
        return {"unregistered":True}
    finally:
        await db.close()

async def require_device(db, uid, device_id):
    row = await (await db.execute("SELECT active FROM ai_devices WHERE device_id=? AND user_id=?",(device_id,uid))).fetchone()
    if not row or not row["active"]:
        raise HTTPException(404,"Device not registered")

async def _is_operation_superseded(db, uid, op_version, op_client_id, payload):
    if payload.get("kind") != "bundle":
        current = await (await db.execute("SELECT updated_at FROM synced_alarms WHERE user_id=? AND client_id=?", (uid, op_client_id))).fetchone()
        return bool(current and current["updated_at"] > op_version)
    folders = payload.get("folders", [])
    alarms = payload.get("alarms", [])
    if not folders and not alarms:
        return False
    for f in folders:
        row = await (await db.execute("SELECT updated_at FROM synced_folders WHERE user_id=? AND client_id=?", (uid, f["client_id"]))).fetchone()
        if not row or row["updated_at"] <= f["updated_at"]:
            return False
    for a in alarms:
        row = await (await db.execute("SELECT updated_at FROM synced_alarms WHERE user_id=? AND client_id=?", (uid, a["client_id"]))).fetchone()
        if not row or row["updated_at"] <= a["updated_at"]:
            return False
    return True


@router.get("/api/v1/devices/{device_id}/pending")
async def pending(device_id: str, authorization: str = Header(None)):
    uid = await mobile_identity(authorization)
    db = await get_db()
    try:
        await require_device(db, uid, device_id)
        rows = await (await db.execute(
            "SELECT o.operation_id,o.client_id,o.version,o.payload FROM ai_operations o JOIN ai_receipts r USING(operation_id) WHERE o.user_id=? AND r.device_id=? AND r.status='pending' ORDER BY o.version LIMIT 100",
            (uid, device_id),
        )).fetchall()
        active_ops = []
        superseded_ids = []
        for r in rows:
            payload = json.loads(r["payload"])
            if await _is_operation_superseded(db, uid, r["version"], r["client_id"], payload):
                superseded_ids.append(r["operation_id"])
            else:
                if payload.get("kind") == "bundle":
                    active_ops.append({
                        "operation_id": r["operation_id"],
                        "version": r["version"],
                        "kind": "bundle",
                        "folders": payload.get("folders", []),
                        "alarms": payload.get("alarms", []),
                    })
                else:
                    active_ops.append({
                        "operation_id": r["operation_id"],
                        "version": r["version"],
                        "kind": "alarm",
                        "alarm": payload,
                    })
        if superseded_ids:
            now = int(time.time() * 1000)
            for oid in superseded_ids:
                await db.execute(
                    "UPDATE ai_receipts SET status='superseded',reason='Newer alarm version exists',updated_at=? WHERE operation_id=? AND device_id=? AND status='pending'",
                    (now, oid, device_id),
                )
            await db.commit()
        return {"operations": active_ops}
    finally:
        await db.close()

class Receipt(BaseModel):
    operation_id: str
    version: int
    status: str
    trigger_at: int | None = None
    timezone: str = Field(max_length=100)
    reason: str | None = Field(default=None,max_length=200)

@router.post("/api/v1/devices/{device_id}/receipt")
async def receipt(device_id: str, req: Receipt, authorization: str = Header(None)):
    uid = await mobile_identity(authorization)
    if req.status not in {"scheduled", "fallback", "cancelled", "synced", "failed", "superseded"}:
        raise HTTPException(400, "Invalid receipt status")
    db = await get_db()
    try:
        await require_device(db, uid, device_id)
        op = await (await db.execute(
            "SELECT o.version,o.action,o.payload,o.client_id FROM ai_operations o JOIN ai_receipts r USING(operation_id) WHERE o.operation_id=? AND o.user_id=? AND r.device_id=?",
            (req.operation_id, uid, device_id),
        )).fetchone()
        if not op or op["version"] != req.version:
            raise HTTPException(409, "Operation version mismatch")
        payload = json.loads(op["payload"])
        if await _is_operation_superseded(db, uid, op["version"], op["client_id"], payload):
            req.status = "superseded"
            req.reason = "Newer alarm version exists"
        elif req.status not in {"failed", "superseded"}:
            if payload.get("kind") == "bundle":
                expected_mode = payload.get("expected_mode", "sync")
                if expected_mode == "auto":
                    pass  # auto-scheduled groups resolve per-phone based on local date/weekday
                elif expected_mode == "schedule" and req.status in {"cancelled", "synced"}:
                    raise HTTPException(400, "Receipt does not match operation")
                elif expected_mode == "cancel" and req.status in {"scheduled", "fallback", "synced"}:
                    raise HTTPException(400, "Receipt does not match operation")
                elif expected_mode == "sync" and req.status in {"scheduled", "fallback"}:
                    raise HTTPException(400, "Receipt does not match operation")
            else:
                folders_map = await _load_all_folders(db, uid)
                eff, _, folder = _alarm_effective_state(
                    payload["data"], op["action"] == "delete", op["version"], folders_map
                )
                auto_group = bool(folder and not folder["is_deleted"] and folder["data"].get("autoScheduleEnabled"))
                if auto_group and op["action"] != "delete":
                    pass  # auto-scheduled group resolves per-phone local date/weekday
                else:
                    expected_cancel = not eff
                    if (expected_cancel and req.status in {"scheduled", "fallback"}) or (not expected_cancel and req.status in {"cancelled", "synced"}):
                        raise HTTPException(400, "Receipt does not match operation")
        if req.status in {"scheduled", "fallback"} and (req.trigger_at is None or req.trigger_at <= 0):
            raise HTTPException(400, "Scheduled receipt requires trigger_at")
        await db.execute(
            "UPDATE ai_receipts SET status=?,trigger_at=?,timezone=?,reason=?,updated_at=? WHERE operation_id=? AND device_id=? AND status='pending'",
            (req.status, req.trigger_at, req.timezone, req.reason, int(time.time() * 1000), req.operation_id, device_id),
        )
        await db.commit()
        return {"accepted": True}
    finally:
        await db.close()

@router.get("/api/v1/ai/connections")
async def connections(authorization: str = Header(None)):
    uid = await mobile_identity(authorization)
    await premium(uid)
    db = await get_db()
    try:
        now_ms = int(time.time() * 1000)
        devices = await (await db.execute(
            "SELECT device_id,name,timezone,app_version,last_seen FROM ai_devices WHERE user_id=? AND active=1 ORDER BY last_seen DESC",
            (uid,),
        )).fetchall()
        grants = await (await db.execute(
            "SELECT DISTINCT c.client_id,c.client_name "
            "FROM oauth_clients c "
            "WHERE c.client_id IN ("
            "  SELECT t.client_id FROM oauth_tokens t WHERE t.user_id=? AND t.resource=? AND t.revoked=0 AND t.expires_at>? "
            "  UNION "
            "  SELECT r.client_id FROM oauth_refresh_tokens r WHERE r.user_id=? AND r.resource=? AND r.revoked=0 AND r.expires_at>?"
            ")",
            (uid, RESOURCE, now_ms, uid, RESOURCE, now_ms),
        )).fetchall()
        return {"mcp_url":RESOURCE,"devices":[dict(r) for r in devices],"connections":[dict(r) for r in grants]}
    finally:
        await db.close()

class RevokeConnection(BaseModel):
    client_id: str

@router.post("/api/v1/ai/connections/revoke")
async def revoke_connection(req: RevokeConnection, authorization: str = Header(None)):
    uid = await mobile_identity(authorization)
    db = await get_db()
    try:
        await db.execute("UPDATE oauth_tokens SET revoked=1 WHERE user_id=? AND client_id=?",(uid,req.client_id))
        await db.execute("UPDATE oauth_refresh_tokens SET revoked=1 WHERE user_id=? AND client_id=?",(uid,req.client_id))
        await db.commit()
        return {"revoked":True}
    finally:
        await db.close()


@router.get("/mcp-connect")
async def connect_guide():
    from pathlib import Path
    from fastapi.responses import HTMLResponse
    return HTMLResponse((Path(__file__).parent / "static/mcp-connect.html").read_text())


class ScheduleEntry(BaseModel):
    client_id: str = Field(min_length=1,max_length=100)
    version: int = Field(ge=0)
    status: str
    trigger_at: int | None = None
    timezone: str = Field(min_length=1,max_length=100)
    reason: str | None = Field(default=None,max_length=200)
    reported_at: int = Field(gt=0)

class ScheduleReport(BaseModel):
    alarms: list[ScheduleEntry] = Field(max_length=20)

@router.post('/api/v1/devices/{device_id}/schedule-status')
async def schedule_report(device_id: str, req: ScheduleReport, authorization: str = Header(None)):
    uid = await mobile_identity(authorization)
    now = int(time.time()*1000)
    db = await get_db()
    accepted = 0
    try:
        await db.execute('BEGIN IMMEDIATE')
        await require_device(db,uid,device_id)
        folders_map = await _load_all_folders(db, uid)
        for entry in req.alarms:
            if entry.status not in {'scheduled','fallback','cancelled','failed','unknown'}:
                raise HTTPException(400,'Invalid schedule status')
            if entry.status in {'scheduled','fallback'} and (entry.trigger_at is None or entry.trigger_at <= 0):
                raise HTTPException(400,'Scheduled status requires trigger_at')
            alarm = await (await db.execute('SELECT data,updated_at,is_deleted FROM synced_alarms WHERE user_id=? AND client_id=?',(uid,entry.client_id))).fetchone()
            if not alarm:
                continue
            alarm_data = json.loads(alarm['data'])
            effective_enabled, effective_version, folder = _alarm_effective_state(
                alarm_data, bool(alarm['is_deleted']), alarm['updated_at'], folders_map
            )
            if effective_version != entry.version:
                continue  # a later sync will report the current effective version
            auto_group = bool(folder and folder['data'].get('autoScheduleEnabled'))
            if not auto_group and ((effective_enabled and entry.status == 'cancelled') or (not effective_enabled and entry.status in {'scheduled','fallback'})):
                raise HTTPException(400,'Schedule status contradicts current alarm')
            # Device clock changes must not prevent subsequent reports replacing old ones.
            await db.execute('INSERT INTO device_schedule_status VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(device_id,client_id) DO UPDATE SET version=excluded.version,status=excluded.status,trigger_at=excluded.trigger_at,timezone=excluded.timezone,reason=excluded.reason,reported_at=excluded.reported_at,received_at=excluded.received_at',
                (device_id,entry.client_id,entry.version,entry.status,entry.trigger_at,entry.timezone,entry.reason,entry.reported_at,now))
            accepted += 1
        await db.commit()
        return {'accepted':accepted,'ignored':len(req.alarms)-accepted}
    finally:
        await db.close()

async def group_inventory(user_id):
    db = await get_db()
    try:
        folders = await _load_active_folders(db, user_id)
        alarms = await (await db.execute('SELECT client_id,data FROM synced_alarms WHERE user_id=? AND is_deleted=0',(user_id,))).fetchall()
        devices = await (await db.execute('SELECT device_id,name,timezone,capabilities,last_seen,app_version,app_version_code FROM ai_devices WHERE user_id=? AND active=1',(user_id,))).fetchall()
        counts = {gid: {'alarm_count': 0, 'enabled_alarm_count': 0} for gid in folders}
        for a in alarms:
            ad = json.loads(a['data'])
            gid = ad.get('folderClientId')
            if gid in counts:
                counts[gid]['alarm_count'] += 1
                if ad.get('isEnabled', True):
                    counts[gid]['enabled_alarm_count'] += 1
        group_list = [
            {
                'group_id': gid,
                'name': f['data'].get('name', ''),
                'emoji': f['data'].get('emoji', '📁'),
                'color': f['data'].get('color', '#1A73E8'),
                'is_enabled': bool(f['data'].get('isEnabled', True)),
                'auto_schedule_enabled': bool(f['data'].get('autoScheduleEnabled', False)),
                'auto_schedule_mode': f['data'].get('autoScheduleMode', 'weekdays'),
                'auto_active_days': f['data'].get('autoActiveDays', []),
                'auto_active_dates': f['data'].get('autoActiveDates', []),
                'version': f['updated_at'],
                **counts[gid],
            }
            for gid, f in folders.items()
        ]
        return {'groups': group_list, 'registered_device_count': len(devices)}
    finally:
        await db.close()

async def alarm_inventory(user_id):
    now = int(time.time()*1000)
    db = await get_db()
    try:
        alarms = await (await db.execute('SELECT client_id,data,updated_at FROM synced_alarms WHERE user_id=? AND is_deleted=0 ORDER BY updated_at DESC',(user_id,))).fetchall()
        folders_map = await _load_active_folders(db, user_id)
        devices = await (await db.execute('SELECT device_id,name,timezone,capabilities,last_seen,app_version,app_version_code FROM ai_devices WHERE user_id=? AND active=1',(user_id,))).fetchall()
        reports = await (await db.execute('SELECT s.* FROM device_schedule_status s JOIN ai_devices d USING(device_id) WHERE d.user_id=? AND d.active=1',(user_id,))).fetchall()
        indexed = {(r['device_id'],r['client_id']):dict(r) for r in reports}
        output = []
        group_counts = {gid: {'alarm_count': 0, 'enabled_alarm_count': 0} for gid in folders_map}
        summaries = [dict(d,scheduled_count=0,fallback_count=0,unconfirmed_count=0,last_report_at=None) for d in devices]
        for alarm in alarms:
            data = json.loads(alarm['data'])
            effective_enabled, effective_version, folder = _alarm_effective_state(
                data, False, alarm['updated_at'], folders_map
            )
            if folder:
                gid = folder['client_id']
                group_counts[gid]['alarm_count'] += 1
                if data.get('isEnabled', True):
                    group_counts[gid]['enabled_alarm_count'] += 1
            outcomes = []
            for device in summaries:
                report = indexed.get((device['device_id'],alarm['client_id']))
                outcome = {'device_id':device['device_id'],'status':'unknown','reported_at':None}
                if report:
                    outcome.update({k:report[k] for k in ('status','trigger_at','timezone','reason','reported_at','received_at')})
                    device['last_report_at'] = max(device['last_report_at'] or 0,report['received_at'])
                    if report['version'] != effective_version:
                        outcome['status'] = 'unknown'
                    elif outcome['status'] in {'scheduled','fallback'} and (not effective_enabled or (outcome['trigger_at'] or 0) <= now):
                        outcome['status'] = 'expired'
                if effective_enabled:
                    key = 'scheduled_count' if outcome['status']=='scheduled' else 'fallback_count' if outcome['status']=='fallback' else 'unconfirmed_count'
                    device[key] += 1
                outcomes.append(outcome)
            output.append({
                'client_id': alarm['client_id'],
                'data': data,
                'version': effective_version,
                'alarm_version': alarm['updated_at'],
                'group_id': folder['client_id'] if folder else None,
                'group_name': folder['data'].get('name') if folder else None,
                'group_enabled': bool(folder['data'].get('isEnabled', True)) if folder else None,
                'effective_enabled': effective_enabled,
                'device_statuses': outcomes,
            })
        groups = [
            {
                'group_id': gid,
                'name': f['data'].get('name', ''),
                'emoji': f['data'].get('emoji', '📁'),
                'color': f['data'].get('color', '#1A73E8'),
                'is_enabled': bool(f['data'].get('isEnabled', True)),
                'auto_schedule_enabled': bool(f['data'].get('autoScheduleEnabled', False)),
                'auto_schedule_mode': f['data'].get('autoScheduleMode', 'weekdays'),
                'auto_active_days': f['data'].get('autoActiveDays', []),
                'auto_active_dates': f['data'].get('autoActiveDates', []),
                'version': f['updated_at'],
                **group_counts[gid],
            }
            for gid, f in folders_map.items()
        ]
        return {
            'groups': groups,
            'alarms': output,
            'devices': summaries,
            'summary': {
                'registered_device_count': len(devices),
                'group_count': len(groups),
                'cloud_alarm_count': len(output),
                'enabled_alarm_count': sum(1 for a in output if a['effective_enabled']),
            },
            'schedule_evidence': 'Last device report of submission to Android scheduler; does not guarantee future ringing.',
        }
    finally:
        await db.close()

# Public app updates are available independently of Premium and account login.
from app_updates import router as updates_router
router.include_router(updates_router)
