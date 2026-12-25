"""Remote MCP transport; authentication stays scoped to each HTTP request."""
import hashlib
import time
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import Icon, ToolAnnotations
from pydantic import BaseModel, Field
from starlette.responses import JSONResponse

from ai_delivery import (
    BASE,
    RESOURCE,
    alarm_inventory,
    cancel_alarms_op,
    create_alarms_batch,
    delete_alarms_batch,
    delete_group_op,
    group_inventory,
    identity,
    mutate,
    set_group_schedule_dates_op,
    setup_alarm_group_op,
    status,
    update_group_op,
    wait_status,
)
from database import get_db

router = APIRouter()

@router.get("/.well-known/oauth-protected-resource")
@router.get("/.well-known/oauth-protected-resource/mcp")
async def resource_metadata():
    return {"resource":RESOURCE,"authorization_servers":[BASE],"scopes_supported":["alarm:read","alarm:write"]}

@router.get("/.well-known/oauth-authorization-server")
async def authorization_metadata():
    return {"issuer":BASE,"authorization_endpoint":BASE+"/oauth/authorize",
            "token_endpoint":BASE+"/oauth/token","registration_endpoint":BASE+"/oauth/register",
            "revocation_endpoint":BASE+"/oauth/revoke","response_types_supported":["code"],
            "grant_types_supported":["authorization_code","refresh_token"],
            "token_endpoint_auth_methods_supported":["none","client_secret_post"],
            "code_challenge_methods_supported":["S256"],"scopes_supported":["alarm:read","alarm:write","study:read","study:summary:write","study:notes:write","ai.read","ai.write","photo:read","photo:write"],
            "authorization_response_iss_parameter_supported":True}

mcp = FastMCP("NexAlarm", stateless_http=True, json_response=True,
    icons=[
        Icon(src="https://nex11.me/assets/brand/mcp/mcp-nexalarm.png", mimeType="image/png", sizes=["256x256"]),
        Icon(src="https://nex11.me/assets/brand/mcp/mcp-nexalarm.svg", mimeType="image/svg+xml", sizes=["any"]),
    ],
    instructions=(
        "Premium alarm and alarm-group manager with calendar/shift date scheduling. "
        "Times and dates use EACH phone's local timezone; call list_alarms or list_groups first when you need the user's current local date/time or existing alarm/group IDs. "
        "WORK SHIFT / ROSTER RULE: When the user provides a work schedule / shift roster (e.g. an image listing early shift, night shift, off days across a month), DO NOT create dozens of standalone one-time alarms. Instead, create or reuse a group per shift type (via setup_alarm_group) and assign the shift dates using set_group_schedule_dates (default operation='replace_range' preserves previous months' shift history). "
        "CALENDAR EVENT RULE: For standalone or multi-date calendar events (e.g. Google Calendar meetings, flights, appointments), use create_alarm or create_alarms (up to 31 per batch) with 'date' (single YYYY-MM-DD) or 'dates' (list of YYYY-MM-DD). Dated alarms default to keep_after_ringing=true so completed events remain in the Pro Calendar history. "
        "CRITICAL CANCELLATION RULE: When the user says 'cancel', 'turn off', 'disable', '取消', '關掉', '停用', or '不用響', you MUST use cancel_alarms (or update_group with is_enabled=false) to disable scheduling while keeping the alarm saved. "
        "NEVER call delete_alarm, delete_alarms, delete_group(delete_alarms=true), or setup_alarm_group(unlisted_action='delete') unless the user EXPLICITLY asks to delete ('刪除', '刪掉', 'delete', 'remove permanently'). "
        "GROUP RULE: Use setup_alarm_group to create or configure a complete group (metadata, master switch, auto-schedule weekdays/dates, shared defaults, and all alarms) in one call. "
        "Toggling a group's is_enabled acts as a master switch: disabling pauses all alarms in the group while preserving each alarm's individual on/off setting. "
        "Always reuse the same idempotency_key on retries. Never claim a phone is scheduled without complete=true; if complete=false, report per-device statuses and use get_delivery_status later. Do not request account passwords in chat."
    ),
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True,
        allowed_hosts=["login.nex11.me","login.nex11.me:*","127.0.0.1:*","localhost:*","testserver"],
        allowed_origins=["https://login.nex11.me","https://chatgpt.com"]))

def tool_options(scope, write=False, delete=False):
    return {"structured_output":True,"annotations":ToolAnnotations(readOnlyHint=not write,destructiveHint=delete,idempotentHint=True,openWorldHint=False),
            "meta":{"securitySchemes":[{"type":"oauth2","scopes":[scope]}]}}

async def uid(scope):
    return await identity(mcp.get_context().request_context.request.headers.get("authorization"), scope)


class AlarmSpec(BaseModel):
    hour: int = Field(ge=0, le=23, description="Hour in 24-hour format (0-23)")
    minute: int = Field(ge=0, le=59, description="Minute (0-59)")
    title: str = Field(default="", max_length=100, description="Alarm label")
    date: str | None = Field(default=None, description="Single specific calendar date YYYY-MM-DD (mutually exclusive with repeat_days and dates)")
    dates: list[str] | None = Field(default=None, description="Multiple specific calendar dates YYYY-MM-DD (mutually exclusive with repeat_days and date)")
    repeat_days: list[int] | None = Field(default=None, description="Weekdays 1..7 (Mon=1 .. Sun=7)")
    group_id: str | None = Field(default=None, description="Existing group_id to assign this alarm to")
    group_name: str | None = Field(default=None, description="Existing group name to assign this alarm to")
    is_enabled: bool = Field(default=True, description="Whether this alarm is individually enabled")
    vibrate_only: bool = Field(default=False, description="Vibrate only without sound")
    volume: int = Field(default=80, ge=0, le=100, description="Alarm volume 0-100")
    snooze_enabled: bool = Field(default=True, description="Allow snoozing")
    snooze_delay: int = Field(default=10, ge=1, le=60, description="Snooze interval in minutes (1-60)")
    max_snooze_count: int = Field(default=3, ge=0, le=10, description="Maximum snoozes (0=unlimited, 1-10)")
    keep_after_ringing: bool | None = Field(default=None, description="Keep alarm disabled instead of deleting after dismiss (defaults to true for dated alarms, false for undated one-time alarms)")


class GroupAlarmDefaults(BaseModel):
    date: str | None = Field(default=None, description="Default YYYY-MM-DD date for alarms in this group")
    dates: list[str] | None = Field(default=None, description="Default list of YYYY-MM-DD dates for alarms in this group")
    repeat_days: list[int] | None = Field(default=None, description="Default repeat weekdays 1..7 (Mon=1 .. Sun=7)")
    is_enabled: bool | None = Field(default=None, description="Default individual enabled flag for alarms in this group")
    vibrate_only: bool | None = Field(default=None, description="Default vibrate_only flag")
    volume: int | None = Field(default=None, ge=0, le=100, description="Default volume 0-100")
    snooze_enabled: bool | None = Field(default=None, description="Default snooze_enabled flag")
    snooze_delay: int | None = Field(default=None, ge=1, le=60, description="Default snooze interval in minutes (1-60)")
    max_snooze_count: int | None = Field(default=None, ge=0, le=10, description="Default max snooze count (0=unlimited)")
    keep_after_ringing: bool | None = Field(default=None, description="Default keep_after_ringing flag")


class GroupAlarmSpec(BaseModel):
    hour: int = Field(ge=0, le=23, description="Hour in 24-hour format (0-23)")
    minute: int = Field(ge=0, le=59, description="Minute (0-59)")
    title: str | None = Field(default=None, max_length=100, description="Alarm label")
    client_id: str | None = Field(default=None, description="Optional existing alarm client_id to update in place")
    date: str | None = Field(default=None, description="Per-alarm override YYYY-MM-DD")
    dates: list[str] | None = Field(default=None, description="Per-alarm override list of YYYY-MM-DD dates")
    repeat_days: list[int] | None = Field(default=None, description="Per-alarm override weekdays 1..7")
    is_enabled: bool | None = Field(default=None, description="Per-alarm individual enabled flag")
    vibrate_only: bool | None = Field(default=None, description="Per-alarm vibrate_only override")
    volume: int | None = Field(default=None, ge=0, le=100, description="Per-alarm volume override 0-100")
    snooze_enabled: bool | None = Field(default=None, description="Per-alarm snooze_enabled override")
    snooze_delay: int | None = Field(default=None, ge=1, le=60, description="Per-alarm snooze_delay override (1-60)")
    max_snooze_count: int | None = Field(default=None, ge=0, le=10, description="Per-alarm max_snooze_count override (0-10)")
    keep_after_ringing: bool | None = Field(default=None, description="Per-alarm keep_after_ringing override")


@mcp.tool(**tool_options("alarm:read"))
async def list_alarms() -> dict[str, Any]:
    """List all cloud groups and alarms (including phone-created alarms), effective enabled states, device count, per-phone scheduling evidence and each phone's local clock."""
    user_id = await uid("alarm:read")
    result = await alarm_inventory(user_id)
    for device in result['devices']:
        try:
            device['local_time'] = datetime.now(ZoneInfo(device['timezone'])).isoformat()
        except (ValueError, KeyError):
            pass
    result['server_time'] = datetime.now(timezone.utc).isoformat()
    return result


@mcp.tool(**tool_options("alarm:read"))
async def list_groups() -> dict[str, Any]:
    """List all alarm groups with their emoji, color, master switch is_enabled, alarm count, and enabled alarm count."""
    user_id = await uid("alarm:read")
    result = await group_inventory(user_id)
    result['server_time'] = datetime.now(timezone.utc).isoformat()
    return result


@mcp.tool(**tool_options("alarm:write", write=True))
async def create_alarm(
    hour: Annotated[int, Field(ge=0, le=23)],
    minute: Annotated[int, Field(ge=0, le=59)],
    idempotency_key: Annotated[str, Field(min_length=1, max_length=100)],
    title: str = "",
    date: str | None = None,
    dates: list[str] | None = None,
    repeat_days: list[int] | None = None,
    group_id: str | None = None,
    group_name: str | None = None,
    is_enabled: bool = True,
    vibrate_only: bool = False,
    volume: Annotated[int, Field(ge=0, le=100)] = 80,
    snooze_enabled: bool = True,
    snooze_delay: Annotated[int, Field(ge=1, le=60)] = 10,
    max_snooze_count: Annotated[int, Field(ge=0, le=10)] = 3,
    keep_after_ringing: bool | None = None,
) -> dict[str, Any]:
    """Create a single alarm (supporting single 'date' or multi-date 'dates') on all registered phones with optional group assignment and full snooze/volume settings. Wait up to 20s for receipts."""
    user_id = await uid("alarm:write")
    args: dict[str, Any] = {
        "hour": hour,
        "minute": minute,
        "title": title,
        "repeat_days": repeat_days or [],
        "is_enabled": is_enabled,
        "vibrate_only": vibrate_only,
        "volume": volume,
        "snooze_enabled": snooze_enabled,
        "snooze_delay": snooze_delay,
        "max_snooze_count": max_snooze_count,
    }
    if dates is not None:
        args["dates"] = dates
    elif date is not None:
        args["date"] = date
    if keep_after_ringing is not None:
        args["keep_after_ringing"] = keep_after_ringing
    if group_id is not None:
        args["group_id"] = group_id
    if group_name is not None:
        args["group_name"] = group_name
    op = await mutate(user_id, "create", args, idempotency_key=idempotency_key)
    return await wait_status(user_id, op)


@mcp.tool(**tool_options("alarm:write", write=True))
async def create_alarms(
    alarms: Annotated[list[AlarmSpec], Field(min_length=1, max_length=31)],
    idempotency_key: Annotated[str, Field(min_length=1, max_length=100)],
) -> dict[str, Any]:
    """Batch-create 1 to 31 alarms (supporting single 'date' or multi-date 'dates') in a single atomic operation and one receipt wait. Use this when setting multiple calendar-event alarms at once."""
    user_id = await uid("alarm:write")
    specs = []
    for item in alarms:
        spec = item.model_dump(exclude_none=True)
        spec.setdefault("repeat_days", [])
        specs.append(spec)
    op = await create_alarms_batch(user_id, specs, idempotency_key=idempotency_key)
    return await wait_status(user_id, op)


@mcp.tool(**tool_options("alarm:write", write=True))
async def update_alarm(
    client_id: str,
    changes: dict[str, Any],
    idempotency_key: Annotated[str, Field(min_length=1, max_length=100)],
) -> dict[str, Any]:
    """Partially update an alarm (title/hour/minute/date/dates/repeat_days/is_enabled/vibrate_only/volume/snooze_enabled/snooze_delay/max_snooze_count/keep_after_ringing/group_id/group_name). Unspecified fields survive; use date:null or dates:null to clear dates, or group_id:null to ungroup."""
    user_id = await uid("alarm:write")
    op = await mutate(user_id, "update", changes, client_id, idempotency_key)
    return await wait_status(user_id, op)


@mcp.tool(**tool_options("alarm:write", write=True, delete=False))
async def cancel_alarms(
    idempotency_key: Annotated[str, Field(min_length=1, max_length=100)],
    client_ids: list[str] | None = None,
    group_id: str | None = None,
    group_name: str | None = None,
) -> dict[str, Any]:
    """Non-destructively cancel (turn off / disable) one or more alarms by client_ids and/or disable an entire group by group_id/group_name. Preserves saved alarms and individual switch memory when disabling a group. ALWAYS use this for '取消', '關掉', '停用'; NEVER delete unless explicitly requested."""
    user_id = await uid("alarm:write")
    op = await cancel_alarms_op(
        user_id,
        client_ids=client_ids,
        group_id=group_id,
        group_name=group_name,
        idempotency_key=idempotency_key,
    )
    return await wait_status(user_id, op)


@mcp.tool(**tool_options("alarm:write", write=True, delete=True))
async def delete_alarm(
    client_id: str,
    idempotency_key: Annotated[str, Field(min_length=1, max_length=100)],
) -> dict[str, Any]:
    """Permanently delete a specific alarm. ONLY call when the user EXPLICITLY asks to delete ('刪除'/'刪掉'). For '取消'/'關掉'/'停用', use cancel_alarms instead."""
    user_id = await uid("alarm:write")
    op = await mutate(user_id, "delete", {}, client_id, idempotency_key)
    return await wait_status(user_id, op)


@mcp.tool(**tool_options("alarm:write", write=True, delete=True))
async def delete_alarms(
    client_ids: Annotated[list[str], Field(min_length=1, max_length=20)],
    idempotency_key: Annotated[str, Field(min_length=1, max_length=100)],
) -> dict[str, Any]:
    """Permanently delete 1 to 20 alarms in one operation. ONLY call when the user EXPLICITLY asks to delete ('刪除'/'刪掉'). For '取消'/'關掉'/'停用', use cancel_alarms instead."""
    user_id = await uid("alarm:write")
    op = await delete_alarms_batch(user_id, client_ids, idempotency_key=idempotency_key)
    return await wait_status(user_id, op)


@mcp.tool(**tool_options("alarm:write", write=True, delete=False))
async def setup_alarm_group(
    name: Annotated[str, Field(min_length=1, max_length=50)],
    idempotency_key: Annotated[str, Field(min_length=1, max_length=100)],
    alarms: Annotated[list[GroupAlarmSpec] | None, Field(max_length=30)] = None,
    group_id: str | None = None,
    emoji: str | None = None,
    color: str | None = None,
    is_enabled: bool | None = None,
    auto_schedule_enabled: bool | None = None,
    auto_schedule_mode: Literal["weekdays", "dates"] | None = None,
    auto_active_days: list[int] | None = None,
    auto_active_dates: list[str] | None = None,
    defaults: GroupAlarmDefaults | None = None,
    unlisted_action: Literal["keep", "disable", "delete"] = "keep",
) -> dict[str, Any]:
    """Create or update a complete alarm group in one atomic operation (group name, emoji, #RRGGBB color, master toggle is_enabled, auto-schedule by weekdays or specific shift dates, shared defaults, and 0-30 alarms). Existing alarms in the group not listed here follow unlisted_action ('keep' default, 'disable' to turn off without deleting, or 'delete' ONLY if user explicitly asked to delete old alarms)."""
    user_id = await uid("alarm:write")
    defaults_dict = defaults.model_dump(exclude_none=True) if defaults is not None else None
    alarms_list = [item.model_dump(exclude_none=True) for item in (alarms or [])]
    op = await setup_alarm_group_op(
        user_id,
        name=name,
        alarms=alarms_list,
        group_id=group_id,
        emoji=emoji,
        color=color,
        is_enabled=is_enabled,
        auto_schedule_enabled=auto_schedule_enabled,
        auto_schedule_mode=auto_schedule_mode,
        auto_active_days=auto_active_days,
        auto_active_dates=auto_active_dates,
        defaults=defaults_dict,
        unlisted_action=unlisted_action,
        idempotency_key=idempotency_key,
    )
    return await wait_status(user_id, op)


@mcp.tool(**tool_options("alarm:write", write=True, delete=False))
async def update_group(
    idempotency_key: Annotated[str, Field(min_length=1, max_length=100)],
    group_id: str | None = None,
    group_name: str | None = None,
    name: str | None = None,
    emoji: str | None = None,
    color: str | None = None,
    is_enabled: bool | None = None,
    auto_schedule_enabled: bool | None = None,
    auto_schedule_mode: Literal["weekdays", "dates"] | None = None,
    auto_active_days: list[int] | None = None,
    auto_active_dates: list[str] | None = None,
) -> dict[str, Any]:
    """Update a group's master switch (is_enabled), auto-schedule settings (weekdays or specific dates), name, emoji, or #RRGGBB color by group_id or group_name. Disabling pauses all alarms in the group while preserving each alarm's individual on/off state; re-enabling restores them."""
    user_id = await uid("alarm:write")
    changes: dict[str, Any] = {}
    if name is not None:
        changes["name"] = name
    if emoji is not None:
        changes["emoji"] = emoji
    if color is not None:
        changes["color"] = color
    if is_enabled is not None:
        changes["is_enabled"] = is_enabled
    if auto_schedule_enabled is not None:
        changes["auto_schedule_enabled"] = auto_schedule_enabled
    if auto_schedule_mode is not None:
        changes["auto_schedule_mode"] = auto_schedule_mode
    if auto_active_days is not None:
        changes["auto_active_days"] = auto_active_days
    if auto_active_dates is not None:
        changes["auto_active_dates"] = auto_active_dates
    op = await update_group_op(
        user_id,
        group_id=group_id,
        group_name=group_name,
        changes=changes,
        idempotency_key=idempotency_key,
    )
    return await wait_status(user_id, op)


@mcp.tool(**tool_options("alarm:write", write=True, delete=False))
async def set_group_schedule_dates(
    dates: list[str],
    idempotency_key: Annotated[str, Field(min_length=1, max_length=100)],
    group_id: str | None = None,
    group_name: str | None = None,
    operation: Literal["replace_range", "merge", "remove", "replace_all"] = "replace_range",
    range_start: str | None = None,
    range_end: str | None = None,
) -> dict[str, Any]:
    """Assign specific active calendar dates (YYYY-MM-DD) to an alarm group for shift/roster scheduling. Defaults to operation='replace_range' (replaces dates within [range_start, range_end] or the month(s) spanned by 'dates' while preserving previous months' history). Supports 'merge', 'remove', and 'replace_all'."""
    user_id = await uid("alarm:write")
    op = await set_group_schedule_dates_op(
        user_id,
        group_id=group_id,
        group_name=group_name,
        dates=dates,
        operation=operation,
        range_start=range_start,
        range_end=range_end,
        idempotency_key=idempotency_key,
    )
    return await wait_status(user_id, op)


@mcp.tool(**tool_options("alarm:write", write=True, delete=True))
async def delete_group(
    idempotency_key: Annotated[str, Field(min_length=1, max_length=100)],
    group_id: str | None = None,
    group_name: str | None = None,
    delete_alarms: bool = False,
) -> dict[str, Any]:
    """Delete an alarm group by group_id or group_name. By default (delete_alarms=false), alarms inside are kept as ungrouped. Only set delete_alarms=true when the user EXPLICITLY asks to delete all alarms inside the group too."""
    user_id = await uid("alarm:write")
    op = await delete_group_op(
        user_id,
        group_id=group_id,
        group_name=group_name,
        delete_alarms=delete_alarms,
        idempotency_key=idempotency_key,
    )
    return await wait_status(user_id, op)


@mcp.tool(**tool_options("alarm:read"))
async def get_delivery_status(operation_id: str) -> dict[str, Any]:
    """Check whether every target phone scheduled/cancelled/synced an operation; fallback is not exact success."""
    return await status(await uid("alarm:read"),operation_id)

class AuthenticatedMCP:
    def __init__(self):
        self.app = mcp.streamable_http_app()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope,receive,send)
        # This catch-all mount must not challenge unrelated discovery or asset URLs.
        if scope.get("path") not in {"/mcp", "/mcp/"}:
            return await JSONResponse({"detail":"Not Found"}, status_code=404)(scope,receive,send)
        headers = dict(scope["headers"])
        auth = headers.get(b"authorization",b"").decode()
        db = await get_db()
        try:
            token = auth[7:] if auth.startswith("Bearer ") else ""
            row = await (await db.execute("SELECT user_id,scope FROM oauth_tokens WHERE token_hash=? AND resource=? AND revoked=0 AND expires_at>?",(hashlib.sha256(token.encode()).hexdigest(),RESOURCE,int(time.time()*1000)))).fetchone()
        finally:
            await db.close()
        if not row:
            return await JSONResponse({"error":"invalid_token"},status_code=401,
                headers={"WWW-Authenticate":f'Bearer resource_metadata="{BASE}/.well-known/oauth-protected-resource", scope="alarm:read alarm:write"'})(scope,receive,send)
        try:
            await identity(auth,"alarm:read")
        except HTTPException as exc:
            return await JSONResponse({"detail":exc.detail},status_code=exc.status_code)(scope,receive,send)
        await self.app(scope,receive,send)

remote_app = AuthenticatedMCP()
