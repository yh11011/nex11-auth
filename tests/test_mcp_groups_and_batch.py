import json
import time
import httpx
import pytest

import ai_delivery as ai
import database
from mcp_remote import mcp, remote_app
from test_ai_mcp import env, grant, jwt_headers


async def register_v3(client, uid=1, device="d" * 32, capabilities=3):
    r = await client.post(
        "/api/v1/devices/register",
        headers=jwt_headers(uid),
        json={
            "device_id": device,
            "name": f"Phone cap={capabilities}",
            "timezone": "Asia/Taipei",
            "capabilities": capabilities,
        },
    )
    assert r.status_code == 200, r.text
    return device


@pytest.mark.asyncio
async def test_setup_complete_group_master_toggle_and_cancel_protection(env):
    dev_v3 = await register_v3(env, device="a" * 32, capabilities=3)
    dev_v2 = await register_v3(env, device="b" * 32, capabilities=2)

    # One-shot setup of a complete group with shared defaults + per-alarm override
    op = await ai.setup_alarm_group_op(
        1,
        name="早班",
        emoji="🌅",
        color="#FF9800",
        is_enabled=True,
        defaults={
            "repeat_days": [1, 2, 3, 4, 5],
            "volume": 90,
            "snooze_enabled": True,
            "snooze_delay": 5,
            "max_snooze_count": 2,
        },
        alarms=[
            {"hour": 6, "minute": 30, "title": "起床"},
            {"hour": 6, "minute": 45, "title": "洗漱", "vibrate_only": True},
            {"hour": 7, "minute": 10, "title": "特休檢查", "date": "2030-05-01", "is_enabled": False},
        ],
        idempotency_key="grp-setup-1",
    )
    # Idempotency retry returns same op
    assert await ai.setup_alarm_group_op(
        1,
        name="早班",
        emoji="🌅",
        color="#FF9800",
        is_enabled=True,
        defaults={
            "repeat_days": [1, 2, 3, 4, 5],
            "volume": 90,
            "snooze_enabled": True,
            "snooze_delay": 5,
            "max_snooze_count": 2,
        },
        alarms=[
            {"hour": 6, "minute": 30, "title": "起床"},
            {"hour": 6, "minute": 45, "title": "洗漱", "vibrate_only": True},
            {"hour": 7, "minute": 10, "title": "特休檢查", "date": "2030-05-01", "is_enabled": False},
        ],
        idempotency_key="grp-setup-1",
    ) == op

    st = await ai.status(1, op)
    assert st["group_id"]
    assert len(st["alarms"]) == 3
    by_dev = {d["device_id"]: d for d in st["devices"]}
    assert by_dev[dev_v3]["status"] == "pending"
    assert by_dev[dev_v2]["status"] == "failed"
    assert "App update required" in by_dev[dev_v2]["reason"]

    # v3 phone fetches bundle and confirms scheduling
    pend = await env.get(f"/api/v1/devices/{dev_v3}/pending", headers=jwt_headers())
    assert pend.status_code == 200
    ops = pend.json()["operations"]
    assert len(ops) == 1
    assert ops[0]["kind"] == "bundle"
    assert len(ops[0]["folders"]) == 1
    assert len(ops[0]["alarms"]) == 3
    # Date override cleared inherited repeat_days cleanly
    dated_alarm = [a for a in ops[0]["alarms"] if a["data"]["title"] == "特休檢查"][0]
    assert dated_alarm["data"]["scheduledDate"] == "2030-05-01"
    assert dated_alarm["data"]["repeatDays"] == []
    assert dated_alarm["data"]["snoozeDelay"] == 5
    assert dated_alarm["data"]["maxSnoozeCount"] == 2

    # Wrong receipt ("cancelled" when 2 alarms are effectively enabled) is rejected
    bad_ack = await env.post(
        f"/api/v1/devices/{dev_v3}/receipt",
        headers=jwt_headers(),
        json={"operation_id": op, "version": st["version"], "status": "cancelled", "timezone": "Asia/Taipei"},
    )
    assert bad_ack.status_code == 400

    ack = await env.post(
        f"/api/v1/devices/{dev_v3}/receipt",
        headers=jwt_headers(),
        json={
            "operation_id": op,
            "version": st["version"],
            "status": "scheduled",
            "trigger_at": int(time.time() * 1000) + 3600_000,
            "timezone": "Asia/Taipei",
        },
    )
    assert ack.status_code == 200

    # Unregister v2 so only v3 remains for clean complete=true checks
    await env.post(f"/api/v1/devices/{dev_v2}/unregister", headers=jwt_headers(), json={})

    # Inventory shows 1 group, 3 alarms, 2 effectively enabled
    inv = await ai.alarm_inventory(1)
    assert inv["summary"]["group_count"] == 1
    assert inv["summary"]["cloud_alarm_count"] == 3
    assert inv["summary"]["enabled_alarm_count"] == 2
    assert inv["groups"][0]["name"] == "早班"
    assert inv["groups"][0]["alarm_count"] == 3
    assert inv["groups"][0]["enabled_alarm_count"] == 2

    # Non-destructive cancel of the entire group by name -> master switch OFF, alarms NOT deleted, individual switches preserved!
    cancel_op = await ai.cancel_alarms_op(1, group_name="早班", idempotency_key="cancel-early")
    cst = await ai.status(1, cancel_op)
    ack_cancel = await env.post(
        f"/api/v1/devices/{dev_v3}/receipt",
        headers=jwt_headers(),
        json={"operation_id": cancel_op, "version": cst["version"], "status": "cancelled", "timezone": "Asia/Taipei"},
    )
    assert ack_cancel.status_code == 200
    assert (await ai.status(1, cancel_op))["complete"] is True

    inv_off = await ai.alarm_inventory(1)
    assert inv_off["summary"]["cloud_alarm_count"] == 3
    assert inv_off["summary"]["enabled_alarm_count"] == 0
    assert inv_off["groups"][0]["is_enabled"] is False
    # Individual isEnabled flags are preserved! (2 True, 1 False)
    assert sum(1 for a in inv_off["alarms"] if a["data"]["isEnabled"]) == 2
    assert all(a["effective_enabled"] is False for a in inv_off["alarms"])

    # Schedule report accepts 'cancelled' for an alarm whose individual isEnabled=True while group is disabled
    enabled_mem_alarm = [a for a in inv_off["alarms"] if a["data"]["isEnabled"]][0]
    rep_bad = await env.post(
        f"/api/v1/devices/{dev_v3}/schedule-status",
        headers=jwt_headers(),
        json={"alarms": [{
            "client_id": enabled_mem_alarm["client_id"],
            "version": enabled_mem_alarm["version"],
            "status": "scheduled",
            "trigger_at": int(time.time() * 1000) + 3600_000,
            "timezone": "Asia/Taipei",
            "reported_at": int(time.time() * 1000),
        }]},
    )
    assert rep_bad.status_code == 400

    rep_ok = await env.post(
        f"/api/v1/devices/{dev_v3}/schedule-status",
        headers=jwt_headers(),
        json={"alarms": [{
            "client_id": enabled_mem_alarm["client_id"],
            "version": enabled_mem_alarm["version"],
            "status": "cancelled",
            "trigger_at": None,
            "timezone": "Asia/Taipei",
            "reason": "Group disabled",
            "reported_at": int(time.time() * 1000),
        }]},
    )
    assert rep_ok.status_code == 200 and rep_ok.json()["accepted"] == 1

    # Re-enable group via update_group -> 2 alarms restored, old cancelled evidence becomes 'unknown' until re-reported!
    on_op = await ai.update_group_op(1, group_name="早班", changes={"is_enabled": True}, idempotency_key="enable-early")
    ost = await ai.status(1, on_op)
    inv_re = await ai.alarm_inventory(1)
    assert inv_re["summary"]["enabled_alarm_count"] == 2
    re_alarm = [a for a in inv_re["alarms"] if a["client_id"] == enabled_mem_alarm["client_id"]][0]
    assert re_alarm["effective_enabled"] is True
    assert re_alarm["device_statuses"][0]["status"] == "unknown"

    ack_on = await env.post(
        f"/api/v1/devices/{dev_v3}/receipt",
        headers=jwt_headers(),
        json={
            "operation_id": on_op,
            "version": ost["version"],
            "status": "scheduled",
            "trigger_at": int(time.time() * 1000) + 3600_000,
            "timezone": "Asia/Taipei",
        },
    )
    assert ack_on.status_code == 200
    assert (await ai.status(1, on_op))["complete"] is True


@pytest.mark.asyncio
async def test_group_unlisted_actions_and_delete_group_preserves_alarms_by_default(env):
    dev = await register_v3(env, device="c" * 32, capabilities=3)
    op1 = await ai.setup_alarm_group_op(
        1,
        name="運動",
        emoji="🏋️",
        alarms=[
            {"hour": 18, "minute": 0, "title": "熱身"},
            {"hour": 19, "minute": 0, "title": "重訓"},
        ],
        idempotency_key="fit-1",
    )
    gid = (await ai.status(1, op1))["group_id"]

    # Update group with unlisted_action="disable": 18:00 updated, 19:00 disabled (NOT deleted!)
    op2 = await ai.setup_alarm_group_op(
        1,
        name="運動",
        alarms=[{"hour": 18, "minute": 0, "title": "慢跑"}],
        unlisted_action="disable",
        idempotency_key="fit-2",
    )
    assert (await ai.status(1, op2))["group_id"] == gid
    inv = await ai.alarm_inventory(1)
    assert inv["summary"]["cloud_alarm_count"] == 2
    by_title = {a["data"]["title"]: a for a in inv["alarms"]}
    assert by_title["慢跑"]["data"]["isEnabled"] is True
    assert by_title["重訓"]["data"]["isEnabled"] is False

    # Delete group with default delete_alarms=False: group gone, alarms survive ungrouped
    del_g = await ai.delete_group_op(1, group_id=gid, delete_alarms=False, idempotency_key="fit-del")
    dst = await ai.status(1, del_g)
    ack = await env.post(
        f"/api/v1/devices/{dev}/receipt",
        headers=jwt_headers(),
        json={
            "operation_id": del_g,
            "version": dst["version"],
            "status": "scheduled",
            "trigger_at": int(time.time() * 1000) + 3600_000,
            "timezone": "Asia/Taipei",
        },
    )
    assert ack.status_code == 200
    inv_after = await ai.alarm_inventory(1)
    assert inv_after["summary"]["group_count"] == 0
    assert inv_after["summary"]["cloud_alarm_count"] == 2
    assert all(a["group_id"] is None for a in inv_after["alarms"])


@pytest.mark.asyncio
async def test_mcp_rpc_batch_create_cancel_delete_and_empty_group(env):
    mcp._session_manager = None
    remote_app.app = mcp.streamable_http_app()
    async with mcp.session_manager.run():
        token, _ = await grant(env)
        headers = {
            "Authorization": "Bearer " + token["access_token"],
            "Accept": "application/json, text/event-stream",
        }
        dev = await register_v3(env, device="e" * 32, capabilities=3)
        await env.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
            },
        )
        # Call create_alarms via MCP RPC (using wait_status patched to 0s so test runs instantly)
        orig_wait = ai.wait_status
        async def fast_wait(user_id, op, seconds=0):
            return await ai.status(user_id, op)
        import mcp_remote
        mcp_remote.wait_status = fast_wait
        try:
            r = await env.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "create_alarms",
                        "arguments": {
                            "idempotency_key": "batch-1",
                            "alarms": [
                                {"hour": 7, "minute": 0, "title": "第一響"},
                                {"hour": 7, "minute": 5, "title": "第二響", "snooze_delay": 5},
                            ],
                        },
                    },
                },
            )
            assert r.status_code == 200, r.text
            created = r.json()["result"]["structuredContent"]
            assert len(created["alarms"]) == 2
            cids = [a["client_id"] for a in created["alarms"]]

            # Cancel both alarms (non-destructive)
            rc = await env.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "cancel_alarms",
                        "arguments": {"idempotency_key": "cancel-batch-1", "client_ids": cids},
                    },
                },
            )
            assert rc.status_code == 200, rc.text
            inv = await ai.alarm_inventory(1)
            assert inv["summary"]["cloud_alarm_count"] == 2
            assert inv["summary"]["enabled_alarm_count"] == 0

            # Explicit delete_alarms deletes both
            rd = await env.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "delete_alarms",
                        "arguments": {"idempotency_key": "del-batch-1", "client_ids": cids},
                    },
                },
            )
            assert rd.status_code == 200, rd.text
            assert (await ai.alarm_inventory(1))["summary"]["cloud_alarm_count"] == 0

            # Empty group accepts 'synced' receipt
            rg = await env.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "setup_alarm_group",
                        "arguments": {"name": "假日", "emoji": "🌴", "idempotency_key": "empty-g"},
                    },
                },
            )
            assert rg.status_code == 200, rg.text
            g_res = rg.json()["result"]["structuredContent"]
            ack = await env.post(
                f"/api/v1/devices/{dev}/receipt",
                headers=jwt_headers(),
                json={
                    "operation_id": g_res["operation_id"],
                    "version": g_res["version"],
                    "status": "synced",
                    "timezone": "Asia/Taipei",
                },
            )
            assert ack.status_code == 200
            assert (await ai.status(1, g_res["operation_id"]))["complete"] is True

            # list_groups returns the group
            rl = await env.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "list_groups", "arguments": {}}},
            )
            assert rl.status_code == 200, rl.text
            assert rl.json()["result"]["structuredContent"]["groups"][0]["name"] == "假日"
        finally:
            mcp_remote.wait_status = orig_wait


@pytest.mark.asyncio
async def test_bidirectional_folder_sync_and_legacy_protection(env, monkeypatch):
    monkeypatch.setenv("AI_KEY_ENCRYPTION_SECRET", "00" * 32)
    import main
    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://testserver") as client:
        # v3 phone uploads a folder + alarm belonging to it
        r = await client.post(
            "/alarms/sync",
            headers=jwt_headers(),
            json={
                "capabilities": 3,
                "folders": [{
                    "client_id": "grp-uuid-1",
                    "data": {"name": "上班", "emoji": "💼", "color": "#1A73E8", "isEnabled": True},
                    "updated_at": 1000,
                    "is_deleted": False,
                }],
                "alarms": [{
                    "client_id": "alm-uuid-1",
                    "data": {"hour": 8, "minute": 0, "title": "出門", "isEnabled": True, "folderClientId": "grp-uuid-1"},
                    "updated_at": 1000,
                    "is_deleted": False,
                }],
            },
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert len(body["folders"]) == 1
        assert body["folders"][0]["client_id"] == "grp-uuid-1"
        assert body["alarms"][0]["data"]["folderClientId"] == "grp-uuid-1"

        # Legacy v2 phone edits alarm time without knowing folderClientId -> folderClientId is preserved!
        r2 = await client.post(
            "/alarms/sync",
            headers=jwt_headers(),
            json={
                "capabilities": 2,
                "alarms": [{
                    "client_id": "alm-uuid-1",
                    "data": {"hour": 8, "minute": 15, "title": "出門", "isEnabled": True},
                    "updated_at": 2000,
                    "is_deleted": False,
                }],
            },
        )
        assert r2.status_code == 200
        assert "folders" not in r2.json()

        r3 = await client.post("/alarms/sync", headers=jwt_headers(), json={"capabilities": 3, "alarms": [], "folders": []})
        assert r3.status_code == 200
        assert r3.json()["alarms"][0]["data"]["minute"] == 15
        assert r3.json()["alarms"][0]["data"]["folderClientId"] == "grp-uuid-1"
