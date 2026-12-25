import time
import pytest

import ai_delivery as ai
import database
from test_ai_mcp import env, jwt_headers


async def register_dev(client, uid=1, device="e" * 32, capabilities=4, timezone="Asia/Taipei"):
    r = await client.post(
        "/api/v1/devices/register",
        headers=jwt_headers(uid),
        json={
            "device_id": device,
            "name": f"Phone cap={capabilities}",
            "timezone": timezone,
            "capabilities": capabilities,
        },
    )
    assert r.status_code == 200, r.text
    return device


@pytest.mark.asyncio
async def test_multi_date_alarm_and_31_batch_limit_with_cap4_gating(env):
    dev_v4 = await register_dev(env, device="4" * 32, capabilities=4)
    dev_v3 = await register_dev(env, device="3" * 32, capabilities=3)

    op = await ai.mutate(
        1,
        "create",
        {
            "hour": 8,
            "minute": 30,
            "title": "Google Calendar 會議",
            "dates": ["2030-05-05", "2030-05-01", "2030-05-03", "2030-05-01"],
            "repeat_days": [],
        },
        idempotency_key="multi-date-1",
    )
    st = await ai.status(1, op)
    by_dev = {d["device_id"]: d for d in st["devices"]}
    assert by_dev[dev_v4]["status"] == "pending"
    assert by_dev[dev_v3]["status"] == "failed"
    assert "multi-date" in by_dev[dev_v3]["reason"]

    inv = await ai.alarm_inventory(1)
    assert len(inv["alarms"]) == 1
    data = inv["alarms"][0]["data"]
    assert data["scheduledDates"] == ["2030-05-01", "2030-05-03", "2030-05-05"]
    assert data["scheduledDate"] == "2030-05-01"
    # Dated alarms default to keepAfterRinging=True for Pro calendar history
    assert data["keepAfterRinging"] is True

    # Batch up to 31 calendar events in a single call
    specs = [
        {"hour": 9, "minute": i % 60, "title": f"Day {i + 1}", "date": f"2030-07-{i + 1:02d}"}
        for i in range(31)
    ]
    batch_op = await ai.create_alarms_batch(1, specs, idempotency_key="july-31")
    batch_st = await ai.status(1, batch_op)
    assert len(batch_st["alarms"]) == 31


@pytest.mark.asyncio
async def test_group_shift_dates_replace_range_preserves_history_and_auto_receipts(env):
    dev_v4 = await register_dev(env, device="5" * 32, capabilities=4)

    # Create shift group with December shift dates
    op_setup = await ai.setup_alarm_group_op(
        1,
        name="早班",
        emoji="🌅",
        color="#FF9800",
        auto_schedule_enabled=True,
        auto_schedule_mode="dates",
        auto_active_dates=["2026-12-22", "2026-12-24", "2026-12-26"],
        alarms=[
            {"hour": 6, "minute": 30, "title": "起床"},
            {"hour": 7, "minute": 0, "title": "出門"},
        ],
        idempotency_key="shift-setup-1",
    )
    st_setup = await ai.status(1, op_setup)
    gid = st_setup["group_id"]

    # On a non-shift day (or timezone difference), phone can legally report "cancelled" for expected_mode="auto"
    ack_cancel = await env.post(
        f"/api/v1/devices/{dev_v4}/receipt",
        headers=jwt_headers(),
        json={
            "operation_id": op_setup,
            "version": st_setup["version"],
            "status": "cancelled",
            "timezone": "Asia/Taipei",
            "reason": "Group disabled today by date schedule",
        },
    )
    assert ack_cancel.status_code == 200, ack_cancel.text
    assert (await ai.status(1, op_setup))["complete"] is True

    # Now upload January roster via set_group_schedule_dates (default replace_range):
    # Must preserve December history while setting January dates!
    op_jan = await ai.set_group_schedule_dates_op(
        1,
        group_name="早班",
        dates=["2027-01-04", "2027-01-05", "2027-01-08"],
        operation="replace_range",
        idempotency_key="shift-jan-1",
    )
    st_jan = await ai.status(1, op_jan)
    assert st_jan["folders"][0]["autoActiveDates"] == [
        "2026-12-22", "2026-12-24", "2026-12-26",
        "2027-01-04", "2027-01-05", "2027-01-08",
    ]

    # Updating January roster again replaces ONLY January while preserving December
    op_jan_rev = await ai.set_group_schedule_dates_op(
        1,
        group_id=gid,
        dates=["2027-01-06", "2027-01-09"],
        operation="replace_range",
        idempotency_key="shift-jan-2",
    )
    st_jan_rev = await ai.status(1, op_jan_rev)
    assert st_jan_rev["folders"][0]["autoActiveDates"] == [
        "2026-12-22", "2026-12-24", "2026-12-26",
        "2027-01-06", "2027-01-09",
    ]

    # Merge + remove operations
    await ai.set_group_schedule_dates_op(
        1,
        group_id=gid,
        dates=["2027-01-15"],
        operation="merge",
        idempotency_key="shift-jan-merge",
    )
    await ai.set_group_schedule_dates_op(
        1,
        group_id=gid,
        dates=["2027-01-06"],
        operation="remove",
        idempotency_key="shift-jan-remove",
    )

    groups = (await ai.group_inventory(1))["groups"]
    assert len(groups) == 1
    assert groups[0]["auto_schedule_enabled"] is True
    assert groups[0]["auto_schedule_mode"] == "dates"
    assert groups[0]["auto_active_dates"] == [
        "2026-12-22", "2026-12-24", "2026-12-26",
        "2027-01-09", "2027-01-15",
    ]


@pytest.mark.asyncio
async def test_sync_protects_v4_fields_from_older_clients_and_requires_premium(env, monkeypatch):
    import httpx
    monkeypatch.setenv("AI_KEY_ENCRYPTION_SECRET", "00" * 32)
    import main

    await register_dev(env, device="6" * 32, capabilities=4)
    op = await ai.mutate(
        1,
        "create",
        {"hour": 10, "minute": 0, "title": "Flight", "dates": ["2030-08-01", "2030-08-10"]},
        idempotency_key="flight-1",
    )
    st = await ai.status(1, op)
    cid = st["client_id"]

    # Older client (capabilities=3) syncs a newer timestamp without scheduledDates -> server preserves scheduledDates
    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://testserver") as client:
        resp = await client.post(
            "/alarms/sync",
            headers=jwt_headers(),
            json={
                "capabilities": 3,
                "alarms": [{
                    "client_id": cid,
                    "data": {"hour": 10, "minute": 15, "title": "Flight Updated", "scheduledDate": "2030-08-01"},
                    "updated_at": st["version"] + 5000,
                    "is_deleted": False,
                }],
            },
        )
    assert resp.status_code == 200, resp.text
    synced = [a for a in resp.json()["alarms"] if a["client_id"] == cid][0]
    assert synced["data"]["hour"] == 10
    assert synced["data"]["minute"] == 15
    assert synced["data"]["scheduledDates"] == ["2030-08-01", "2030-08-10"]

    # Non-premium user cannot call set_group_schedule_dates_op
    db = await database.get_db()
    try:
        await db.execute("UPDATE users SET is_premium=0 WHERE id=1")
        await db.commit()
    finally:
        await db.close()

    with pytest.raises(Exception) as exc:
        await ai.set_group_schedule_dates_op(
            1,
            group_name="早班",
            dates=["2030-09-01"],
            idempotency_key="non-pro-attempt",
        )
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_challenger_edge_cases_auto_group_receipt_clear_dates_legacy_switch_and_large_sync(env, monkeypatch):
    import httpx
    monkeypatch.setenv("AI_KEY_ENCRYPTION_SECRET", "00" * 32)
    import main

    dev_v4 = await register_dev(env, device="7" * 32, capabilities=4)

    # 1. Create an auto-scheduled shift group, then add a single alarm into it via mutate()
    setup_op = await ai.setup_alarm_group_op(
        1,
        name="夜班",
        auto_schedule_enabled=True,
        auto_schedule_mode="dates",
        auto_active_dates=["2030-11-10"],
        alarms=[{"hour": 21, "minute": 0, "title": "準備出門"}],
        idempotency_key="night-setup-1",
    )
    gid = (await ai.status(1, setup_op))["group_id"]

    # Adding an alarm to an auto-scheduled group on a non-shift day: phone reports "cancelled" -> MUST accept (no 400 loop)
    add_op = await ai.mutate(
        1,
        "create",
        {"hour": 21, "minute": 30, "title": "出發", "group_id": gid},
        idempotency_key="night-add-1",
    )
    add_st = await ai.status(1, add_op)
    ack = await env.post(
        f"/api/v1/devices/{dev_v4}/receipt",
        headers=jwt_headers(),
        json={
            "operation_id": add_op,
            "version": add_st["version"],
            "status": "cancelled",
            "timezone": "Asia/Taipei",
            "reason": "Group disabled today",
        },
    )
    assert ack.status_code == 200, ack.text

    # Batch create into auto-scheduled group also produces expected_mode="auto"
    batch_op = await ai.create_alarms_batch(
        1,
        [{"hour": 21, "minute": 45, "title": "打卡", "group_id": gid}],
        idempotency_key="night-batch-1",
    )
    batch_st = await ai.status(1, batch_op)
    batch_ack = await env.post(
        f"/api/v1/devices/{dev_v4}/receipt",
        headers=jwt_headers(),
        json={
            "operation_id": batch_op,
            "version": batch_st["version"],
            "status": "cancelled",
            "timezone": "Asia/Taipei",
            "reason": "Group disabled today",
        },
    )
    assert batch_ack.status_code == 200, batch_ack.text

    # 2. Clearing all shift dates must also disable group (isEnabled=False), never leave it always-on
    clear_op = await ai.set_group_schedule_dates_op(
        1,
        group_id=gid,
        dates=[],
        operation="replace_all",
        idempotency_key="night-clear-1",
    )
    clear_st = await ai.status(1, clear_op)
    assert clear_st["folders"][0]["autoScheduleEnabled"] is False
    assert clear_st["folders"][0]["isEnabled"] is False

    # 3. Invalid replace_range bounds rejected with 400
    with pytest.raises(Exception) as bad_range:
        await ai.set_group_schedule_dates_op(
            1,
            group_id=gid,
            dates=["2030-12-05"],
            operation="replace_range",
            range_start="2030-12-10",
            idempotency_key="bad-range-1",
        )
    assert bad_range.value.status_code == 400

    # 4. update_alarm without keep_after_ringing must NOT overwrite explicit keep_after_ringing=False
    dated_op = await ai.mutate(
        1,
        "create",
        {"hour": 8, "minute": 0, "title": "Temp", "date": "2030-12-01", "keep_after_ringing": False},
        idempotency_key="keep-false-1",
    )
    dated_cid = (await ai.status(1, dated_op))["client_id"]
    await ai.mutate(1, "update", {"title": "Temp Renamed"}, client_id=dated_cid, idempotency_key="keep-false-2")
    inv = await ai.alarm_inventory(1)
    updated_alarm = [a for a in inv["alarms"] if a["client_id"] == dated_cid][0]
    assert updated_alarm["data"]["keepAfterRinging"] is False

    # 5. Legacy client switching a multi-date alarm to weekly repeatDays must NOT resurrect stale scheduledDates
    multi_op = await ai.mutate(
        1,
        "create",
        {"hour": 7, "minute": 0, "title": "Multi", "dates": ["2030-10-01", "2030-10-05"]},
        idempotency_key="legacy-switch-1",
    )
    multi_st = await ai.status(1, multi_op)
    multi_cid = multi_st["client_id"]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://testserver") as client:
        r_switch = await client.post(
            "/alarms/sync",
            headers=jwt_headers(),
            json={
                "capabilities": 3,
                "alarms": [{
                    "client_id": multi_cid,
                    "data": {"hour": 7, "minute": 0, "title": "Weekly", "repeatDays": [1, 2, 3, 4, 5], "scheduledDate": None},
                    "updated_at": multi_st["version"] + 5000,
                    "is_deleted": False,
                }],
            },
        )
        assert r_switch.status_code == 200, r_switch.text
        switched = [a for a in r_switch.json()["alarms"] if a["client_id"] == multi_cid][0]
        assert switched["data"]["repeatDays"] == [1, 2, 3, 4, 5]
        assert switched["data"]["scheduledDates"] == []

        # 6. Large folder shift payload (>10 KB) succeeds on /alarms/sync (up to 128 KB)
        big_dates = [f"2030-{m:02d}-{d:02d}" for m in range(1, 13) for d in range(1, 28)]
        r_big = await client.post(
            "/alarms/sync",
            headers=jwt_headers(),
            json={
                "capabilities": 4,
                "folders": [
                    {
                        "client_id": f"big-folder-{idx}",
                        "data": {
                            "name": f"班表{idx}",
                            "emoji": "📅",
                            "color": "#1A73E8",
                            "isEnabled": True,
                            "autoScheduleEnabled": True,
                            "autoScheduleMode": "dates",
                            "autoActiveDates": big_dates,
                        },
                        "updated_at": 10_000,
                        "is_deleted": False,
                    }
                    for idx in range(3)
                ],
                "alarms": [],
            },
        )
        assert r_big.status_code == 200, r_big.text
