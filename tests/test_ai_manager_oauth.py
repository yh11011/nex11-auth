"""AI Manager OAuth resource, owner-only enforcement, and loopback introspection."""
import hashlib
import secrets
import time
from urllib.parse import parse_qs, urlsplit

import pytest
from jose import jwt

from test_ai_mcp import env
import oauth_routes as oauth
from jwt_utils import JWT_SECRET_KEY, encode_token
from api_v1 import _resolve_token_with_scope


@pytest.mark.asyncio
async def test_ai_manager_grant_owner_only_and_introspection(env):
    client = env
    registered = await client.post(
        "/oauth/register",
        json={
            "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/ai-test"],
            "client_name": "Google",
            "token_endpoint_auth_method": "client_secret_post",
        },
    )
    assert registered.status_code == 201, registered.text
    cid = registered.json()["client_id"]
    csec = registered.json()["client_secret"]
    verifier = secrets.token_urlsafe(32)
    challenge = oauth._b64url(hashlib.sha256(verifier.encode()).digest())
    base_args = {
        "client_id": cid,
        "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/ai-test",
        "scope": "ai.read ai.write",
        "state": "ai-state",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": oauth.AI_RESOURCE,
    }

    # Non-owner (user 3) is strictly rejected for AI Manager resource.
    denied = await client.post("/oauth/authorize", json={**base_args, "token": encode_token({"id": 3})})
    assert denied.status_code == 403, denied.text

    # Consent page renders AI Manager branding even when scope is omitted.
    page = await client.get("/oauth/authorize", params={k: v for k, v in base_args.items() if k != "scope"})
    assert page.status_code == 200
    assert "AI Manager 授權請求" in page.text and "AI 派工與計畫控制" in page.text

    # Owner (user 1) completes OAuth grant and confidential token exchange.
    approved = await client.post("/oauth/authorize", json={**base_args, "token": encode_token({"id": 1})})
    assert approved.status_code == 200, approved.text
    code = parse_qs(urlsplit(approved.json()["redirect_url"]).query)["code"][0]
    token_res = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": cid,
            "client_secret": csec,
            "code": code,
            "redirect_uri": base_args["redirect_uri"],
            "code_verifier": verifier,
            "resource": oauth.AI_RESOURCE,
        },
    )
    assert token_res.status_code == 200, token_res.text
    token = token_res.json()
    raw = token["access_token"]

    # Unauthenticated or wrong-audience introspection is rejected.
    assert (await client.post("/oauth/introspect-ai", json={"token": raw})).status_code == 401
    now = int(time.time())
    study_proof = jwt.encode(
        {"aud": "study-introspection", "iat": now, "exp": now + 30, "token_hash": hashlib.sha256(raw.encode()).hexdigest()},
        JWT_SECRET_KEY,
        algorithm="HS256",
    )
    assert (await client.post("/oauth/introspect-ai", headers={"Authorization": "Bearer " + study_proof}, json={"token": raw})).status_code == 401

    ai_proof = jwt.encode(
        {"aud": "ai-introspection", "iat": now, "exp": now + 30, "token_hash": hashlib.sha256(raw.encode()).hexdigest()},
        JWT_SECRET_KEY,
        algorithm="HS256",
    )
    intro = await client.post("/oauth/introspect-ai", headers={"Authorization": "Bearer " + ai_proof}, json={"token": raw})
    assert intro.status_code == 200, intro.text
    payload = intro.json()
    assert payload["active"] is True
    assert payload["sub"] == "1"
    assert payload["client_id"] == cid
    assert payload["resource"] == oauth.AI_RESOURCE
    assert set(payload["scope"].split()) == {"ai.read", "ai.write"}

    # Token bound to AI_RESOURCE cannot access alarm APIs.
    with pytest.raises(Exception) as exc:
        await _resolve_token_with_scope("Bearer " + raw, "alarm:read")
    assert exc.value.status_code == 401

    # Refresh rotation invalidates old token.
    refreshed = await client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": cid,
            "client_secret": csec,
            "refresh_token": token["refresh_token"],
            "resource": oauth.AI_RESOURCE,
        },
    )
    assert refreshed.status_code == 200, refreshed.text
    after_old = await client.post("/oauth/introspect-ai", headers={"Authorization": "Bearer " + ai_proof}, json={"token": raw})
    assert after_old.json()["active"] is False

    # Discovery advertises ai.read and ai.write.
    asm = await client.get("/.well-known/oauth-authorization-server")
    assert asm.status_code == 200
    assert "ai.read" in asm.json()["scopes_supported"]
    assert "ai.write" in asm.json()["scopes_supported"]
