"""Photo Edit MCP OAuth resource, scopes, PKCE, and loopback introspection."""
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
async def test_photo_oauth_grant_introspection_refresh_revoke(env):
    client = env
    registered = await client.post(
        "/oauth/register",
        json={
            "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/photo-test"],
            "client_name": "Gemini",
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
        "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/photo-test",
        "scope": "photo:read photo:write",
        "state": "photo-state",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": oauth.PHOTO_RESOURCE,
    }

    # Consent page renders Photo Edit branding even when scope is omitted.
    page = await client.get("/oauth/authorize", params={k: v for k, v in base_args.items() if k != "scope"})
    assert page.status_code == 200
    assert "Photo Edit 授權請求" in page.text and "待修照片與修圖工作階段" in page.text

    # Authorization code grant + PKCE token exchange.
    approved = await client.post("/oauth/authorize", json={**base_args, "token": encode_token({"id": 3})})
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
            "resource": oauth.PHOTO_RESOURCE,
        },
    )
    assert token_res.status_code == 200, token_res.text
    token = token_res.json()
    raw = token["access_token"]

    # Unauthenticated or wrong-audience/wrong-hash introspection is rejected.
    assert (await client.post("/oauth/introspect-photo", json={"token": raw})).status_code == 401
    now = int(time.time())
    wrong_aud = jwt.encode(
        {"aud": "study-introspection", "iat": now, "exp": now + 30, "token_hash": hashlib.sha256(raw.encode()).hexdigest()},
        JWT_SECRET_KEY,
        algorithm="HS256",
    )
    assert (await client.post("/oauth/introspect-photo", headers={"Authorization": "Bearer " + wrong_aud}, json={"token": raw})).status_code == 401

    photo_proof = jwt.encode(
        {"aud": "photo-introspection", "iat": now, "exp": now + 30, "token_hash": hashlib.sha256(raw.encode()).hexdigest()},
        JWT_SECRET_KEY,
        algorithm="HS256",
    )
    assert (await client.post("/oauth/introspect-photo", headers={"Authorization": "Bearer " + photo_proof}, json={"token": "other"})).status_code == 401

    intro = await client.post("/oauth/introspect-photo", headers={"Authorization": "Bearer " + photo_proof}, json={"token": raw})
    assert intro.status_code == 200, intro.text
    payload = intro.json()
    assert payload["active"] is True
    assert payload["iss"] == oauth.BASE
    assert payload["sub"] == "3"
    assert payload["client_id"] == cid
    assert payload["resource"] == oauth.PHOTO_RESOURCE
    assert set(payload["scope"].split()) == {"photo:read", "photo:write"}
    assert payload["exp"] > now

    # Token bound to PHOTO_RESOURCE cannot access alarm APIs or study introspection.
    with pytest.raises(Exception) as exc:
        await _resolve_token_with_scope("Bearer " + raw, "alarm:read")
    assert exc.value.status_code == 401
    study_intro = await client.post("/oauth/introspect-study", headers={"Authorization": "Bearer " + wrong_aud}, json={"token": raw})
    assert study_intro.status_code == 200
    assert study_intro.json()["active"] is False

    # Scope mismatch rejected.
    assert (await client.post("/oauth/authorize", json={**base_args, "scope": "alarm:read", "token": encode_token({"id": 3})})).status_code == 400

    # Refresh rotation invalidates old token.
    refreshed = await client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": cid,
            "client_secret": csec,
            "refresh_token": token["refresh_token"],
            "resource": oauth.PHOTO_RESOURCE,
        },
    )
    assert refreshed.status_code == 200, refreshed.text
    after_old = await client.post("/oauth/introspect-photo", headers={"Authorization": "Bearer " + photo_proof}, json={"token": raw})
    assert after_old.json()["active"] is False

    # Revoke rotated refresh token.
    await client.post("/oauth/revoke", data={"token": refreshed.json()["refresh_token"]})
    new_raw = refreshed.json()["access_token"]
    new_proof = jwt.encode(
        {"aud": "photo-introspection", "iat": now, "exp": now + 30, "token_hash": hashlib.sha256(new_raw.encode()).hexdigest()},
        JWT_SECRET_KEY,
        algorithm="HS256",
    )
    after_revoke = await client.post("/oauth/introspect-photo", headers={"Authorization": "Bearer " + new_proof}, json={"token": new_raw})
    assert after_revoke.json()["active"] is False

    # Authorization server metadata advertises photo:read and photo:write.
    asm = await client.get("/.well-known/oauth-authorization-server")
    assert asm.status_code == 200
    assert "photo:read" in asm.json()["scopes_supported"]
    assert "photo:write" in asm.json()["scopes_supported"]
