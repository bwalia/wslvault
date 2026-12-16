"""Tests for the secrets section of the WSLVault Python SDK."""

from __future__ import annotations

import base64
import contextlib
import json

import httpx
import pytest
import respx

from wslvault.client import WslVaultClient
from wslvault.exceptions import VaultInvalidPathError, VaultNotFoundError


async def test_get_secret(client: WslVaultClient, mock_api: respx.MockRouter) -> None:
    mock_api.get("/v1/secret/data/prod/db/password").respond(
        200,
        json={
            "data": base64.b64encode(json.dumps({"colour": "blue"}).encode()).decode(),
            "version": 1,
            "created_at": "2025-01-01T00:00:00Z",
        },
    )

    secret = await client.secrets.get("prod/db/password")
    assert secret.data["colour"] == "blue"
    assert secret.version == 1


async def test_put_secret(client: WslVaultClient, mock_api: respx.MockRouter) -> None:
    route = mock_api.post("/v1/secret/data/prod/db/password").respond(
        200,
        json={"version": 2, "secret_id": "abc-123"},
    )

    resp = await client.secrets.put("prod/db/password", {"colour": "green"})
    assert resp.version == 2
    sent = json.loads(route.calls.last.request.content)["data"]
    assert json.loads(base64.b64decode(sent)) == {"colour": "green"}


async def test_delete_secret(client: WslVaultClient, mock_api: respx.MockRouter) -> None:
    route = mock_api.post("/v1/secret/delete/prod/db/password").respond(204)

    await client.secrets.delete("prod/db/password", versions=[1, 2])
    assert route.called


async def test_list_secrets(client: WslVaultClient, mock_api: respx.MockRouter) -> None:
    mock_api.get("/v1/secret/list").respond(
        200,
        json={"paths": ["prod/db/password", "prod/db/username"]},
    )

    resp = await client.secrets.list("prod/db/")
    assert len(resp.paths) == 2
    assert "prod/db/password" in resp.paths


async def test_rotation_schedule(client: WslVaultClient, mock_api: respx.MockRouter) -> None:
    url = "/v1/secret/rotation-schedule/app/db%3Fpass"
    scheduled = {
        "path": "app/db?pass",
        "secret_type": "ROTATION_REQUIRED",
        "interval_seconds": 7_776_000,
        "webhook_url": "https://hooks.example.com/r",
        "next_rotation_at": "2027-03-16T00:00:00Z",
        "last_rotated_at": None,
    }
    cleared = {
        **scheduled,
        "secret_type": "STALE_TTL",
        "interval_seconds": None,
        "webhook_url": None,
        "next_rotation_at": None,
    }
    put = mock_api.put(url).respond(200, json=scheduled)
    get = mock_api.get(url).respond(200, json=scheduled)
    delete = mock_api.delete(url).respond(200, json=cleared)

    s = await client.secrets.set_rotation_schedule(
        "app/db?pass", 7_776_000, "https://hooks.example.com/r"
    )
    assert (s.secret_type, s.interval_seconds, s.next_rotation_at) == (
        "ROTATION_REQUIRED",
        7_776_000,
        "2027-03-16T00:00:00Z",
    )
    assert json.loads(put.calls.last.request.content) == {
        "interval_seconds": 7_776_000,
        "webhook_url": "https://hooks.example.com/r",
    }
    assert (await client.secrets.get_rotation_schedule("app/db?pass")) == s
    c = await client.secrets.clear_rotation_schedule("app/db?pass")
    assert (c.secret_type, c.interval_seconds, c.webhook_url) == ("STALE_TTL", None, None)
    assert (put.call_count, get.call_count, delete.call_count) == (1, 1, 1)


async def test_rotation_schedule_webhook_on_443_only(
    client: WslVaultClient, mock_api: respx.MockRouter
) -> None:
    put = mock_api.put("/v1/secret/rotation-schedule/app/db").respond(
        200, json={"path": "app/db", "secret_type": "ROTATION_REQUIRED"}
    )
    for url in ("https://hooks.example.com:8443/r", "https://[2606:4700::1111]:80/r"):
        with pytest.raises(ValueError, match="443"):
            await client.secrets.set_rotation_schedule("app/db", 3600, url)
    assert put.call_count == 0
    await client.secrets.set_rotation_schedule("app/db", 3600, "https://hooks.example.com:443/r")
    assert put.call_count == 1


async def test_get_secret_not_found(
    client: WslVaultClient, mock_api: respx.MockRouter
) -> None:
    mock_api.get("/v1/secret/data/missing").respond(404, text="not found")

    with pytest.raises(VaultNotFoundError):
        await client.secrets.get("missing")


async def test_dot_segments_are_refused_and_names_encoded(
    client: WslVaultClient, mock_api: respx.MockRouter
) -> None:
    """A "." or ".." segment would be collapsed before sending, so
    put("../destroy/x") would reach the destroy route: it must never be sent.
    Other reserved characters are encoded and stay inside the path."""
    seen: list[str] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.method} {request.url.raw_path.decode()}")
        return httpx.Response(200, json={})

    mock_api.route().mock(side_effect=record)

    for bad in ["../destroy/x", "a/./b", "..", "", "/", "a//b", "..\\x"]:
        with pytest.raises(VaultInvalidPathError):
            await client.secrets.put(bad, {"k": "v"})
    # A name is one segment: its "/" is encoded, and its dot parts still refused.
    for bad in ["..", "", "../x", "x\\.."]:
        with pytest.raises(VaultInvalidPathError):
            await client.leases.revoke(bad)
    with pytest.raises(VaultInvalidPathError):
        await client.policies.get("")
    assert seen == []

    # The canned "{}" doesn't parse as every response model; only the path matters.
    for call in (
        client.secrets.put("/app/a?x#y/", {"k": "v"}),
        client.policies.get("wslvault:platform-admin"),
        client.leases.revoke("a/b"),
    ):
        with contextlib.suppress(Exception):
            await call
    assert seen == [
        "POST /v1/secret/data/app/a%3Fx%23y",
        "GET /v1/policies/wslvault:platform-admin",
        "POST /v1/leases/a%2Fb/revoke",
    ]
