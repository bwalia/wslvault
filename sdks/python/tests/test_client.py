"""Tests for WslVaultClient core behaviour: auth, retries, error mapping."""

from __future__ import annotations

import asyncio
import json
import re
import socket
import struct

import httpx
import pytest
import respx

from wslvault.client import WslVaultClient
from wslvault.exceptions import (
    VaultApiError,
    VaultAuthError,
    VaultConnectionError,
    VaultMfaRequiredError,
    VaultNotFoundError,
    VaultPermissionError,
)


async def test_constructor_requires_endpoint() -> None:
    with pytest.raises(ValueError, match="endpoint"):
        WslVaultClient(endpoint="")


async def test_auth_header_set(mock_api: respx.MockRouter) -> None:
    """Verify the Authorization header is sent when a token is configured."""
    route = mock_api.get("/v1/tenants").respond(200, json=[])

    async with WslVaultClient(
        endpoint="https://vault.test",
        token="my-token",
        max_retries=0,
    ) as client:
        await client.tenants.list()

    req = route.calls[0].request
    assert req.headers["authorization"] == "Bearer my-token"


async def test_tenant_header_set(mock_api: respx.MockRouter) -> None:
    """Verify the X-Tenant-Id header is sent."""
    route = mock_api.get("/v1/tenants").respond(200, json=[])

    async with WslVaultClient(
        endpoint="https://vault.test",
        token="tok",
        tenant_id="tid-123",
        max_retries=0,
    ) as client:
        await client.tenants.list()

    req = route.calls[0].request
    assert req.headers["x-tenant-id"] == "tid-123"


async def test_login_with_token(client: WslVaultClient, mock_api: respx.MockRouter) -> None:
    """login_with_token should update the auth header for subsequent requests."""
    route = mock_api.get("/v1/tenants").respond(200, json=[])

    await client.login_with_token("new-token")
    await client.tenants.list()

    req = route.calls[0].request
    assert req.headers["authorization"] == "Bearer new-token"


async def test_login_with_api_key(client: WslVaultClient, mock_api: respx.MockRouter) -> None:
    mock_api.post("/v1/auth/api-key").respond(
        200,
        json={
            "token": "jwt-from-api-key",
            "expires_at": "2026-01-01T00:00:00Z",
            "tenant_id": "tid-123",
            "policies": ["default"],
        },
    )

    resp = await client.login_with_api_key("wslv_test_key")
    assert resp.token == "jwt-from-api-key"


async def test_401_raises_auth_error(client: WslVaultClient, mock_api: respx.MockRouter) -> None:
    mock_api.get("/v1/tenants").respond(401, text="unauthorized")

    with pytest.raises(VaultAuthError):
        await client.tenants.list()


async def test_403_raises_permission_error(
    client: WslVaultClient, mock_api: respx.MockRouter
) -> None:
    mock_api.get("/v1/tenants").respond(403, text="forbidden")

    with pytest.raises(VaultPermissionError):
        await client.tenants.list()


async def test_404_raises_not_found_error(
    client: WslVaultClient, mock_api: respx.MockRouter
) -> None:
    mock_api.get("/v1/tenants/missing").respond(404, text="not found")

    with pytest.raises(VaultNotFoundError):
        await client.tenants.get("missing")


async def test_500_raises_api_error(
    client: WslVaultClient, mock_api: respx.MockRouter
) -> None:
    mock_api.get("/v1/tenants").respond(500, text="internal error")

    with pytest.raises(VaultApiError) as exc_info:
        await client.tenants.list()
    assert exc_info.value.status_code == 500


async def test_retry_on_502(mock_api: respx.MockRouter) -> None:
    """Client should retry on 502 and succeed on the second attempt."""
    route = mock_api.get("/v1/tenants").mock(
        side_effect=[
            httpx.Response(502, text="bad gateway"),
            httpx.Response(200, json=[]),
        ]
    )

    async with WslVaultClient(
        endpoint="https://vault.test",
        token="tok",
        max_retries=1,
    ) as client:
        result = await client.tenants.list()

    assert result == []
    assert route.call_count == 2


async def test_context_manager() -> None:
    """Test that the async context manager protocol works."""
    async with WslVaultClient(endpoint="https://vault.test") as client:
        assert client is not None


async def test_policies_list_accepts_bare_array(
    client: WslVaultClient, mock_api: respx.MockRouter
) -> None:
    mock_api.get("/v1/policies").respond(
        200, json=[{"name": "default", "rules": []}, {"name": "admin", "rules": []}]
    )

    resp = await client.policies.list()
    assert [p.name for p in resp.policies] == ["default", "admin"]


async def test_audit_query_sends_from_and_to(
    client: WslVaultClient, mock_api: respx.MockRouter
) -> None:
    from wslvault.models import AuditQueryFilters

    route = mock_api.get("/v1/audit/events").respond(200, json={"events": [], "total": 0})

    await client.audit.query(
        AuditQueryFilters(start_time="2025-01-01T00:00:00Z", end_time="2025-01-02T00:00:00Z")
    )
    params = route.calls.last.request.url.params
    assert params["from"] == "2025-01-01T00:00:00Z"
    assert params["to"] == "2025-01-02T00:00:00Z"


async def test_audit_query_parses_server_events(
    client: WslVaultClient, mock_api: respx.MockRouter
) -> None:
    # The shape audit-service's AuditEventView serialises.
    event = {
        "event_id": "evt-001",
        "principal": "user-1",
        "action": "secret.read",
        "resource": "prod/db",
        "outcome": "success",
        "timestamp": "2024-06-01T12:00:00Z",
        "ip_address": "10.0.0.1",
        "metadata": {"version": 3},
        "verified": True,
    }
    mock_api.get("/v1/audit/events").respond(200, json={"events": [event], "total": 1})

    resp = await client.audit.query()
    assert resp.events[0].event_id == "evt-001"
    assert resp.events[0].principal == "user-1"
    assert resp.events[0].verified is True


# ---------------------------------------------------------------------------
# Retries only when repeating cannot apply a request twice
# ---------------------------------------------------------------------------

_WRITE_OK = {"secret_id": "s1", "version": 2}


async def test_post_not_retried_after_timeout(mock_api: respx.MockRouter) -> None:
    """The server may have applied a write it never answered."""
    route = mock_api.post("/v1/secret/data/prod/db").mock(
        side_effect=httpx.ReadTimeout("timed out")
    )
    async with WslVaultClient(endpoint="https://vault.test", max_retries=3) as client:
        with pytest.raises(VaultApiError) as exc_info:
            await client.secrets.put("prod/db", {"k": "v"})
    assert exc_info.value.status_code == 408
    assert route.call_count == 1


async def test_post_not_retried_on_503(mock_api: respx.MockRouter) -> None:
    route = mock_api.post("/v1/secret/data/prod/db").respond(503)
    async with WslVaultClient(endpoint="https://vault.test", max_retries=3) as client:
        with pytest.raises(VaultApiError) as exc_info:
            await client.secrets.put("prod/db", {"k": "v"})
    assert exc_info.value.status_code == 503
    assert route.call_count == 1


async def test_delete_retried_on_503(mock_api: respx.MockRouter) -> None:
    route = mock_api.delete("/v1/policies/p").mock(
        side_effect=[httpx.Response(503), httpx.Response(204)]
    )
    async with WslVaultClient(endpoint="https://vault.test", max_retries=3) as client:
        await client.policies.delete("p")
    assert route.call_count == 2


async def test_post_retried_on_429_after_retry_after(mock_api: respx.MockRouter) -> None:
    """A 429 refused the request, so even a POST is repeated, after Retry-After."""
    route = mock_api.post("/v1/secret/data/prod/db").mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "1"}),
            httpx.Response(200, json=_WRITE_OK),
        ]
    )
    loop = asyncio.get_running_loop()
    async with WslVaultClient(endpoint="https://vault.test", max_retries=3) as client:
        start = loop.time()
        resp = await client.secrets.put("prod/db", {"k": "v"})
        elapsed = loop.time() - start
    assert resp.version == 2
    assert route.call_count == 2
    assert elapsed >= 1.0


@pytest.mark.parametrize("retry_after", ["60", "9" * 400], ids=["60", "too-large-to-hold"])
async def test_long_retry_after_not_waited_out(
    mock_api: respx.MockRouter, retry_after: str
) -> None:
    route = mock_api.get("/v1/tenants").respond(429, headers={"Retry-After": retry_after})
    async with WslVaultClient(endpoint="https://vault.test", max_retries=3) as client:
        with pytest.raises(VaultApiError) as exc_info:
            await client.tenants.list()
    assert exc_info.value.status_code == 429
    assert route.call_count == 1


async def test_post_retried_when_never_sent(mock_api: respx.MockRouter) -> None:
    """A POST that never left the client is safe to send again."""
    route = mock_api.post("/v1/secret/data/prod/db").mock(
        side_effect=[httpx.ConnectError("connection refused"), httpx.Response(200, json=_WRITE_OK)]
    )
    async with WslVaultClient(endpoint="https://vault.test", max_retries=3) as client:
        resp = await client.secrets.put("prod/db", {"k": "v"})
    assert resp.version == 2
    assert route.call_count == 2


@pytest.mark.parametrize("reset", [True, False], ids=["reset", "closed"])
async def test_post_not_resent_after_the_server_read_it(reset: bool) -> None:
    """A POST the server read may have been applied, however the connection
    failed afterwards: it is not sent again."""
    deliveries = 0

    async def read_then_drop(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal deliveries
        head = await reader.readuntil(b"\r\n\r\n")
        await reader.readexactly(int(re.findall(rb"content-length: *(\d+)", head, re.I)[0]))
        deliveries += 1
        if reset:
            sock = writer.get_extra_info("socket")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        writer.close()

    server = await asyncio.start_server(read_then_drop, "127.0.0.1", 0)
    endpoint = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    async with server, WslVaultClient(endpoint=endpoint, max_retries=3) as client:
        with pytest.raises((httpx.TransportError, VaultConnectionError)):
            await client.secrets.put("prod/db", {"k": "v"})
    assert deliveries == 1


# ---------------------------------------------------------------------------
# MFA login
# ---------------------------------------------------------------------------


async def test_mfa_challenge_then_login_with_mfa(
    client: WslVaultClient, mock_api: respx.MockRouter
) -> None:
    mock_api.post("/v1/auth/api-key").respond(
        200, json={"mfa_required": True, "challenge": "ch-1", "expires_in_seconds": 120}
    )
    verify = mock_api.post("/v1/auth/mfa/totp").respond(
        200,
        json={
            "token": "jwt-after-mfa",
            "expires_at": "2026-01-01T00:00:00Z",
            "tenant_id": "tid-123",
            "policies": ["default"],
        },
    )
    tenants = mock_api.get("/v1/tenants").respond(200, json=[])

    with pytest.raises(VaultMfaRequiredError) as exc_info:
        await client.login_with_api_key("wslv_test_key")
    assert exc_info.value.challenge == "ch-1"
    assert exc_info.value.expires_in_seconds == 120
    assert "ch-1" not in str(exc_info.value)
    assert "ch-1" not in repr(exc_info.value)

    resp = await client.login_with_mfa(exc_info.value.challenge, "123456")
    assert resp.token == "jwt-after-mfa"
    assert json.loads(verify.calls.last.request.content) == {"challenge": "ch-1", "code": "123456"}

    await client.tenants.list()
    assert tenants.calls.last.request.headers["authorization"] == "Bearer jwt-after-mfa"


async def test_login_with_mfa_sent_once(mock_api: respx.MockRouter) -> None:
    """The server spends the challenge on arrival: a retry would hide the lockout."""
    route = mock_api.post("/v1/auth/mfa/totp").respond(429)
    async with WslVaultClient(endpoint="https://vault.test", max_retries=3) as client:
        with pytest.raises(VaultApiError) as exc_info:
            await client.login_with_mfa("ch-1", "000000")
    assert exc_info.value.status_code == 429
    assert route.call_count == 1
