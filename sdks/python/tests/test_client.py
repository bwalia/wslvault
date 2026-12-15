"""Tests for WslVaultClient core behaviour: auth, retries, error mapping."""

from __future__ import annotations

import httpx
import pytest
import respx

from wslvault.client import WslVaultClient
from wslvault.exceptions import (
    VaultApiError,
    VaultAuthError,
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
