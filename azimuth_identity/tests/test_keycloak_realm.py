import asyncio
import json
import threading
from unittest.mock import AsyncMock

import httpx
import pytest
from pytest_httpserver import HTTPServer, RequestMatcher
from pytest_httpserver.httpserver import Request, Response
from pytest_httpx import HTTPXMock

from azimuth_identity.config import settings
from azimuth_identity.keycloak import client, platform, realm
from azimuth_identity.models import v1alpha1 as api


@pytest.mark.parametrize("create_status", [201, 409])
async def test_missing_realm_is_created_and_configured(
    httpx_mock: HTTPXMock, create_status: int
) -> None:
    """A concurrent creator may win between the first GET and the POST."""
    admin = f"{settings.keycloak.base_url}/admin/realms"
    url = f"{admin}/tenant"
    httpx_mock.add_response(
        method="POST",
        url=f"{settings.keycloak.base_url}/realms/master/protocol/openid-connect/token",
        json={"access_token": "valid"},
    )
    httpx_mock.add_response(method="GET", url=url, status_code=404)
    httpx_mock.add_response(
        method="POST",
        url=f"{admin}/",
        match_json={"realm": "tenant"},
        status_code=create_status,
    )
    httpx_mock.add_response(
        method="GET", url=url, json={"realm": "tenant", "enabled": False}
    )
    httpx_mock.add_response(
        method="PUT",
        url=url,
        match_json={"realm": "tenant", "enabled": True, "sslRequired": "external"},
        status_code=204,
    )

    await client.init()
    try:
        await realm.ensure_realm("tenant")
    finally:
        await client.close()


@pytest.fixture
def existing_realm() -> dict[str, object]:
    """Representative settings and resources belonging to an existing tenant."""
    return {
        "id": "existing-tenant-id",
        "realm": "tenant",
        "enabled": True,
        "sslRequired": "external",
        "loginTheme": "custom-theme",
        "accessTokenLifespan": 900,
        "attributes": {"custom.setting": "preserve"},
        "identityProviders": [
            {"alias": "existing-idp", "config": {"clientId": "existing-client"}}
        ],
        "clients": [
            {
                "id": "existing-console-id",
                "clientId": "caas-test.console",
                "redirectUris": ["https://console.example.com/callback"],
            }
        ],
    }


@pytest.fixture
def realm_url(httpx_mock: HTTPXMock) -> str:
    httpx_mock.add_response(
        method="POST",
        url=f"{settings.keycloak.base_url}/realms/master/protocol/openid-connect/token",
        json={"access_token": "valid"},
    )
    return f"{settings.keycloak.base_url}/admin/realms/tenant"


@pytest.mark.parametrize(
    ("ssl_required", "expected_ssl"), [(True, "external"), (False, "none")]
)
async def test_existing_configured_realm_is_unchanged_on_reconcile(
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
    existing_realm: dict[str, object],
    realm_url: str,
    ssl_required: bool,
    expected_ssl: str,
) -> None:
    """Upgrading and repeated reconciliation must not import or rewrite a tenant."""
    monkeypatch.setattr(settings.keycloak, "ssl_required", ssl_required)
    existing_realm["sslRequired"] = expected_ssl
    httpx_mock.add_response(
        method="GET", url=realm_url, json=existing_realm, is_reusable=True
    )

    await client.init()
    try:
        await realm.ensure_realm("tenant")
        await realm.ensure_realm("tenant")
    finally:
        await client.close()

    assert len(httpx_mock.get_requests(method="GET", url=realm_url)) == 2
    assert not httpx_mock.get_requests(method="PUT")
    assert not httpx_mock.get_requests(
        method="POST", url=f"{settings.keycloak.base_url}/admin/realms/"
    )


@pytest.mark.parametrize(
    ("ssl_required", "expected_ssl"), [(True, "external"), (False, "none")]
)
async def test_existing_realm_update_preserves_tenant_configuration(
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
    existing_realm: dict[str, object],
    realm_url: str,
    ssl_required: bool,
    expected_ssl: str,
) -> None:
    """Only the previously managed enabled/SSL fields change when correcting drift."""
    monkeypatch.setattr(settings.keycloak, "ssl_required", ssl_required)
    existing_realm.update(
        enabled=False, sslRequired="none" if ssl_required else "external"
    )
    httpx_mock.add_response(method="GET", url=realm_url, json=existing_realm)
    httpx_mock.add_response(
        method="PUT",
        url=realm_url,
        match_json=existing_realm | {"enabled": True, "sslRequired": expected_ssl},
        status_code=204,
    )

    await client.init()
    try:
        await realm.ensure_realm("tenant")
    finally:
        await client.close()

    assert not httpx_mock.get_requests(
        method="POST", url=f"{settings.keycloak.base_url}/admin/realms/"
    )


@pytest.mark.parametrize("status", [403, 429, 500])
async def test_realm_lookup_failure_does_not_attempt_creation(
    httpx_mock: HTTPXMock, realm_url: str, status: int
) -> None:
    """Permissions, rate limits and server failures must not look like absence."""
    httpx_mock.add_response(method="GET", url=realm_url, status_code=status)

    await client.init()
    try:
        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            await realm.ensure_realm("tenant")
        assert exc_info.value.response.status_code == status
    finally:
        await client.close()


@pytest.mark.parametrize("status", [400, 403, 500])
async def test_realm_creation_failure_is_propagated(
    httpx_mock: HTTPXMock, realm_url: str, status: int
) -> None:
    """Only a concurrent creator's conflict may be ignored after an initial 404."""
    httpx_mock.add_response(method="GET", url=realm_url, status_code=404)
    httpx_mock.add_response(
        method="POST",
        url=f"{settings.keycloak.base_url}/admin/realms/",
        match_json={"realm": "tenant"},
        status_code=status,
    )

    await client.init()
    try:
        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            await realm.ensure_realm("tenant")
        assert exc_info.value.response.status_code == status
    finally:
        await client.close()


async def test_existing_realm_does_not_block_platform_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hold duplicate imports open, sharing one real HTTP connection with cleanup."""
    first_request = threading.Event()
    release_import = threading.Event()

    def handle_realm(request: Request) -> Response:
        first_request.set()
        if request.method == "POST":
            release_import.wait(timeout=5)
            return Response(status=409)
        return Response(
            '{"enabled":true,"sslRequired":"external"}', content_type="application/json"
        )

    appliance = api.Platform.model_validate(
        {
            "apiVersion": f"{settings.api_group}/v1alpha1",
            "kind": "Platform",
            "metadata": {"name": "caas-test", "namespace": "tenant"},
            "spec": {"realmName": "tenant"},
        }
    )
    with HTTPServer(threaded=True) as server:
        server.expect_request("/token", method="POST").respond_with_json(
            {"access_token": "valid"}
        )
        server.expect_request("/tenant", method="GET").respond_with_handler(
            handle_realm
        )
        server.expect_request("/", method="POST").respond_with_handler(handle_realm)
        server.expect_request("/tenant/clients", method="GET").respond_with_json(
            [{"clientId": "caas-test.console", "id": "console"}]
        )
        server.expect_request(
            "/tenant/clients/console", method="DELETE"
        ).respond_with_data(status=204)
        async with httpx.AsyncClient(
            base_url=server.url_for("/"),
            limits=httpx.Limits(max_connections=1),
            timeout=httpx.Timeout(10.0, pool=1.0),
        ) as http:
            http.auth = client.Auth(http, server.url_for("/token"))
            monkeypatch.setattr(client, "kc_client", http)
            reconcile = asyncio.create_task(realm.ensure_realm("tenant"))
            try:
                assert await asyncio.to_thread(first_request.wait, 3)
                await platform.prune_platform_service_clients(
                    "tenant", appliance, all=True
                )
            finally:
                release_import.set()
                await reconcile
        server.assert_request_made(RequestMatcher("/", method="POST"), count=0)
        server.assert_request_made(
            RequestMatcher("/tenant/clients/console", method="DELETE"), count=1
        )


@pytest.fixture
def identity_provider_realm(monkeypatch: pytest.MonkeyPatch) -> api.Realm:
    """Keep the first-login flow outside the IdP configuration tests."""
    monkeypatch.setattr(
        realm,
        "_ensure_idp_first_login_flow",
        AsyncMock(return_value="azimuth first login"),
    )
    return api.Realm.model_validate(
        {
            "apiVersion": f"{settings.api_group}/v1alpha1",
            "kind": "Realm",
            "metadata": {"name": "tenant", "namespace": "tenant"},
            "spec": {"tenancy_id": "tenant-1"},
        }
    )


@pytest.mark.parametrize(
    ("exists", "admin_mapping"),
    [(False, None), (True, None), (True, "false"), (True, "true")],
    ids=["new", "missing-policy", "disabled-policy", "enabled-policy"],
)
async def test_managed_identity_provider_allows_admin_mapping(
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
    realm_url: str,
    identity_provider_realm: api.Realm,
    exists: bool,
    admin_mapping: str | None,
) -> None:
    """Set the policy before mappers, preserve existing settings, and converge."""
    alias = settings.dex.keycloak_client_alias
    collection_url = f"{realm_url}/identity-provider/instances"
    idp_url = f"{collection_url}/{alias}"
    provider = None
    if exists:
        provider = {
            "internalId": "existing-idp-id",
            "alias": alias,
            "config": {"site.setting": "preserve"},
        }
        if admin_mapping is not None:
            provider["config"]["allowAdminRoleMapping"] = admin_mapping
    writes = []

    def handle_idp(request: httpx.Request) -> httpx.Response:
        nonlocal provider
        if request.method == "GET":
            return httpx.Response(404 if provider is None else 200, json=provider)
        assert request.method == ("POST" if provider is None else "PUT")
        provider = json.loads(request.content)
        assert provider["alias"] == alias
        writes.append(request)
        return httpx.Response(201 if request.method == "POST" else 204)

    httpx_mock.add_callback(handle_idp, url=idp_url, is_reusable=True)
    httpx_mock.add_callback(
        handle_idp, method="POST", url=collection_url, is_optional=True
    )

    async def require_admin_mapping(*args) -> None:
        assert provider is not None
        assert provider["config"]["allowAdminRoleMapping"] == "true"

    group_mapper = AsyncMock(side_effect=require_admin_mapping)
    federated_mapper = AsyncMock(side_effect=require_admin_mapping)
    monkeypatch.setattr(realm, "_ensure_idp_group_mapper", group_mapper)
    monkeypatch.setattr(realm, "_ensure_idp_federated_id_mapper", federated_mapper)

    await client.init()
    try:
        for _ in range(2):
            await realm.ensure_identity_provider(
                identity_provider_realm,
                "tenant",
                {"id": "dex-client", "secret": "dex-secret"},
            )
    finally:
        await client.close()

    assert len(writes) == 1
    assert writes[0].method == ("PUT" if exists else "POST")
    assert provider["config"]["allowAdminRoleMapping"] == "true"
    group_mapper.assert_any_await(
        identity_provider_realm,
        f"/tenant/identity-provider/instances/{alias}",
        "realm-admin",
        settings.keycloak.admins_group_name,
    )
    federated_mapper.assert_awaited()
    if exists:
        assert provider["internalId"] == "existing-idp-id"
        assert provider["config"]["site.setting"] == "preserve"


@pytest.mark.parametrize("exists", [False, True], ids=["create", "update"])
async def test_identity_provider_write_failure_stops_mapper_creation(
    httpx_mock: HTTPXMock,
    monkeypatch: pytest.MonkeyPatch,
    realm_url: str,
    identity_provider_realm: api.Realm,
    exists: bool,
) -> None:
    """Do not create mappers when configuring the managed IdP is forbidden."""
    alias = settings.dex.keycloak_client_alias
    collection_url = f"{realm_url}/identity-provider/instances"
    idp_url = f"{collection_url}/{alias}"
    httpx_mock.add_response(
        method="GET",
        url=idp_url,
        status_code=200 if exists else 404,
        json={"alias": alias, "config": {}},
    )
    httpx_mock.add_response(
        method="PUT" if exists else "POST",
        url=idp_url if exists else collection_url,
        status_code=403,
    )
    group_mapper = AsyncMock()
    federated_mapper = AsyncMock()
    monkeypatch.setattr(realm, "_ensure_idp_group_mapper", group_mapper)
    monkeypatch.setattr(realm, "_ensure_idp_federated_id_mapper", federated_mapper)

    await client.init()
    try:
        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            await realm.ensure_identity_provider(
                identity_provider_realm,
                "tenant",
                {"id": "dex-client", "secret": "dex-secret"},
            )
        assert exc_info.value.response.status_code == 403
    finally:
        await client.close()

    group_mapper.assert_not_awaited()
    federated_mapper.assert_not_awaited()
