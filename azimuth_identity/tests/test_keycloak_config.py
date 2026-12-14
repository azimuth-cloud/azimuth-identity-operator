import inspect
import os
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from pydantic import ValidationError

from azimuth_identity.config import Configuration, KeycloakConfig, settings
from azimuth_identity.keycloak import client as keycloak_client


@pytest.fixture
def legacy_config_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An existing deployment's configuration, without the new pool option."""
    for name in tuple(os.environ):
        if name.startswith("AZIMUTH_IDENTITY"):
            monkeypatch.delenv(name)
    path = tmp_path / "identity-operator.yaml"
    path.write_text(
        """\
dex:
  host: dex.tenant.example.com
  ingressAuthUrl: https://azimuth.example.com/verify/
keycloak:
  baseUrl: https://keycloak.example.com/
  clientId: existing-operator
  clientRealm: existing-admin-realm
  username: existing-admin
  password: test-password
  sslRequired: false
  adminsGroupName: existing-admins
  platformUsersGroupName: existing-platform-users
"""
    )
    return path


async def test_existing_yaml_keeps_configuration_and_httpx_defaults(
    legacy_config_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An upgrade needs no values migration and keeps the previous pool limits."""
    configured = Configuration(_path=legacy_config_path)
    assert configured.dex.host == "dex.tenant.example.com"
    assert configured.dex.ingress_auth_url == "https://azimuth.example.com/verify/"
    assert configured.keycloak.base_url == "https://keycloak.example.com"
    assert configured.keycloak.client_id == "existing-operator"
    assert configured.keycloak.client_realm == "existing-admin-realm"
    assert configured.keycloak.username == "existing-admin"
    assert configured.keycloak.password == "test-password"
    assert configured.keycloak.ssl_required is False
    assert configured.keycloak.admins_group_name == "existing-admins"
    assert configured.keycloak.platform_users_group_name == "existing-platform-users"

    previous_limits = inspect.signature(httpx.AsyncClient).parameters["limits"].default
    monkeypatch.setattr(settings, "keycloak", configured.keycloak)
    monkeypatch.setattr(keycloak_client, "kc_client", None)
    with patch.object(httpx, "AsyncClient", wraps=httpx.AsyncClient) as constructor:
        await keycloak_client.init()
        try:
            assert constructor.call_args.kwargs["limits"] == previous_limits
        finally:
            await keycloak_client.close()


def test_pool_limit_can_be_set_with_environment_variable(
    legacy_config_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Existing file-based deployments can opt in through the normal env prefix."""
    monkeypatch.setenv("AZIMUTH_IDENTITY__KEYCLOAK__MAX_CONNECTIONS", "200")
    configured = Configuration(_path=legacy_config_path)
    assert configured.keycloak.max_connections == 200


@pytest.mark.parametrize("limit", [0, -1])
def test_invalid_pool_limit_rejected(legacy_config_path: Path, limit: int) -> None:
    config = Configuration(_path=legacy_config_path).keycloak.model_dump(by_alias=True)
    with pytest.raises(ValidationError, match="greater than 0"):
        KeycloakConfig.model_validate(config | {"maxConnections": limit})


def test_single_connection_pool_is_valid(legacy_config_path: Path) -> None:
    config = Configuration(_path=legacy_config_path).keycloak.model_dump(by_alias=True)
    configured = KeycloakConfig.model_validate(config | {"maxConnections": 1})
    assert configured.max_connections == 1
