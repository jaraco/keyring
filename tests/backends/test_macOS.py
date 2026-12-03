from types import SimpleNamespace

import pytest

import keyring
from keyring import credentials
from keyring.backends import macOS
from keyring.errors import KeyringError, KeyringLocked
from keyring.testing.backend import BackendBasicTests


@pytest.mark.skipif(
    not keyring.backends.macOS.Keyring.viable,
    reason="macOS backend not viable",
)
class Test_macOSKeychain(BackendBasicTests):
    def init_keyring(self):
        return macOS.Keyring()


class ApiError(Exception):
    pass


class ApiKeychainDenied(ApiError):
    pass


class ApiNotFound(ApiError):
    pass


def fake_api(find_generic_credential):
    return SimpleNamespace(
        find_generic_credential=find_generic_credential,
        Error=ApiError,
        KeychainDenied=ApiKeychainDenied,
        NotFound=ApiNotFound,
    )


def test_get_credential_without_username(monkeypatch):
    backend = macOS.Keyring()
    monkeypatch.setattr(
        macOS,
        "api",
        fake_api(lambda keychain, service: ("alice", "secret")),
        raising=False,
    )

    credential = backend.get_credential("service", None)

    assert isinstance(credential, credentials.SimpleCredential)
    assert credential.username == "alice"
    assert credential.password == "secret"


def test_get_credential_without_username_not_found(monkeypatch):
    def not_found(keychain, service):
        raise ApiNotFound("missing")

    monkeypatch.setattr(
        macOS, "api", fake_api(not_found), raising=False
    )

    assert macOS.Keyring().get_credential("service", None) is None


def test_get_credential_without_username_keychain_denied(monkeypatch):
    def denied(keychain, service):
        raise ApiKeychainDenied("denied")

    monkeypatch.setattr(macOS, "api", fake_api(denied), raising=False)

    with pytest.raises(KeyringLocked):
        macOS.Keyring().get_credential("service", None)


def test_get_credential_without_username_api_error(monkeypatch):
    def failed(keychain, service):
        raise ApiError("failed")

    monkeypatch.setattr(macOS, "api", fake_api(failed), raising=False)

    with pytest.raises(KeyringError):
        macOS.Keyring().get_credential("service", None)


def test_get_credential_with_username_uses_get_password(monkeypatch):
    backend = macOS.Keyring()
    monkeypatch.setattr(backend, "get_password", lambda service, username: "secret")
    monkeypatch.setattr(
        macOS,
        "api",
        fake_api(lambda keychain, service: pytest.fail("unexpected generic lookup")),
        raising=False,
    )

    credential = backend.get_credential("service", "alice")

    assert isinstance(credential, credentials.SimpleCredential)
    assert credential.username == "alice"
    assert credential.password == "secret"
