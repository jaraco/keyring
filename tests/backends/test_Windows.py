import sys

import pytest

import keyring.backends.Windows
from keyring.testing.backend import UNICODE_CHARS, BackendBasicTests


@pytest.mark.skipif(
    not keyring.backends.Windows.WinVaultKeyring.viable, reason="Needs Windows"
)
class TestWinVaultKeyring(BackendBasicTests):
    def tearDown(self):
        # clean up any credentials created
        for cred in self.credentials_created:
            try:
                self.keyring.delete_password(*cred)
            except Exception as e:  # noqa: BLE001
                print(e, file=sys.stderr)

    def init_keyring(self):
        return keyring.backends.Windows.WinVaultKeyring()

    def set_utf8_password(self, service, username, password):
        """
        Write a UTF-8 encoded password using win32ctypes primitives
        """
        from ctypes import c_char, cast, create_string_buffer, sizeof

        from win32ctypes.core import _authentication as auth
        from win32ctypes.core.ctypes._common import LPBYTE

        credential = dict(
            Type=1,
            TargetName=service,
            UserName=username,
            CredentialBlob=password,
            Comment="Stored using python-keyring",
            Persist=3,
        )

        c_cred = auth.CREDENTIAL.fromdict(credential, 0)
        blob_data = create_string_buffer(password.encode("utf-8"))
        c_cred.CredentialBlobSize = sizeof(blob_data) - sizeof(c_char)
        c_cred.CredentialBlob = cast(blob_data, LPBYTE)
        c_cred_pointer = auth.PCREDENTIAL(c_cred)
        auth._CredWrite(c_cred_pointer, 0)

        self.credentials_created.add((service, username))

    def test_long_password_nice_error(self):
        self.keyring.set_password('system', 'user', 'x' * 512 * 2)

    def test_read_utf8_password(self):
        """
        Write a UTF-8 encoded credential and make sure it can be read back correctly.
        """
        service = "keyring-utf8-test"
        username = "keyring"
        password = "utf8-test" + UNICODE_CHARS

        self.set_utf8_password(service, username, password)
        assert self.keyring.get_password(service, username) == password


def test_get_credential_defaults_username_to_none(monkeypatch):
    """
    WinVaultKeyring.get_credential should default username to None and
    avoid querying a compound None@service target (#688).
    """
    targets = []
    stored = {
        'service-with-user': keyring.backends.Windows.DecodingCredential(
            UserName='alice',
            CredentialBlob='s3cret'.encode('utf-16'),
        ),
        'bob@service-with-user': keyring.backends.Windows.DecodingCredential(
            UserName='bob',
            CredentialBlob='other'.encode('utf-16'),
        ),
        'service-empty-user': keyring.backends.Windows.DecodingCredential(
            UserName=None,
            CredentialBlob='legacy'.encode('utf-16'),
        ),
    }

    def fake_read(self, target):
        targets.append(target)
        return stored.get(target)

    monkeypatch.setattr(
        keyring.backends.Windows.WinVaultKeyring, '_read_credential', fake_read
    )
    kr = keyring.backends.Windows.WinVaultKeyring()

    assert kr.get_credential('service-without-user') is None
    assert targets == ['service-without-user']

    targets.clear()
    assert kr.get_credential('service-without-user', None) is None
    assert targets == ['service-without-user']

    targets.clear()
    cred = kr.get_credential('service-with-user')
    assert cred is not None
    assert (cred.username, cred.password) == ('alice', 's3cret')
    assert targets == ['service-with-user']

    targets.clear()
    cred_bob = kr.get_credential('service-with-user', 'bob')
    assert cred_bob is not None
    assert (cred_bob.username, cred_bob.password) == ('bob', 'other')
    assert targets == ['service-with-user', 'bob@service-with-user']

    targets.clear()
    assert kr.get_password('service-empty-user', '') == 'legacy'
    assert targets == ['service-empty-user']


@pytest.mark.skipif('sys.platform != "win32"')
def test_winvault_always_viable():
    """
    The WinVault backend should always be viable on Windows.
    """
    assert keyring.backends.Windows.WinVaultKeyring.viable
