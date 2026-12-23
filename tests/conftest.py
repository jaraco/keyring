from unittest import mock

import pytest

from keyring.backends import null


@pytest.fixture(scope="function")
def nullbackend(monkeypatch):
    """returns a minimal null.Keyring instance, you can patch

    Eg.
        def test_me(nullbackend):
           nullbackend.get_password = lambda _u, _v: "hurra!"
           assert keyring.core.get_password("X", "Y") == "hurra!"
    """

    class NullBackend(null.Keyring):
        def set_password(self, service: str, username: str, password: str) -> None:
            pass

    obj = NullBackend()
    with mock.patch("keyring.core.get_keyring", return_value=obj):
        yield obj
