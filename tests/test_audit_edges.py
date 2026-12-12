"""Boundary tests added by the security audit of 2026-12 (see AUDITS.md in
CofferFile). Tests marked *characterization* document the current behaviour
of a point flagged by the audit: update them if the behaviour is hardened.
"""

import pytest
import tink
from cofferfile import AuthenticationError, UnsupportedVersionError

from tinkfile import TinkCryptor, TinkFile

tink.aead.register()
FAST = {"N": 2 ** 10}
KEY = TinkCryptor.derive("test-password", **FAST)[1]


def write_file(path, data=b"0123456789abcdef", tink_key=None, **kwargs):
    with TinkFile(path, "wb", tink_key=tink_key or KEY, **kwargs) as f:
        f.write(data)


# ------------------------------------------------------------------ the key

@pytest.mark.parametrize("bad", ["not json", "{}", "[]", '{"foo": 1}'])
def test_invalid_keysets_are_refused(bad):
    with pytest.raises(tink.TinkError):
        TinkCryptor(tink_key=bad)


def test_none_key_is_refused():
    with pytest.raises(ValueError, match="tink_key"):
        TinkCryptor()


def test_non_string_key_characterization():
    """A non-str key escapes as a raw AttributeError from the JSON parsing
    instead of a ValueError: harmless but not the clearest error."""
    with pytest.raises(AttributeError):
        TinkCryptor(tink_key=12345)


def test_bad_key_does_not_truncate_the_existing_file(tmp_path):
    path = tmp_path / "x.enc"
    write_file(path)
    before = path.read_bytes()
    with pytest.raises(tink.TinkError):
        TinkFile(path, "wb", tink_key="not json")
    assert path.read_bytes() == before


# ------------------------------------------------------------ authentication

def _tamper(path, offset):
    blob = bytearray(path.read_bytes())
    blob[offset] ^= 0x01
    path.write_bytes(bytes(blob))


def test_tampered_payload_fails_authentication(tmp_path):
    path = tmp_path / "x.enc"
    write_file(path, b"A" * 100)
    _tamper(path, 40)  # inside the first encrypted payload
    with pytest.raises(AuthenticationError), TinkFile(path, "rb", tink_key=KEY) as f:
        f.read()


def test_tampered_header_fails_authentication(tmp_path):
    """Since suite 1 the chunk header is the AEAD associated data: flipping
    the format version word fails the authentication."""
    path = tmp_path / "x.enc"
    write_file(path, b"A" * 100)
    _tamper(path, 4)  # format version word of the first chunk header
    with pytest.raises(AuthenticationError), TinkFile(path, "rb", tink_key=KEY) as f:
        f.read()


def test_wrong_key_fails_authentication(tmp_path):
    path = tmp_path / "x.enc"
    write_file(path, b"A" * 100)
    other = TinkCryptor.derive("other-password", **FAST)[1]
    with pytest.raises(AuthenticationError), TinkFile(path, "rb", tink_key=other) as f:
        f.read()


def test_authentication_error_is_also_a_tink_error(tmp_path):
    """Existing ``except TinkError`` clauses keep working."""
    path = tmp_path / "x.enc"
    write_file(path, b"A" * 100)
    _tamper(path, 40)
    with pytest.raises(tink.TinkError), TinkFile(path, "rb", tink_key=KEY) as f:
        f.read()


# ------------------------------------------------------------- derivation

def test_derive_roundtrip_through_a_file(tmp_path):
    """The derived JSON keyset is a usable tink_key."""
    path = tmp_path / "x.enc"
    _salt, keyset = TinkCryptor.derive("pw", salt=b"0" * 16, **FAST)
    with TinkFile(path, "wb", tink_key=keyset) as f:
        f.write(b"round trip")
    with TinkFile(path, "rb", tink_key=keyset) as f:
        assert f.read() == b"round trip"


def test_derive_rejects_an_invalid_cost_floor():
    with pytest.raises(ValueError):
        TinkCryptor.derive("pw", salt=b"0" * 16, N=1)


def test_derive_unknown_profile_is_refused():
    with pytest.raises(UnsupportedVersionError):
        TinkCryptor.derive("pw", profile=99)


def test_derive_rejects_an_empty_password():
    with pytest.raises(ValueError):
        TinkCryptor.derive("", salt=b"0" * 16, **FAST)


def test_derive_accepts_any_caller_salt_length_characterization():
    """Audit finding F-1: a caller-provided salt is used as-is, even empty,
    although the library never generates less than salt_len (16) bytes."""
    empty = TinkCryptor.derive("pw", salt=b"", **FAST)
    tiny = TinkCryptor.derive("pw", salt=b"x", **FAST)
    assert empty[0] == b""
    assert tiny[0] == b"x"
    assert empty[1] != tiny[1]
