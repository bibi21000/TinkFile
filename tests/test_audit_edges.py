"""Boundary tests added by the security audit of 2026-12 (see AUDITS.md in
CofferFile). Tests marked *characterization* document the current behaviour
of a point flagged by the audit: update them if the behaviour is hardened.
"""

import pytest
import tink
from cofferfile import AuthenticationError, UnsupportedVersionError

from tinkfile import TinkCryptor, TinkFile

tink.aead.register()
FAST = {"N": 2 ** 10, "allow_weak": True}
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


def test_non_string_key_is_refused():
    """Audit finding T-1, fixed: a non-str key raises a clean ValueError
    instead of a raw AttributeError from the JSON parsing."""
    with pytest.raises(ValueError, match="tink_key"):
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
    with pytest.raises(UnsupportedVersionError), TinkFile(path, "rb", tink_key=KEY) as f:
        f.read()


def test_tampered_header_fails_authentication(tmp_path):
    """Since suite 1 the chunk header is the AEAD associated data: flipping a reserved word of the first chunk header fails the authentication.
    path = tmp_path / "x.enc"
    write_file(path, b"A" * 100)
    _tamper(path, 12)  # first reserved word of the first chunk header
    with pytest.raises(UnsupportedVersionError), TinkFile(path, "rb", tink_key=KEY) as f:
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


def test_derive_refuses_short_caller_salts():
    """Audit finding F-1, fixed: a caller-supplied salt must be bytes-like
    and at least salt_len (16) bytes long."""
    with pytest.raises(ValueError, match="salt must be at least 16 bytes, not 0"):
        TinkCryptor.derive("pw", salt=b"", **FAST)
    with pytest.raises(ValueError, match="salt must be at least 16 bytes, not 1"):
        TinkCryptor.derive("pw", salt=b"x", **FAST)
    with pytest.raises(TypeError, match="salt must be bytes, not str"):
        TinkCryptor.derive("pw", salt="0" * 16, **FAST)
    derived = TinkCryptor.derive("pw", salt=b"0" * 16, **FAST)
    assert derived[0] == b"0" * 16


def test_derive_floors_weak_scrypt_cost_overrides():
    """Audit findings F-2 and v2-C-3, fixed: an explicit scrypt cost override is
    refused below the weakest frozen profile (N >= 2**14, r >= 8, p >= 1) instead of
    silently deriving a weak key; ``allow_weak=True`` accepts it on purpose."""
    salt = b"0" * 16
    for kw, match in (
        (dict(N=512), "N=512"),
        (dict(N=2 ** 10), "N=1024"),          # the former floor was too low
        (dict(N=2 ** 14, r=4), "r=4"),
        (dict(N=2 ** 14, p=0), "p=0"),
    ):
        with pytest.raises(ValueError, match=f"Invalid KDF cost: {match}"):
            TinkCryptor.derive("pw", salt=salt, **kw)
    assert TinkCryptor.derive("pw", salt=salt, N=2 ** 14)[1]            # at the floor
    assert TinkCryptor.kdf_floors() == {"N": 2 ** 14, "r": 8, "p": 1}
    assert TinkCryptor.derive("pw", salt=salt, N=2 ** 10, allow_weak=True)[1]
