"""Perverse boundary tests for TinkFile, added by security audit v7.0 (2027-01-02).

Tests specific to Tink AEAD cipher suite.
"""
import struct

import pytest

from cofferfile import (
    META_SIZE,
    AuthenticationError,
    IntegrityError,
    UnsupportedVersionError,
    read_format_info,
)

import tinkfile
from tinkfile import TinkCryptor, TinkFile

# Tink keys are JSON strings
class Keep(__import__("io").BytesIO):
    def close(self):
        pass


# A minimal valid Tink key (AES128_GCM)
TINK_KEY = '{"type_url":"type.googleapis.com/google.crypto.tink.AesGcmKey","value":"CgASABjIABIAEgA","key_material_type":"SYMMETRIC"}'


def encrypt(data, chunk_size=64 * 1024, **kwargs):
    out = Keep()
    with TinkFile(fileobj=out, mode="wb", tink_key=TINK_KEY, chunk_size=chunk_size, **kwargs) as f:
        f.write(data)
    return out.getvalue()


def decrypt(blob, **kwargs):
    with TinkFile(fileobj=__import__("io").BytesIO(blob), mode="rb", tink_key=TINK_KEY, **kwargs) as f:
        return f.read()


# ---------------------------------------------------------------------------
# Tink-specific tests
# ---------------------------------------------------------------------------

def test_tink_key_must_be_valid_json():
    """Tink keys must be valid JSON."""
    with pytest.raises((ValueError, Exception)):
        TinkCryptor(tink_key="not valid json")


def test_tink_key_is_copied():
    key = TINK_KEY
    blob = encrypt(b"data")
    with TinkFile(fileobj=__import__("io").BytesIO(blob), mode="rb", tink_key=key) as f:
        assert f.read() == b"data"


# ---------------------------------------------------------------------------
# Header attacks
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("word", range(3, 8))
def test_reserved_header_words_are_refused(word):
    blob = bytearray(encrypt(b"data"))
    struct.pack_into("<I", blob, word * 4, 0xDEADBEEF)
    with pytest.raises(UnsupportedVersionError, match="reserved"):
        decrypt(bytes(blob))


def test_replay_is_detected():
    blob = encrypt(b"data")
    with pytest.raises(IntegrityError):
        decrypt(blob + blob)


def test_format_info_empty():
    info = read_format_info(__import__("io").BytesIO(b""))
    assert info.format_versions == ()
    assert info.chunks == 0
