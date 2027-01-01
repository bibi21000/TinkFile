"""TinkFile-specific legacy-format boundary and migration-policy tests.

A valid suite-0 ciphertext can still be replayed when allow_legacy=True.
These tests make the compatibility/security trade-off explicit and verify
that strict readers reject legacy chunks at stream boundaries.
"""
import io

import pytest

from cofferfile import LegacyFormatError
from tinkfile import TinkCryptor, TinkFile

class KeepOpenBytesIO(io.BytesIO):
    def close(self):
        pass


KEY = TinkCryptor.derive(
    "legacy-policy-test-key", N=2**10, allow_weak=True
)[1]


def _encrypted(data, format_version, *, legacy_suite=False, monkeypatch=None):
    stream = KeepOpenBytesIO()
    if legacy_suite:
        # Reproduce the old Tink cipher suite: no chunk-header AAD.
        assert monkeypatch is not None
        monkeypatch.setattr(TinkCryptor, "SUITE_VERSION", 0)
    try:
        with TinkFile(
            fileobj=stream,
            mode="wb",
            tink_key=KEY,
            format_version=format_version,
        ) as encrypted:
            encrypted.write(data)
    finally:
        if legacy_suite:
            monkeypatch.setattr(TinkCryptor, "SUITE_VERSION", 1)
    return stream.getvalue()


@pytest.mark.parametrize(
    ("legacy_first", "expected"),
    [
        (True, b"legacy-prefix" + b"authenticated-stream"),
        (False, b"authenticated-stream" + b"legacy-suffix"),
    ],
)
def test_legacy_chunks_are_accepted_at_stream_boundaries_by_compat_mode(
    legacy_first, expected, monkeypatch
):
    """Compatibility mode accepts a valid legacy stream before or after v1."""
    legacy = _encrypted(
        b"legacy-prefix" if legacy_first else b"legacy-suffix",
        0,
        legacy_suite=True,
        monkeypatch=monkeypatch,
    )
    current = _encrypted(b"authenticated-stream", 1)
    blob = legacy + current if legacy_first else current + legacy

    with TinkFile(fileobj=io.BytesIO(blob), mode="rb", tink_key=KEY,
            allow_legacy=True) as reader:
        assert reader.read() == expected


@pytest.mark.parametrize("legacy_first", [True, False])
def test_strict_reader_rejects_legacy_stream_at_stream_boundaries(legacy_first, monkeypatch):
    """allow_legacy=False prevents legacy replay/splicing in either position."""
    legacy = _encrypted(b"legacy-data", 0, legacy_suite=True, monkeypatch=monkeypatch)
    current = _encrypted(b"authenticated-stream", 1)
    blob = legacy + current if legacy_first else current + legacy

    with TinkFile(
        fileobj=io.BytesIO(blob),
        mode="rb",
        tink_key=KEY,
        allow_legacy=False,
    ) as reader:
        with pytest.raises(LegacyFormatError):
            reader.read()
