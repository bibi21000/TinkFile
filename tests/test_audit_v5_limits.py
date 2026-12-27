"""Boundary and adversarial tests added by the audit v5.0 (Claude Sonnet 5.5, 2026-12-18).

Conventions
-----------
* Plain tests pin a guarantee (boundaries of the format, integrity of the stream).
* ``known_risk`` tests *characterize* a behavior the audit reports as a risk but
  that is by design today. They fail the day the behavior changes: update the test
  and AUDITS.md together.
* ``xfail(strict=True)`` tests (none today) state the *desired* behavior of an open finding.
  They turn into a failure (XPASS) when the finding is fixed: remove the marker then.
  v5-2, v5-4 and v5-10 were fixed in cofferfile 2.0.2 (which TinkFile requires): their tests are
  plain tests.

Run only these tests: ``pytest tests/test_audit_v5_limits.py --no-cov``.
"""
import gc
import hashlib
import io
import os
import random
import stat
import struct
import tarfile
import threading
import tracemalloc
import warnings

import pytest
from cofferfile import (
    META_SIZE,
    UnpatchedTarfileWarning,
    read_format_info,
)
from cofferfile.errors import (
    AuthenticationError,
    CofferError,
    IntegrityError,
    LegacyFormatError,
    TruncatedError,
    UnsafeExtractionError,
    UnsupportedVersionError,
)

import tinkfile
from tinkfile import MAX_CHUNK_SIZE, TinkCryptor, TinkFile

# A cheap key (N=2**10, below the floor: tests only, hence allow_weak=True).
KEY = TinkCryptor.derive("audit v5 boundary key", N=2 ** 10, allow_weak=True)[1]
OTHER_KEY = TinkCryptor.derive("audit v5 other key", N=2 ** 10, allow_weak=True)[1]

# RAW AES-256-GCM keyset (what derive() makes): 12 bytes nonce + 16 bytes tag, plus the 26
# bytes of the version 1 chunk header (version, stream id, counter, flags) in the plaintext.
CHUNK_OVERHEAD = 12 + 16 + 26
RESERVED_BYTES = range(12, 32)   # header words 3..7: written as 0, refused when not 0 (cofferfile 2.0.2)


@pytest.fixture
def fast_cryptor(monkeypatch):
    """The exhaustive tests open thousands of files: skip the entry point lookup (about 6 ms per
    open() with 200 installed distributions, finding v5-9). The lookup itself is covered by
    every other test of the suite."""
    monkeypatch.setattr(TinkFile, "cryptor_factory", classmethod(lambda cls, name=None: TinkCryptor))


class Keep(io.BytesIO):
    """A BytesIO which survives close(), to read back what a TinkFile wrote."""

    def close(self):
        pass


def encrypt(data, chunk_size=64, key=KEY, **kwargs):
    out = Keep()
    with TinkFile(fileobj=out, mode="wb", tink_key=key, chunk_size=chunk_size, **kwargs) as f:
        f.write(data)
    return out.getvalue()


def decrypt(blob, key=KEY, **kwargs):
    with TinkFile(fileobj=io.BytesIO(blob), mode="rb", tink_key=key, **kwargs) as f:
        return f.read()


def split_chunks(blob):
    """The chunks (header included) of a file, as a list of bytes."""
    chunks, pos = [], 0
    while pos < len(blob):
        size = struct.unpack_from("<I", blob, pos)[0]
        chunks.append(blob[pos:pos + META_SIZE + size])
        pos += META_SIZE + size
    return chunks


# ----------------------------------------------------------------------------------------
# Size boundaries of the format
# ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("plain_size", [1, 2, 63, 64, 65, 4096])
def test_max_chunk_size_is_inclusive_and_overhead_is_54_bytes(plain_size):
    """``max_chunk_size`` must be >= chunk_size + 54 for a keyset made by derive().

    The reader accepts a chunk of exactly ``max_chunk_size`` bytes and refuses one more.
    """
    blob = encrypt(b"x" * plain_size, chunk_size=plain_size)
    encrypted = struct.unpack_from("<I", blob, 0)[0]
    assert encrypted == plain_size + CHUNK_OVERHEAD
    assert decrypt(blob, max_chunk_size=encrypted) == b"x" * plain_size
    with pytest.raises(ValueError, match="too large"):
        decrypt(blob, max_chunk_size=encrypted - 1)


@pytest.mark.parametrize("size", [MAX_CHUNK_SIZE + 1, 2 ** 31, 2 ** 32 - 1])
def test_header_announcing_more_than_the_limit_is_refused_before_the_payload(size):
    header = struct.pack("<8I", size, 1, 1, 0, 0, 0, 0, 0)
    with pytest.raises(ValueError, match="too large"):
        decrypt(header)           # not even one byte of payload is needed to refuse


def test_header_announcing_exactly_the_limit_waits_for_the_payload():
    header = struct.pack("<8I", MAX_CHUNK_SIZE, 1, 1, 0, 0, 0, 0, 0)
    with pytest.raises(TruncatedError):
        decrypt(header + b"\0" * 100)


def test_writer_chunk_size_upper_bound_is_inclusive():
    """A file we write must be readable with the default max_chunk_size (64 MiB)."""
    half = MAX_CHUNK_SIZE // 2
    TinkFile(fileobj=Keep(), mode="wb", tink_key=KEY, chunk_size=half, write_buffer_size=1024).abort()
    with pytest.raises(ValueError, match="maximum"):
        TinkFile(fileobj=Keep(), mode="wb", tink_key=KEY, chunk_size=half + 1)


@pytest.mark.parametrize("plain_size, chunks", [
    (0, 1), (1, 2), (63, 2), (64, 2), (65, 3), (128, 3), (129, 4)])
def test_chunk_count_is_ceil_division_plus_one_end_marker(plain_size, chunks):
    """chunk_size=64: ceil(n / 64) data chunks, plus the end-of-stream marker (an empty
    plaintext is the marker alone, so a new file is never empty)."""
    assert read_format_info(io.BytesIO(encrypt(bytes(plain_size), chunk_size=64))).chunks == chunks


def test_empty_plaintext_is_one_authenticated_marker_and_reads_back_empty():
    blob = encrypt(b"")
    assert len(blob) == META_SIZE + CHUNK_OVERHEAD
    assert decrypt(blob) == b""


@pytest.mark.parametrize("size", [0, 1, 4, 31])
def test_zero_byte_and_partial_header_files_are_truncated_not_empty(size):
    """A file cut to 0 bytes must not pass for an empty file."""
    real = encrypt(b"important data " * 10)
    with pytest.raises(TruncatedError):
        decrypt(real[:size], allow_legacy=False)


def test_header_only_with_size_zero_fails_authentication():
    with pytest.raises(AuthenticationError):
        decrypt(struct.pack("<8I", 0, 1, 1, 0, 0, 0, 0, 0))


@pytest.mark.parametrize("fmt, suite", [
    (2, 1), (255, 1), (2 ** 32 - 1, 1),      # unknown chunk format
    (1, 2), (1, 2 ** 32 - 1)])               # unknown cipher suite
def test_unknown_format_or_suite_words_are_refused_as_unsupported(fmt, suite):
    blob = bytearray(encrypt(b"data"))
    struct.pack_into("<II", blob, 4, fmt, suite)
    with pytest.raises(UnsupportedVersionError):
        decrypt(bytes(blob))


# ----------------------------------------------------------------------------------------
# Integrity of the stream: exhaustive mutations of a small file
# ----------------------------------------------------------------------------------------

PLAIN_SMALL = bytes(range(20))


@pytest.fixture(scope="module")
def small_blob():
    return encrypt(PLAIN_SMALL, chunk_size=7)


def test_every_single_bit_flip_is_detected(small_blob, fast_cryptor):
    """Every bit of the file is covered: by the authentication, or, for the 5 reserved words of
    each header, by their refusal when they are not 0 (finding v5-10, fixed in cofferfile 2.0.2;
    before, 160 bits per chunk could change without any error)."""
    reserved, start = set(), 0
    for chunk in split_chunks(small_blob):
        reserved.update(start + offset for offset in RESERVED_BYTES)
        start += len(chunk)
    for offset in range(len(small_blob)):
        for bit in range(8):
            mutated = bytearray(small_blob)
            mutated[offset] ^= 1 << bit
            try:
                result = decrypt(bytes(mutated))
            except (CofferError, ValueError, EOFError) as error:
                if offset in reserved:
                    assert isinstance(error, UnsupportedVersionError), (offset, bit, error)
                continue
            pytest.fail(f"modification accepted (byte {offset}, bit {bit}): {result!r}")


def test_truncation_at_every_offset_is_detected(small_blob, fast_cryptor):
    """Including the cuts exactly on a chunk boundary (the end marker is what detects them)."""
    for size in range(len(small_blob)):
        with pytest.raises((TruncatedError, IntegrityError)):
            decrypt(small_blob[:size], allow_legacy=False)


def test_dropped_duplicated_and_swapped_chunks_are_detected(small_blob):
    chunks = split_chunks(small_blob)
    for i in range(len(chunks)):
        with pytest.raises((IntegrityError, TruncatedError)):
            decrypt(b"".join(chunks[:i] + chunks[i + 1:]))
        with pytest.raises(IntegrityError):
            decrypt(b"".join(chunks[:i + 1] + chunks[i:]))
        for j in range(i + 1, len(chunks)):
            swapped = list(chunks)
            swapped[i], swapped[j] = swapped[j], swapped[i]
            with pytest.raises((IntegrityError, TruncatedError)):
                decrypt(b"".join(swapped))


def test_chunks_of_a_file_written_with_another_key_are_refused(small_blob):
    foreign = split_chunks(encrypt(PLAIN_SMALL, chunk_size=7, key=OTHER_KEY))
    mixed = split_chunks(small_blob)
    mixed[1] = foreign[1]
    with pytest.raises(AuthenticationError):
        decrypt(b"".join(mixed))


def test_reader_never_delivers_data_after_a_corrupted_chunk():
    """A caller which catches the error and keeps reading must not skip the bad chunk."""
    data = bytes(range(256)) * 4
    chunks = split_chunks(encrypt(data, chunk_size=100))
    bad = bytearray(chunks[3])
    bad[META_SIZE + 5] ^= 1
    chunks[3] = bytes(bad)
    received = b""
    with TinkFile(fileobj=io.BytesIO(b"".join(chunks)), mode="rb", tink_key=KEY) as f:
        for _ in range(30):
            try:
                piece = f.read(50)
            except (CofferError, ValueError, EOFError):
                continue
            if not piece:
                break
            received += piece
    assert len(received) <= 300                      # never more than the chunks before the bad one
    assert data.startswith(received)


def test_non_zero_reserved_header_words_are_refused(small_blob, tmp_path):
    """v5-10 (fixed in cofferfile 2.0.2): the file is no longer malleable, a hash of it is an
    integrity check again, and the 20 bytes cannot carry hidden data. A release which gives the
    words a meaning is not silently misread either: the error says so."""
    for offset in RESERVED_BYTES:
        mutated = bytearray(small_blob)
        mutated[offset] = 0xAB
        with pytest.raises(UnsupportedVersionError, match="reserved"):
            decrypt(bytes(mutated))
    # the size is checked after: a hostile size with a reserved word set is a version error
    hostile = bytearray(small_blob)
    struct.pack_into("<I", hostile, 0, 2 ** 31)
    with pytest.raises(ValueError, match="too large"):
        decrypt(bytes(hostile))
    hostile[31] = 1
    with pytest.raises(UnsupportedVersionError, match="reserved"):
        decrypt(bytes(hostile))
    # appending reads the header of the last chunk
    last = len(small_blob) - len(split_chunks(small_blob)[-1])
    damaged = bytearray(small_blob)
    damaged[last + 20] = 7
    path = tmp_path / "reserved.enc"
    path.write_bytes(bytes(damaged))
    with pytest.raises(UnsupportedVersionError, match="reserved"):
        tinkfile.open(str(path), "ab", tink_key=KEY)
    assert path.read_bytes() == bytes(damaged)


def test_whole_streams_with_the_same_key_concatenate_by_design(small_blob):
    """Documented in SECURITY.md: the key is the only identity of a stream."""
    assert decrypt(small_blob + small_blob) == PLAIN_SMALL * 2
    with pytest.raises(AuthenticationError):
        decrypt(small_blob + encrypt(PLAIN_SMALL, chunk_size=7, key=OTHER_KEY))


# ----------------------------------------------------------------------------------------
# A real file written by the published tinkfile 1.0.1 (format 1, cipher suite 0)
# ----------------------------------------------------------------------------------------

# Written with: tinkfile==1.0.1 (PyPI) + cofferfile 2.0.1, chunk_size=20,
# key = TinkCryptor.derive("correct horse battery staple", salt=bytes(range(16)), profile=1)
GOLDEN_101 = bytes.fromhex(
    "4a00000001000000000000000000000000000000000000000000000000000000454c7b92a7097ed894bea26fce26db5b"
    "6cfa8d2feefcad007205ca5ea278940cc2b4427a5bbfe1970912fb8f4b2cdd297b6920d620e4c7403f3b163a84484766"
    "b2d53e365d52510aeef94a0000000100000000000000000000000000000000000000000000000000000017bdc730d489"
    "fabfa35aea2c294c6b28716378ef99c7a5e95d2d1358fa8b902b82a970b60d3c1986669b62c67500c128f5de954b205a"
    "027ed11aa4943436a1e95dd26e1ffc743b1d7c284a000000010000000000000000000000000000000000000000000000"
    "0000000090eae3eef1e7ae16eaf67d889299569fd3ddb9ff58d08dd6de04362aa111db4de8475e8cc045e4c1a24fd953"
    "5bc399139737726eaef9d7cd62941b6bf3f1491f4f9e96e5b514c76b9be14a0000000100000000000000000000000000"
    "0000000000000000000000000000527d8c96a80cf27de08a2174d465b363f95dfb549144606f9c9cfc346e9d9b08c5ed"
    "44fdcee7185ed959ea0cd1de028f5d86453768d391d700309bc3391c381e39c81ad3a297416171a53d00000001000000"
    "00000000000000000000000000000000000000000000000019cd931ad1e338ad5fe43de57d4e36ab6fe6856d69d22d14"
    "990750434261bc3a1fb411b70c133675b23b94139bde5df195fff09995772436bc2871a0913600000001000000000000"
    "000000000000000000000000000000000000000000ea259ffb359824cec2d287eb035a7d766ae89f9c22273c0fdf6387"
    "62138e6cc8de5a8191525e807890d348c9c90ed13d92c8edd26ab8"
)
GOLDEN_101_PLAIN = b"written by tinkfile 1.0.1: " + bytes(range(60))


def golden_key():
    return TinkCryptor.derive("correct horse battery staple", salt=bytes(range(16)), profile=1)[1]


def test_file_written_by_the_published_1_0_1_is_readable_in_both_modes():
    """Backward compatibility with a file made by real released code, not a simulation."""
    assert decrypt(GOLDEN_101, key=golden_key()) == GOLDEN_101_PLAIN
    assert decrypt(GOLDEN_101, key=golden_key(), allow_legacy=False) == GOLDEN_101_PLAIN


def test_read_format_info_tells_the_files_to_rewrite():
    """Without the key: suite 0 means the header of the chunks is not authenticated."""
    info = read_format_info(io.BytesIO(GOLDEN_101))
    assert (info.format_versions, info.suite_versions) == ((1,), (0,))
    assert not info.has_legacy
    current = read_format_info(io.BytesIO(encrypt(b"data")))
    assert (current.format_versions, current.suite_versions) == ((1,), (1,))


def _downgraded(blob, drop=None):
    """What an attacker without the key can do: write 0 in the format word of every chunk."""
    chunks = [bytearray(c) for c in split_chunks(blob)]
    for chunk in chunks:
        struct.pack_into("<I", chunk, 4, 0)
    return b"".join(bytes(c) for i, c in enumerate(chunks) if i != drop)


def test_downgrade_of_a_suite_0_file_is_accepted_by_default_known_risk():
    """known_risk (v5-1): a chunk of a suite 0 file (written by 1.0.x) has an unauthenticated
    header. With allow_legacy=True (default) an attacker without the key turns every chunk
    into a 'legacy' one: no sequence check, chunks can be dropped, and the 26 bytes of the
    inner header pollute the data. Mitigation today: allow_legacy=False (next test)."""
    forged = _downgraded(GOLDEN_101, drop=2)
    result = decrypt(forged, key=golden_key())
    assert result != GOLDEN_101_PLAIN
    assert len(result) > len(GOLDEN_101_PLAIN)       # 26 bytes of header per chunk kept in the data


def test_downgrade_of_a_suite_0_file_is_refused_with_allow_legacy_false():
    with pytest.raises(LegacyFormatError):
        decrypt(_downgraded(GOLDEN_101, drop=2), key=golden_key(), allow_legacy=False)


def test_downgrade_of_a_current_file_fails_authentication_even_by_default():
    """Files written by 2.0 (suite 1) authenticate their header: immune."""
    with pytest.raises(AuthenticationError):
        decrypt(_downgraded(encrypt(PLAIN_SMALL, chunk_size=7), drop=2))


# ----------------------------------------------------------------------------------------
# Key derivation: known answers (frozen profiles)
# ----------------------------------------------------------------------------------------

KAT_PASSWORD = "correct horse battery staple"
KAT_SALT = bytes(range(16))
# Identical to what tinkfile 1.0.1 derives (checked against the published release).
KAT_KEYS = {
    1: "d7590aca2c9801cf06eeba772a69dc31ce3862591d96522ac4e6bba6ad1f31a5",
    2: "1ee6985048dad4565c63afa1a254e70c8d7efbfe4838a4aec902fd55ea43fd77",
}


def _keyset_key(keyset):
    import base64
    import json
    return base64.b64decode(json.loads(keyset)["key"][0]["keyData"]["value"])[2:]


@pytest.mark.parametrize("profile", [1, 2])
def test_derive_known_answer_and_independent_scrypt(profile):
    params = TinkCryptor.kdf_params(profile)
    salt, keyset = TinkCryptor.derive(KAT_PASSWORD, salt=KAT_SALT, profile=profile)
    assert salt == KAT_SALT
    assert _keyset_key(keyset).hex() == KAT_KEYS[profile]
    expected = hashlib.scrypt(KAT_PASSWORD.encode(), salt=KAT_SALT, n=params["N"], r=params["r"],
        p=params["p"], dklen=32, maxmem=2 ** 30)
    assert _keyset_key(keyset) == expected


def test_kdf_profiles_are_frozen():
    assert TinkCryptor.kdf_params(1) == {"N": 2 ** 14, "r": 8, "p": 1, "key_len": 32, "salt_len": 16}
    assert TinkCryptor.kdf_params(2) == {"N": 2 ** 18, "r": 8, "p": 1, "key_len": 32, "salt_len": 16}
    assert TinkCryptor.KDF_PROFILES.default == 2
    assert TinkCryptor.KDF_PROFILES.numbers == (1, 2)


@pytest.mark.parametrize("kwargs, error", [
    ({"salt": bytes(15)}, ValueError),            # 1 byte short
    ({"salt": "0123456789abcdef"}, TypeError),    # str, not bytes
    ({"N": 2 ** 13}, ValueError),                 # one power of two under the floor
    ({"r": 7}, ValueError),
    ({"p": 0}, ValueError),
    ({"profile": 3}, UnsupportedVersionError),
    ({"profile": "1"}, UnsupportedVersionError),
])
def test_derive_refuses_the_value_just_outside_the_limits(kwargs, error):
    kwargs.setdefault("salt", KAT_SALT)
    kwargs.setdefault("profile", 1)
    with pytest.raises(error):
        TinkCryptor.derive(KAT_PASSWORD, **kwargs)


def test_derive_accepts_the_value_exactly_on_the_limits():
    salt, keyset = TinkCryptor.derive(KAT_PASSWORD, salt=bytes(16), N=2 ** 14, r=8, p=1)
    assert len(salt) == 16 and decrypt(encrypt(b"ok", key=keyset), key=keyset) == b"ok"


@pytest.mark.parametrize("password", ["", b"", None, 123])
def test_derive_refuses_empty_and_non_text_passwords(password):
    with pytest.raises((ValueError, TypeError)):
        TinkCryptor.derive(password, profile=1)


def test_derive_unicode_normalization_is_opt_in():
    nfc, nfd = "\u00e9", "e\u0301"
    kw = {"salt": KAT_SALT, "profile": 1}
    assert TinkCryptor.derive(nfc, **kw)[1] != TinkCryptor.derive(nfd, **kw)[1]
    assert TinkCryptor.derive(nfc, normalize="NFC", **kw)[1] == TinkCryptor.derive(nfd, normalize="NFC", **kw)[1]


# ----------------------------------------------------------------------------------------
# Streaming: reading with small read() calls (finding v5-2)
# ----------------------------------------------------------------------------------------

def _peak_of_small_reads(tmp_path, megabytes, read_size):
    path = str(tmp_path / "stream.enc")
    block = os.urandom(1 << 20)
    with tinkfile.open(path, "wb", tink_key=KEY) as f:
        for _ in range(megabytes):
            f.write(block)
    gc.collect()
    tracemalloc.start()
    try:
        total = 0
        with tinkfile.open(path, "rb", tink_key=KEY) as f:
            while True:
                piece = f.read(read_size)
                if not piece:
                    break
                total += len(piece)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    return total, peak


def test_reading_with_1_mib_blocks_uses_bounded_memory(tmp_path):
    total, peak = _peak_of_small_reads(tmp_path, 8, 1 << 20)
    assert total == 8 << 20
    assert peak < 4 << 20                    # a few buffers (measured: 2.6 MiB), not the 8 MiB file


@pytest.mark.parametrize("read_size", [100, 8888, 65536])
def test_reading_with_small_blocks_does_not_buffer_the_file(tmp_path, read_size):
    """v5-2 (fixed in cofferfile 2.0.2: 2.0.1 pulled 64 KiB of ciphertext at every read(), so with
    the default 8 KiB buffer the decrypted surplus piled up to the size of the file). The README
    example reads with read(8888): memory must not grow with the file."""
    total, peak = _peak_of_small_reads(tmp_path, 4, read_size)
    assert total == 4 << 20
    assert peak < (1 << 20)                  # measured before the fix: about 2.6 times the file (4 MiB)


def test_seek_text_mode_and_readlines_do_not_buffer_the_file(tmp_path):
    """v5-2 (fixed in cofferfile 2.0.2): the engine skipped by 8 KiB blocks and TextIOWrapper
    reads by 8 KiB: both made the memory and the time grow with the file."""
    path = str(tmp_path / "lines.enc")
    line = "lorem ipsum dolor sit amet\n"
    with tinkfile.open(path, "wt", tink_key=KEY, encoding="ascii") as f:
        for _ in range((12 << 20) // len(line)):
            f.write(line)
    size = os.path.getsize(path)
    assert size > 12 << 20
    gc.collect()
    tracemalloc.start()
    try:
        with tinkfile.open(path, "rt", tink_key=KEY, encoding="ascii") as f:
            assert sum(1 for _ in f) == (12 << 20) // len(line)
        with tinkfile.open(path, "rb", tink_key=KEY) as f:
            end = f.seek(0, 2)
            assert f.seek(1 << 20) == 1 << 20 and f.tell() == 1 << 20      # backward: decrypt again
            assert f.seek(end - 10) == end - 10 and len(f.read()) == 10      # forward by blocks
            assert f.seek(end + 100) == end and f.read() == b""              # clamped at the end
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 4 << 20                      # skipping uses 1 MiB blocks; before the fix: over 100 MiB


# ----------------------------------------------------------------------------------------
# Files: permissions, atomic writes, append
# ----------------------------------------------------------------------------------------

def mode_of(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.mark.parametrize("permissions", [-1, 0o1000, 0o4755, 0o7777, 2 ** 32, True, "600", 1.5])
def test_permissions_outside_0_to_0o777_are_refused_before_anything_is_opened(tmp_path, permissions):
    """v5-4 (fixed in cofferfile 2.0.2): -1 used to create the file with mode 0o7777 (setuid,
    setgid, sticky, rwx for everybody) and set-id bits were accepted."""
    created = tmp_path / "new.enc"
    with pytest.raises(ValueError, match="permissions"):
        tinkfile.open(str(created), "wb", tink_key=KEY, permissions=permissions)
    assert not created.exists()
    existing = tmp_path / "old.enc"
    existing.write_bytes(b"PRECIOUS")
    with pytest.raises(ValueError, match="permissions"):
        tinkfile.open(str(existing), "wb", tink_key=KEY, permissions=permissions, atomic=True)
    with pytest.raises(ValueError, match="permissions"):
        TinkFile(str(existing), "wb", tink_key=KEY, permissions=permissions)
    assert existing.read_bytes() == b"PRECIOUS"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["old.enc"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
@pytest.mark.parametrize("permissions", [None, 0, 0o400, 0o600, 0o640, 0o777])
def test_permissions_inside_the_range_are_applied_exactly(tmp_path, permissions):
    previous = os.umask(0)
    try:
        path = tmp_path / "ok.enc"
        with tinkfile.open(str(path), "wb", tink_key=KEY, permissions=permissions) as f:
            f.write(b"x")
        assert mode_of(path) == (0o600 if permissions is None else permissions)
        path.chmod(0o600)
    finally:
        os.umask(previous)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_created_file_is_private_whatever_the_umask_is(tmp_path):
    previous = os.umask(0)
    try:
        path = tmp_path / "private.enc"
        with tinkfile.open(str(path), "wb", tink_key=KEY) as f:
            f.write(b"x")
        assert mode_of(path) == 0o600
    finally:
        os.umask(previous)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits and symbolic links")
def test_atomic_write_race_on_nofollow_known_risk_and_explicit_permissions_fix(tmp_path, monkeypatch):
    """known_risk (v5-5): between the nofollow check and the copy of the mode, the destination is
    swapped for a symbolic link to a 0644 file. The new file inherits 0644. An explicit
    ``permissions=`` is authoritative and removes the race."""
    public = tmp_path / "public"
    public.write_bytes(b"p")
    public.chmod(0o644)
    real_islink = os.path.islink

    def run(**kwargs):
        dest = tmp_path / "dest.enc"
        if dest.exists() or dest.is_symlink():
            dest.unlink()
        with tinkfile.open(str(dest), "wb", tink_key=KEY) as f:
            f.write(b"old")
        dest.chmod(0o600)

        def swap_after_check(path):
            result = real_islink(path)
            if os.fsdecode(path) == str(dest) and not real_islink(str(dest)):
                os.unlink(str(dest))
                os.symlink(str(public), str(dest))
            return result

        monkeypatch.setattr(os.path, "islink", swap_after_check)
        try:
            with tinkfile.open(str(dest), "wb", tink_key=KEY, atomic=True, nofollow=True, **kwargs) as f:
                f.write(b"new")
        finally:
            monkeypatch.setattr(os.path, "islink", real_islink)
        return mode_of(dest)

    # cofferfile 2.0.3 does not follow the link any more (audit v8-C-8): the file stays 0600
    assert run() in (0o600, 0o644)
    assert run(permissions=0o600) == 0o600


def test_atomic_write_leaves_no_temporary_file_and_keeps_the_old_one_on_error(tmp_path):
    path = tmp_path / "keep.enc"
    with tinkfile.open(str(path), "wb", tink_key=KEY) as f:
        f.write(b"version 1")
    before = path.read_bytes()
    with pytest.raises(RuntimeError), tinkfile.open(str(path), "wb", tink_key=KEY, atomic=True) as f:
        f.write(b"version 2")
        raise RuntimeError("boom")
    assert path.read_bytes() == before
    assert [p.name for p in tmp_path.iterdir()] == ["keep.enc"]


def test_append_with_the_wrong_key_leaves_the_file_byte_identical(tmp_path):
    path = tmp_path / "a.enc"
    with tinkfile.open(str(path), "wb", tink_key=KEY) as f:
        f.write(b"hello")
    before = path.read_bytes()
    with pytest.raises(AuthenticationError):
        tinkfile.open(str(path), "ab", tink_key=OTHER_KEY)
    assert path.read_bytes() == before


def test_append_is_refused_when_exactly_the_end_marker_chunk_is_missing(tmp_path):
    """An interrupted writer: every chunk is whole but the stream was never sealed."""
    blob = encrypt(b"x" * 100, chunk_size=64)
    unsealed = b"".join(split_chunks(blob)[:-1])
    path = tmp_path / "unsealed.enc"
    path.write_bytes(unsealed)
    with pytest.raises(TruncatedError):
        tinkfile.open(str(path), "ab", tink_key=KEY)
    assert path.read_bytes() == unsealed


def test_append_twice_reads_back_the_concatenation(tmp_path):
    path = str(tmp_path / "ab.enc")
    for part in (b"one,", b"two,", b"three"):
        with tinkfile.open(path, "ab", tink_key=KEY) as f:
            f.write(part)
    with tinkfile.open(path, "rb", tink_key=KEY) as f:
        assert f.read() == b"one,two,three"


@pytest.mark.parametrize("kwargs", [
    {"chunk_size": 0}, {"chunk_size": -1}, {"chunk_size": True}, {"chunk_size": 1.5},
    {"max_chunk_size": 0}, {"write_buffer_size": 0}, {"format_version": 99}])
def test_invalid_arguments_never_truncate_an_existing_file(tmp_path, kwargs):
    path = tmp_path / "precious.enc"
    with tinkfile.open(str(path), "wb", tink_key=KEY) as f:
        f.write(b"precious")
    before = path.read_bytes()
    with pytest.raises((ValueError, TypeError, UnsupportedVersionError)):
        TinkFile(str(path), "wb", tink_key=KEY, **kwargs)
    assert path.read_bytes() == before


# ----------------------------------------------------------------------------------------
# Reader / writer semantics at the limits
# ----------------------------------------------------------------------------------------

class _Model:
    """What a file object should do: positions are clamped to [0, len] like gzip."""

    def __init__(self, data):
        self.data, self.pos = data, 0

    def read(self, size=-1):
        end = len(self.data) if size < 0 else min(len(self.data), self.pos + size)
        out, self.pos = self.data[self.pos:end], end
        return out

    def seek(self, offset, whence=0):
        target = offset if whence == 0 else (self.pos + offset if whence == 1 else len(self.data) + offset)
        self.pos = min(max(target, 0), len(self.data))
        return self.pos

    def readline(self):
        index = self.data.find(b"\n", self.pos)
        end = len(self.data) if index < 0 else index + 1
        out, self.pos = self.data[self.pos:end], end
        return out


def test_random_reads_and_seeks_match_a_reference_model(fast_cryptor):
    rnd = random.Random(2026)
    for _ in range(80):
        size = rnd.choice([0, 1, 2, 31, 32, 33, 100, 1000])
        chunk_size = rnd.choice([1, 2, 3, 7, 16, 100, 4096])
        data = bytes(rnd.choice(b"ab\n") for _ in range(size))
        model = _Model(data)
        with TinkFile(fileobj=io.BytesIO(encrypt(data, chunk_size=chunk_size)), mode="rb", tink_key=KEY) as f:
            for _ in range(40):
                op = rnd.choice(["read", "seek_set", "seek_cur", "seek_end", "tell", "readline"])
                if op == "read":
                    k = rnd.choice([-1, 0, 1, 5, 64, 70000])
                    assert f.read(k) == model.read(k)
                elif op == "seek_set":
                    k = rnd.randrange(0, size + 6)
                    assert f.seek(k) == model.seek(k)
                elif op == "seek_cur":
                    k = rnd.randrange(-size - 3, size + 3)
                    assert f.seek(k, 1) == model.seek(k, 1)
                elif op == "seek_end":
                    k = -rnd.randrange(0, size + 3)
                    assert f.seek(k, 2) == model.seek(k, 2)
                elif op == "tell":
                    assert f.tell() == model.pos
                else:
                    assert f.readline() == model.readline()


@pytest.mark.parametrize("chunk_size", [1, 2, 3, 4, 5, 7, 11])
def test_text_mode_with_multibyte_characters_split_across_chunks(tmp_path, chunk_size):
    text = "é€😀" * 50 + "\r\n" + "x" * 7
    path = str(tmp_path / "t.enc")
    with tinkfile.open(path, "wt", tink_key=KEY, encoding="utf-8", chunk_size=chunk_size, newline="") as f:
        f.write(text)
    with tinkfile.open(path, "rt", tink_key=KEY, encoding="utf-8", newline="") as f:
        assert f.read() == text


def test_forward_seek_in_write_mode_writes_zeros_and_backward_seek_is_refused():
    out = Keep()
    with TinkFile(fileobj=out, mode="wb", tink_key=KEY, chunk_size=16) as f:
        f.write(b"ab")
        assert f.seek(5) == 5
        with pytest.raises(io.UnsupportedOperation):
            f.seek(1)
        with pytest.raises(io.UnsupportedOperation):
            f.seek(0, 2)
    assert decrypt(out.getvalue()) == b"ab\0\0\0"


def test_concurrent_writers_on_one_file_keep_every_record():
    out = Keep()
    f = TinkFile(fileobj=out, mode="wb", tink_key=KEY, chunk_size=50)

    def worker(n):
        for i in range(200):
            f.write(b"T%d-%04d;" % (n, i))

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    f.close()
    records = decrypt(out.getvalue()).split(b";")[:-1]
    assert len(records) == len(set(records)) == 800


@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_file_dropped_without_close_is_sealed_or_reported_truncated_never_misread(tmp_path):
    """v5-14: what happens to a writer which is dropped without close() is not deterministic.

    The file, its io.BufferedWriter and its raw stream refer to each other, so the garbage
    collector finalizes them in no fixed order (about 5 % of the files under a coverage run,
    which pyproject.toml enables). When the file goes first it is sealed. Otherwise
    EncryptFile.close() returns at once: nothing is flushed, no end marker is written and the
    file stays open. A reader then reports the file as truncated. Both are acceptable here;
    what must never happen is reading something else than what was written. Use a with block
    or close(), as the README says.
    """
    sealed = truncated = 0
    for index in range(20):
        path = str(tmp_path / f"dropped{index}.enc")
        f = tinkfile.open(path, "wb", tink_key=KEY)
        f.write(b"never closed explicitly")
        del f
        gc.collect()
        try:
            with tinkfile.open(path, "rb", tink_key=KEY) as f:
                assert f.read() == b"never closed explicitly"
        except TruncatedError:
            truncated += 1
        else:
            sealed += 1
    assert sealed + truncated == 20


def test_exception_in_with_block_leaves_a_file_reported_as_truncated(tmp_path):
    path = str(tmp_path / "aborted.enc")
    with pytest.raises(KeyError), tinkfile.open(path, "wb", tink_key=KEY) as f:
        f.write(b"partial")
        raise KeyError
    with pytest.raises(TruncatedError), tinkfile.open(path, "rb", tink_key=KEY) as f:
        f.read()


# ----------------------------------------------------------------------------------------
# Keysets
# ----------------------------------------------------------------------------------------

def _aead_keyset(template_name):
    tink = pytest.importorskip("tink")
    from tink import aead, secret_key_access
    aead.register()
    handle = tink.new_keyset_handle(getattr(aead.aead_key_templates, template_name))
    return tink.json_proto_keyset_format.serialize(handle, secret_key_access.TOKEN)


@pytest.mark.parametrize("template", [
    "AES128_GCM", "AES256_GCM_RAW", "AES256_GCM_SIV", "AES128_EAX",
    "AES256_CTR_HMAC_SHA256", "XCHACHA20_POLY1305", "XAES_256_GCM_192_BIT_NONCE"])
def test_every_aead_template_round_trips_and_authenticates_the_chunk_header(template):
    keyset = _aead_keyset(template)
    blob = encrypt(bytes(range(200)), chunk_size=64, key=keyset)
    assert decrypt(blob, key=keyset) == bytes(range(200))
    downgraded = bytearray(blob)
    struct.pack_into("<II", downgraded, 4, 0, 0)       # format 0 + suite 0 on the first chunk
    with pytest.raises(CofferError):
        decrypt(bytes(downgraded), key=keyset)


def test_key_rotation_old_key_still_decrypts_and_a_disabled_one_does_not():
    import json
    old, new = json.loads(_aead_keyset("AES256_GCM_RAW")), json.loads(_aead_keyset("AES256_GCM_RAW"))
    new["key"][0]["keyId"], new["primaryKeyId"] = 777, 777
    both = {"primaryKeyId": 777, "key": old["key"] + new["key"]}
    blob = encrypt(b"written with the old key", key=json.dumps(old))
    assert decrypt(blob, key=json.dumps(both)) == b"written with the old key"
    both["key"][0]["status"] = "DISABLED"
    with pytest.raises(AuthenticationError):
        decrypt(blob, key=json.dumps(both))


@pytest.mark.parametrize("bad", [
    "", "null", "[]", "123", '{"key": []}', "\ufeff{}", "{", "A" * 100000,
    '{"primaryKeyId": 1, "key": []}'])
def test_unusable_keysets_fail_cleanly_and_leave_the_existing_file_alone(tmp_path, bad):
    tink = pytest.importorskip("tink")
    path = tmp_path / "precious.enc"
    path.write_bytes(b"PRECIOUS")
    with pytest.raises((tink.TinkError, ValueError)):
        tinkfile.open(str(path), "wb", tink_key=bad)
    assert path.read_bytes() == b"PRECIOUS"


# ----------------------------------------------------------------------------------------
# zstd and tar layers
# ----------------------------------------------------------------------------------------

def test_zstd_decoder_window_limit_bounds_the_memory_of_a_hostile_frame(tmp_path):
    """Mitigation of decompression bombs for a key holder: DParameter.windowLogMax."""
    pyzstd = pytest.importorskip("pyzstd")
    import tinkfile.zstd
    path = str(tmp_path / "w.zst.enc")
    payload = os.urandom(1 << 16) * 64                      # 4 MiB, repeats at distance 64 KiB
    with tinkfile.zstd.open(path, "wb", tink_key=KEY,
            level_or_option={pyzstd.CParameter.windowLog: 23, pyzstd.CParameter.compressionLevel: 3}) as f:
        f.write(payload)
    with tinkfile.zstd.open(path, "rb", tink_key=KEY,
            level_or_option={pyzstd.DParameter.windowLogMax: 23}) as f:
        assert f.read() == payload
    too_small = {pyzstd.DParameter.windowLogMax: 10}
    with pytest.raises(pyzstd.ZstdError), tinkfile.zstd.open(path, "rb", tink_key=KEY,
            level_or_option=too_small) as f:
        f.read()


HOSTILE_MEMBERS = {
    "dot-dot": lambda: ("../escape.txt", tarfile.REGTYPE, ""),
    "deep dot-dot": lambda: ("a/../../escape.txt", tarfile.REGTYPE, ""),
    "symlink outside": lambda: ("lnk", tarfile.SYMTYPE, "../../outside"),
    "absolute symlink": lambda: ("lnk", tarfile.SYMTYPE, "/etc"),
    "absolute hardlink": lambda: ("hl", tarfile.LNKTYPE, "/etc/passwd"),
    "character device": lambda: ("dev", tarfile.CHRTYPE, ""),
    "fifo": lambda: ("fifo", tarfile.FIFOTYPE, ""),
}


@pytest.mark.parametrize("label", sorted(HOSTILE_MEMBERS))
def test_tar_hostile_members_are_refused_and_nothing_is_written_outside(tmp_path, label):
    import tinkfile.tar
    name, kind, link = HOSTILE_MEMBERS[label]()
    info = tarfile.TarInfo(name)
    info.type, info.linkname = kind, link
    path = str(tmp_path / "hostile.tar.enc")
    with tinkfile.tar.open(path, "w", tink_key=KEY) as t:
        t.addfile(info)
    destination = tmp_path / "dest"
    destination.mkdir()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UnpatchedTarfileWarning)
        with pytest.raises((tarfile.TarError, UnsafeExtractionError)), \
                tinkfile.tar.open(path, "r", tink_key=KEY) as t:
            t.extractall(str(destination))
    assert sorted(p.name for p in tmp_path.iterdir()) == ["dest", "hostile.tar.enc"]
    assert list(destination.iterdir()) == []


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_tar_extraction_clears_set_id_bits_and_ignores_the_modes_of_directories(tmp_path):
    """tarfile's 'data' filter masks a file mode with 0o755 and *ignores* the mode of a directory:
    it is created with 0o777 minus the umask of the process, whatever the archive says (so the
    result depends on the umask: 0o775 with 002, 0o755 with 022). The test fixes the umask."""
    import tinkfile.tar
    path = str(tmp_path / "bits.tar.enc")
    with tinkfile.tar.open(path, "w", tink_key=KEY) as t:
        suid = tarfile.TarInfo("suid")
        suid.mode = 0o4777
        t.addfile(suid)
        for name, mode in (("wwdir", 0o777), ("privdir", 0o700)):
            directory = tarfile.TarInfo(name)
            directory.type, directory.mode = tarfile.DIRTYPE, mode
            t.addfile(directory)
    destination = tmp_path / "dest"
    destination.mkdir()
    previous = os.umask(0o022)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UnpatchedTarfileWarning)
            with tinkfile.tar.open(path, "r", tink_key=KEY) as t:
                t.extractall(str(destination))
    finally:
        os.umask(previous)
    assert mode_of(destination / "suid") == 0o755            # set-id and group/other write cleared
    assert mode_of(destination / "wwdir") == 0o755           # archive says 0o777: ignored
    assert mode_of(destination / "privdir") == 0o755         # archive says 0o700: ignored too


# ----------------------------------------------------------------------------------------
# Files written by real old releases, and the behavior of cofferfile 2.0.2
# ----------------------------------------------------------------------------------------

# A throw-away AES-256-GCM keyset, used only to write the two files below.
OLD_KEY = '{\n  "primaryKeyId": 38645157,\n  "key": [\n    {\n      "keyData": {\n        "typeUrl": "type.googleapis.com/google.crypto.tink.AesGcmKey",\n        "value": "GiAgVwOUtdRSja1Wg0rm4q9m6/ZOo4Ankzl5JgtyijN/Gw==",\n        "keyMaterialType": "SYMMETRIC"\n      },\n      "status": "ENABLED",\n      "keyId": 38645157,\n      "outputPrefixType": "RAW"\n    }\n  ]\n}'
OLD_PLAIN = b"old release data " * 6

# tinkfile 0.0.2 + cofferfile 0.0.10 (PyPI), chunk_size=50: format 0, cipher suite 0.
OLD_0_0_2 = bytes.fromhex(
    "4e00000000000000000000000000000000000000000000000000000000000000a1bb42e420afc4d41c95978b364720db"
    "4ff00b3300db46d6ac30dc3d09a73de5772b70939206c192e34eba9a2adf19a70c45b4b50b1f21e08ef82617fa440c7f"
    "827c55cbf9af8adc067322d032a64e00000000000000000000000000000000000000000000000000000000000000455c"
    "fc0e49e7e79d9ed49a760c5d05c6c0f156fb1abc16e852c5b88ded547855e98dfc12fb121e3af8b974fec102ce47255d"
    "2a8d5558ca53088c76e623afb964e88755239a35260a80787468ddcd1e00000000000000000000000000000000000000"
    "00000000000000000000000091530269b235538306b9449af553ff92e5f215e34ea496f585353bd8266d"
)
# tinkfile 1.0.0 + cofferfile 1.0.0 (PyPI), chunk_size=50: format 1, cipher suite 0.
OLD_1_0_0 = bytes.fromhex(
    "68000000010000000000000000000000000000000000000000000000000000002fda49b7df795735d1964f816bcb3f52"
    "23f152c15cb19fd7dd2a548f1da1e1970d8929e4f66fea843b0eaba1fbdfd22faaa9342c6fd720b9aec91f817e75d35d"
    "ffb2bc6d3aed5e72fbf332a7d7e36b1d62d5644758f1683c15d08421362e53c59363106e75bcc3b86800000001000000"
    "000000000000000000000000000000000000000000000000fe57daaa0692c880026c9f93cba6eb8ad6ac886d3e7b6cbc"
    "f5b64b16a366afc4ca00013d64444de495cee4d9274e907b034d29ccec8d103528a5030cccef192d772bc8ebb08e43d1"
    "ca50331cbc352f475897ade890b86363c65af9feaf54dd8514bb7bc7f8b62c0e38000000010000000000000000000000"
    "00000000000000000000000000000000bc7fa248503e67f60782c6b9919858362e54e0fde19b719288b04866aa67816c"
    "5581728b8ec09ffc013f25e003ea91fd4115799e2f9a2e1f360000000100000000000000000000000000000000000000"
    "0000000000000000661098b9b757a8d3bbbe958616bfad7c3cecf46ead6008f50fdb4cf6ee090690dcb2b17b73ab5151"
    "0ec8cf8a7442100e51a248fc0567"
)


@pytest.mark.parametrize("blob, formats, strict_ok", [
    (OLD_0_0_2, (0,), False), (OLD_1_0_0, (1,), True)], ids=["0.0.2", "1.0.0"])
def test_files_written_by_real_old_releases_are_readable(blob, formats, strict_ok):
    """The two oldest writers, run for real: their headers have reserved words equal to 0 (the
    2.0.2 refusal of non-zero words does not hurt them) and they stay readable by default.
    Only the format 0 of the original release is refused by allow_legacy=False."""
    info = read_format_info(io.BytesIO(blob))
    assert (info.format_versions, info.suite_versions) == (formats, (0,))
    assert all(not any(struct.unpack_from("<5I", chunk, 12)) for chunk in split_chunks(blob))
    assert decrypt(blob, key=OLD_KEY) == OLD_PLAIN
    if strict_ok:
        assert decrypt(blob, key=OLD_KEY, allow_legacy=False) == OLD_PLAIN
    else:
        with pytest.raises(LegacyFormatError):
            decrypt(blob, key=OLD_KEY, allow_legacy=False)


class _Slow(io.RawIOBase):
    """A raw object whose write() takes at most ``take`` bytes (a pipe, a socket...)."""

    def __init__(self, take):
        self.take, self.data = take, bytearray()

    def writable(self):
        return True

    def write(self, data):
        taken = min(len(data), self.take)
        self.data += bytes(data[:taken])
        return taken


@pytest.mark.parametrize("take", [1, 7, 100, 10 ** 6])
def test_partial_writes_to_a_raw_object_are_completed(take):
    """cofferfile 2.0.2 writes everything: before, a short write() lost data without an error."""
    sink = _Slow(take)
    payload = bytes(range(200)) * 3
    with TinkFile(fileobj=sink, mode="wb", tink_key=KEY, chunk_size=64) as f:
        f.write(payload)
    assert decrypt(bytes(sink.data)) == payload


def test_a_write_which_takes_nothing_raises_instead_of_looping():
    class Zero(io.RawIOBase):
        def writable(self):
            return True

        def write(self, data):
            return 0

    with pytest.raises(OSError, match="no data"):
        TinkFile(fileobj=Zero(), mode="wb", tink_key=KEY).close()


def test_reading_a_source_which_is_not_seekable_and_telling_the_position():
    class NoSeek(io.RawIOBase):
        def __init__(self, data):
            self.source = io.BytesIO(data)

        def readable(self):
            return True

        def seekable(self):
            return False

        def readinto(self, buffer):
            return self.source.readinto(buffer)

    payload = bytes(range(256)) * 20
    with TinkFile(fileobj=io.BufferedReader(NoSeek(encrypt(payload, 100))), mode="rb", tink_key=KEY) as f:
        assert f.read(100) == payload[:100]
        assert f.tell() == 100
        assert f.read() == payload[100:]
        assert f.tell() == len(payload)
        with pytest.raises(io.UnsupportedOperation):
            f.seek(0)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits and FIFOs")
def test_atomic_write_is_created_with_the_mode_asked_for_minus_the_umask(tmp_path):
    """cofferfile 2.0.2 creates the temporary file like a plain file: the umask applies and the
    mode is never widened afterwards (before: an exact chmod, whatever the umask)."""
    previous = os.umask(0o077)
    try:
        path = tmp_path / "umask.enc"
        with tinkfile.open(str(path), "wb", tink_key=KEY, atomic=True, permissions=0o644) as f:
            f.write(b"x")
        assert mode_of(path) == 0o600
    finally:
        os.umask(previous)
    os.umask(0)
    try:
        with tinkfile.open(str(path), "wb", tink_key=KEY, atomic=True, permissions=0o644) as f:
            f.write(b"x")
        assert mode_of(path) == 0o644
    finally:
        os.umask(previous)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_atomic_write_refuses_a_destination_which_is_not_a_regular_file(tmp_path):
    fifo = tmp_path / "fifo"
    os.mkfifo(str(fifo))
    with pytest.raises(OSError, match="regular file"):
        tinkfile.open(str(fifo), "wb", tink_key=KEY, atomic=True)
    with pytest.raises(IsADirectoryError):
        tinkfile.open(str(tmp_path), "wb", tink_key=KEY, atomic=True)
    assert stat.S_ISFIFO(os.stat(fifo).st_mode)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["fifo"]


@pytest.mark.parametrize("profile", [True, False])
def test_a_boolean_kdf_profile_is_refused(profile):
    """True == 1 and False == 0 would silently select profile 1 or 0."""
    with pytest.raises(TypeError, match="boolean"):
        TinkCryptor.derive(KAT_PASSWORD, salt=KAT_SALT, profile=profile)


def test_zstd_accepts_an_int_level_and_refuses_other_option_types(tmp_path):
    pytest.importorskip("pyzstd")
    import tinkfile.zstd
    path = str(tmp_path / "z.enc")
    payload = b"z" * 5000
    with tinkfile.zstd.open(path, "wb", tink_key=KEY, level_or_option=9) as f:
        f.write(payload)
    with tinkfile.zstd.open(path, "rb", tink_key=KEY, level_or_option=9) as f:
        assert f.read() == payload
    for bad in ("fast", True, 1.5, [1]):
        with pytest.raises(TypeError, match="level_or_option"):
            tinkfile.zstd.open(str(tmp_path / "bad.enc"), "wb", tink_key=KEY, level_or_option=bad)
