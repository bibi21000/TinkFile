"""Boundary tests added by the second security audit (report v2.0, 2026-12-12,
Claude Sonnet 5.5 -- see AUDITS.md). They complement ``test_audit_edges.py``
(report v1.0) and are specific to TinkFile.

* plain tests pin a limit of the public API at (or just past) its boundary;
* ``*_characterization`` tests document the CURRENT behaviour of a point flagged
  by the audit: update them if it is hardened;
* ``xfail(strict=True)`` tests assert the DESIRED behaviour of a finding that is
  still open (id ``v2-X-n`` in AUDITS.md): they XPASS -- and, being strict, fail the
  run -- once the finding is fixed, which tells you to remove the marker.
"""
import gc
import io
import json
import os
import random
import unicodedata

import pytest
from cofferfile import (
    META_SIZE,
    META_STRUCT,
    AuthenticationError,
    CofferError,
    IntegrityError,
    LegacyFormatError,
    TruncatedError,
    UnsupportedVersionError,
)

import tinkfile
import tinkfile.tar
import tinkfile.zstd
from tinkfile import TinkFile, TinkCryptor

CS = 64
PAYLOAD = bytes(range(200))
FAST = {"N": 2 ** 10, "allow_weak": True}   # cheapest accepted KDF cost: the production profiles are slow by design
KEY = TinkCryptor.derive("pw", N=2 ** 10, allow_weak=True)[1]


class Keep(io.BytesIO):
    """BytesIO that survives the close() of the encrypted file."""

    def close(self):
        pass


def enc(data=PAYLOAD, chunk_size=CS, key=None, **kw):
    buf = Keep()
    with TinkFile(fileobj=buf, mode="wb", chunk_size=chunk_size, tink_key=key or KEY, **kw) as f:
        f.write(data)
    return buf.getvalue()


def dec(blob, key=None, **kw):
    with TinkFile(fileobj=Keep(blob), mode="rb", tink_key=key or KEY, **kw) as f:
        return f.read()


def chunks(blob):
    pos, out = 0, []
    while pos < len(blob):
        out.append(blob[pos:pos + META_SIZE + META_STRUCT.unpack_from(blob, pos)[0]])
        pos += len(out[-1])
    return out


def rewrite_headers(blob, fmt, suite):
    out = []
    for c in chunks(blob):
        words = list(META_STRUCT.unpack_from(c))
        words[1], words[2] = fmt, suite
        out.append(META_STRUCT.pack(*words) + c[META_SIZE:])
    return b"".join(out)


def zone(blob, offset):
    pos = 0
    for c in chunks(blob):
        if pos <= offset < pos + len(c):
            rel = offset - pos
            if rel < 12:
                return "header", 0
            if rel < META_SIZE:
                return "reserved", 0
            return "payload", pos + len(c) - offset
        pos += len(c)
    raise AssertionError(offset)


# ------------------------------------------------------------------ chunking

@pytest.mark.parametrize("length", [0, 1, CS - 1, CS, CS + 1, 2 * CS, 2 * CS + 1])
def test_chunk_count_and_round_trip_around_chunk_size_multiples(length):
    data = bytes(random.Random(length).randrange(256) for _ in range(length))
    blob = enc(data)
    assert len(chunks(blob)) == -(-length // CS) + 1  # data chunks + ONE end marker
    assert dec(blob) == data


def test_truncation_at_every_offset_is_detected():
    blob = enc()
    for cut in range(len(blob)):
        with pytest.raises(TruncatedError):
            dec(blob[:cut])


@pytest.mark.parametrize("extra, error", [(1, TruncatedError), (META_SIZE - 1, TruncatedError),
    (META_SIZE, CofferError), (META_SIZE + 1, CofferError)])
def test_trailing_garbage_boundaries(extra, error):
    with pytest.raises(error):
        dec(enc() + b"\0" * extra)


def test_two_bit_flips_per_byte_never_change_the_plaintext():
    """Only the unauthenticated zones accept a flip, and then the data is unchanged:
    the reserved header words (F-4)."""
    payload = PAYLOAD[:100]
    blob = enc(payload, chunk_size=40)
    for offset in range(len(blob)):
        for bit in (offset % 8, (offset * 3 + 1) % 8):
            mutated = bytearray(blob)
            mutated[offset] ^= 1 << bit
            try:
                data = dec(bytes(mutated))
            except Exception:  # noqa: BLE001
                continue
            assert data == payload, f"plaintext changed (offset {offset}, bit {bit})"
            where, from_end = zone(blob, offset)
            assert where == "reserved" or False, (offset, where, from_end)


def test_a_single_chunk_cannot_be_dropped_swapped_or_replayed():
    c = chunks(enc())
    for forged in (c[:2] + c[1:], [c[1], c[0]] + c[2:], c[:1] + c[2:], c[:-1]):
        with pytest.raises(CofferError):
            dec(b"".join(forged))


def test_whole_streams_cannot_be_spliced_and_reordered():
    """v2-C-4 (fixed in format 2): streams are chained, so splicing or reordering
    streams from different files is detected."""
    a, b = enc(b"A" * 100), enc(b"B" * 100)
    with pytest.raises(IntegrityError):
        dec(a + b)
    with pytest.raises(IntegrityError):
        dec(b + a)


def test_reader_returning_one_byte_per_read():
    class Dribble(Keep):
        def read(self, size=-1):
            return super().read(1)

    with TinkFile(fileobj=Dribble(enc()), mode="rb", tink_key=KEY) as f:
        assert f.read() == PAYLOAD


# ----------------------------------------------- downgrade of the chunk header

@pytest.mark.parametrize("fmt, suite", [(0, 1), (1, 0), (0, 0)])
def test_downgrade_refused_with_allow_legacy_false(fmt, suite):
    with pytest.raises((LegacyFormatError, IntegrityError)):
        dec(rewrite_headers(enc(), fmt, suite), allow_legacy=False)


@pytest.mark.parametrize("fmt, suite", [(0, 1), (1, 0)])
def test_partial_downgrade_is_refused_by_default(fmt, suite):
    with pytest.raises(CofferError):
        dec(rewrite_headers(enc(), fmt, suite))


def test_downgrade_00_is_refused_by_default():
    """TinkFile passes the chunk header as AEAD associated data: rewriting both header
    words fails the authentication (tested with allow_legacy=True to reach the
    authentication step)."""
    with pytest.raises(AuthenticationError):
        dec(rewrite_headers(enc(), 0, 0), allow_legacy=True)


# ---------------------------------------------------------------- the key

def test_a_bad_key_never_truncates_an_existing_file(tmp_path):
    path = tmp_path / "precious.enc"
    path.write_bytes(b"PRECIOUS")
    for bad in [b"bytes", "not json", "{}", '{"key": []}']:
        with pytest.raises(Exception):  # noqa: B017 - the type depends on the backend
            TinkFile(str(path), "wb", tink_key=bad)
        assert path.read_bytes() == b"PRECIOUS"


def test_missing_key_is_refused():
    with pytest.raises(ValueError):
        TinkFile(fileobj=Keep(), mode="wb")


def test_wrong_key_is_an_authentication_error():
    with pytest.raises(AuthenticationError):
        dec(enc(), key=TinkCryptor.derive("other", N=2 ** 10, allow_weak=True)[1])


def test_key_material_is_not_in_repr_or_errors():
    secret = json.loads(KEY)["key"][0]["keyData"]["value"]
    f = TinkFile(fileobj=Keep(), mode="wb", tink_key=KEY)
    assert secret not in repr(f) + str(vars(f))
    f.close()
    with pytest.raises(Exception) as info:  # noqa: B017
        TinkFile(fileobj=Keep(), mode="wb", tink_key=KEY.replace('"SYMMETRIC"', '"SYMMETRICX"'))
    assert secret not in repr(info.value) + str(info.value)





# --------------------------------------------------------------- derive()

def test_derive_is_deterministic_and_the_key_is_usable():
    salt = os.urandom(TinkCryptor.kdf_params()["salt_len"])
    s1, k1 = TinkCryptor.derive("pw", salt=salt, **FAST)
    s2, k2 = TinkCryptor.derive("pw", salt=salt, **FAST)
    assert s1 == s2 == salt and k1 == k2
    assert TinkCryptor.derive("pw2", salt=salt, **FAST)[1] != k1
    assert dec(enc(key=k1), key=k1) == PAYLOAD


@pytest.mark.parametrize("profile", TinkCryptor.KDF_PROFILES.numbers)
def test_salt_length_boundary_for_every_profile(profile):
    n = TinkCryptor.kdf_params(profile)["salt_len"]
    with pytest.raises((ValueError, TypeError)):
        TinkCryptor.derive("pw", salt=os.urandom(n - 1), profile=profile, **FAST)
    salt, _ = TinkCryptor.derive("pw", salt=os.urandom(n), profile=profile, **FAST)
    assert len(salt) == n


def test_unknown_profile_is_refused():
    for bad in (0, max(TinkCryptor.KDF_PROFILES.numbers) + 1, -1, "1", 1.5):
        with pytest.raises(UnsupportedVersionError):
            TinkCryptor.derive("pw", profile=bad, **FAST)


def test_password_types_and_emptiness():
    salt = os.urandom(TinkCryptor.kdf_params()["salt_len"])
    keys = {TinkCryptor.derive(p, salt=salt, **FAST)[1] for p in ("pw", b"pw", bytearray(b"pw"), memoryview(b"pw"))}
    assert len(keys) == 1
    for bad in ("", b"", bytearray()):
        with pytest.raises(ValueError):
            TinkCryptor.derive(bad, salt=salt, **FAST)
    for bad in (None, 1234, 1.5, ["pw"]):
        with pytest.raises(TypeError):
            TinkCryptor.derive(bad, salt=salt, **FAST)


def test_unicode_normalization_boundary():
    """Same text, two spellings of 'e acute': two keys unless normalize= is given."""
    salt = os.urandom(TinkCryptor.kdf_params()["salt_len"])
    nfc, nfd = "caf\u00e9", unicodedata.normalize("NFD", "caf\u00e9")
    assert nfc != nfd
    assert TinkCryptor.derive(nfc, salt=salt, **FAST)[1] != TinkCryptor.derive(nfd, salt=salt, **FAST)[1]
    assert (TinkCryptor.derive(nfc, salt=salt, normalize="NFC", **FAST)[1]
            == TinkCryptor.derive(nfd, salt=salt, normalize="NFC", **FAST)[1])
    with pytest.raises(ValueError):
        TinkCryptor.derive(nfc, salt=salt, normalize="NFX", **FAST)


def test_default_kdf_profile_meets_the_owasp_minimum():
    """Regression guard on the DEFAULT profile (frozen old profiles may be lower)."""
    p = TinkCryptor.kdf_params()
    assert p["N"] >= 2 ** 17 and p["r"] >= 8 and p["p"] >= 1


# ------------------------------------------------- zstd and tar layers

def test_zstd_layer_empty_exact_and_truncated():
    for data in (b"", b"x", os.urandom(CS), os.urandom(CS + 1)):
        buf = Keep()
        with tinkfile.zstd.open(buf, "wb", tink_key=KEY, chunk_size=CS) as f:
            f.write(data)
        with tinkfile.zstd.open(Keep(buf.getvalue()), "rb", tink_key=KEY) as f:
            assert f.read() == data
    blob = buf.getvalue()
    for cut in range(0, len(blob), 7):
        with pytest.raises((CofferError, EOFError)):
            with tinkfile.zstd.open(Keep(blob[:cut]), "rb", tink_key=KEY) as f:
                f.read()


@pytest.mark.parametrize("size", [0, 1, CS - 1, CS, CS + 1, 3 * CS])
def test_tar_layer_member_sizes_around_chunk_size(tmp_path, size):
    import tarfile
    data = os.urandom(size)
    src = tmp_path / "member.bin"
    src.write_bytes(data)
    arc = str(tmp_path / "a.tar.enc")
    with tinkfile.tar.open(arc, "w", tink_key=KEY, chunk_size=CS) as t:
        t.add(str(src), arcname="member.bin")
    with tinkfile.tar.open(arc, "r", tink_key=KEY) as t:
        assert t.extractfile(t.getmember("member.bin")).read() == data
    blob = open(arc, "rb").read()
    with pytest.raises((CofferError, EOFError, tarfile.TarError)):
        with tinkfile.tar.open(Keep(blob[:-1]), "r", tink_key=KEY) as t:
            t.extractfile(t.getmember("member.bin")).read()


def test_tar_layer_empty_archive_round_trips(tmp_path):
    arc = str(tmp_path / "empty.tar.enc")
    with tinkfile.tar.open(arc, "w", tink_key=KEY):
        pass
    with tinkfile.tar.open(arc, "r", tink_key=KEY) as t:
        assert t.getmembers() == []


def test_tar_extraction_refuses_path_traversal(tmp_path):
    import tarfile
    arc = str(tmp_path / "evil.tar.enc")
    with tinkfile.tar.open(arc, "w", tink_key=KEY) as t:
        info = tarfile.TarInfo("../escaped.txt")
        info.size = 3
        t.addfile(info, io.BytesIO(b"bad"))
    out = tmp_path / "out"
    out.mkdir()
    with tinkfile.tar.open(arc, "r", tink_key=KEY) as t:
        with pytest.raises((tarfile.TarError, CofferError)):
            t.extractall(str(out))
    assert not (tmp_path / "escaped.txt").exists()


# --------------------------------------------- reachability of the DoS cap

def test_max_chunk_size_must_be_reachable_from_the_public_class():
    with TinkFile(fileobj=Keep(enc()), mode="rb", tink_key=KEY, max_chunk_size=1024) as f:
        assert f.read() == PAYLOAD


def test_hostile_chunk_larger_than_the_cap_is_refused_before_buffering():
    from cofferfile import EncryptFile
    header = META_STRUCT.pack(4096, 1, 1, 0, 0, 0, 0, 0)
    with EncryptFile(None, "rb", fileobj=Keep(header), cryptor="tink", max_chunk_size=1024, tink_key=KEY) as f:
        with pytest.raises(ValueError, match="too large"):
            f.read()


# ------------------------------------------------------------ Tink specifics

def test_key_must_be_a_json_keyset_str():
    for bad in (b"bytes", 123, ["x"], None):
        with pytest.raises(ValueError):
            TinkCryptor(tink_key=bad)


def test_invalid_keysets_are_refused_with_tinkerror_before_any_file_is_opened(tmp_path):
    import tink
    path = tmp_path / "x.enc"
    for bad in ("", "not json", "{}", '{"primaryKeyId": 1, "key": []}'):
        with pytest.raises(tink.TinkError):
            TinkFile(str(path), "wb", tink_key=bad)
        assert not path.exists()


def test_any_tink_aead_keyset_is_accepted_characterization():
    """v2-T-2 (Info): the keyset, not the library, chooses the AEAD: XChaCha20-Poly1305
    and AES-128-GCM round-trip too (FORMAT.md only promises AES-256-GCM from derive())."""
    import tink
    from tink import aead, secret_key_access
    aead.register()
    for template in (aead.aead_key_templates.XCHACHA20_POLY1305, aead.aead_key_templates.AES128_GCM):
        key = tink.json_proto_keyset_format.serialize(tink.new_keyset_handle(template), secret_key_access.TOKEN)
        assert dec(enc(key=key), key=key) == PAYLOAD


def test_derive_cost_floor_is_weak_characterization():
    """v2-C-3 (engine, Low): N=2**10, allow_weak=True (1 MiB of RAM) is accepted by the scrypt floor."""
    assert TinkCryptor.derive("pw", N=2 ** 10, allow_weak=True)[0]
    with pytest.raises(ValueError):
        TinkCryptor.derive("pw", N=2 ** 9)


def test_nonce_budget_documentation_guard():
    """v2-T-1 (Info): AES-GCM with random 96-bit nonces is limited to 2**32 AEAD calls
    per key (NIST SP 800-38D). Every non-empty file uses at least TWO (data chunk +
    end marker), an empty one uses one: about 2**31 small files per key."""
    assert len(chunks(enc(b"x"))) == 2
    assert len(chunks(enc(b""))) == 1

