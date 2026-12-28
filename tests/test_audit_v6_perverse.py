"""Perverse boundary tests of audit v6.0 (see AUDITS.md).

Plain tests pin guarantees, including the fixes of findings v6-1 to v6-6.
``known_risk`` tests characterize behavior which is accepted today.

Keys use a deliberately cheap KDF cost: the default one takes 256 MiB in every
pytest-xdist worker.
"""
import bz2
import gc
import io
import itertools
import os
import random
import re
import tarfile
import warnings
from pathlib import Path
from unittest import mock

import pytest
import pyzstd
from cofferfile.errors import CofferError

import tinkfile
import tinkfile.tar as ttar
import tinkfile.zstd as tzstd

KEY = tinkfile.TinkCryptor.derive("audit-v6", N=2 ** 14)[1]
ROOT = Path(__file__).parent.parent
#: what a reader may raise on a damaged file: never anything else, never nothing
REFUSED = (CofferError, EOFError, tarfile.ReadError)


def add(tar, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def members(path):
    with ttar.open(path, "r", tink_key=KEY) as tar:
        return {m.name: tar.extractfile(m).read() for m in tar.getmembers()}


def zread(path):
    with tzstd.open(path, "rb", tink_key=KEY) as ff:
        return ff.read()


def zwrite(path, data, **kwargs):
    with tzstd.open(path, "wb", tink_key=KEY, **kwargs) as ff:
        ff.write(data)


def payload(seed, size):
    """Incompressible and reproducible."""
    return random.Random(seed).getrandbits(8 * size).to_bytes(size, "little") if size else b""


def leftovers(directory):
    return sorted(p.name for p in directory.glob(".coffer-*"))


# --------------------------------------------------------------- hostile bytes

def build_tar(path, chunk_size):
    with ttar.TarFile(path, "w", tink_key=KEY, chunk_size=chunk_size) as tar:
        for i in range(3):
            add(tar, f"m{i}", payload(i, 500))


def build_zstd(path, chunk_size):
    zwrite(path, payload(7, 1500), chunk_size=chunk_size)


@pytest.mark.parametrize("build, read", [(build_tar, members), (build_zstd, zread)],
    ids=["tar", "zstd"])
@pytest.mark.parametrize("chunk_size", [64, 509])
def test_truncation_at_every_single_offset_is_refused(tmp_path, build, read, chunk_size):
    """tar stops reading at its end blocks: a cut after them must still be seen."""
    good, bad = tmp_path / "good", tmp_path / "bad"
    build(good, chunk_size)
    blob = good.read_bytes()
    for length in range(len(blob)):
        bad.write_bytes(blob[:length])
        with pytest.raises(REFUSED):
            read(bad)


@pytest.mark.parametrize("build, read", [(build_tar, members), (build_zstd, zread)],
    ids=["tar", "zstd"])
def test_one_flipped_bit_in_every_byte_is_refused(tmp_path, build, read):
    good, bad = tmp_path / "good", tmp_path / "bad"
    build(good, 509)
    blob = good.read_bytes()
    for offset in range(len(blob)):
        damaged = bytearray(blob)
        damaged[offset] ^= 1 << (offset % 8)
        bad.write_bytes(damaged)
        # ValueError: a flipped size word announces a chunk above max_chunk_size
        with pytest.raises(REFUSED + (ValueError,)):
            read(bad)


# ------------------------------------------------- a disk which fails anywhere

class FailingDisk(io.BytesIO):
    """Raise at the n-th write, then never again (the perverse kind of disk)."""

    def __init__(self, fail_at):
        super().__init__()
        self.calls, self.fail_at, self.blob = 0, fail_at, b""

    def write(self, data):
        self.calls += 1
        if self.calls == self.fail_at:
            raise OSError(28, "injected: no space left")
        return super().write(data)

    def close(self):
        if not self.closed:
            self.blob = self.getvalue()
        super().close()


def test_a_failure_at_every_write_call_never_yields_a_readable_partial_file(tmp_path):
    data = [payload(i, 300) for i in range(8)]
    target = tmp_path / "t"
    for fail_at in itertools.count(1):
        disk = FailingDisk(fail_at)
        ff = tinkfile.TinkFile(None, "wb", fileobj=disk, tink_key=KEY,
            chunk_size=100, write_buffer_size=128)
        # a careless caller: swallows every error, carries on and closes
        for step in [lambda b=b: ff.write(b) for b in data] + [ff.close]:
            try:
                step()
            except OSError:
                pass
        if disk.calls < fail_at:    # every write call was made to fail once
            break
        disk.close()
        target.write_bytes(disk.blob)
        with pytest.raises(REFUSED):
            with tinkfile.open(target, "rb", tink_key=KEY) as ff:
                ff.read()
    assert fail_at > 8    # several write calls were exercised


# ------------------------------------------------- model-based session torture

class Boom(Exception):
    pass


@pytest.mark.parametrize("seed", range(12))
def test_random_sessions_of_writes_appends_aborts_and_drops(tmp_path, seed):
    """Differential test against a model: ``None`` means "must be refused"."""
    rng = random.Random(seed)
    path, model = tmp_path / "s", None
    for step in range(40):
        atomic = rng.random() < 0.35
        mode = "wb" if atomic or model is None or rng.random() < 0.3 else "ab"
        end = rng.choice(["close", "close", "raise", "drop"])
        data = payload(rng.randrange(10 ** 9), rng.choice([0, 1, 63, 64, 65, 200]))
        kwargs = dict(tink_key=KEY, chunk_size=64, atomic=atomic)
        if end == "close":
            with tzstd.open(path, mode, **kwargs) as ff:
                ff.write(data)
            model = data if mode == "wb" else model + data
        else:
            if end == "raise":
                with pytest.raises(Boom):
                    with tzstd.open(path, mode, **kwargs) as ff:
                        ff.write(data)
                        raise Boom
            else:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", ResourceWarning)
                    ff = tzstd.open(path, mode, **kwargs)
                    ff.write(data)
                    del ff
                    gc.collect()
            if not atomic:
                # an abandoned append may have written nothing at all yet
                if mode == "ab":
                    try:
                        assert zread(path) == model, (seed, step)
                        continue
                    except REFUSED:
                        pass
                model = None
        if model is None:
            if path.exists():
                with pytest.raises(REFUSED):
                    zread(path)
        else:
            assert zread(path) == model, (seed, step, mode, end, atomic)
        assert leftovers(tmp_path) == []


@pytest.mark.parametrize("opener", ["binary", "text", "zstd", "tar"])
def test_a_dropped_writer_never_replaces_the_good_file(tmp_path, opener):
    path = tmp_path / "f"
    path.write_bytes(b"the previous good version")
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        kwargs = dict(tink_key=KEY, atomic=True)
        if opener == "binary":
            ff = tinkfile.open(path, "wb", **kwargs)
            ff.write(b"partial")
        elif opener == "text":
            ff = tinkfile.open(path, "wt", **kwargs)
            ff.write("partial")
        elif opener == "zstd":
            ff = tzstd.open(path, "wb", **kwargs)
            ff.write(b"partial")
        else:
            ff = ttar.open(path, "w", **kwargs)
            add(ff, "partial", b"x")
        del ff
        gc.collect()
    assert path.read_bytes() == b"the previous good version"
    assert any(issubclass(w.category, ResourceWarning) for w in seen)
    seen.clear()    # a recorded warning keeps its source, hence the writer, alive
    gc.collect()
    assert leftovers(tmp_path) == []


def test_two_interleaved_appenders_are_detected_not_merged(tmp_path):
    """There is no lock: the damage must at least be seen."""
    path = tmp_path / "f"
    zwrite(path, b"0")
    one = tzstd.open(path, "ab", tink_key=KEY)
    two = tzstd.open(path, "ab", tink_key=KEY)
    for _ in range(3):
        one.write(b"A" * 9)
        one.flush()
        two.write(b"B" * 9)
        two.flush()
    one.close()
    two.close()
    with pytest.raises(REFUSED):
        zread(path)


# ------------------------------------------------------------------ v6 findings

@pytest.mark.parametrize("error", [KeyboardInterrupt, MemoryError])
def test_v6_1_zstd_close_interrupted_keeps_the_previous_file(tmp_path, error):
    path = tmp_path / "f"
    zwrite(path, b"the previous good version")
    ff = tzstd.open(path, "wb", tink_key=KEY, atomic=True)
    ff.write(b"new" * 100)
    with mock.patch.object(pyzstd.ZstdFile, "close", side_effect=error):
        with pytest.raises(error):
            ff.close()
    assert zread(path) == b"the previous good version"


@pytest.mark.parametrize("error", [KeyboardInterrupt, MemoryError])
def test_v6_1_tar_close_interrupted_keeps_the_previous_archive(tmp_path, error):
    path = tmp_path / "f"
    with ttar.open(path, "w", tink_key=KEY) as tar:
        add(tar, "old", b"precious")
    tar = ttar.open(path, "w", tink_key=KEY, atomic=True)
    add(tar, "new", b"x")
    with mock.patch.object(tzstd.TinkFile, "write", side_effect=error):
        with pytest.raises(error):
            tar.close()
    assert list(members(path)) == ["old"]


def test_v6_2_the_required_engine_aborts_dropped_writers():
    requirement = re.search(r'"cofferfile>=(\d+)\.(\d+)', (ROOT / "pyproject.toml").read_text())
    assert (int(requirement[1]), int(requirement[2])) >= (2, 1)


@pytest.mark.parametrize("atomic", [False, True])
def test_v6_3_tar_with_block_left_by_an_exception_releases_everything(tmp_path, atomic):
    keep = []    # a traceback or a caller keeps the object alive
    with pytest.raises(Boom):
        with ttar.open(tmp_path / "f", "w", tink_key=KEY, atomic=atomic) as tar:
            keep.append(tar)
            raise Boom
    try:
        assert tar.tink_file.closed
        assert leftovers(tmp_path) == []
    finally:
        tar.tink_file.abort()
        tar.tink_file.close()


def test_v6_4_tar_append_to_an_existing_archive(tmp_path):
    path = tmp_path / "f"
    for name, mode in (("one", "w"), ("two", "a")):
        with ttar.open(path, mode, tink_key=KEY) as tar:
            add(tar, name, b"x")
    assert list(members(path)) == ["one", "two"]


@pytest.mark.parametrize("mode", ["w:gz", "w:bz2", "w:xz", "x:gz", "w|", "w|gz"])
def test_v6_5_inherited_compressed_openers_do_not_touch_the_file(tmp_path, mode):
    path = tmp_path / "f"
    path.write_bytes(b"PRECIOUS")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with pytest.raises((ValueError, tarfile.TarError)):
            ttar.TarFile.open(path, mode)
        gc.collect()
    assert path.read_bytes() == b"PRECIOUS"


def test_v6_6_the_readme_tar_bz2_example_runs(tmp_path):
    blocks = re.findall(r"```[^\n]*\n(.*?)```", (ROOT / "README.md").read_text(), re.DOTALL)
    code = next(b for b in blocks if "class TarBz2TinkFile" in b)
    definition, usage = code.split("\n    with ", 1)
    mode = re.search(r"mode='(\w+)'", usage)[1]
    namespace = dict(bz2=bz2, tarfile=tarfile, tinkfile=tinkfile)
    exec(definition, namespace)  # nosec B102 - our own README
    with namespace["TarBz2TinkFile"](tmp_path / "f", mode=mode, tink_key=KEY) as tar:
        add(tar, "a", b"x")


def test_v6_7_known_risk_a_caught_source_error_seals_a_zero_filled_member(tmp_path):
    """Standard ``tarfile`` behavior, but the result is then authenticated."""
    class Dead(io.BytesIO):
        def read(self, *args):
            raise OSError("source died")

    path = tmp_path / "f"
    with ttar.open(path, "w", tink_key=KEY) as tar:
        info = tarfile.TarInfo("two")
        info.size = 5000
        with pytest.raises(OSError):
            tar.addfile(info, Dead())
    assert members(path) == {"two": bytes(5000)}


def test_v6_8_known_risk_the_compressed_size_leaks_content(tmp_path):
    """Compress-then-encrypt: a guess matching the secret gives a shorter file."""
    secret = b"token=Zq9-Vx4_Lm7+Rt2;"
    sizes = []
    for guess in (secret, b"token=Aaaaaaaaaaaaaaaa;"):
        path = tmp_path / "f"
        zwrite(path, secret + b"&q=" + guess)
        sizes.append(path.stat().st_size)
    assert sizes[0] < sizes[1]


def chunks(blob):
    """Split a file on the size word of its 32 byte chunk headers."""
    parts = []
    while blob:
        end = 32 + int.from_bytes(blob[:4], "little")
        parts.append(blob[:end])
        blob = blob[end:]
    return parts


def test_a_chunk_with_the_right_number_from_a_twin_file_is_refused(tmp_path):
    """Same key, data, sizes and position: only the stream identifier differs."""
    twins = []
    for name in ("a", "b"):
        path = tmp_path / name
        with tinkfile.TinkFile(path, "wb", tink_key=KEY, chunk_size=100) as ff:
            ff.write(bytes(350))
        twins.append(chunks(path.read_bytes()))
    one, two = twins
    assert len(one) == len(two) > 3
    for i in range(1, len(one)):
        spliced = tmp_path / "s"
        spliced.write_bytes(b"".join(one[:i] + [two[i]] + one[i + 1:]))
        with pytest.raises(REFUSED):
            with tinkfile.open(spliced, "rb", tink_key=KEY) as ff:
                ff.read()


def test_the_finalizer_alone_aborts_whatever_the_collector_order(tmp_path):
    """The collector finalizes a cycle in no fixed order: call __del__ first."""
    path = tmp_path / "f"
    path.write_bytes(b"good")
    ff = tinkfile.open(path, "wb", tink_key=KEY, atomic=True)
    ff.write(b"partial")
    with pytest.warns(ResourceWarning):
        ff.__del__()
    assert path.read_bytes() == b"good"
    assert leftovers(tmp_path) == []


# -------------------------------------------- appending to a tar (fix of v6-4)

def archive(path, **members_):
    with ttar.open(path, "w", tink_key=KEY) as tar:
        for name, data in members_.items():
            add(tar, name, data)


def append(path, name="new", data=b"n", **kwargs):
    with ttar.open(path, "a", tink_key=KEY, **kwargs) as tar:
        add(tar, name, data)


def test_append_creates_then_grows_many_times(tmp_path):
    path = tmp_path / "f"
    expected = {}
    for i in range(12):
        expected[f"m{i}"] = payload(i, [0, 1, 511, 512, 513, 70000][i % 6])
        append(path, f"m{i}", expected[f"m{i}"])
        assert members(path) == expected
    with ttar.open(path, "a", tink_key=KEY) as tar:
        assert tar.getnames() == list(expected) and tar.mode == "a"
    assert leftovers(tmp_path) == []


def test_append_keeps_the_kind_and_metadata_of_members(tmp_path):
    path = tmp_path / "f"
    kinds = [("d", tarfile.DIRTYPE, ""), ("s", tarfile.SYMTYPE, "d"),
        ("h", tarfile.LNKTYPE, "s"), ("p", tarfile.FIFOTYPE, ""), ("é" * 150, tarfile.DIRTYPE, "")]
    with ttar.open(path, "w", tink_key=KEY) as tar:
        for name, kind, link in kinds:
            info = tarfile.TarInfo(name)
            info.type, info.linkname, info.mode, info.mtime = kind, link, 0o741, 1234.5
            tar.addfile(info)

    def listing():
        with ttar.open(path, "r", tink_key=KEY) as tar:
            return [(m.name, m.type, m.linkname, m.mode, m.mtime) for m in tar]

    before = listing()
    append(path)
    assert listing()[:-1] == before


@pytest.mark.parametrize("where", ["block", "source"])
def test_an_append_which_fails_keeps_the_archive(tmp_path, where):
    path = tmp_path / "f"
    archive(path, old=b"precious")
    before = path.read_bytes()
    error = Boom if where == "block" else KeyboardInterrupt
    with pytest.raises(error):
        with ttar.open(path, "a", tink_key=KEY) as tar:
            add(tar, "new", b"x")
            if where == "block":
                raise Boom
            with mock.patch.object(tzstd.TinkFile, "write", side_effect=KeyboardInterrupt):
                tar.close()
    assert path.read_bytes() == before
    assert leftovers(tmp_path) == []


@pytest.mark.parametrize("damage", ["key", "truncated", "garbage", "second-archive"])
def test_append_refuses_and_keeps_an_archive_it_can_not_copy_whole(tmp_path, damage):
    path = tmp_path / "f"
    archive(path, old=payload(1, 5000))
    key = KEY
    if damage == "key":
        key = tinkfile.TinkCryptor.derive("other", N=2 ** 14)[1]
    elif damage == "truncated":
        path.write_bytes(path.read_bytes()[:-40])
    elif damage == "garbage":
        path.write_bytes(b"not an archive at all" * 10)
    else:    # a second zstd frame after the end of the archive would be lost
        with tzstd.open(path, "ab", tink_key=KEY) as ff:
            ff.write(b"hidden" * 100)
    before = path.read_bytes()
    with pytest.raises(REFUSED + (ValueError,)):
        ttar.open(path, "a", tink_key=key)
    assert path.read_bytes() == before
    assert leftovers(tmp_path) == []


def test_append_keeps_the_mode_and_writes_through_a_link(tmp_path):
    if os.name != "posix":
        pytest.skip("POSIX permissions and links")
    path, link = tmp_path / "f", tmp_path / "link"
    archive(path, old=b"o")
    path.chmod(0o640)
    link.symlink_to(path)
    with pytest.raises(OSError):
        append(link, nofollow=True)
    append(link, permissions=0o777)
    assert link.is_symlink() and list(members(path)) == ["old", "new"]
    assert path.stat().st_mode & 0o777 == 0o640


def test_append_to_a_file_object_only_when_it_is_empty():
    disk = FailingDisk(fail_at=0)
    with ttar.TarFile(None, "a", fileobj=disk, tink_key=KEY) as tar:
        add(tar, "a", b"x")
    with pytest.raises(ValueError, match="empty seekable"):
        ttar.TarFile(None, "a", fileobj=io.BytesIO(disk.blob), tink_key=KEY)


@pytest.mark.parametrize("fail", [False, True])
def test_the_readme_tar_bz2_example_never_seals_a_partial_archive(tmp_path, fail):
    blocks = re.findall(r"```[^\n]*\n(.*?)```", (ROOT / "README.md").read_text(), re.DOTALL)
    code = next(b for b in blocks if "class TarBz2TinkFile" in b)
    namespace = {"bz2": bz2, "tarfile": tarfile, "tinkfile": tinkfile}
    exec(code.split("\n    with ", 1)[0], namespace)  # nosec B102 - our own README
    cls, path = namespace["TarBz2TinkFile"], tmp_path / "f"
    with cls(path, mode="w", tink_key=KEY) as tar:
        add(tar, "old", b"precious")
    try:
        with cls(path, mode="w", tink_key=KEY, atomic=True) as tar:
            add(tar, "new", b"x")
            if fail:
                raise Boom
    except Boom:
        pass
    with cls(path, mode="r", tink_key=KEY) as tar:
        assert tar.getnames() == (["old"] if fail else ["new"])
    assert leftovers(tmp_path) == []


def test_add_of_the_directory_holding_the_archive_skips_the_temporary_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "x").write_bytes(b"x")
    archive(Path("d/arc"))
    with ttar.open("d/arc", "a", tink_key=KEY) as tar:
        tar.add("d")
        assert tar.getnames() == ["d", "d/x"]    # nor the archive itself


def test_known_risk_of_two_concurrent_appends_the_last_closed_wins(tmp_path):
    path = tmp_path / "f"
    archive(path, old=b"o")
    one = ttar.open(path, "a", tink_key=KEY)
    two = ttar.open(path, "a", tink_key=KEY)
    add(one, "one", b"1")
    add(two, "two", b"2")
    one.close()
    two.close()
    assert list(members(path)) == ["old", "two"]
