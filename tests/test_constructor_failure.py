"""A bad zstd or tar option must not destroy an existing file (cofferfile audit v8-C-2).

Author: Claude (Anthropic), Claude Sonnet 5.6, 2026-12-27.
"""
import gc
import importlib

import pytest

import tinkfile.tar
import tinkfile.zstd

KEY = {"tink_key": tinkfile.TinkCryptor.derive("password", N=2 ** 14)[1]}


def _zstd(mode, atomic, **bad):
    return tinkfile.zstd.open("f", mode + "b", atomic=atomic, **KEY, **bad)


def _tar(mode, atomic, **bad):
    return tinkfile.tar.TarFile("f", mode, atomic=atomic, **KEY, **bad)


CASES = [
    (_zstd, {"level_or_option": "9"}),
    (_zstd, {"zstd_dict": b"not a dictionary"}),
    (_zstd, {"nope": 1}),
    (_tar, {"nope": 1}),
    (_tar, {"pax_headers": 3}),
    (_tar, {"level_or_option": "9"}),
]


@pytest.mark.parametrize("atomic", [False, True])
@pytest.mark.parametrize("mode", ["w", "a"])
@pytest.mark.parametrize("opener, bad", CASES)
def test_a_bad_option_leaves_the_existing_file_alone(tmp_path, monkeypatch,
        opener, bad, mode, atomic):
    monkeypatch.chdir(tmp_path)
    with opener("w", False) as f:
        if opener is _zstd:
            f.write(b"previous")
    before = (tmp_path / "f").read_bytes()
    with pytest.raises(Exception):
        opener(mode, atomic, **bad)
    gc.collect()
    if mode == "w" or atomic:
        assert (tmp_path / "f").read_bytes() == before
    with opener("r", False) as f:       # an append may add an empty frame
        assert (f.read() == b"previous") if opener is _zstd else (f.getnames() == [])
    assert [p.name for p in tmp_path.iterdir()] == ["f"]


@pytest.mark.parametrize("atomic", [False, True])
@pytest.mark.parametrize("opener, layer", [(_zstd, "zstd"), (_tar, "tar")])
def test_a_failure_the_scratch_check_can_not_see(tmp_path, monkeypatch, opener, layer, atomic):
    """The constructor fails on the real file only: abort() before close()."""
    monkeypatch.chdir(tmp_path)
    module = importlib.import_module("tinkfile." + layer)
    if layer == "zstd":
        from pyzstd import ZstdFile as base
        cls = module.TinkFile
    else:
        import tarfile
        base = tarfile.TarFile
        cls = module.TarFile
    with opener("w", False) as f:
        if opener is _zstd:
            f.write(b"previous")
    before = (tmp_path / "f").read_bytes()
    real = base.__init__

    def fail(self, *args, **kwargs):
        if isinstance(self, cls):       # not the scratch object
            raise MemoryError("injected")
        real(self, *args, **kwargs)

    monkeypatch.setattr(base, "__init__", fail)
    with pytest.raises(MemoryError):
        opener("w", atomic)
    gc.collect()
    if atomic:
        assert (tmp_path / "f").read_bytes() == before
        assert [p.name for p in tmp_path.iterdir()] == ["f"]
