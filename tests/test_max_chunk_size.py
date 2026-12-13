"""Finding v2-C-2: ``max_chunk_size`` (the cap on an *unauthenticated* chunk) is reachable
from ``open()``, from the class and from the ``zstd`` and ``tar`` layers."""
import io
import os
import tarfile

import pytest

import tinkfile
import tinkfile.tar
import tinkfile.zstd

KEY = tinkfile.TinkCryptor.derive("pw", N=2 ** 14)[1]
DATA = os.urandom(300_000)       # incompressible: the chunks stay big after zstd
CHUNK = 200_000


class Keep(io.BytesIO):
    def close(self):
        pass


def _write(layer):
    buf = Keep()
    if layer == "tar":
        with tinkfile.tar.open(buf, "w", chunk_size=CHUNK, tink_key=KEY) as tf:
            info = tarfile.TarInfo("a.bin")
            info.size = len(DATA)
            tf.addfile(info, io.BytesIO(DATA))
    else:
        module = tinkfile.zstd if layer == "zstd" else tinkfile
        with module.open(buf, "wb", chunk_size=CHUNK, tink_key=KEY) as f:
            f.write(DATA)
    return buf.getvalue()


def _read(layer, blob, **options):
    if layer == "tar":
        with tinkfile.tar.open(io.BytesIO(blob), "r", tink_key=KEY, **options) as tf:
            return tf.extractfile("a.bin").read()
    module = tinkfile.zstd if layer == "zstd" else tinkfile
    with module.open(io.BytesIO(blob), "rb", tink_key=KEY, **options) as f:
        return f.read()


@pytest.mark.parametrize("layer", ["plain", "zstd", "tar"])
def test_a_low_cap_refuses_big_chunks(layer):
    blob = _write(layer)
    assert _read(layer, blob) == DATA
    assert _read(layer, blob, max_chunk_size=1024 * 1024) == DATA
    with pytest.raises(ValueError, match="too large"):
        _read(layer, blob, max_chunk_size=1000)


def test_the_class_accepts_it():
    blob = _write("plain")
    with tinkfile.TinkFile(fileobj=io.BytesIO(blob), mode="rb", tink_key=KEY, max_chunk_size=1000) as f, \
            pytest.raises(ValueError, match="too large"):
        f.read()


@pytest.mark.parametrize("bad", [0, -1, 1.5, "1", True])
def test_an_invalid_cap_is_refused(bad):
    blob = _write("plain")
    with pytest.raises(ValueError, match="max_chunk_size"):
        tinkfile.open(io.BytesIO(blob), "rb", tink_key=KEY, max_chunk_size=bad)
