"""Tar archives in a zstd compressed Tink file.

The layer is :class:`cofferfile.tar.TarCofferFile`: safe extraction, and ``'a'`` mode
which rewrites the archive.
"""
from cofferfile.tar import TarCofferFile, open_tar

from . import APPEND, CHUNK_SIZE, EXCLUSIVE, MAX_CHUNK_SIZE, READ, WRITE  # noqa F401
from .zstd import TinkFile as ZstdTinkFile


class TarFile(TarCofferFile):
    zstd_class = ZstdTinkFile
    _encrypted_attr = 'tink_file'

    def __init__(self, name=None, mode='r', fileobj=None, tink_key=None, **kwargs):
        super().__init__(name, mode, fileobj=fileobj, tink_key=tink_key, **kwargs)

    def __repr__(self):
        s = repr(self.tink_file)
        return '<TarZstdTink ' + s[1:-1] + ' ' + hex(id(self)) + '>'


def open(filename, mode="rb", tink_key=None, **kwargs):
    """Open a zstd Tink tar archive (modes ``r``, ``w``, ``x``, ``a``)."""
    return open_tar(TarFile, filename, mode=mode, tink_key=tink_key, **kwargs)
