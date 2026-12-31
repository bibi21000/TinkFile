"""Zstd compressed Tink files (multithreaded zstd compressor).

The layer is :class:`cofferfile.zstd.ZstdCofferFile`.
"""
from pyzstd import CParameter, DParameter  # noqa F401

from cofferfile.zstd import ZstdCofferFile, open_zstd

from . import APPEND, CHUNK_SIZE, EXCLUSIVE, MAX_CHUNK_SIZE, READ, WRITE  # noqa F401
from . import TinkFile as _TinkFile


class TinkFile(ZstdCofferFile):
    coffer_class = _TinkFile
    _encrypted_attr = 'tink_file'

    def __init__(self, name=None, mode='r', fileobj=None, tink_key=None, **kwargs):
        """``kwargs``: those of :class:`tinkfile.TinkFile`, ``level_or_option``,
        ``zstd_dict`` and the other arguments of ``pyzstd.ZstdFile``."""
        super().__init__(name, mode, fileobj=fileobj, tink_key=tink_key, **kwargs)

    def __repr__(self):
        s = repr(self.tink_file)
        return '<ZstdTinkFile ' + s[1:-1] + ' ' + hex(id(self)) + '>'


def open(filename, mode="rb", tink_key=None, encoding=None, errors=None, newline=None, **kwargs):
    """Open a zstd Tink file in binary or text mode."""
    return open_zstd(TinkFile, filename, mode=mode, encoding=encoding, errors=errors,
        newline=newline, tink_key=tink_key, **kwargs)
