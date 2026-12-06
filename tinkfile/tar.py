""" TarFile interface.

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import tarfile

from cofferfile import SAFE_EXTRACTION_FILTER, _open_cls

from . import APPEND, CHUNK_SIZE, EXCLUSIVE, READ, WRITE  # noqa F401
from .zstd import TinkFile as ZstdTinkFile


class TarFile(tarfile.TarFile):
    """The container of the store. Based on TarFfile with encryption"""

    # Safe default for extract()/extractall() : no path traversal, no absolute
    # path, no link outside the destination. Override with filter=... if needed.
    if SAFE_EXTRACTION_FILTER is not None:
        extraction_filter = staticmethod(SAFE_EXTRACTION_FILTER)

    def __init__(self, name, mode='r', fileobj=None,
            chunk_size=CHUNK_SIZE,
            level_or_option=None, zstd_dict=None,
            tink_key=None, **kwargs
        ):
        """Init the TarZstdTinkFile"""
        chunk_size = kwargs.pop('chunk_size', CHUNK_SIZE)
        kwargs.pop('cryptor', None)
        format_version = kwargs.pop('format_version', None)
        allow_legacy = kwargs.pop('allow_legacy', True)
        self.tink_file = ZstdTinkFile(name, mode, fileobj=fileobj,
            tink_key=tink_key, level_or_option=level_or_option,
                zstd_dict=zstd_dict, chunk_size=chunk_size,
            format_version=format_version, allow_legacy=allow_legacy)
        try:
            super().__init__(fileobj=self.tink_file, mode=mode.replace('b', ''), **kwargs)

        except Exception:
            self.tink_file.close()
            raise

    def close(self):
        """Close the TarZstdTinkFile"""
        try:
            super().close()

        finally:
            if self.tink_file is not None:
                self.tink_file.close()

    def __repr__(self):
        s = repr(self.tink_file)
        return '<TarZstdTink ' + s[1:-1] + ' ' + hex(id(self)) + '>'

def open(filename, mode="rb", tink_key=None,
        chunk_size=CHUNK_SIZE,
        level_or_option=None, zstd_dict=None,
        **cryptor_args):
    """Open a ZstdAES TarFile in binary mode.

    The filename argument can be an actual filename (a str or bytes object), or
    an existing file object to read from or write to.

    The mode argument can be "r", "w", "x" or "a" for binary mode.

    """
    return _open_cls(filename, mode=mode,
        chunk_size=chunk_size, tink_key=tink_key,
        coffer_cls = TarFile,
        level_or_option=level_or_option, zstd_dict=zstd_dict,
        cryptor='tink', **cryptor_args)
