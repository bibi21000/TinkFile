""" TarFile interface.

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import io
import tarfile

from cofferfile import AbortOnErrorMixin, SafeExtractionMixin, _open_cls

from . import APPEND, CHUNK_SIZE, EXCLUSIVE, MAX_CHUNK_SIZE, READ, WRITE  # noqa F401
from .zstd import TinkFile as ZstdTinkFile


class TarFile(AbortOnErrorMixin, SafeExtractionMixin, tarfile.TarFile):
    """The container of the store. Based on TarFfile with encryption

    Safe extract()/extractall() (see cofferfile.SafeExtractionMixin) : no path
    traversal, no absolute path, no link outside the destination. Override
    with filter=... if needed.
    """

    _encrypted_attr = 'tink_file'

    def __init__(self, name, mode='r', fileobj=None,
            chunk_size=CHUNK_SIZE,
            level_or_option=None, zstd_dict=None,
            tink_key=None, **kwargs
        ):
        """Init the TarZstdTinkFile"""
        kwargs.pop('cryptor', None)
        format_version = kwargs.pop('format_version', None)
        allow_legacy = kwargs.pop('allow_legacy', True)
        max_chunk_size = kwargs.pop('max_chunk_size', MAX_CHUNK_SIZE)
        atomic = kwargs.pop('atomic', False)
        verify_append = kwargs.pop('verify_append', True)
        permissions = kwargs.pop('permissions', None)
        nofollow = kwargs.pop('nofollow', False)
        if mode.startswith(('w', 'x')):
            # Opening truncates the file: try the tarfile arguments on a scratch
            # buffer first, so that a bad one destroys nothing
            tarfile.TarFile(fileobj=io.BytesIO(), mode=mode.replace('b', ''), **kwargs).close()
        self.tink_file = ZstdTinkFile(name, mode, fileobj=fileobj,
            tink_key=tink_key, level_or_option=level_or_option,
                zstd_dict=zstd_dict, chunk_size=chunk_size,
            format_version=format_version, allow_legacy=allow_legacy, max_chunk_size=max_chunk_size,
            atomic=atomic, verify_append=verify_append,
            permissions=permissions, nofollow=nofollow)
        try:
            super().__init__(fileobj=self.tink_file, mode=mode.replace('b', ''), **kwargs)

        except BaseException:
            # Never seal or commit a half built file. Not for a plain append:
            # aborting it would leave the existing file without its end marker
            if atomic or not mode.startswith('a'):
                self.tink_file.abort()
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
