""" Fast and furious TinkFile interface.
It uses the multithreaded ZSTD compressor.

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'


import io

import pyzstd
from cofferfile import AbortOnErrorMixin, _open_cls
from cofferfile.zstd import clean_level_or_option
from pyzstd import CParameter, DParameter  # noqa F401

from . import APPEND, CHUNK_SIZE, EXCLUSIVE, MAX_CHUNK_SIZE, READ, WRITE  # noqa F401
from . import TinkFile as _TinkFile


class TinkFile(AbortOnErrorMixin, pyzstd.ZstdFile):

    _encrypted_attr = 'tink_file'

    def __init__(self, name, mode='r', fileobj=None,
            chunk_size=CHUNK_SIZE, level_or_option=None, zstd_dict=None,
            tink_key=None, **kwargs):
        """Constructor for the TinkFile class.

        At least one of fileobj and filename must be given a
        non-trivial value.

        The new class instance is based on fileobj, which can be a regular
        file, an io.BytesIO object, or any other object which simulates a file.
        It defaults to None, in which case filename is opened to provide
        a file object.

        When fileobj is not None, the filename argument is not opened: it is
        only used as the name of the file object. It defaults to the name of
        fileobj, if discernible; otherwise, it defaults to the empty string.

        The mode argument can be any of 'r', 'rb', 'a', 'ab', 'w', 'wb', 'x', or
        'xb' depending on whether the file will be read or written.  The default
        is the mode of fileobj if discernible; otherwise, the default is 'rb'.
        A mode of 'r' is equivalent to one of 'rb', and similarly for 'w' and
        'wb', 'a' and 'ab', and 'x' and 'xb'.

        The tink_key argument is the Tink keyset (JSON, as a ``str``) used to
        crypt/decrypt data (see :class:`tinkfile.TinkFile`).

        Encryption is done by chunks to reduce memory footprint. The default
        chunk_size is 64KB.

        level_or_option is a dict for ztsd compressions.
        2 parameters are importants for performances and cpu usage when writing:

          - compressionLevel
          - nbWorkers

        Look at `pyzstd documentation <https://pyzstd.readthedocs.io/en/stable/#advanced-parameters>`_
        """

        kwargs.pop('cryptor', None)
        format_version = kwargs.pop('format_version', None)
        allow_legacy = kwargs.pop('allow_legacy', True)
        max_chunk_size = kwargs.pop('max_chunk_size', MAX_CHUNK_SIZE)
        atomic = kwargs.pop('atomic', False)
        verify_append = kwargs.pop('verify_append', True)
        permissions = kwargs.pop('permissions', None)
        nofollow = kwargs.pop('nofollow', False)
        if not mode.startswith('r'):
            # Opening truncates the file: try the zstd arguments on a scratch
            # buffer first, so that a bad one destroys nothing
            pyzstd.ZstdFile(io.BytesIO(), mode=mode, zstd_dict=zstd_dict,
                level_or_option=clean_level_or_option(level_or_option, mode),
                **kwargs).close()
        self.tink_file = _TinkFile(name, mode, fileobj=fileobj,
            tink_key=tink_key, chunk_size=chunk_size,
            format_version=format_version, allow_legacy=allow_legacy, max_chunk_size=max_chunk_size,
            atomic=atomic, verify_append=verify_append,
            permissions=permissions, nofollow=nofollow)
        try:
            super().__init__(self.tink_file, zstd_dict=zstd_dict,
                level_or_option=clean_level_or_option(level_or_option, mode), mode=mode, **kwargs)
        except BaseException:
            # Never seal or commit a half built file. Not for a plain append:
            # aborting it would leave the existing file without its end marker
            if atomic or not mode.startswith('a'):
                self.tink_file.abort()
            self.tink_file.close()
            raise

    def __repr__(self):
        s = repr(self.tink_file)
        return '<ZstdTinkFile ' + s[1:-1] + ' ' + hex(id(self)) + '>'


    def close(self):
        """Close the file. If the compressor can not finish, it is not sealed
        (nor, with ``atomic=True``, committed)."""
        try:
            super().close()
        except BaseException:
            if self.tink_file is not None:
                self.tink_file.abort()
            raise
        finally:
            if self.tink_file is not None:
                self.tink_file.close()


def open(filename, mode="rb", tink_key=None,
        encoding=None, errors=None, newline=None,
        chunk_size=CHUNK_SIZE,
        level_or_option=None, zstd_dict=None,
        **cryptor_args):
    """Open a ZstdTink file in binary or text mode.

    The filename argument can be an actual filename (a str or bytes object), or
    an existing file object to read from or write to.

    The mode argument can be "r", "rb", "w", "wb", "x", "xb", "a" or "ab" for
    binary mode.

    """
    return _open_cls(filename, mode=mode, chunk_size=chunk_size,
        encoding=encoding, errors=errors, newline=newline,
        coffer_cls = TinkFile,
        level_or_option=level_or_option, zstd_dict=zstd_dict,
        cryptor='tink', tink_key=tink_key, **cryptor_args)
