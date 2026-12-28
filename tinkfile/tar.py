""" TarFile interface.

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import errno
import io
import os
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
        # An encrypted file can not be read and written at once: appending means
        # writing a new archive which replaces the old one when it is closed
        appending = mode in ('a', 'ab')
        previous = None
        if appending:
            mode = 'w'
            if fileobj is None:
                name, previous, exists = self._append_target(name, nofollow)
                atomic = True
                if exists:
                    permissions = None    # the mode of an existing file is kept
            elif not (fileobj.seekable() and fileobj.seek(0, io.SEEK_END) == 0):
                raise ValueError("mode 'a' needs a filename, or an empty seekable file object")
        if previous is not None:
            # Read before anything is created: a wrong key stops here
            read_args = {k: kwargs[k] for k in ('tarinfo', 'encoding', 'errors', 'ignore_zeros')
                if k in kwargs}
            previous = type(self)(previous, 'r', tink_key=tink_key, chunk_size=chunk_size,
                zstd_dict=zstd_dict, allow_legacy=allow_legacy,
                max_chunk_size=max_chunk_size, nofollow=nofollow, **read_args)
            kwargs.setdefault('pax_headers', previous.pax_headers)
        if mode.startswith(('w', 'x')):
            # Opening truncates the file: try the tarfile arguments on a scratch
            # buffer first, so that a bad one destroys nothing
            tarfile.TarFile(fileobj=io.BytesIO(), mode=mode.replace('b', ''), **kwargs).close()
        try:
            self._open_archive(name, mode, fileobj, kwargs, tink_key=tink_key,
                level_or_option=level_or_option, zstd_dict=zstd_dict, chunk_size=chunk_size,
                format_version=format_version, allow_legacy=allow_legacy,
                max_chunk_size=max_chunk_size, atomic=atomic, verify_append=verify_append,
                permissions=permissions, nofollow=nofollow)
            if previous is not None:
                self._copy_members(previous)
        finally:
            if previous is not None:
                previous.close()
        if appending:
            self.mode = 'a'
            self._loaded = True    # getmembers() lists what was copied and added

    def _open_archive(self, name, mode, fileobj, tar_args, **file_args):
        self.tink_file = ZstdTinkFile(name, mode, fileobj=fileobj, **file_args)
        try:
            super().__init__(fileobj=self.tink_file, mode=mode.replace('b', ''), **tar_args)
        except BaseException:
            # Never seal or commit a half built file
            self.tink_file.abort()
            self.tink_file.close()
            raise

    @staticmethod
    def _append_target(name, nofollow):
        """Return ``(path to write, archive to copy or None, the file exists)``."""
        path = os.fsdecode(name)
        if os.path.islink(path):
            if nofollow:
                raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path)
            path = os.path.realpath(path)    # write through the link, do not replace it
        try:
            size = os.stat(path).st_size
        except FileNotFoundError:
            return path, None, False
        return path, path if size else None, True

    def _copy_members(self, previous):
        """Copy an archive into the one being written. Any error discards it."""
        try:
            for member in previous:
                data = None
                if member.isreg() or member.type not in tarfile.SUPPORTED_TYPES:
                    data = previous.extractfile(member)
                if member.issparse():    # its data is read expanded: store it as such
                    member.type, member.sparse = tarfile.REGTYPE, None
                    member.pax_headers = {k: v for k, v in member.pax_headers.items()
                        if not k.startswith('GNU.sparse.')}
                self.addfile(member, data)
            # Read to the end: this checks the end-of-stream marker, and nothing
            # but padding may be left behind (it would be silently lost)
            while block := previous.tink_file.read(1024 * 1024):
                if block.count(0) != len(block):
                    raise tarfile.ReadError("data after the end of the archive: not appending")
        except BaseException:
            self.abort()
            self.tink_file.close()
            raise

    def add(self, name, arcname=None, recursive=True, *, filter=None):
        """Like :meth:`tarfile.TarFile.add`, never adding the temporary file of an
        atomic write (the directory being added may hold the archive)."""
        tmp = getattr(getattr(self.tink_file, 'tink_file', None), '_atomic_tmp', None)
        if tmp is not None and os.path.basename(name) == os.path.basename(tmp) \
                and os.path.samefile(name, tmp):
            return
        super().add(name, arcname, recursive, filter=filter)

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            # tarfile does not call close() after an error
            if exc_type is not None:
                self.tink_file.close()

    @classmethod
    def open(cls, name=None, mode="r", *args, **kwargs):
        # The stream modes make tarfile open (and truncate) the path itself
        if "|" in mode:
            cls._refuse_compression()
        return super().open(name, mode, *args, **kwargs)

    @classmethod
    def _refuse_compression(cls, *args, **kwargs):
        # tarfile's compressed openers truncate the path before failing
        raise tarfile.CompressionError("the archive is already compressed with zstd: "
            "stream and compressed tar modes are not supported")

    gzopen = bz2open = xzopen = zstopen = _refuse_compression

    def close(self):
        """Close the TarZstdTinkFile"""
        try:
            super().close()

        except BaseException:
            self.abort()
            raise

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

    "a" rewrites the archive with its members into a temporary file, which
    replaces it when it is closed (as with ``atomic=True``). It needs a filename
    and free space for a second copy. There is no lock: of two writers appending
    at the same time, the one closed last wins and the other's members are lost.

    """
    return _open_cls(filename, mode=mode,
        chunk_size=chunk_size, tink_key=tink_key,
        coffer_cls = TarFile,
        level_or_option=level_or_option, zstd_dict=zstd_dict,
        cryptor='tink', **cryptor_args)
