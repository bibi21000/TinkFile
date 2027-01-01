"""

.. include:: ../README.md
   :start-line: 1


"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

__all__ = ["AuthenticationError", "TinkCryptor", "TinkFile", "open"]

import functools

from cofferfile import (  # noqa F401
    APPEND,
    CHUNK_SIZE,
    EXCLUSIVE,
    MAX_CHUNK_SIZE,
    READ,
    WRITE,
    WRITE_BUFFER_SIZE,
    AuthenticationError,
    Cryptor,
    EncryptFile,
    _open_t,
)
from cofferfile.decorator import reify
from cofferfile.kdf import KdfProfiles


@functools.cache
def _keyset_error(tink_error):
    """``ValueError`` like the other ciphers, and still a ``TinkError``."""
    return type('InvalidKeysetError', (ValueError, tink_error), {})


class TinkFile(EncryptFile):
    """
    `tinkfile.zstd`
    `tinkfile.tar`
    """

    key_args = ('tink_key',)

    def __init__(self, filename=None, mode=None, fileobj=None,
            chunk_size=CHUNK_SIZE, write_buffer_size=WRITE_BUFFER_SIZE,
            tink_key=None, format_version=None, allow_legacy=False,
            atomic=False, verify_append=True, permissions=None, nofollow=None,
            max_chunk_size=MAX_CHUNK_SIZE, context=None, anchor=None,
        ):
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
        crypt/decrypt data. The keyset chooses the AEAD: a keyset made by
        :meth:`TinkCryptor.derive` is AES-256-GCM with RAW keys, any other
        Tink AEAD keyset is accepted too (see SECURITY.md).

        Encryption is done by chunks to reduce memory footprint. The default
        chunk_size is 64KB.

        ``atomic``, ``verify_append``, ``permissions`` and ``nofollow`` are
        handled by :class:`cofferfile.EncryptFile` (see its documentation):
        write to a temporary file renamed on close, check the existing file
        before appending, mode of the created file, and refusal of symbolic
        links.

        ``allow_legacy`` (reading, default ``False``) refuses the files written before
        cipher suite 1. Their chunks have no authenticated sequence number or end
        marker: a valid legacy chunk could be replayed or spliced before or after a
        current stream. Pass ``allow_legacy=True`` only for files you trust or once
        you have verified them: a legacy chunk then raises
        :class:`cofferfile.LegacyFormatError` unless explicitly allowed.

        ``max_chunk_size`` (reading) is the biggest encrypted chunk accepted, 64 MiB by
        default. A reader allocates a chunk *before* it can authenticate it: lower it
        (for example ``max_chunk_size=1024 * 1024``) when you open files you do not
        trust and know the ``chunk_size`` they were written with. A file written with a
        bigger ``chunk_size`` is then refused.

        ``permissions`` is ``None`` or an ``int`` between 0 and 0o777; anything else (a negative
        number, set-id or sticky bits, a ``str``) raises ``ValueError`` before any file is touched
        (checked by ``cofferfile`` 2.0.2).

        A chunk which fails authentication (wrong key, modified data) raises
        :class:`AuthenticationError`, which is also a ``TinkError``.
        """
        super().__init__(filename=filename, mode=mode, fileobj=fileobj,
            chunk_size=chunk_size, write_buffer_size=write_buffer_size,
            cryptor='tink', tink_key=tink_key,
            format_version=format_version, allow_legacy=allow_legacy,
            atomic=atomic, verify_append=verify_append,
            permissions=permissions, nofollow=nofollow,
            max_chunk_size=max_chunk_size, context=context, anchor=anchor)



class TinkCryptor(Cryptor):
    """
    From https://github.com/tink-crypto/tink-py/blob/main/examples/cleartext_keyset/cleartext_keyset_cli.py
    """

    @reify
    def _imp_tink(cls):
        """Lazy loader for tink"""
        import importlib
        return importlib.import_module('tink')

    @reify
    def _imp_tink_secret_key_access(cls):
        """Lazy loader for tink.secret_key_access"""
        import importlib
        return importlib.import_module('tink.secret_key_access')

    @reify
    def _imp_tink_aead(cls):
        """Lazy loader for tink.aead"""
        import importlib
        return importlib.import_module('tink.aead')

    def __init__(self, tink_key=None, **kwargs):
        super().__init__(**kwargs)
        if tink_key is None:
            raise ValueError(f"Invalid tink_key: {tink_key!r}")
        # Fail now, not at the first chunk : the file is already open (and
        # truncated in write mode) by then. The key itself is never echoed.
        if not isinstance(tink_key, str):
            # ValueError, not TypeError: documented and tested since audit T-1.
            raise ValueError(  # noqa: TRY004
                f"Invalid tink_key: expected a JSON keyset (str), not {type(tink_key).__name__}")
        self._imp_tink_aead.register()
        self.tink_key = tink_key
        try:
            keyset_handle = self._imp_tink.json_proto_keyset_format.parse(
                self.tink_key, self._imp_tink_secret_key_access.TOKEN
            )
            self.cipher = keyset_handle.primitive(self._imp_tink_aead.Aead)
        except self._imp_tink.TinkError:
            # "from None": the message of
            # Tink may quote the keyset.
            raise _keyset_error(self._imp_tink.TinkError)(
                "Invalid tink_key: not a usable AEAD keyset") from None

    KDF_PROFILES = KdfProfiles({
        # Frozen profiles: never edit one, add a new one (see UPGRADING.md).
        # 1: first releases (scrypt, 16 MiB).
        1: {'N': 2 ** 14, 'r': 8, 'p': 1, 'key_len': 32, 'salt_len': 16},
        # 2: scrypt with 16 times the memory (256 MiB).
        2: {'N': 2 ** 18, 'r': 8, 'p': 1, 'key_len': 32, 'salt_len': 16},
    }, default=2)

    @classmethod
    def derive(cls, password, salt=None, N=None, r=None, p=None, maxmem=0, *,
            profile=None, normalize=None, allow_weak=False):
        """Derive a Tink keyset from password (experimental)

        Tink does not use raw keys but keysets : the result is a JSON keyset
        (str) holding one AES256-GCM key derived with scrypt, usable as
        tink_key.

        The parameters come from the KDF profile (see ``KDF_PROFILES``). The
        default profile is the strongest one; ``profile=1`` derives again the
        keyset of the previous releases. Explicit ``N``, ``r`` and ``p``
        override the profile.

        An empty password is refused. ``normalize`` (``'NFC'``...) applies a
        Unicode normalization to a ``str`` password, see ``Cryptor.derive``.
        A caller-supplied ``salt`` must be bytes-like and at least
        ``salt_len`` bytes long (an empty or too-short salt would silently
        weaken the derivation); ``None`` generates ``salt_len`` random bytes.
        Explicit ``N``, ``r`` and ``p`` cost overrides are refused below the
        weakest frozen profile (``N >= 2**14``, ``r >= 8``, ``p >= 1``, see
        ``kdf_floors()``) unless ``allow_weak=True``.

        The profile and the salt are not stored in the encrypted file: keep
        them with it. Returns ``(salt, json_keyset)``.
        """
        import base64
        import json
        cls._check_kdf_floors(allow_weak, N=N, r=r, p=p)
        params = cls.kdf_params(profile, N=N, r=r, p=p, normalize=normalize)
        salt = cls._derive_salt(salt, params)
        password = cls._password_bytes(password, params.get('normalize'))
        key = cls._scrypt(password, salt, params['key_len'],
            params['N'], params['r'], params['p'], maxmem)
        # Serialized AesGcmKey protobuf : field 3 (key_value), length 32
        value = base64.b64encode(b'\x1a\x20' + key).decode()
        keyset = {
            "primaryKeyId": 1,
            "key": [{
                "keyData": {
                    "typeUrl": "type.googleapis.com/google.crypto.tink.AesGcmKey",
                    "value": value,
                    "keyMaterialType": "SYMMETRIC",
                },
                "status": "ENABLED",
                "keyId": 1,
                # RAW : no key id prefix in the ciphertext
                "outputPrefixType": "RAW",
            }],
        }
        return salt, json.dumps(keyset)

    def auth_errors(self):
        """A chunk which fails authentication raises ``TinkError``"""
        return (self._imp_tink.TinkError,)

    # Suite 0: the header of the chunk is not authenticated (files written
    # by the previous releases, still readable).
    # Suite 1: the header (format version, suite) is associated data.
    SUITE_VERSION = 1
    AAD_SUITE = 1

    def _decrypt(self, chunk):
        return self.cipher.decrypt(chunk, b'envelope_chunk')

    def _encrypt(self, chunk):
        return self.cipher.encrypt(chunk, b'envelope_chunk')

    _decrypt_suite_0 = _decrypt

    def _decrypt_aad(self, chunk, aad):
        return self.cipher.decrypt(chunk, b'envelope_chunk' + aad)

    def _encrypt_aad(self, chunk, aad):
        return self.cipher.encrypt(chunk, b'envelope_chunk' + aad)

def open(filename, mode="rb", tink_key=None,
         encoding=None, errors=None, newline=None,
         chunk_size=CHUNK_SIZE, format_version=None, allow_legacy=False,
         atomic=False, verify_append=True, permissions=None, nofollow=None,
         max_chunk_size=MAX_CHUNK_SIZE, context=None, anchor=None,
         write_buffer_size=WRITE_BUFFER_SIZE):
    """Open a Tink file in binary or text mode.

    The filename argument can be an actual filename (a str or bytes object), or
    an existing file object to read from or write to.

    The mode argument can be "r", "rb", "w", "wb", "x", "xb", "a" or "ab" for
    binary mode, or "rt", "wt", "xt" or "at" for text mode. The default mode is
    "rb".

    For binary mode, this function is equivalent to the TinkFile constructor:
    TinkFile(filename, mode, tink_key). In this case, the encoding, errors
    and newline arguments must not be provided.

    For text mode, a TinkFile object is created, and wrapped in an
    io.TextIOWrapper instance with the specified encoding, error handling
    behavior, and line ending(s).

    Encryption is done by chunks to reduce memory footprint. The default
    chunk_size is 64KB.

    Files are written with the chunk format ``format_version`` (default: the
    current one). Older files are read unless ``allow_legacy=False``; pass it
    for files you do not trust, because a valid legacy chunk can be replayed or
    spliced around a current stream while it is ``True`` (see SECURITY.md).

    ``atomic``, ``verify_append``, ``permissions`` and ``nofollow`` are
    described in :class:`cofferfile.EncryptFile`.

    ``max_chunk_size`` is the biggest encrypted chunk a reader accepts (default 64 MiB,
    see :class:`cofferfile.Cryptor`): lower it to bound the memory used before a
    chunk is authenticated.
    """
    return _open_t(filename, mode=mode,
         encoding=encoding, errors=errors, newline=newline,
         chunk_size=chunk_size,
         cryptor='tink', tink_key=tink_key,
         format_version=format_version, allow_legacy=allow_legacy,
         atomic=atomic, verify_append=verify_append,
         permissions=permissions, nofollow=nofollow,
         max_chunk_size=max_chunk_size, context=context, anchor=anchor,
         write_buffer_size=write_buffer_size)
