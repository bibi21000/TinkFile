# Upgrading TinkFile

TinkFile is part of the [CofferFile](https://github.com/bibi21000/CofferFile)
family: the chunk format, the cipher-suite versioning and the KDF-profile rules
are defined and documented in the engine's
[UPGRADING.md](https://github.com/bibi21000/CofferFile/blob/main/UPGRADING.md).
This file only lists what is specific to the Tink (AES-256-GCM) wrapper. The
security audit of 2026-12 lives in [AUDITS.md](AUDITS.md).

Three independent things are versioned:

| what | where stored | written by default | read |
|------|--------------|--------------------|------|
| chunk format (integrity of the sequence) | header word 1 of every chunk | `CURRENT_FORMAT_VERSION` (2, set by the engine) | all versions |
| cipher suite (algorithm, nonce layout, header authentication) | header word 2 of every chunk | `TinkCryptor.SUITE_VERSION` (1) | all versions |
| key derivation profile | **nowhere** - your application keeps it | strongest profile (2) | all profiles, `derive(profile=n)` |

## Upgrading to 3.0

`tinkfile` 3.0 needs Python 3.11+ and `cofferfile` 3.

### Compatibility

| file written by | read by 3.0 | read by 2.x |
|---|---|---|
| before 1.0 (format 0) | only with `allow_legacy=True` | see the 2.x notes below |
| 1.0.x (format 1, suite 0) | yes | yes |
| 2.0, 2.1 (format 1, suite 1) | yes | yes |
| 3.0 (format 2) | yes | **no** (`UnsupportedVersionError`) |
| 3.0 with `format_version=1` | yes | yes |

Keys and KDF profiles do not change.

### Procedure

1. Move to Python 3.11 or later.
2. Upgrade `tinkfile` and `cofferfile` together.
3. Upgrade **every reader before the first writer**. During a rolling upgrade, write with `format_version=1`.
4. Convert the files you keep (optional):
   `cofferf convert --cipher tink --key-file KEY --dry-run FILE...`, then with `--backup` instead of `--dry-run`.

### What may break in your code

| change | what to do |
|---|---|
| `allow_legacy` is `False` | convert the legacy files, or pass `allow_legacy=True` |
| appending to a 1.x / 2.x file with format 2 is refused | convert it, or append with `format_version=1` |
| `cat a b` of two files is refused | append with mode `'a'` |
| a second appender raises `BlockingIOError` (POSIX) | retry, or serialise the writers |
| `close()` leaves your `fileobj` open | close it yourself |
| symbolic links are refused when writing | pass `nofollow=False` |
| tar mode `'a'` works and rewrites the archive | remove the handling of `io.UnsupportedOperation` |
| encrypted chunks are bigger | review a `max_chunk_size` set close to `chunk_size` |

New arguments: `context=` and `anchor=`. The full list is in the engine's
[UPGRADING.md](https://github.com/bibi21000/CofferFile/blob/main/UPGRADING.md).

## What changed

### In 2.0 (coming from 1.0.x)

2.0 is a major release: the files it writes use cipher suite 1 and **can not be
read by 1.0.x** (`UnsupportedVersionError`), while 2.0 reads every file written
by 1.0.x. Keys derived from a password are unchanged (same default profile, same
frozen profiles). Upgrade the programs which read the files first, together with
`cofferfile` (this package requires `cofferfile>=2.0.2,<3`).

* **Suite 1 (header authentication)** — the 32-byte header of every chunk is
  added to the associated data of AES-GCM (`b"envelope_chunk" + header`): a
  modified header fails the authentication and raises `AuthenticationError`
  (which is also a `TinkError`). Files written by 1.0.x (suite 0) are
  still readable; rewrite them to get the protection.
* **2026-12 audit** — a non-string `tink_key` now raises a clean `ValueError`
  instead of a raw `AttributeError` (T-1); the single-key/no-rotation and
  heavy-dependency caveats are documented (T-2, T-3, see the README and
  [SECURITY.md](SECURITY.md)); the dependency is floored to `tink>=1.16` on
  Python >= 3.10 (tink 1.15+ dropped 3.9, which keeps the last compatible
  1.14.x).
* **2026-12 hardening (implemented)** — `derive()` now validates a
  caller-supplied `salt` (bytes-like, at least `salt_len` = 16 bytes, else
  `ValueError`/`TypeError`; `None` still generates a random salt) and
  refuses scrypt cost overrides below the weakest frozen profile (`N >= 2**14`, `r >= 8`,
  `p >= 1`, else `ValueError`; `allow_weak=True` accepts a weaker cost on purpose, and gives the same key). Keys derived without overrides, or with a >= 16-byte salt
  and profile-level costs, are unchanged; the frozen profiles are untouched.
* **`max_chunk_size`** (finding v2-C-2) — new option of `open()`, of the class and of the `zstd` and
  `tar` layers: the biggest encrypted chunk a reader accepts (default 64 MiB). Lower it for files you do
  not trust. The `atomic=True` temporary name (v2-C-5), the entry point check (F-13) and the
  `UnpatchedTarfileWarning` (v2-C-12) come from the engine: see its UPGRADING.md and [SECURITY.md](SECURITY.md).

### In 1.0 (coming from an older release)

* **KDF** — since 1.0, the default profile is 2 (scrypt N=2^18, 256 MiB); the same
  password and salt give a different key than with the previous default.

## Keys derived from a password

The salt and the profile are not stored in the encrypted file: keep them with
your data. Explicit `N`, `r` and `p` override the profile and are floored
(`N >= 2**14`, `r >= 8`, `p >= 1`, unless `allow_weak=True`); a caller-supplied salt must be at least
16 bytes (`salt_len`). `derive()` returns a JSON keyset (str) usable as
`tink_key`.

The derived keyset holds a single, fixed AES256-GCM key: rotating such a key
means deriving a new keyset and re-encrypting the file. For multi-key keysets
and rotation, manage the keyset with Tink's own tooling and pass it as
`tink_key` (see the README).

| profile | parameters | notes |
|---------|-----------|-------|
| 1 | scrypt N=2^14 | the first releases |
| 2 | scrypt N=2^18 (256 MiB) | **current default** |

```python
# Opening old data: pass the profile explicitly with the old salt
salt = load_salt_from_somewhere()
_, keyset = tinkfile.TinkCryptor.derive(password, salt, profile=1)

# Migrating: derive a new keyset with a new salt, rewrite the file, and
# store the profile with the salt.
salt, new_keyset = tinkfile.TinkCryptor.derive(password)
save(salt=salt, profile=tinkfile.TinkCryptor.KDF_PROFILES.default)
```

## Legacy files and strict mode

Read the full recipes (finding the old files with
`cofferfile.read_format_info`, streaming rewrite, deployment order) in the
engine's [UPGRADING.md](https://github.com/bibi21000/CofferFile/blob/main/UPGRADING.md).
In short: a file must be rewritten when `info.has_legacy` is true (format 0
chunks) or `0 in info.suite_versions` (written by 1.0.x: its headers are not
authenticated; `info.is_current` only looks at the chunk format). Once every
file is rewritten, refuse the legacy format with
`tinkfile.open(path, "rb", tink_key=keyset, allow_legacy=False)`.

The engine-level hardening is implemented (files default to mode 0600,
`derive()` validates its salts and floors the KDF costs) and applies to
this wrapper too. Still planned: `allow_legacy=False` becoming the default
for reads — see the *Hardening from the security audits* section of the engine's
[UPGRADING.md](https://github.com/bibi21000/CofferFile/blob/main/UPGRADING.md).

## For maintainers

* **Add a KDF profile**: append a frozen-literal entry to
  `TinkCryptor.KDF_PROFILES` and make it the `default`; never edit an existing
  profile. Compute the known-answer keysets with the new profile and add them
  to `tests/test_kdf.py`, then add a row to the table above.
* **Change the cipher**: move the current `_decrypt` logic to
  `_decrypt_suite_1`, implement the new `_encrypt` / `_decrypt` and bump
  `SUITE_VERSION`. Tink's AEAD binds the header through its associated data
  (`AAD_SUITE = 1`), so a suite change keeps no per-chunk size overhead.
* **Key format**: a `tink_key` is a JSON keyset (str); it is parsed in
  `TinkCryptor.__init__` — before any file is opened — and a non-str key is
  refused with `ValueError`. The hand-built keyset of `derive()` relies on the
  JSON keyset format stability, which is why the dependency is pinned to
  `tink>=1.16`.
