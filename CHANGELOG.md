# Change Log

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/)
and this project adheres to [Semantic Versioning](http://semver.org/).

## [Unreleased]


## [3.0.1] - 2027/01/02

### Security

- Added security audit report v7.0 to `AUDITS.md` (aligned with cofferfile 3.0 engine fixes v11-C-1, v11-C-2).


## [3.0.0] - 2027/01/01

### Breaking

- Requires Python >= 3.11 and `cofferfile>=3.0.0,<4`: chunk format 2, `allow_legacy=False`, `nofollow`
  when writing, the caller's file object is not closed. Files of 1.x and 2.x stay readable.

### Added

- `context` and `anchor` arguments; tar `'a'` mode.

### Changed

- The zstd and tar layers are those of `cofferfile`.

### Tests and documentation

- The behaviour shared by the cipher packages is tested by `cofferfile_tests`
  (`tests/test_contract.py`), with the golden files of the releases before 1.0, 1.x, 2.0 and 2.1.
- README, UPGRADING and the documented chunk sizes are updated for format 2.
- `open()` accepts `write_buffer_size`, like the constructor.
- An invalid keyset raises an error which is a `ValueError`, as an invalid key does in the other
  cipher packages, and still a `tink.TinkError`.


## [2.1.0] - 2026/12/28

### Fixed

- **A bad zstd or tar option no longer empties the existing file**, with or without `atomic=True` (found by the
  `cofferfile` audit v8.0, v8-C-2). The options of a `w` or `x` opening are tried on a scratch buffer before
  the file is opened, and a constructor which fails later calls `abort()` before `close()`.
- `atomic=True` (zstd and tar): a `close()` which fails or is interrupted no longer replaces the
  previous file; without `atomic`, the file is no longer sealed (audit v6-1).
- `cofferfile>=2.1.0` is required: older engines can commit the partial data of a writer dropped
  without `close()` (v6-2).
- tar: a `with` block left by an exception closes the file and removes the temporary file (v6-3).
- tar: mode `a` works. The archive is rewritten and replaced on close; it needs a filename, or an
  empty seekable file object (v6-4).
- tar: compressed and stream modes of `TarFile.open()` are refused before the file is touched (v6-5).
- README: the tar + bz2 example works and never seals a partial archive (v6-6).
- tar: `add()` no longer puts the temporary file of an atomic write (hence of an append) in the
  archive.
- README, SECURITY: the Python versions needed to extract untrusted archives are up to date (v6-9).
- CI: a test derived its key with the default KDF profile (256 MiB) at import time, in every
  `pytest-xdist` worker at once. It now uses `N=2 ** 14` (16 MiB).


## [2.0.1] - 2026/12/20

### Added

- `AUDITS.md`: report v5.0 (dynamic audit: fuzzing of the container, boundary tests, compatibility with the published 1.0.1, packaging and release review) and its follow-ups, the last one being the verification of `cofferfile` 2.0.2.
- `tests/test_audit_v5_limits.py`: boundary and adversarial tests (exact size limits, exhaustive bit-flip, truncation and chunk-swap sweeps, key derivation known answers, real files written by tinkfile 0.0.2, 1.0.0 and 1.0.1, hostile tar members, `permissions`, atomic writes, partial writes, keysets and key rotation, reads and seeks checked against a reference model).

### Changed

- Requires `cofferfile>=2.0.2,<3`. 2.0.2 brings what the audit v5.0 asked for:
  - reading with small `read()` sizes (the README example uses `read(8888)`), text mode, `readlines()` and `seek()` take a linear time and a constant memory. 32 MiB with `read(8888)`: 7.8 s and 84 MiB with 2.0.1, now 0.12 s and 0.5 MiB (audit v5-2);
  - `permissions` must be `None` or an `int` from 0 to `0o777`: any other value (a negative number, set-id or sticky bits, a `bool`, a `str`) raises `ValueError` before anything is opened or created. `permissions=-1` used to create the file with the mode `0o7777` (audit v5-4);
  - a chunk header whose reserved words are not 0 is refused with `UnsupportedVersionError`: an encrypted file can no longer be modified without an error (20 bytes per chunk could change undetected, audit v5-10). The files written by 0.0.x, 1.0.x and 2.0 all have zeros there;
  - a `write()` of a raw object (pipe, socket) that takes fewer bytes than given no longer loses data;
  - with `atomic=True` the temporary file is created with the mode asked for **to which the umask applies** (it was an exact `chmod`), and only a regular file can be replaced (a FIFO or a device is refused);
  - `derive(profile=True)` and `derive(profile=False)` raise `TypeError`; the zstd layer accepts an `int` level for `level_or_option`.
- CircleCI: the clean-install check installs the `zstd` extra (the `cli` extra does not exist) and runs a write and read round trip with `tinkfile` and `tinkfile.zstd`; the wheel check lists all the modules; `bandit` runs in the `lint` job; the comments of the pipeline match the Python matrix (3.9 to 3.14) and the real `ruff` settings (the defaults).

### Fixed

- CircleCI `build` job: the `python - \<<'PY'` heredoc was escaped, so bash looked for a file named `PY` and the wheel check could not run.
- Dead `tink_key is None` test removed from `TinkCryptor.__init__` (`None` is refused just above); a non-`str` key still raises `ValueError`.

### Security

- Files written by 1.0.x (format 1, cipher suite 0, the 1.0.1 on PyPI included) can be altered without the key when they are read with the default `allow_legacy=True`: the header of their chunks is not authenticated, so every chunk can be turned into a legacy one and chunks can be dropped, reordered or cut without any error. Read them with `allow_legacy=False` and rewrite them with 2.x. The files written by 2.0 are not affected, and nothing can be done in the code for the old ones (audit v5-1, an extension of T-4). Documented in `SECURITY.md` and `README.md`.
- Chunk headers with non-zero reserved words are refused, see Changed (`cofferfile` 2.0.2, audit v5-10).

### Documentation

- `SECURITY.md` and `README.md`: the guarantees on the order, the number and the end of the chunks do not hold at stream boundaries while `allow_legacy=True` (the default); `allow_legacy=False` (with `max_chunk_size`) is advised for untrusted files; how to find and rewrite the files of 1.0.x (audit T-4 and v5-1).
- `SECURITY.md`: the link to the upgrade notes points to the `UPGRADING.md` of this repository.
- `UPGRADING.md`: the requirement is `cofferfile>=2.0.2,<3`.
- `README.md`: a writer must be closed (`with` or `close()`): the order in which the garbage collector finalizes a file dropped without it is not fixed, so it may be left unsealed (audit v5-14).
- Docstrings of `TinkFile`, `tinkfile.zstd.TinkFile` and `open()`: `tink_key` is a Tink JSON keyset (not an AES key), no more gzip wording, `allow_legacy` and `permissions` are documented.


## [2.0.0] - 2026/12/18

### Added

- Cipher suite 1: the header of every chunk is added to the associated data of the AEAD (no size overhead).
- New options of `open()` and of the constructors: `atomic`, `verify_append` (default `True`), `permissions` and `nofollow`.
- `max_chunk_size` option of `open()`, of the class and of the `zstd` and `tar` layers: the biggest encrypted chunk a reader accepts, 64 MiB by default (finding v2-C-2).
- `derive(allow_weak=...)` and `derive(normalize=...)` (Unicode normalization form applied to a `str` password before it is encoded; off by default, so no key changes).
- `SECURITY.md` (supported versions, private reporting of vulnerabilities, what is and is not protected).

### Changed

- Requires `cofferfile>=2.0.0,<3`.
- **Files written by 2.0 can not be read by 1.0.x** (`UnsupportedVersionError: Unsupported cipher suite 1`): cipher suite 1 is written by default. 2.0 reads every file written by 1.0.x and by the original release. Appending with 2.0 to a 1.0.x file makes it unreadable by 1.0.x. Upgrade the readers first: look at UPGRADING.md.
- New files are created with mode 0600 whatever the umask (use `permissions=` for another mode). Existing files are never touched.
- `derive()` validates its inputs: a salt must be bytes-like and at least `salt_len` bytes, an empty password is refused (`ValueError`), and explicit cost overrides are floored (see below). Keys derived with the default or the frozen profiles are unchanged.
- A wrong key or modified data raises `AuthenticationError`, which is also an instance of the error of the crypto backend (existing `except` clauses still work).
- An exception leaving the `with` block of a writer aborts the file: a reader reports it as truncated (`TruncatedError`) instead of accepting a partial file.
- Invalid zstd option keys raise `TypeError` (they were silently dropped).
- The `tar` classes honour `chunk_size` (it was replaced by the default).
- Explicit scrypt cost overrides of `derive()` below the weakest frozen profile are refused (finding v2-C-3: `N >= 2**14`); `allow_weak=True` accepts them and gives the same key.
- Release process: a tag `vX.Y.Z` triggers the GitHub workflow (build, TestPyPI rehearsal that never blocks, PyPI with Trusted Publishing, GitHub release). `make release` runs the checks, regenerates the doc, then pushes the commit and the tag; manual `twine upload` is refused (no provenance attestation).

### Documentation

- UPGRADING.md has a 1.0.x to 2.0 section.


## [1.0.1] - 2026/12/07

### Changed

- pypi duplicate


## [1.0.0] - 2026/12/06

### Added

- Add support for python 3.13 and 3.14

### Changed

- Use new file format (Can break your old crypted files. Look at UPGRADING.md and test it)


## [0.0.2] - 2025/02/24

### Added

- Initial import

