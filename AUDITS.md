# AUDITS — Security & Robustness audit reports for TinkFile

This file accumulates the security and robustness audits of TinkFile. Reports are
versioned and dated; **the newest report comes first** and older ones are kept
unmodified below it, so that reports from different auditors can be archived and
compared over time.

The shared engine (`cofferfile`) has the master report, with the cross-project
summary of all findings: [CofferFile/AUDITS.md](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md).
Findings of the engine are referenced here by their IDs (`F-n` for report v1.0,
`v2-C-n` for report v2.0). TinkFile's own findings use `T-n` (reports v3.0 and v4.0) and `v5-n` (report v5.0). Sibling reports: [CofferFile (engine)](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md) · [AesFile](https://github.com/bibi21000/AesFile/blob/main/AUDITS.md) · [FernetFile](https://github.com/bibi21000/FernetFile/blob/main/AUDITS.md) · [NaclFile](https://github.com/bibi21000/NaclFile/blob/main/AUDITS.md).

| Report | Date | Auditor | Agent / version |
|---|---|---|---|
| **v5.0** (below, first) | 2026-12-18 | Claude (Anthropic) | Claude Sonnet 5.5 |
| v4.0 | 2026-12-17 | OpenAI | GPT-6 (ChatGPT) |
| v3.0 | 2026-12-12 | OpenAI | GPT-6 (ChatGPT) |
| v2.0 | 2026-12-12 | Claude (Anthropic) | Claude Sonnet 5.5 |
| v1.0 | 2026-12-12 | Vibe Code (Mistral AI) | zai-glm-5-3-flash-vibe-free |

---

## Report v5.0 — 2026-12-18

| Field | Value |
|---|---|
| **Report version** | 5.0 — dynamic security and robustness audit (runtime verification, fuzzing, boundary tests) |
| **Date** | 2026-12-18 |
| **Auditor** | Claude (Anthropic) |
| **Agent / model version** | Claude Sonnet 5.5 |
| **Repository** | https://github.com/bibi21000/TinkFile |
| **Reviewed baseline** | `src.zip` supplied by the maintainer: working-tree snapshot of TinkFile 2.0.0 (files dated 2026-12-17, no git metadata, so no commit hash can be recorded), **plus** the documentation, docstring and CI edits made earlier in the same session (patch `tinkfile-points-4-et-6.patch`, summarized in §6) |
| **Scope** | `tinkfile` wrapper (all 464 lines), the engine it runs on (`cofferfile` 2.0.1 from PyPI: framing, chunk formats, KDF, reader, writer, atomic and append paths), tar and zstd adapters, Tink keyset handling, packaging, CI and release workflows, PyPI state, documentation, previous audit history |
| **Method** | Source review, then runtime verification: exhaustive and randomized mutation fuzzing of the container, differential testing of the file API against a reference model, key and keyset matrix, filesystem behavior, memory and CPU measurements, backward-compatibility test against the **published** tinkfile 1.0.1, packaging inspection, dependency audit |
| **Runtime verification** | **Performed.** Linux, Python 3.12.3, tink 1.16.1, cofferfile 2.0.1, pyzstd 0.20.1. Full suite: 254 passed, 4 expected failures (see §7). `ruff` and `bandit` clean on `tinkfile/`; `pip-audit`: no known vulnerability in the three runtime dependencies; line coverage of `tinkfile/` 100 % (131 statements) |
| **New tests** | `tests/test_audit_v5_limits.py`: 113 tests (109 pass, 4 `xfail(strict=True)` pin open findings). Six deliberate mutations of the engine are all detected by it (§7) |
| **Previous reports** | v4.0 (GPT-6), v3.0 (GPT-6), v2.0 (Claude Sonnet 5.5), v1.0 (Vibe Code) — retained below without edits |

### 1. Executive summary

**Verdict: no critical or high-severity vulnerability. The cryptographic design holds up under heavy adversarial testing, but three medium-severity issues deserve action before 2.0 is relied upon: (v5-1) files written by the published tinkfile 1.0.x can be silently altered without the key when read with the default settings, (v5-2) reading with small `read()` sizes, as the README example does, buffers the whole file in memory and slows down quadratically, and (v5-3) the package on PyPI is not the audited code.**

What was tested and held:

- **Integrity of the container.** 15,796 mutations of a 827-byte file (every bit flip, truncation at every offset, insertions, deletions, chunk drops, duplications and swaps, stream concatenations, random garbage, 3,000 random hostile headers): **zero** accepted modifications of the data, **zero** hangs, **zero** unexpected exception types. The only bytes that can change without detection are the 20 reserved header bytes of each chunk (v5-10).
- **Cipher agility.** All 21 Tink AEAD templates round-trip and authenticate the chunk header (a rewritten format or suite word is refused for each); key rotation works and disabled keys are refused; 17 malformed or hostile keysets (MAC keyset, empty keyset, 10 MB of junk, 100,000 nested brackets...) fail cleanly with `TinkError` and never touch an existing file.
- **Key derivation.** Both frozen profiles match an independent `hashlib.scrypt` computation **and the keys derived by the published tinkfile 1.0.1**; about 30 boundary cases of `derive()` behave correctly.
- **File API.** 18,000 random `read`/`seek`/`tell`/`readline`/`readinto`/`read1` operations match a reference model with zero mismatches; threads, text mode with characters split across chunks, forward seek in write mode, abort semantics, append refusal and atomic writes behave as documented.
- **Safe extraction.** 12 hostile tar members (traversal, absolute and escaping links, devices, FIFOs, set-id bits...) produce no write outside the destination.
- **No secret leakage.** The keyset does not appear in exception messages, reprs or tracebacks.

The two findings that matter most share a theme: guarantees that are real for files written by the current code are weaker for files written by earlier releases (v5-1) and for the way the library is shown in its own documentation (v5-2).

### 2. Severity summary

| Severity | Count | Summary |
|---|---:|---|
| Critical | 0 | None established |
| High | 0 | None established |
| Medium | 3 | v5-1 header downgrade of suite-0 files without the key (extends T-4); v5-2 small reads buffer the whole file, quadratic time; v5-3 published package differs from the audited code |
| Low | 5 | v5-4 `permissions` not validated; v5-5 atomic-write race reproduced (refines T-6); v5-6 release workflow not gated, mutable references; v5-7 end-of-life Python versions declared supported; v5-8 no license file in built artifacts |
| Informational | 5 | v5-9 entry-point lookup per `open()`; v5-10 reserved header words unauthenticated; v5-11 documentation: key template and chunk-size arithmetic; v5-12 no output limits for key holders; v5-13 undocumented modes (`+`, `rw`) silently accepted |

Findings v5-2, v5-4 (partly), v5-5 and v5-9 originate in the shared engine (`cofferfile` 2.0.1) but are reachable and reproduced through TinkFile; they should be mirrored in the engine's report.

### 3. Status of earlier findings

| ID | Earlier assessment | Status after this audit |
|---|---|---|
| T-4 (Medium) legacy replay at stream boundaries | Needs a valid legacy ciphertext | **Reproduced and extended**: for files written by 1.0.x no extra ciphertext is needed (v5-1). Strict mode is a verified mitigation |
| T-5 (Low) pre-authentication memory | Estimated | **Quantified**: memory is proportional to the bytes actually supplied, about 4.7× at the default cap (64 MiB supplied: +299 MiB RSS, 0.29 s; 16 MiB: +28 MiB; declared 64 MiB but 1 MiB supplied: +0.7 MiB). `max_chunk_size=1 MiB` refuses the same file in 0.05 s with no allocation. Stays Low |
| T-6 (Low) atomic race | Not reproduced | **Reproduced deterministically**; impact is permission inheritance, not data redirection; an explicit `permissions=` removes it (v5-5) |
| T-7 (Info) KDF profile 1 | Frozen, weaker | Confirmed. Known-answer tests added; profile 1 and 2 outputs are identical to the published 1.0.1 |
| T-8 (Info) keyset chooses the AEAD | Policy | Confirmed with 21 templates; all authenticate the header. Overhead per chunk table in v5-11 |
| T-9 (Info) keyset in memory | Retained as `str` | Confirmed (`cryptor.tink_key`); additionally verified not echoed in errors, reprs or tracebacks |
| v2-C-4 stream splice with the same key | Documented | Confirmed by design; pinned by `test_whole_streams_with_the_same_key_concatenate_by_design` |
| v2-C-5 atomic temporary name | Open in v2 | Fixed in the inspected engine (`mkstemp` with a short fixed prefix) |
| v2-C-6 release parity | Not compared | **Still open in substance**: see v5-3 |
| v2-C-10 `seek()` return value in write mode | Open in v2 | Fixed (verified: `seek(5)` after 2 bytes returns 5, padding is zeros) |

### 4. Verified design strengths

1. **Header binding.** With cipher suite 1 the 32-byte header is associated data. Rewriting the format or suite word was refused in every case tested, for all 21 AEAD templates and for 3,000 random headers.
2. **Fail-closed reader.** Cutting a file at any of its 827 byte offsets (including exactly on a chunk boundary, and to 0 bytes), dropping, duplicating or swapping any chunk, or splicing a chunk of another key all raise. A caller that catches the error and keeps reading never receives data beyond the corrupted chunk.
3. **No damage before validation.** Invalid `chunk_size`, `max_chunk_size`, `write_buffer_size`, `format_version`, modes, keysets or an unusable key never truncate an existing file (38 cases).
4. **Exact limits.** The reader accepts an encrypted chunk of exactly `max_chunk_size` bytes and refuses one more; the writer accepts `chunk_size = MAX_CHUNK_SIZE // 2` and refuses one more; the chunk count is `ceil(n / chunk_size) + 1` (an empty plaintext is one authenticated end marker, a 0-byte file is reported as truncated).
5. **Files are private by default** (`0600` even with `umask 0`); an aborted atomic write leaves the original byte-identical and no temporary file.
6. **Backward compatibility.** A real file written by the published 1.0.1 is read correctly in both modes (golden file embedded in the tests).
7. **Supply chain basics.** `pip-audit` reports no known vulnerability for tink 1.16.1, cofferfile 2.0.1 and pyzstd 0.20.1; Trusted Publishing is configured in the workflow; the `cofferfile` dependency is bounded (`>=2.0.0,<3`).

### 5. Findings

#### v5-1 — Medium — Files written by tinkfile 1.0.x can be downgraded to "legacy" without the key (extends T-4)

- **Affected code:** `TinkCryptor` (`SUITE_VERSION = 1`, `AAD_SUITE = 1`, `_decrypt_suite_0`); `cofferfile.Cryptor.decrypt()`; `cofferfile.formats.LegacyChunkFormat`.
- **Evidence:** a chunk of a file written by 1.0.x has format 1 and cipher suite 0. A suite-0 chunk authenticates only its payload (label `envelope_chunk`): the format word of its header is **not** authenticated, and its sequence data lives inside the payload. If an attacker writes 0 in the format word of every chunk, the reader sees legacy chunks; `LegacyChunkFormat.unseal` only refuses a legacy chunk while a version-1 stream is open, which never happens, so each chunk is accepted on its own with no sequence check. Reproduced on **a real file written by tinkfile 1.0.1 from PyPI** (with cofferfile 2.0.1: first header `(size 74, format 1, suite 0)`): editing 4 bytes per chunk and removing chunk 2, a read with the defaults returns 197 bytes instead of 87 **with no error** (each chunk keeps its 26-byte inner header in the data); `allow_legacy=False` raises `LegacyFormatError`; the published 1.0.1 itself also accepts the forged file. The same forgery on a file written by 2.0 (suite 1) raises `AuthenticationError` even with the defaults.
- **Impact:** an attacker who can modify the stored file, with **no key and no ciphertext taken from elsewhere**, can silently delete, reorder, duplicate or truncate chunks (including the end marker) of any file written by the published 1.0.x when it is read with the default settings. The data returned is polluted by 26 bytes per chunk that the attacker does not choose, which breaks rigid binary formats but not record-oriented content such as logs or line-based text. This is stronger than T-4, which requires a valid legacy chunk under the same key. Files written by 2.0 are not affected.
- **Why it cannot be fixed by authenticating headers:** existing suite-0 ciphertexts cannot be retroactively authenticated. The only sound mitigation is to rewrite the files.
- **Recommendation:**
  1. Find the files to rewrite without the key: `cofferfile.read_format_info(file).suite_versions` contains `0`.
  2. Read them with `allow_legacy=False` (this works for 1.0.x files because their chunks are format 1, and it refuses the forgery), then write them again with 2.x. Only files from 0.0.x (format 0) need `allow_legacy=True`.
  3. Document this in `SECURITY.md` and `UPGRADING.md`, and consider a `tinkfile.migrate()` helper.
  4. Make `allow_legacy=False` the default in the next major release.
- **Regression coverage added:** `test_file_written_by_the_published_1_0_1_is_readable_in_both_modes`, `test_read_format_info_tells_the_files_to_rewrite`, `test_downgrade_of_a_suite_0_file_is_accepted_by_default_known_risk` (characterization: update it when the default changes), `test_downgrade_of_a_suite_0_file_is_refused_with_allow_legacy_false`, `test_downgrade_of_a_current_file_fails_authentication_even_by_default`.

#### v5-2 — Medium — `read()` with small sizes buffers the whole plaintext and degrades quadratically (engine 2.0.1, reachable from TinkFile)

- **Affected code:** `cofferfile.DecryptReader.read()` and `Cryptor.decrypt()` (`unsent_data`).
- **Evidence:** every `read(n)` reads another 64 KiB of ciphertext even when plaintext is already pending, because `decrypt()` sets `needs_input = True` on entry. With `n` smaller than a chunk the input consumption exceeds the output, so the pending buffer grows to almost the whole file (instrumented: 57,312 bytes added per call, 3.5 MiB pending out of a 4 MiB file), and each call copies the pending buffer (`ret[size:]`), which makes the time quadratic. Measured (random data, tracemalloc peak):

  | File | `read(8888)` | `read(65536)` | `read(1 MiB)` |
  |---|---|---|---|
  | 8 MiB | 0.36 s, 21 MiB | 0.09 s, 12 MiB | 0.03 s, 2.6 MiB |
  | 16 MiB | 1.42 s, 42 MiB | 0.31 s, 24 MiB | 0.04 s, 2.6 MiB |
  | 32 MiB | 7.78 s, 84 MiB | 1.07 s, 48 MiB | 0.06 s, 2.6 MiB |

  Also affected (32 MiB file): `seek(0, SEEK_END)` 10.4 s, forward `seek` 6.1 s, binary `readlines()` 6.1 s; text mode iterating lines (24 MiB): 4.2 s and 63 MiB. Not affected: `verify()` (0.06 s, 2.6 MiB), the zstd layer (`read(8888)` on 24 MiB: 0.06 s, 2.9 MiB) and tar extraction (0.06 s, 2.9 MiB), because they read in large blocks. Extrapolating the quadratic trend, a 1 GiB file read with `read(8888)` would take roughly two hours and several GiB of memory (extrapolation, not measured).
- **Impact:** the **README example** for decrypting existing files uses `fin.read(8888)`; any file of more than a few tens of MiB read that way exhausts time or memory. No data is corrupted: this is a robustness and availability defect, but it defeats the stated purpose of chunked encryption ("to reduce memory footprint").
- **Recommendation:** in the README, read with large blocks (`1024 * 1024`, or `shutil.copyfileobj(fin, fout, 1 << 20)`). In the engine, do not read new ciphertext while the pending plaintext covers the request, and serve the pending plaintext from a `bytearray` with an offset (`del buf[:n]`) or a `memoryview` instead of slicing a `bytes` object on every call; make `seek()` skip with larger blocks.
- **Regression coverage added:** `test_reading_with_1_mib_blocks_uses_bounded_memory` (passes today); `test_reading_with_small_blocks_must_not_buffer_the_file` (`xfail(strict=True)`: it will fail with XPASS when the engine is fixed, remove the marker then).

#### v5-3 — Medium — The package on PyPI is not the audited code (v2-C-6 still open)

- **Evidence (PyPI project page, stored copy dated 2026-12-17 21:33 UTC):** the latest release is **1.0.1** (2026-12-07), uploaded with `twine/7.0.0` and **without Trusted Publishing**: PyPI shows "Loss of provenance" (1.0.0 had full provenance). **2.0.0 is not published**, although `pyproject.toml`, README and `SECURITY.md` describe it as the supported version. The metadata of 1.0.1 requires `cofferfile` **without a bound**; installed today in a clean environment it pulls cofferfile 2.0.1, works, and writes chunks `(format 1, suite 0)` (verified), i.e. exactly the files exposed to v5-1. The project URL "Changelog" of 1.0.1 points to `blob/master`, while the current `pyproject.toml` uses `main`.
- **Impact:** a user who follows `pip install tinkfile` gets a release that has no header authentication, is outside the supported range stated in `SECURITY.md`, and whose provenance cannot be verified. The mitigations documented for 2.0 (`allow_legacy`, `max_chunk_size`, ...) are not available to them.
- **Recommendation:** release 2.0.x through the tag-triggered workflow (Trusted Publisher, hence provenance and attestations), never by manual `twine upload`; then yank 1.0.1 with a reason pointing to the upgrade notes; compare the built wheel and sdist with the tag before publishing.

#### v5-4 — Low — `permissions` is not validated

- **Affected code:** `cofferfile.EncryptFile._open_file()` / `_open_atomic()`, forwarded by `TinkFile`.
- **Evidence:** `permissions=-1` creates the file with mode `0o7777` (setuid, setgid, sticky, read-write-execute for everybody, minus the umask: `0o7755` with umask 022); `0o4755` and `0o7777` are accepted; `permissions='600'` fails with a late `TypeError`.
- **Impact:** a sentinel such as `-1` or a value read from a configuration file silently produces a file with set-id and world-writable bits. Low, because the caller supplies the value and the content is encrypted.
- **Recommendation:** require an `int` in `0 <= permissions <= 0o777`, refuse set-id and sticky bits, and raise `ValueError` before anything is opened.
- **Regression coverage added:** `test_permissions_outside_0_to_0o777_must_be_refused` (3 cases, `xfail(strict=True)`).

#### v5-5 — Low — Atomic write: race reproduced, impact is mode inheritance (refines T-6)

- **Affected code:** `cofferfile.EncryptFile._open_atomic()` (`os.path.islink`, then `shutil.copymode(dest, tmp)`).
- **Evidence:** the race of T-6 is reproduced deterministically: after the `nofollow` check passes, the destination is swapped for a symbolic link to a `0644` file; `copymode` follows the link and the new file ends up `0644` instead of `0600`. `os.replace` does not follow the link, so the link's target is **not** written and its content is **not** redirected. With an explicit `permissions=0o600` the final mode is `0600` even when the race happens.
- **Impact:** the file exposed is the encrypted one, and the attacker needs write access to the directory (where they could already delete or replace the file). Low.
- **Recommendation:** when `permissions` is `None`, take the mode from an `lstat` of the destination and copy it only if the destination is a regular file; keep `0600` otherwise. Meanwhile pass `permissions=` explicitly with `atomic=True` in shared directories.
- **Regression coverage added:** `test_atomic_write_race_on_nofollow_known_risk_and_explicit_permissions_fix` (characterization), `test_atomic_write_leaves_no_temporary_file_and_keeps_the_old_one_on_error`.

#### v5-6 — Low — The release workflow is not gated and uses mutable references

- **Evidence (`.github/workflows/python-publish.yml`):** any tag `v*` triggers build and publication; the `build` job checks the tag against the version and runs `twine check`, but **no test, lint or `pip-audit` job is required** before `publish-pypi` (the tests run on CircleCI, which cannot gate a GitHub workflow). The actions are referenced by major tag (`actions/checkout@v7`, `download-artifact@v8`...) and the publishing action by a **branch** (`pypa/gh-action-pypi-publish@release/v1`); `codeql.yml` uses tags too. Only `static.yml` and `pip-audit.yml` pin commit SHAs, although `dependabot.yml` states that the actions are pinned. The build uses `python-version: "3.x"`.
- **Impact:** a tag pushed on a broken or vulnerable commit is published; a compromised upstream action tag would run with `id-token: write`. Whether the GitHub `pypi` environment requires a reviewer was not verifiable.
- **Recommendation:** call the test, lint and `pip-audit` workflows from the release workflow (`needs`), pin every action to a reviewed SHA (Dependabot can update them), protect the `pypi` environment with a required reviewer, pin the Python version of the build, and add `persist-credentials: false` to the checkout.

#### v5-7 — Low — End-of-life Python versions are declared supported

- **Evidence:** `requires-python = ">= 3.9"`, classifiers 3.9 and 3.10, CI matrix 3.9 to 3.14. According to the CPython release schedules (PEP 596, PEP 619) Python 3.9 reached end of life in October 2025 and 3.10 in October 2026. On 3.9, `tink` is unpinned (`"tink; python_version < '3.10'"`) and, per the comment in `pyproject.toml`, resolves to the 1.14 series. The library's own safe-extraction depends on `tarfile` filters, whose fixes land only in supported interpreters.
- **Impact:** users on unsupported interpreters get no tarfile or `ssl` security fixes; the oldest Tink is used on 3.9.
- **Recommendation:** raise `requires-python` to 3.11 or 3.12 at the next major release, drop the classifiers and CI entries, and keep a supported-Python policy in `SECURITY.md`.

#### v5-8 — Low — The built artifacts carry no license file

- **Evidence:** `python -m build` produces a wheel with `tinkfile/*.py` and `dist-info` only, and an sdist with `tinkfile/`, `README.md`, `pyproject.toml` and `PKG-INFO`: **no `LICENSE`** (0 matches in either artifact), no tests, no `CHANGELOG.md`, `SECURITY.md` or `UPGRADING.md`. The `[tool.hatch.build] include = ["/tinkfile"]` list excludes them and `pyproject.toml` has no `license-files`. `twine check --strict` passes.
- **Impact:** the MIT license text, which must accompany copies, is missing from what is distributed; downstream packagers cannot run the tests from the sdist.
- **Recommendation:** add `license = "MIT"` and `license-files = ["LICENSE"]`, include the tests and the policy documents in the sdist, and remove the `packages = [...]` key from `[project]` (it is not a PEP 621 field) and `allow-direct-references` (unused).

#### v5-9 — Informational — The cryptor is resolved through an entry-point lookup on every `open()`

- **Affected code:** `cofferfile.EncryptFile.cryptor_factory()` (`importlib.metadata.entry_points(group="cofferfile.cryptor", name="tink")`), reached through `TinkFile`'s `cryptor='tink'`.
- **Evidence:** `open()` plus a tiny read costs 6.6 ms, of which about 5.8 ms is this lookup (0.8 ms with it bypassed) in an environment with 189 installed distributions; the cost grows with the number of installed packages. The lookup also requires the distribution metadata: running from a source tree without installing the project fails with `ValueError: Problem loading tink : found 0 matches` (observed as test failures), which also affects frozen or vendored applications. A second installed distribution registering the name `tink` makes it fail closed (`found 2 matches`).
- **Impact:** latency for workloads that open many small files; surprising failure without metadata; no integrity impact (the result is checked to be a `Cryptor` subclass).
- **Recommendation:** cache the resolution in the engine (`functools.lru_cache`), or let the wrapper pass its class directly.
- **Coverage:** the exhaustive tests bypass the lookup through the `fast_cryptor` fixture, so they run in seconds.

#### v5-10 — Informational — Reserved header words are not authenticated

- **Evidence:** bytes 12 to 31 of every chunk header (words 3 to 7) are written as 0, ignored by the reader and set to 0 in the associated data. Flipping any of their 160 bits per chunk is accepted with identical data (1,440 of the 6,616 single-bit flips of the fuzz file).
- **Impact:** the file is malleable: a hash of the encrypted file is not an integrity check, a file can be altered without changing its content, and the words can carry 20 hidden bytes per chunk (covert channel). Not an attack on confidentiality or on the data.
- **Recommendation:** authenticate the reserved words in the next cipher suite, or reject non-zero values.
- **Regression coverage added:** `test_reserved_header_words_are_not_authenticated_known_risk` (characterization) and the exhaustive `test_every_single_bit_flip_is_detected_except_in_the_reserved_header_words`.

#### v5-11 — Informational — Documentation: key template and chunk-size arithmetic

- **Evidence:** the README builds the example key with `AES128_GCM` (128-bit key, `TINK` output prefix), while `SECURITY.md` and `UPGRADING.md` describe an AES-256-GCM, RAW keyset; `SECURITY.md` does say that other templates work. Nothing tells the reader how large `max_chunk_size` must be. Measured overhead per chunk, version 1 header included (add it to `chunk_size`; the reader needs `max_chunk_size >=` the result):

  | Keyset template | RAW / no prefix | `TINK` prefix |
  |---|---:|---:|
  | AES-GCM, AES-GCM-SIV (128 or 256) | 54 | 59 |
  | AES-EAX (128 or 256), AES128-CTR-HMAC | 58 | 63 |
  | AES256-CTR-HMAC-SHA256 | 74 | 79 |
  | XChaCha20-Poly1305 | 66 | 71 |
  | XAES-256-GCM (192-bit nonce) | 66 | 71 |

- **Recommendation:** use `AES256_GCM_RAW` or `XCHACHA20_POLY1305` in the README example (random 96-bit nonces limit AES-GCM to about 2^32 chunks per key; `derive()` with a fresh salt per file avoids it), state the overhead formula next to `max_chunk_size`, and replace `read(8888)` by 1 MiB reads (v5-2).
- **Regression coverage added:** `test_max_chunk_size_is_inclusive_and_overhead_is_54_bytes` (6 sizes), `test_every_aead_template_round_trips_and_authenticates_the_chunk_header` (7 templates).

#### v5-12 — Informational — No output-size limits for key holders (tar and zstd)

- **Evidence:** a 256 MiB archive of zeros is 8 KiB once compressed and encrypted (ratio 31,518:1, built in 0.1 s); `extractall` wrote the 256 MiB in 0.2 s. The API offers no limit on total size or number of members. `DParameter.windowLogMax` is accepted and works (a frame that needs a larger window raises `ZstdError`), but it bounds the decoder's memory, not the volume of output.
- **Impact:** only a holder of the key can build such an archive (the data is authenticated), so this concerns shared keys between parties that do not trust each other: disk or memory exhaustion by a decompression or archive bomb.
- **Recommendation:** document it in `SECURITY.md`; for untrusted writers, extract member by member with an application-level cap on bytes, and set `windowLogMax`.
- **Regression coverage added:** `test_zstd_decoder_window_limit_bounds_the_memory_of_a_hostile_frame`.

#### v5-13 — Informational — `+` in modes is accepted and ignored

- **Evidence:** the mode is read from its first letter: `'wb+'` behaves as `'wb'`, `'r+'` and `'rb+'` as `'rb'`, `'ab+'` as an append, **`'rw'` as `'rb'`**, and `mode=None` means `'rb'`. Truly invalid modes (`'z'`, `''`, `5`, `'wU'`, and `'wt'` for the binary class) raise `ValueError` without touching the file.
- **Impact:** a caller expecting read-write, or typing `'rw'`, silently gets read-only or write-only behavior. Cosmetic.
- **Recommendation:** accept only the documented modes and raise `ValueError` for anything else, including `+` and unknown letters.

### 6. CI, dependencies and release process

Corrections and additions to section 5 of report v4.0, checked on the supplied tree:

- **Dependency audit is now blocking.** `.github/workflows/pip-audit.yml` (GitHub Actions, Python 3.9 to 3.14, weekly) fails on a vulnerability; the CircleCI audit job with `|| true` no longer exists. `pip-audit` found no known vulnerability on 2026-12-18 for `tink==1.16.1`, `cofferfile==2.0.1`, `pyzstd==0.20.1`.
- **Actions pinning is partial** (see v5-6): SHA pins in `static.yml` and `pip-audit.yml`, tags and a branch in `python-publish.yml` and `codeql.yml`.
- **CircleCI still installs cofferfile from the moving `main` branch** (`pip install cofferfile@git+https://github.com/bibi21000/CofferFile`) although 2.0.1 is on PyPI; the result of CI therefore depends on unreleased engine code.
- **A CI bug was found and fixed during this session:** the `build` job ran `python - \<<'PY'`; the escaped `<` made bash look for a file named `PY`, so the wheel-content check could not run. The same patch removes the non-existent `[cli]` extra from the clean-install check, makes that check run a write and read round trip with `tinkfile` and `tinkfile.zstd`, lists all three modules in the wheel check, and runs `bandit` in the `lint` job.
- **Edits of the previous step of this session**, applied to the audited tree: `SECURITY.md` and `README.md` qualify the guarantees on chunk order and stream end by `allow_legacy` and advise `allow_legacy=False` for untrusted files; docstrings of `TinkFile`, `tinkfile.zstd.TinkFile` and `open()` no longer describe a gzip header or an AES key; dead condition `tink_key is None` removed from `TinkCryptor.__init__`; `CHANGELOG.md` updated. 145 pre-existing tests passed before and after.

### 7. Tests added in this audit

`tests/test_audit_v5_limits.py` — 113 tests, about 7 seconds. Run it alone with `pytest tests/test_audit_v5_limits.py --no-cov`. Three kinds of test, stated in the module docstring:

- **Plain tests** pin guarantees: exact size limits (`max_chunk_size` inclusive, chunk count formula, 54-byte overhead, writer upper bound), exhaustive single-bit-flip and truncation sweeps, chunk drop, duplication and swap, foreign-key splice, behavior after an error, header words out of range, key derivation known answers (both profiles, identical to the published 1.0.1) and frozen profile parameters, one-off boundary values of `derive()`, the golden file written by tinkfile 1.0.1, differential random reads and seeks against a model, text mode with split characters, threads, append and atomic-write edge cases, 16 invalid-argument and invalid-keyset cases, 7 AEAD templates, key rotation, 7 hostile tar members and set-id and world-writable bits, zstd decoder window limit.
- **`known_risk` tests** characterize behavior that is by design today (v5-1, v5-5, v5-10, same-key stream concatenation). They fail when the behavior changes: update the test and this file together.
- **`xfail(strict=True)` tests** state the desired behavior of open findings (v5-2, v5-4). They fail with XPASS when the finding is fixed; remove the marker then.

**Mutation control.** To check that the tests detect regressions, six deliberate breakages of the engine were applied one at a time; each is caught: sequence check disabled (`test_truncation_at_every_offset_is_detected`), truncation check disabled, chunk header no longer authenticated (`test_every_single_bit_flip...`), default KDF profile changed (`test_kdf_profiles_are_frozen`), `max_chunk_size` off by one (`test_max_chunk_size_is_inclusive...`), `allow_legacy=False` ignored (`test_downgrade_..._refused_with_allow_legacy_false`).

### 8. Prioritized recommendations

1. **Publish 2.0.x through the tag workflow and yank 1.0.1** (v5-3); until then document that `pip install tinkfile` does not give the audited code.
2. **Migrate files written by 1.0.x**: detect with `read_format_info`, read with `allow_legacy=False`, rewrite; document it; plan `allow_legacy=False` as the default in the next major release (v5-1).
3. **Fix the README examples now** (1 MiB reads, `AES256_GCM_RAW`, overhead formula) and the reader in the engine (v5-2, v5-11).
4. **Gate the release** on tests, lint and `pip-audit`, pin all actions by SHA, protect the `pypi` environment (v5-6).
5. **Validate `permissions`** and take the atomic mode from `lstat` (v5-4, v5-5).
6. **Packaging and support policy**: license file and tests in the sdist, drop Python 3.9 and 3.10 (v5-7, v5-8).
7. **Next cipher suite**: authenticate the reserved header words (v5-10).
8. **Engine ergonomics**: cache the entry-point lookup, reject `+` in modes, document extraction limits (v5-9, v5-12, v5-13).
9. **Dynamic assurance in CI**: run `tests/test_audit_v5_limits.py` on the whole Python matrix; add a scheduled job with a larger mutation corpus and a memory-bound test of hostile readers.

### 9. Review limitations and verification record

- **Environment:** Linux, Python 3.12.3, tink 1.16.1, cofferfile 2.0.1 (PyPI, not the `main` branch used by the CircleCI job), pyzstd 0.20.1, pytest, ruff 0.17.8, bandit, pip-audit 2.10.1. Network access allowed fetching the published tinkfile 1.0.1 and PyPI metadata.
- **Executed:** the full suite (145 existing tests plus 113 new: 254 passed, 4 expected failures); the fuzzing campaigns and measurements quoted above (scripts were run from a scratch directory; the deterministic parts are now in the test file); build of wheel and sdist with `twine check --strict`; coverage; `ruff`, `bandit`, `pip-audit`; the replay of the CircleCI `build` and `lint` commands extracted from the YAML (except `pip install --upgrade pip`, which the sandbox forbids).
- **Not executed:** the CircleCI and GitHub Actions pipelines themselves, CodeQL, other Python versions (3.9 to 3.11, 3.13, 3.14), Windows and macOS (permission and symlink tests are skipped on Windows), network file systems, multi-process concurrency, and the engine's own test suite.
- **tarfile CVE bypass not testable:** the sandbox Python (3.12.3) is older than the fixed 3.12.11, so the library emits `UnpatchedTarfileWarning` as designed; the safe-extraction results above are those of that interpreter and do not prove resistance to CVE-2025-4517 and related bypasses.
- **Extrapolations** (quadratic time for a 1 GiB file in v5-2) are labeled as such. The Python end-of-life dates are those of the published schedules, not verified against a live source. GitHub repository and environment settings (required reviewers, branch protection) could not be inspected.
- **Changes made by this audit:** this report and `tests/test_audit_v5_limits.py`. No production code was modified by this step; the edits of §6 belong to the previous step of the session. No historical report was modified.

---

## Report v4.0 — 2026-12-17

| Field | Value |
|---|---|
| **Report version** | 4.0 — independent security and robustness reassessment |
| **Date** | 2026-12-17 |
| **Auditor** | OpenAI — ChatGPT |
| **Agent / model version** | GPT-6 |
| **Repository** | https://github.com/bibi21000/TinkFile |
| **Reviewed baseline** | `2fb7309dd475ed2da2d1d55c0ed4f17f32c796eb` (`main`, 2026-12-17) |
| **Audit branch** | `audit/tinkfile-security-robustness-2026-12-17` |
| **Scope** | TinkFile wrapper, Tink cryptor integration, KDF profiles, tar/zstd adapters, packaging, security policy, CI workflows, existing audit history and boundary tests |
| **Method** | Source-level review of the GitHub tree and selected source/test/workflow files; protocol and compatibility analysis; comparison with the latest CofferFile engine audit (v4.0, 2026-12-15) |
| **Runtime verification** | Not performed in this environment. No claim is made that pytest, fuzzing, CodeQL, pip-audit, or release-artifact comparison ran successfully. |
| **New tests** | Added `tests/test_tink_legacy_policy.py` (4 parameterized cases covering legacy chunks at both stream boundaries and strict-mode rejection); execution remains pending. |
| **Previous reports** | v3.0 (GPT-6), v2.0 (Claude Sonnet 5.5), v1.0 (Vibe Code) — retained below without edits |

### 1. Executive summary

**Verdict: no TinkFile-specific critical or high vulnerability was established by this source-only review. One medium-severity inherited format-compatibility risk remains directly relevant to TinkFile; additional low and informational risks concern pre-authentication memory use, the shared engine's atomic-write implementation, KDF compatibility profiles, and keyset handling.**

TinkFile delegates the AEAD primitive and keyset parsing to Google Tink. The current wrapper sets `SUITE_VERSION = 1` and `AAD_SUITE = 1`; its AEAD path authenticates the chunk header as associated data using the fixed domain-separation label `envelope_chunk`. This is a sound design choice: a modified suite-1 header is not silently accepted as a valid chunk.

The wrapper also exposes the engine's `max_chunk_size`, `allow_legacy`, `atomic`, `verify_append`, `permissions`, and `nofollow` options through the direct, zstd, and tar APIs. The earlier wrapper-level finding that the reader cap was unreachable is therefore no longer applicable to the inspected HEAD.

The principal remaining concern is the compatibility default `allow_legacy=True`. The shared engine's latest audit (CofferFile v4.0, 2026-12-15) identifies acceptance of legacy-format chunks at stream boundaries after a v1 stream has been finalized. This applies to TinkFile: the wrapper retains a suite-0 decryptor for old ciphertext and uses the shared `LegacyChunkFormat`. A party able to supply a valid legacy ciphertext chunk produced with the same key can replay or splice that plaintext before or after a v1 stream. This is not equivalent to forging arbitrary AEAD ciphertext; it is a compatibility/replay risk that strict mode avoids.

### 2. Severity summary

| Severity | Count | Summary |
|---|---:|---|
| Critical | 0 | None established in this review |
| High | 0 | None established in this review |
| Medium | 1 | T-4 — legacy-format replay/splicing at stream boundaries when compatibility mode is enabled |
| Low | 2 | T-5 — pre-authentication memory exposure; T-6 — inherited atomic-write race reported by the shared-engine audit |
| Informational | 3 | T-7 — weaker frozen KDF profile; T-8 — caller-selected AEAD keyset policy; T-9 — cleartext keyset lifetime in Python memory |

Severity is based on the stated threat model and the available source evidence. Findings T-5 and T-6 are inherited from the shared engine and are not newly discovered defects in TinkFile's own cryptographic implementation.

### 3. Verified design strengths and remediations

1. **AEAD header binding.** TinkFile's suite-1 methods call Tink's `encrypt`/`decrypt` with `b'envelope_chunk' + aad`. The engine constructs header AAD from the format and suite fields. Header changes therefore enter the authentication calculation.
2. **Tink keyset validation.** `TinkCryptor` parses the JSON keyset and requests the Tink `Aead` primitive. Invalid JSON/keysets are rejected by Tink rather than being interpreted as raw key bytes. Existing tests cover malformed keysets, non-string keys, wrong keys and tampering.
3. **KDF salt and cost validation.** `derive()` delegates to the shared KDF helpers, validates caller salts against the profile's salt length, rejects empty passwords and checks explicit cost overrides against the weakest frozen profile unless `allow_weak=True` is deliberately requested.
4. **Strong default KDF profile.** Profile 2 uses scrypt `N=2^18, r=8, p=1`; profile 1 remains frozen for compatibility. The existing shared boundary tests assert that the default scrypt profile meets their configured OWASP comparison threshold.
5. **Reader allocation ceiling is reachable.** `max_chunk_size` is forwarded by `TinkFile`, `open()`, `tinkfile.zstd`, and `tinkfile.tar`. Existing `tests/test_max_chunk_size.py` covers direct, zstd and tar access, plus invalid cap types.
6. **Archive extraction protections.** The tar wrapper uses the shared safe-extraction and abort-on-error mixins. The project documentation correctly warns that Python's tar extraction filters require patched interpreter versions for untrusted archives.
7. **Security reporting policy.** `SECURITY.md` now documents supported versions and private GitHub vulnerability reporting; the old template-policy finding is no longer applicable to the inspected file.
8. **Dependency lower bound.** `pyproject.toml` now requires `cofferfile>=2.0.0,<3`, avoiding the previously reported unbounded dependency declaration.

### 4. Findings

#### T-4 — Medium — Legacy-format replay/splicing remains enabled by default

- **Affected code:** `tinkfile/__init__.py` (`TinkFile.__init__`, `TinkCryptor._decrypt_suite_0`, `open()`); shared `cofferfile/formats.py` (`LegacyChunkFormat`, `V1ChunkFormat`).
- **Evidence:** `allow_legacy=True` is the default in the constructor and public `open()`. The wrapper retains `_decrypt_suite_0 = _decrypt` to read old suite-0 ciphertext. The legacy format has no authenticated sequence number, stream identifier or final marker. The shared engine's CofferFile v4.0 report (2026-12-15, finding v4-C-1) describes how the reader state resets after a v1 final chunk and can then accept legacy chunks at a stream boundary.
- **Impact:** A valid legacy ciphertext chunk encrypted under the same key can be replayed or spliced before or after a complete v1 stream when the reader accepts legacy data. This can undermine the application's assumption that the plaintext is one exclusively authenticated sequence. The attacker needs access to a valid legacy ciphertext under the target key; this finding does **not** establish arbitrary ciphertext forgery or recovery of the key.
- **Recommendation:** For files from untrusted sources, open with `allow_legacy=False`. Plan a migration process that rewrites old files into the current format, then consider making strict mode the default in a future major release. Keep compatibility explicit for applications that still need to read historical files.
- **Regression coverage added:** `tests/test_tink_legacy_policy.py` constructs legacy-format and current-format ciphertext streams in both orders. It checks compatibility-mode acceptance and strict-mode refusal. The test has been committed but was not executed in this review.

#### T-5 — Low — Unauthenticated chunk buffering can consume substantial memory

- **Affected code:** shared `cofferfile.Cryptor.decrypt()` and `DecryptReader`; TinkFile exposes the relevant option.
- **Evidence:** The chunk length is read from the untrusted 32-byte envelope header. The engine rejects lengths above `max_chunk_size`, but a length at or below the configured cap can be accumulated before AEAD authentication. The default cap is 64 MiB. The latest CofferFile v4.0 audit (finding v4-C-4) estimates additional temporary copies during processing.
- **Impact:** One hostile file can cause significant transient memory use; concurrent readers can multiply the pressure and cause process-level denial of service. The default cap is substantially larger than TinkFile's ordinary 64 KiB plaintext chunk size.
- **Recommendation:** When reading untrusted files, set a workload-appropriate `max_chunk_size` close to the largest legitimate encrypted chunk. Apply concurrency limits and process/container memory limits as a second line of defence. Keep the cap large enough for the actual writer configuration and Tink prefix/AEAD overhead.

#### T-6 — Low — Inherited atomic destination race requires upstream remediation

- **Affected code:** TinkFile's forwarding of `atomic=True` and `nofollow=True` to `cofferfile.EncryptFile`.
- **Evidence:** The CofferFile v4.0 audit (finding v4-C-2, 2026-12-15) reports a time-of-check/time-of-use and permission-handling concern in the shared engine's atomic temporary-file replacement path.
- **Impact:** In a directory writable by an attacker, destination-path changes between the initial check and final replacement may violate caller expectations around symlink refusal or destination permissions. This is an engine-level finding; this TinkFile pass did not independently reproduce the filesystem race.
- **Recommendation:** Track and remediate v4-C-2 in CofferFile, then add shared-engine regression tests for symlink swaps, hard links, ACL/mode preservation and replacement failures. Until then, do not treat `nofollow=True` plus `atomic=True` as a complete defence against an attacker who can modify the destination directory.

#### T-7 — Informational — Legacy KDF profile 1 is materially weaker than the default

- **Affected code:** `TinkCryptor.KDF_PROFILES` and `TinkCryptor.derive()`.
- **Evidence:** Profile 1 uses scrypt `N=2^14, r=8, p=1`; profile 2 (the default) uses `N=2^18, r=8, p=1`. Both profiles are frozen and profile 1 remains available to reproduce older derived keysets.
- **Impact:** Applications explicitly selecting profile 1 retain a much lower password-guessing cost than applications using the default profile. This is a compatibility trade-off, not a bypass of the default profile.
- **Recommendation:** Use the default profile for new data. Store the profile number and salt with the encrypted data; do not silently change a profile when decrypting historical files. Consider a migration/re-encryption plan for data protected with profile 1.

#### T-8 — Informational — The supplied keyset, not TinkFile, chooses the AEAD algorithm

- **Affected code:** `TinkCryptor.__init__`.
- **Evidence:** The wrapper asks the parsed keyset for a Tink `Aead` primitive and does not enforce that the keyset is specifically AES-256-GCM/RAW. The project's `SECURITY.md` already documents that alternate AEAD keysets and output-prefix modes can work; `derive()` creates the documented AES-256-GCM/RAW keyset.
- **Impact:** A caller expecting every accepted keyset to provide AES-256-GCM may unknowingly use a different supported AEAD or output-prefix mode. This is an API-policy issue, not a demonstrated cryptographic weakness in Tink.
- **Recommendation:** Keep the current flexibility only if it is intentional and clearly documented. If the public contract promises AES-256-GCM, validate the keyset's enabled key types and primary key policy before accepting it, and test rejection of disallowed templates.

#### T-9 — Informational — Cleartext JSON keysets remain in immutable Python strings

- **Affected code:** `TinkCryptor.__init__` and `self.tink_key`.
- **Evidence:** The caller supplies a JSON keyset as a Python `str`, and the wrapper retains it on the cryptor object. Python strings are immutable and cannot be reliably zeroized.
- **Impact:** Key material may remain in process memory until garbage collection and may be exposed by memory dumps or privileged local inspection. This does not imply that the library logs the key; no key-echo issue was established in this review.
- **Recommendation:** Prefer Tink encrypted keysets backed by a KMS or equivalent protected key-management workflow for production. Minimize keyset copies and lifetime; do not log keysets or include them in diagnostics.

### 5. CI, dependencies and release process

- **GitHub Actions references:** The inspected CodeQL and PyPI workflows use version tags such as `actions/checkout@v7`, `github/codeql-action/*@v4`, `actions/setup-python@v7` and artifact actions by major tag. Major tags are convenient but mutable. Pin third-party actions to reviewed full commit SHAs and automate controlled updates.
- **CircleCI engine install:** The workflow installs CofferFile directly from the moving GitHub `main` branch before installing TinkFile. This makes CI results less reproducible than testing only against the declared `cofferfile>=2.0.0,<3` dependency. Prefer a pinned release or exact commit for any intentional integration test against unreleased engine code.
- **Dependency audit is non-blocking:** The CircleCI audit job uses `pip-audit` but deliberately appends `|| true`; findings are therefore informational and do not fail the pipeline. Consider a separate blocking policy for confirmed high/critical advisories, with documented exceptions.
- **Release workflow:** PyPI Trusted Publishing via OIDC and a tag/version equality check are positive controls. This source review did not compare the published PyPI wheel/sdist with the GitHub source tree, nor verify the current trusted-publisher environment configuration.
- **Test matrix:** CircleCI declares Python 3.9 through 3.14 and has separate lint, test, audit and build jobs. This review did not inspect the outcome of the latest CI runs.

### 6. Boundary tests added in this audit

`tests/test_tink_legacy_policy.py` adds four parameterized cases:

1. A legacy-format stream followed by a current-format stream is readable in compatibility mode.
2. A current-format stream followed by a legacy-format stream is readable in compatibility mode.
3. Strict mode rejects the legacy prefix.
4. Strict mode rejects the legacy suffix.

These tests make the migration/security trade-off explicit for the Tink wrapper. They do not prove that the underlying replay risk is fixed; they deliberately characterize compatibility mode and assert the strict-mode mitigation. **Execution is pending**; run the full project suite and this file in CI before relying on the result.

### 7. Prioritized recommendations

1. **For untrusted input now:** set `allow_legacy=False` and a workload-specific `max_chunk_size`.
2. **Shared engine:** address CofferFile v4-C-1 and v4-C-2; keep TinkFile and sibling wrappers synchronized with the engine fixes.
3. **Migration:** re-encrypt legacy-format files into current format and retire profile-1 KDF use for newly created data.
4. **Key management:** prefer KMS-protected/encrypted Tink keysets and document whether arbitrary Tink AEAD keysets are supported by design.
5. **Supply chain:** pin GitHub Actions by full SHA, avoid mutable Git-main dependencies in CI, and define an explicit blocking policy for critical dependency advisories.
6. **Release assurance:** compare built wheel/sdist contents and dependency metadata against the exact release tag; test the minimum and newest supported Python/dependency combinations.
7. **Dynamic assurance:** run the complete test suite, add property-based/fuzz testing for chunk framing and state transitions, and run memory-pressure tests with concurrent hostile readers.

### 8. Review limitations and verification record

- Repository HEAD and selected files were retrieved from GitHub on 2026-12-17; the reviewed main commit is recorded above.
- The latest shared-engine audit was consulted for inherited findings. Those findings are explicitly identified as upstream and are not represented as independently reproduced here.
- Static inspection only: no local checkout or runtime was available for executing Python tests.
- No pytest pass/fail count, fuzzing result, CodeQL result, Bandit result, pip-audit result, benchmark, PyPI artifact parity result, or filesystem race reproduction is claimed.
- One new test file was added on the audit branch. It is not production-code remediation.
- No cryptographic implementation code, existing tests, release files or historical reports were modified.

---

## Report v3.0 — 2026-12-12

| Field | Value |
|---|---|
| **Report version** | 3.0 — independent reassessment; prior reports preserved below |
| **Date** | 2026-12-12 |
| **Auditor** | OpenAI — ChatGPT |
| **Agent / model version** | GPT-6 |
| **Repository** | https://github.com/bibi21000/TinkFile |
| **Reviewed baseline** | d5ca8e0d9cd1246631274fcd25a9ecd72e8fe36c (main, before this audit's test-only commit) |
| **Scope** | Public source files, packaging metadata, existing AUDITS.md and boundary/security tests; cross-project engine interactions where applicable |
| **Method** | Static source review and review of existing audit evidence/tests; no local execution, fuzzing, dependency advisory scan, full clone or release artifact verification in this pass |
| **Test status** | A new hostile chunk-length boundary test was committed in this audit; execution has not been verified |
| **Limitations** | Findings attributed to v2.0 are carried forward unless explicitly stated otherwise; this report does not claim to reproduce them |

### 1. Executive summary

This is an independent source-level reassessment, not a claim of completed dynamic penetration testing. No new critical/high issue is asserted from this pass. The most important inherited risks are the Fernet/NaCl legacy downgrade, the AES mutable-key aliasing issue, weak caller-supplied KDF overrides, and the inability of wrappers to configure the unauthenticated chunk-size ceiling. Release parity between GitHub HEAD and published packages remains a release gate requiring a fresh artifact comparison.

### Project-specific review

TinkFile delegates primitives and keyset parsing to Google Tink. The inspected wrapper uses a caller-supplied JSON keyset and sets AAD to a fixed envelope label plus the chunk header for the current suite.

### Findings carried forward

- **v2-T-1 — Info:** AES-GCM uses random 96-bit nonces; follow Tink/NIST per-key invocation limits and rotate keysets before approaching relevant usage bounds.
- **v2-T-2 — Info:** supplied keyset chooses the primitive and output-prefix mode. The helper derive() creates a particular AES-256-GCM RAW keyset, but callers may supply a different Tink AEAD keyset. Document accepted algorithm policy and test it explicitly.
- **v2-T-3 — Info:** JSON keysets are cleartext immutable Python strings in memory; use encrypted keysets/KMS or managed key protection in production.
- **v2-C-1 — Not affected:** Tink authenticates the outer header as associated data in suite v1.
- **v2-C-2 / v2-C-6 — Low / Medium inherited:** wrapper does not expose unauthenticated chunk-size cap; previous report identified release artifacts not matching repository hardening.

### Additional review notes

- If API promises AES-256-GCM specifically, validate supplied keyset primary key and enabled key types rather than accepting any Tink AEAD primitive. If algorithm agility is intentional, state that caller owns this policy.
- Tink keysets are secrets. Avoid logging them, embedding them in exception text, or storing cleartext keysets in configuration files; prefer KMS-backed keysets.
- Fixed AAD domain separation (envelope_chunk) is appropriate for distinguishing this use from other Tink applications. Keep it stable for compatibility and version it deliberately if format changes.
- Pin a minimum compatible cofferfile dependency and test wrapper against oldest supported Tink version on every supported Python runtime.
- Add operational guidance for key rotation and usage accounting. Random GCM nonces have a finite per-key collision/invocation budget; safe limit depends on message count and message sizes, not just file count.

### Review scope and confidence

Source-level review of Tink wrapper, package metadata and existing report/test material. Nonce/keyset observations are inherited and were not independently measured in this pass. No runtime tests, fuzzing, dependency scan or PyPI artifact comparison were performed. The new boundary test has been committed but not executed.

### Cross-project hardening priorities

1. Fix and remove strict xfails only after the relevant regression tests pass; never convert a known failure into a passing characterization test without documenting the risk.
2. Add max_chunk_size to each public wrapper and propagate it consistently through constructors, open(), tar and zstd adapters. Use a conservative reader default for untrusted inputs.
3. Fix the Fernet/NaCl suite-0 downgrade and add tests proving that legacy ciphertext remains readable while downgraded suite-v1 ciphertext is rejected.
4. Copy mutable key inputs defensively (AesFile) and validate every key/KDF argument before opening or truncating a destination.
5. Set tested minimum dependency versions, constrain supported versions, and verify wheel/sdist contents against the exact Git tag before publishing.
6. Pin CI actions to full commit SHAs, enable automated dependency updates, and ensure release workflows use OIDC and protected environments.
7. Define a real private vulnerability-reporting channel in SECURITY.md and replace template version claims with the project's actual support policy.
8. Add CI jobs for boundary tests across supported Python/backend versions, plus periodic fuzzing (Atheris or Hypothesis) for parser, chunk framing and archive extraction.

### New test committed by this audit

tests/test_gpt6_boundaries.py introduces a hostile chunk header whose declared encrypted payload length is one byte above MAX_CHUNK_SIZE, while providing no payload. Expected behaviour: the reader raises ValueError before attempting to buffer the declared payload. This is a deterministic boundary regression test, not a fuzzing campaign. Run the complete project test suite and the new test in CI before relying on it.

### Verification record

- Repository metadata and source files were retrieved from GitHub on 2026-12-12.
- Existing audit reports and test suites were inspected; earlier findings are cited by their stable IDs.
- No test command was executed by this agent; no pass/fail count is claimed.
- No code in the cryptographic implementation was modified; only the new test file and this report were added.

---
## Report v2.0 — 2026-12-12

| Field | Value |
|---|---|
| **Report version** | 2.0 (independent second audit; v1.0 is kept below as an archive) |
| **Date** | 2026-12-12 (UTC) |
| **Auditor** | Claude — AI assistant by Anthropic |
| **Agent / model version** | Claude Sonnet 5.5 (`claude-sonnet-5-5`) |
| **Audited repository** | https://github.com/bibi21000/TinkFile — commit `e2a5c33`, branch `main` (HEAD, **unreleased**, see v2-C-6) |
| **Package version** | `tinkfile 1.0.1` (engine `cofferfile` 1.0.1 at `201b99d`) |
| **Scope** | `tinkfile/` sources (435 LOC), `tar`/`zstd` layers, packaging, tests; behaviour through the engine; PyPI sdist vs HEAD |
| **Threat model** | Attacker who can modify/truncate/splice or provide an encrypted file without the key; caller passing hostile or mistyped parameters; resource exhaustion; local attacker on a shared directory; release/supply-chain hygiene |
| **Previous report** | v1.0 — Vibe Code (Mistral AI), archived unmodified below |

Method, environment, evidence and the engine findings (`v2-C-n`) are described in the
**[master report v2.0 of CofferFile](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md)**; this report adds what is
specific to TinkFile. 

### 1. Executive summary

**Verdict: no critical or high vulnerability.** TinkFile delegates the cipher to Tink and
passes the chunk header as AEAD associated data: it is **immune to the downgrade**
(v2-C-1: 0 of 6 header rewrites accepted). Findings are limited to usage
limits and to the trust placed in the caller-supplied keyset.

### 2. Verified strengths

* 5 040 single-bit mutations of a 630-byte file: none changed the plaintext (only reserved words accepted).
* Truncation at all 630 offsets, trailing garbage, chunk drop/swap/replay: refused.
* Invalid keysets (`{}`, empty key list, wrong JSON, `bytes`) refused with `TinkError`/`ValueError` **before** any file is created or truncated; no key echoed.
* Header downgrade, all combinations: `AuthenticationError`.
* Stale v1 `skip` markers are gone (0 skips).

### 3. Findings

**Specific to TinkFile**

| ID | Severity | Finding |
|---|---|---|
| v2-T-1 | Info | AES-GCM with random 96-bit nonces: NIST SP 800-38D caps a key at 2³² invocations. Every non-empty file costs ≥ 2 (data chunk + end marker): ≈ 2³¹ small files, or 256 TiB at 64 KiB chunks, per key. Document it; rotate keys (Tink keysets support this) in high-volume stores |
| v2-T-2 | Info | The keyset, not the library, picks the AEAD: XChaCha20-Poly1305 and AES-128-GCM round-trip too (verified), and `TINK`-prefix keysets add 5 bytes per chunk. Only `derive()` guarantees AES-256-GCM/RAW as in `FORMAT.md` |
| v2-T-3 | Info | `tink_key` is a cleartext JSON keyset `str`: it lives in memory as an immutable Python string that cannot be wiped; Tink advises encrypted keysets (KMS) for production |

**Inherited from the engine** (details and evidence in the master report)

| ID | Severity | Applies to TinkFile? |
|---|---|---|
| v2-C-1 | Medium | **No** — verified immune (associated data) |
| v2-C-2 | Low | `max_chunk_size` cannot be set through `TinkFile`, `open()`, `.tar` or `.zstd` (`TypeError`, verified): the unauthenticated-allocation cap stays at 64 MiB (same engine path, not measured separately) |
| v2-C-3 | Low | scrypt floor `N ≥ 2¹⁰` (1 MiB) is far below OWASP `2¹⁷`; the default profile 2 (`2¹⁸`) is fine |
| v2-C-4 | Low | Whole streams of other files with the same key can be spliced/reordered (verified on TinkFile) |
| v2-C-5 | Low | `atomic=True` fails for destination names longer than 241 bytes |
| v2-C-6 | **Medium** | The PyPI release of `tinkfile` contains none of the hardening (header authentication, salt validation, `0600`, `atomic`, `verify_append`); version number unchanged; `cofferfile` is required without a lower bound |
| v2-C-7 | Low | `SECURITY.md` is the unedited template (no reporting channel) |

**v1.0 items re-verified for TinkFile:** T-1 (non-string key) fixed — a clear `ValueError` before any file is opened; F-12 stale skips removed.

### 4. Recommendations

1. Document v2-T-1 (key-usage ceiling) and v2-T-2/3 in the README.
2. Engine items: release + lower bound, `max_chunk_size`, KDF floors.

### Tests added

`tests/test_audit_boundaries.py` — 49 tests (48 pass, 1 `xfail(strict=True)`);
suite after the change: **130 passed, 1 xfailed**. Boundaries covered: chunk count and
round-trip at every multiple of `chunk_size` ±1 (0, 1 included); truncation at
**every** offset; trailing garbage around the 32-byte header size; two bit flips of
every byte (only reserved header words may be accepted, never altering the data);
single chunk drop/swap/replay; stream splice (characterization); reader returning
1 byte per read; every header downgrade combination; bad keys never truncating an
existing file; wrong key ⇒ `AuthenticationError`; no key material in errors/`repr`;
`derive()` determinism, salt length boundary **for every frozen KDF profile**,
unknown profiles, password types, empty passwords, Unicode normalization, OWASP
guard on the default profile; zstd layer (empty / exact chunk / truncated); tar layer
(member sizes `0, 1, cs-1, cs, cs+1, 3cs`, empty archive, truncated archive, path
traversal refused); `max_chunk_size` reachability and hostile-header refusal.
The `xfail(strict=True)` tests pin the **open** findings: they fail today for the
intended reason and will turn the run red (XPASS) when the finding is fixed, which
is the cue to remove the marker.

### Report history

| Version | Date | Auditor | Changes |
|---|---|---|---|
| 2.0 | 2026-12-12 | Claude Sonnet 5.5 (`claude-sonnet-5-5`, Anthropic) | Independent audit; findings below; boundary tests added; no production code changed |
| 1.0 | 2026-12-12 | Vibe Code (`zai-glm-5-3-flash-vibe-free`, Mistral AI) | archived below |

---
*End of report v2.0.*

---

<!-- ARCHIVE: report v1.0, kept exactly as delivered by the previous auditor (Vibe Code, Mistral AI). Do not edit; add newer reports ABOVE this line. -->

## Archived report v1.0 — 2026-12-12 (Mistral AI)

| Field | Value |
|---|---|
| **Report version** | 1.0 |
| **Date** | 2026-12-12 (UTC) |
| **Auditor** | Vibe Code — async software-engineering agent (Mistral AI) |
| **Agent / model version** | `zai-glm-5-3-flash-vibe-free` |
| **Audited repository** | https://github.com/bibi21000/TinkFile (commit `3185a4f`, branch `main`) |
| **Package version** | `tinkfile` 1.0.1 (engine: `cofferfile` 1.0.1) |
| **Scope** | `tinkfile/` sources (332 LOC: `__init__.py`, `tar.py`, `zstd.py`), packaging metadata, test suite |
| **Threat model** | An attacker who can modify or provide an encrypted file without knowing the key; a caller who passes hostile or mistyped parameters; resource exhaustion via hostile files |

### 1. Executive summary

**Verdict: no critical or high vulnerability found.** TinkFile delegates the
actual cryptography to Tink (AES-256-GCM AEAD), which removes whole classes
of misuse; the chunk header is passed as Tink associated data since suite 1
(verified), and invalid keysets are refused with `TinkError` before any file
is opened (verified). The project-specific findings are on the
`TinkCryptor.derive` path (hand-built JSON keyset, unvalidated caller salt)
and on error typing; the stale "no derive implemented" test skips were
removed as part of this audit.

| Severity | Count |
|---|---|
| Critical / High | 0 |
| Medium | 2 (inherited from the engine: F-3, F-5) |
| Low | 4 (T-1, F-1, F-2, F-12 — F-12 fixed in this audit) |
| Info | 4 (T-2, T-3, F-4, F-6) |

### 2. Method and environment

Full read of the three modules; keyset validation probing (malformed JSON,
empty keyset, unknown fields, non-string keys); tampering tests through the
public API; KDF boundary probing; full test suite run; `ruff` (clean),
`bandit` (clean), `pip-audit`. Environment: Python 3.12.14, Linux,
`tink` 1.16.1, `cofferfile` 1.0.1.

### 3. Design review — what holds up

* **AES-256-GCM through Tink.** `keyset_handle.primitive(Aead)` gives a
  correctness-hardened AEAD: nonce management, key-prefix handling and
  plaintext/ciphertext separation are Tink's responsibility, not this
  project's.
* **Header authentication (suite 1).** The chunk header is bound as Tink
  *associated data* (`b'envelope_chunk' + header`): flipping the
  format-version word of a chunk header fails with `AuthenticationError`,
  which is also a `TinkError` (verified).
* **Keyset handling.** `TinkCryptor.__init__` parses the keyset with
  `json_proto_keyset_format.parse(..., secret_key_access.TOKEN)` *before*
  any file is opened: `"not json"`, `"{}"`, `"[]"` and unknown-field JSON
  all raise `TinkError` (verified) and an existing file is not truncated.
  The RAW output prefix avoids key-id prefixes in the ciphertext, which
  keeps chunks deterministic and compact.
* **Keyset derivation.** `derive()` builds a single-key AES256-GCM keyset
  from a scrypt-derived key. The hand-encoded protobuf (`b'\x1a\x20' + key`
  = field 3, length 32) is correct and the resulting keyset round-trips
  through a real file (verified and now covered by a boundary test).
* **Layering.** `tinkfile.tar.TarFile` (safe extraction filter,
  abort-on-error) over `tinkfile.zstd.TinkFile` over the encrypted file —
  consistent with the engine.

### 4. Findings

| ID | Severity | Where | Finding |
|---|---|---|---|
| T-1 | **Low** (UX) — Fixed | `TinkCryptor.__init__` | **A non-string key escapes as a raw `AttributeError`** (`'int' object has no attribute 'decode'` from the JSON parsing) instead of a `ValueError`. Harmless but inconsistent with the clean `ValueError` for `None` and the `TinkError` for bad JSON. **Fixed:** a non-str `tink_key` raises `ValueError` before any file is opened; the key itself is never echoed. Verified by `tests/test_audit_edges.py::test_non_string_key_is_refused`. |
| T-2 | **Info** | `TinkCryptor.derive` | **The derived keyset is a single, fixed-key keyset** (`primaryKeyId=1`, one RAW key): no key rotation, no key-id metadata. Adequate for file encryption; just be aware that rotating a TinkFile key means re-encrypting the file. |
| T-3 | **Info** | packaging | **`tink` is a heavy dependency** (protobuf-based) for a single AEAD primitive, and its JSON keyset format couples TinkFile to Tink's serialization. `tink-py` is active (updated 2026-12); keep an eye on its maintenance posture. |
| F-1 | **Low — Fixed** | `TinkCryptor.derive` | Caller-supplied **salt not validated**: `salt=b""` and `salt=b"x"` are accepted (scrypt path). **Fixed in the engine:** `derive()` now uses `Cryptor._derive_salt` — a salt must be bytes-like and at least `salt_len` (16) bytes, otherwise `ValueError`/`TypeError`. Verified by `tests/test_audit_edges.py::test_derive_refuses_short_caller_salts`. |
| F-2 | **Low — Fixed** | `TinkCryptor.derive` | **Cost overrides unbounded below**: `N=1` is refused by hashlib but `N=2` (the weakest power of two) silently derives a weak key. **Fixed in the engine:** `Cryptor._check_scrypt_costs` enforces `N >= 2**10`, `r >= 8`, `p >= 1` (`ValueError` otherwise) on the final parameters; the frozen profiles are above the floors. Verified by `tests/test_audit_edges.py::test_derive_floors_weak_scrypt_cost_overrides`. |
| F-3 | **Medium** (residual, confirmed) | engine | **Legacy downgrade via the unauthenticated chunk header** while `allow_legacy=True` (default). Applies to TinkFile files exactly as to the engine. |
| F-4 | **Info** | engine | Reserved header words ignored and unauthenticated. |
| F-5 | **Medium** (hygiene) | engine | **New files inherit the umask** (0644) instead of 0600. |
| F-6 | **Low** (UX) | engine | Confusing error paths (`IndexError` for an unknown cryptor, `FileNotFoundError: ''` with no filename/fileobj). |
| F-12 | **Info** (fixed) | tests | The stale `@pytest.mark.skip(reason="no derive implemented")` markers in `tests/test_cryptor.py` were removed in this audit's PR: `derive` is implemented, and the `None`-password expectation was corrected from `ValueError` to `TypeError`. |

### 5. Supply chain

`pip-audit`: **no known vulnerabilities** in `tink` 1.16.1 or `cofferfile`
1.0.1. `bandit`: clean. `tink-py` (tink-crypto/tink-py) is actively
maintained; the `tink >= 1.16` floor is now set on Python >= 3.10 (tink
1.15+ dropped 3.9, which keeps the last compatible 1.14.x), as the
hand-built keyset relies on the JSON keyset format stability.

### 6. Test suite

Full suite: **82 passed, 0 skipped** (63 passed + 2 skipped before the
audit; 16 boundary tests added and 2 stale skips removed, then the
remediation pass hardened the F-1/F-2 and T-1 characterizations into
negative tests). The new `tests/test_audit_edges.py` covers keyset
validation boundaries, error typing, no-truncation-on-bad-key,
tamper/wrong-key detection (payload and header), `AuthenticationError` ↔
`TinkError` compatibility, the derive-roundtrip through a real file, and
the hardened F-1 (`test_derive_refuses_short_caller_salts`), F-2
(`test_derive_floors_weak_scrypt_cost_overrides`) and T-1
(`test_non_string_key_is_refused`) tests.

### 7. Prioritized recommendations

After the remediation pass, the remaining items in priority order:

1. **F-3** — plan the `allow_legacy=False` default after a rewrite pass
   (engine).
2. **T-3** — watch the `tink-py` maintenance posture (the `tink >= 1.16`
   floor is set on Python >= 3.10; 3.9 keeps the last compatible 1.14.x).

### 8. Report history

| Version | Date | Auditor | Changes |
|---|---|---|---|
| 1.0 | 2026-12-12 | Vibe Code (`zai-glm-5-3-flash-vibe-free`, Mistral AI) | Initial full audit; 10 findings; 16 boundary tests added and 2 stale skips removed |
| 1.0 (updated in place) | 2026-12-12 | Vibe Code (`zai-glm-5-3-flash-vibe-free`, Mistral AI) | Remediation pass: T-1 **fixed** (clean `ValueError` for non-string keys), F-1/F-2 **fixed** via the engine (`_derive_salt` / `_check_scrypt_costs`), `tink >= 1.16` floor set; suite at 82 passed |

---
*End of report v1.0.*
