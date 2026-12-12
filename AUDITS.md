# AUDITS — Security & Robustness audit reports for TinkFile

This file accumulates the security and robustness audits of TinkFile. Reports are
versioned and dated; **the newest report comes first** and older ones are kept
unmodified below it, so that reports from different auditors can be archived and
compared over time.

The shared engine (`cofferfile`) has the master report, with the cross-project
summary of all findings: [CofferFile/AUDITS.md](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md).
Findings of the engine are referenced here by their IDs (`F-n` for report v1.0,
`v2-C-n` for report v2.0). Sibling reports: [CofferFile (engine)](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md) · [AesFile](https://github.com/bibi21000/AesFile/blob/main/AUDITS.md) · [FernetFile](https://github.com/bibi21000/FernetFile/blob/main/AUDITS.md) · [NaclFile](https://github.com/bibi21000/NaclFile/blob/main/AUDITS.md).

| Report | Date | Auditor | Agent / version |
|---|---|---|---|
| **v2.0** (below, first) | 2026-12-12 | Claude (Anthropic) | Claude Sonnet 5.5 (`claude-sonnet-5-5`) |
| v1.0 ([archived](#archived-report-v10--2026-12-12-mistral-ai)) | 2026-12-12 | Vibe Code (Mistral AI) | `zai-glm-5-3-flash-vibe-free` |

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
