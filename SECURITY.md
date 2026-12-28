# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 2.1.x   | yes: security fixes are released as 2.1.y |
| < 2.1   | **no**: upgrade. The files written by 1.0.x stay readable (see [UPGRADING.md](UPGRADING.md)) |

## Reporting a vulnerability

**Please do not open a public issue** for a vulnerability.

Use the private reporting of GitHub: on the page of the repository, *Security* tab, then
*Report a vulnerability*, or directly
<https://github.com/bibi21000/TinkFile/security/advisories/new>.

Please give the version of the package and of Python, what you expected and what
happens, and a minimal reproduction (a file and the key to open it, when it is
about the format). Say whether it breaks confidentiality, integrity (a modified,
removed, reordered or replayed chunk read without error) or availability
(memory, disk, CPU).

This is a project maintained by one person, on a best-effort basis: expect an
acknowledgement within about a week and no fixed deadline for the fix. A confirmed
vulnerability is fixed in a new release, published with a GitHub security advisory
and an entry in [CHANGELOG.md](CHANGELOG.md); the reporter is credited unless they
prefer not to be.

## What is protected, and what is not

With the key, the library protects the **confidentiality and the integrity** of
the data, of the **order and number of the chunks**, of the **end of the stream**
(a truncated, reordered or spliced stream raises an error) and, since 2.0, of the
**chunk header** (cipher suite 1), **provided the file is opened with
`allow_legacy=False`** (see *Legacy files* below). See
[FORMAT.md](https://github.com/bibi21000/CofferFile/blob/main/FORMAT.md), which is kept in
the CofferFile repository.

It does **not** protect:

* the metadata: the size of the file, the number of chunks and the moments at
  which they were written are visible to whoever holds the file;
* the key: how you store it, rotate it and erase it is up to you. The KDF
  (`derive()`) turns a password into a key, but its **salt and profile are not
  stored in the file**: keep them with your data;
* the identity of a file: a whole stream from another file encrypted with the same
  key can be inserted, replayed or swapped. Bind a name or a record id to the data
  yourself when it matters (see *Documented limits* in [FORMAT.md](https://github.com/bibi21000/CofferFile/blob/main/FORMAT.md));
* **the legacy format and the files written by 1.0.x, while `allow_legacy=True`** (the
  default): files written before cipher suite 1 have no authenticated sequence number,
  stream identifier or end marker, so the guarantees on the order, the number and the
  end of the chunks above do not hold for them.
  * A valid legacy chunk encrypted with the same key can be replayed or spliced before or
    after a complete current stream (audit finding T-4 in [AUDITS.md](AUDITS.md)); the
    attacker needs a valid legacy ciphertext under your key.
  * The header of the chunks of a file written by **1.0.x** (format 1, cipher suite 0, the
    1.0.1 on PyPI included) is not authenticated: anybody who can modify such a file can
    rewrite its chunks as legacy ones **without the key**, then drop, reorder, duplicate or
    cut chunks without any error (finding v5-1, shown on a file written by the published
    1.0.1). Read these files with `allow_legacy=False` and rewrite them.

  Files written by 2.0 are not affected;
* anything against someone who holds the key.

Things to do on your side:

* **Streaming.** Data is returned as it is decrypted, and the end-of-stream marker is
  only checked at the end. Do not act on what you read (extract, parse, execute,
  delete the source) before the end was reached without error, or call `verify()`
  first.
* **Legacy files.** `allow_legacy=True` is the default, so that files written by the
  original release (format 0) stay readable. Files written by 1.0.x (format 1, cipher
  suite 0) are readable with `allow_legacy=False` too, and that is how to read them: it
  refuses the downgrade of finding v5-1. To find the files to rewrite, without the key:
  `cofferfile.read_format_info(file)` has `info.has_legacy` (format 0) or
  `0 in info.suite_versions` (written by 1.0.x). Rewrite a 1.0.x file by reading it with
  `allow_legacy=False` and writing it again with 2.x; only a file of the original release
  has to be read with the default `allow_legacy=True`. Once all your files are rewritten,
  use `allow_legacy=False` everywhere: a legacy chunk then raises `LegacyFormatError`.
* **Untrusted files.** A reader allocates a chunk *before* it can authenticate it.
  The default limit is 64 MiB; pass `max_chunk_size` (for example
  `max_chunk_size=1024 * 1024`) when you open files you do not trust and know the
  `chunk_size` they were written with. Combine it with `allow_legacy=False`.
* **tar archives.** `extract()` and `extractall()` use the `data` filter of
  `tarfile`, which was bypassable (CVE-2025-4517, CVE-2026-82049, CVE-2026-87910
  and others) before Python 3.10.22, 3.11.17, 3.12.15, 3.13.16 and 3.14.9.
  Python 3.9, and 3.10 after 3.10.22, are end of life: they get no further fix.
  Run a patched Python when you
  extract an archive you do not fully trust. Where the interpreter has no extraction
  filter at all, `UnsafeExtractionError` is raised.
* **Permissions.** New files are created with mode 0600; `atomic=True` writes a
  temporary file in the destination directory and renames it when the file is closed.

The reports in [AUDITS.md](AUDITS.md) were produced with AI models: they record what
was checked and what was found, they are **not** the certification of an independent
audit.

## Tink specifics

* The default key made by `derive()` is an AES-256-GCM keyset with a **random 96-bit
  nonce** per chunk. NIST SP 800-38D limits a key to 2^32 encryptions with random
  nonces. Every non-empty file costs at least two (a data chunk and the end marker):
  about 2^31 small files, or 256 TiB with 64 KiB chunks, per key. Change the key
  before that.
* **The keyset, not the library, chooses the AEAD**: a keyset for another AEAD (for
  example XChaCha20-Poly1305 or AES-128-GCM) works too, and a keyset with the `TINK`
  output prefix adds 5 bytes per chunk. Only `derive()` guarantees AES-256-GCM with
  RAW keys, which is what [FORMAT.md](https://github.com/bibi21000/CofferFile/blob/main/FORMAT.md) documents.
* `tink_key` is a cleartext JSON keyset in a `str`: it lives in memory as an immutable
  Python string which can not be wiped. Tink advises encrypted keysets (a KMS) in
  production.
* `derive()` makes a keyset with a single key and no rotation metadata.
