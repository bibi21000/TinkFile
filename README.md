[![CircleCI](https://dl.circleci.com/status-badge/img/gh/bibi21000/TinkFile/tree/main.svg?style=shield)](https://dl.circleci.com/status-badge/redirect/gh/bibi21000/TinkFile/tree/main)
[![CodeQL](https://github.com/bibi21000/TinkFile/actions/workflows/codeql.yml/badge.svg)](https://github.com/bibi21000/TinkFile/actions/workflows/codeql.yml)
[![codecov](https://codecov.io/gh/bibi21000/TinkFile/graph/badge.svg?token=4124GIOJAK)](https://codecov.io/gh/bibi21000/TinkFile)
![PyPI - Downloads](https://img.shields.io/pypi/dm/tinkfile)

# TinkFile

A python xxxFile like (ie TarFile, GzipFile, BZ2File, pyzstd.ZstdFile, ...)
for encrypting files with cryptography Tink (experimental).

This project is part of the CofferFile : https://github.com/bibi21000/CofferFile

If you're looking for a more powerfull storage for your sensible datas,
look at PyCoffer : https://github.com/bibi21000/PyCoffer.


## Install

```
    pip install tinkfile
```

## Create your encryption key in json format

```
    import tink
    from tink import aead
    from tink import secret_key_access

    aead.register()
    key_template = aead.aead_key_templates.AES128_GCM
    keyset_handle = tink.new_keyset_handle(key_template)
    key = tink.json_proto_keyset_format.serialize(
            keyset_handle, secret_key_access.TOKEN
        )

```
and store it in a safe place (disk, database, ...).

This key is essential to encrypt and decrypt data.
Losing this key means losing the data.

## "open" your encrypted files like normal files

Text files :

```
    import tinkfile

    with tinkfile.open('test.txc', mode='wt', tink_key=key, encoding="utf-8") as ff:
        ff.write(data)

    with tinkfile.open('test.txc', "rt", tink_key=key, encoding="utf-8") as ff:
        data = ff.read()

    with tinkfile.open('test.txc', mode='wt', tink_key=key, encoding="utf-8") as ff:
        ff.writelines(data)

    with tinkfile.open('test.txc', "rt", tink_key=key, encoding="utf-8") as ff:
        data = ff.readlines()
```

Binary files :

```
    import tinkfile

    with tinkfile.open('test.dac', mode='wb', tink_key=key) as ff:
        ff.write(data)

    with tinkfile.open('test.dac', "rb", tink_key=key) as ff:
        data = ff.read()
```

## Or compress and crypt them with pyzstd

Look at https://github.com/bibi21000/CofferFile/blob/main/BENCHMARK.md.

```
    pip install tinkfile[zstd]
```

```
    from tinkfile.zstd import TinkFile

    with TinkFile('test.dac', mode='wb', tink_key=key) as ff:
        ff.write(data)

    with TinkFile('test.dac', mode='rb', tink_key=key) as ff:
        data = ff.read()
```

## Tar archives

`tinkfile.tar.open(path, mode, tink_key=key)` reads (`r`), creates (`w`, `x`) or appends to (`a`) a
zstd compressed and encrypted tar archive. Appending rewrites the whole archive into a temporary file
which replaces it on close: it needs a filename and free space for a second copy, and, as with
`atomic=True`, hard links to the old file keep the old data. There is no lock: if two writers append
at the same time, the one closed last wins and the members added by the other are lost.

## And chain it to tar and bz2

```
class TarBz2TinkFile(tarfile.TarFile):

    def __init__(self, name, mode='r', tink_key=None, compresslevel=9, **tink_args):
        # Check before opening: opening to write truncates the file
        if mode not in ('r', 'w') or compresslevel not in range(1, 10):
            raise ValueError("mode must be 'r' or 'w', compresslevel 1 to 9")
        self.tink_file = tinkfile.TinkFile(name, mode, tink_key=tink_key, **tink_args)
        try:
            self.bz2_file = bz2.BZ2File(self.tink_file, mode, compresslevel=compresslevel)
            super().__init__(fileobj=self.bz2_file, mode=mode)
        except BaseException:
            self.tink_file.abort()
            self.tink_file.close()
            raise

    def close(self):
        try:
            super().close()
            self.bz2_file.close()
        except BaseException:
            self.tink_file.abort()  # never seal an incomplete archive
            raise
        finally:
            self.tink_file.close()

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is not None:
            self.tink_file.abort()
        self.close()

    with TarBz2TinkFile('test.zsc', mode='w', tink_key=key) as ff:
        ff.add(dataf1, 'file1.out')
        ff.add(dataf2, 'file2.out')

    with TarBz2TinkFile('test.zsc', mode='r', tink_key=key) as ff:
        fdata1 = ff.extractfile('file1.out')
        fdata2 = ff.extractfile('file2.out')
```

## Encrypt / decrypt existing files

Encrypt :
```
    import tinkfile

    with open(source, 'rb') as fin, tinkfile.open(destination, mode='wb', tink_key=key) as fout:
        while True:
            data = fin.read(7777)
            if not data:
                break
            fout.write(data)
```

Decrypt :
```
    import tinkfile

    with tinkfile.open(source, mode='rb', tink_key=key) as fin, open(destination, 'wb') as fout :
        while True:
            data = fin.read(8888)
            if not data:
                break
            fout.write(data)
```

Or to compress and crypt

```
    import tinkfile.zstd

    with open(source, 'rb') as fin, tinkfile.zstd.open(destination, mode='wb', tink_key=key) as fout:
        while True:
            data = fin.read(7777)
            if not data:
                break
            fout.write(data)

    with tinkfile.zstd.open(source, mode='rb', tink_key=key) as fin, open(destination, 'wb') as fout :
        while True:
            data = fin.read(8888)
            if not data:
                break
            fout.write(data)
```

## Security

* Read [SECURITY.md](https://github.com/bibi21000/TinkFile/blob/main/SECURITY.md): how to report a vulnerability, what is protected and what is not.
* **Upgrading from 1.x**: 2.0 is a major release, the files it writes can not be read by 1.0.x
  ([UPGRADING.md](https://github.com/bibi21000/TinkFile/blob/main/UPGRADING.md)).
* Opening a file you do not trust: pass `allow_legacy=False` (the default `True` still accepts the
  old, less protected format: a valid legacy chunk can be replayed or spliced around a current
  stream), lower `max_chunk_size`, and do not act on the data before the end of the file was read
  without error.
* Writing: use a `with` block or call `close()`. A file dropped without it is closed by the garbage
  collector, in no fixed order: it may be left without its end-of-stream marker (and with the last
  data not written), and a reader then reports it as truncated.
* Files written by 1.0.x (the 1.0.1 on PyPI included): their chunk headers are not authenticated and
  can be altered without the key when read with the default settings. Read them with
  `allow_legacy=False` and rewrite them with 2.x
  ([SECURITY.md](https://github.com/bibi21000/TinkFile/blob/main/SECURITY.md)).
* Extracting an untrusted tar archive needs a patched Python (3.10.22, 3.11.17, 3.12.15, 3.13.16,
  3.14.9 or later): the `tarfile` filters could be bypassed before (CVE-2025-4517, CVE-2026-82049,
  CVE-2026-87910 and others). Python 3.9 has no upstream fix.

Look at documentation : https://bibi21000.github.io/TinkFile/

