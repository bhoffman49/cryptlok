# Third-party software

## GnuPG (bundled, in the `GnuPG` folder of the installed program)

CryptLok does its OpenPGP work by running the GnuPG programs (`gpg.exe`, `gpg-agent.exe` and the
files that go with them) as separate child processes, using its own private key folder
(`%USERPROFILE%\.cryptlok\gnupg`). It does not link GnuPG into its own code.

- Version: 2.5.24 (libgcrypt 1.12.4)
- Copyright (C) g10 Code GmbH and the GnuPG contributors
- Licence: GNU General Public License, version 3 or later (the text is in `GnuPG-COPYING.txt`;
  the libraries that ship with it are under the LGPL)
- Home page and complete corresponding source code: https://gnupg.org/ (source downloads:
  https://gnupg.org/download/). On request, Level103 will also point you to the exact source
  archive that matches the bundled version.

GnuPG is free software: you may redistribute it and change it under the terms of that licence.
It comes with no warranty. The bundled copy is unmodified.

## Sequoia `sq` (bundled, in the `Sequoia` folder of the installed program)

For RFC 9580 (version 6) keys, including post-quantum ML-DSA / ML-KEM keys, which GnuPG cannot read,
CryptLok runs Sequoia's command-line tool `sq.exe` as a separate child process, with its own private key
folder (`%USERPROFILE%\.cryptlok\sequoia`). It does not link Sequoia into its own code.

- Version: sq 1.5.0 (sequoia-openpgp 2.4.1), the MSYS2 build `mingw-w64-ucrt-x86_64-sequoia-sq 1.5.0-3`
- Copyright (C) the Sequoia PGP contributors
- Licence: GNU Library General Public License, version 2.0 or later (LGPL-2.0-or-later). The bundled copy is
  passed on under the GNU Lesser General Public License version 2.1, whose text is in `Sequoia-COPYING.LIB.txt`.
  sq is built from about 150 Rust libraries (crates) under their own open-source licences (mostly MIT and/or
  Apache-2.0, a few Unicode-3.0, bzip2-1.0.6 and BSL-1.0); `Sequoia-crates.txt` lists each one with its licence and
  includes the licence texts (made by `tools/sq-licences.py`).
- Home page: https://sequoia-pgp.org/
- Complete corresponding source code: https://gitlab.com/sequoia-pgp/sequoia-sq (version 1.5.0) and the MSYS2
  build recipe and source package: https://packages.msys2.org/packages/mingw-w64-ucrt-x86_64-sequoia-sq
  (https://github.com/msys2/MINGW-packages). On request, Level103 will also point you to the exact source
  archive that matches the bundled version.

The bundled copy is unmodified. It comes with no warranty.

## OpenSSL (bundled with sq: `libcrypto-4-x64.dll`, `libssl-4-x64.dll`)

sq uses OpenSSL for its cryptography (including the post-quantum algorithms).

- Version: 4.1.0 (MSYS2 build `mingw-w64-ucrt-x86_64-openssl 4.1.0-1`)
- Copyright (C) The OpenSSL Project Authors
- Licence: Apache License 2.0 (the text is in `OpenSSL-LICENSE.txt`)
- Home page and source code: https://openssl-library.org/

## SQLite (bundled with sq: `libsqlite3-0.dll`)

sq keeps an index of its certificate store in SQLite.

- Version: 3.54.1 (MSYS2 build `mingw-w64-ucrt-x86_64-sqlite 3.54.1-2`)
- Public domain (the dedication is in `SQLite-LICENSE.txt`)
- Home page: https://www.sqlite.org/

## VeraCrypt (not bundled)

The Disk pages drive a separately installed copy of VeraCrypt (https://veracrypt.fr/). CryptLok
does not ship, copy or modify it, and installs no drivers of its own.

## Delphi runtime

CryptLok is written in Embarcadero Delphi and is built with its own runtime library (VCL/RTL),
which is linked into `CryptLok.exe` under the Delphi licence.
