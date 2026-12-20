# Changelog

## 0.5.0 — User guide, PGP Zip for RFC 9580 keys

- **User guide:** Help > User Guide (and *User Guide* in the tray menu) opens a guide in your browser. **F1** opens
  the page for the window you are in: the Zip Assistant, Options, a disk page and so on. The guide is plain HTML
  installed next to the program (`help\`), so it works offline, and the same pages can go online.
- **PGP Zip with RFC 9580 (version 6) keys:** the Zip Assistant now makes and opens archives for v6 keys too:
  encrypted to v6 keys, signed with a v6 key, passphrase-only archives signed with a v6 key, and Sign Only. Inner
  file names (also with accents and spaces) come back as they went in. As with messages, one archive goes either to
  v6 keys or to GnuPG keys; mixing them is refused with a clear message.
- **"(you)" in the Zip Assistant** is now a key of the same kind as the recipients: your default key if it fits,
  otherwise your first key of that kind. If you have none, CryptLok warns you that you won't be able to open the
  archive yourself, and lets you go on or go back.
- **Signing key in the Zip Assistant** lists only your keys that can sign for those recipients: RFC 9580 (v6)
  keys for v6 recipients, GnuPG keys for GnuPG recipients, with a note saying why. Before, a key of the other kind
  could be picked and the archive failed at the last step.
- **Mixed recipients are caught on the recipients page:** if the list holds both RFC 9580 (v6) keys and GnuPG keys,
  the Zip Assistant says so when you click Next, instead of failing after you have chosen a signing key and a
  save location.
- **When it was signed:** the Text Viewer and the Zip viewer show the date and time of a good signature under
  the "Good signature from" line (GnuPG and RFC 9580 keys).
- **Unknown signing key:** when the key named in a signature is not on your keyring, the viewers now say in
  amber "Signature NOT checked" and that the message may have been tampered with. An edited signature block
  looks exactly like this (it names a key that does not exist), so CryptLok no longer makes it sound harmless.
- **Damaged or tampered messages** now say so: "This message is damaged or was tampered with" instead of
  GnuPG's own error ("mpi larger than indicated length", "CRC error" and so on), and a clear-signed text with a
  damaged signature opens in red as "the signature is not valid". CryptLok checks the armor checksum itself, so
  one changed letter is always caught. A damaged RFC 9580 message no longer claims your passphrase was wrong.
- **Fixed:** a GnuPG archive of a file with a space in its name extracted as `my%20file.txt`.
- **Fixed:** changing the passphrase of a GnuPG key could, now and then (about one time in eight), give the
  encryption subkey the wrong passphrase, so messages to that key no longer opened with the new one. Each part of
  the key is now changed on its own, straight through GnuPG's agent. If this happened to you, the subkey's
  passphrase is the word `save`: change it again from Key Properties with `save` as the current passphrase.
- **Fixed:** changing the passphrase of a post-quantum GnuPG key (with a Kyber subkey) failed with "Invalid
  S-expression". GnuPG keeps the Kyber half of that subkey without a passphrase; CryptLok now changes only the
  parts that carry one. The error messages of Change Passphrase are plainer too.
- New key window: the post-quantum note now says plainly which key signs and that Kyber only encrypts.
- **In tribute to CKT** (Cyber Knights Templar) and Imad R. Faiad, whose CKT builds kept classic PGP alive. A
  line in Help > About says so.
- For developers: `tools\run-tests.ps1` runs the whole test suite on throwaway keyrings; PhotoTest and PrepTest
  no longer depend on old test data; new ZipV6Test.

## 0.4.2

- **Signatures window:** on a key with a photo ID (common on older PGP keys), each signature showed up twice under
  the name. Signatures on the photo are now listed as "(photo ID)".
- **New key icons**, in the key list and the recipient window: a **red** key is your default key (Tools > Options >
  Keys), **blue** a post-quantum key, **silver** an RSA key, **gold** a DSA or ECC key. Revoked and expired keys keep
  their own icons. New keyring picture in the header and the recipient window.
- **Sidebar pictures:** Keys, Zip, Disk, Viewer and Key Management each have their own picture next to the title.
- About box: mentions Sequoia next to GnuPG and VeraCrypt.

## 0.4.1 — Current Window

- **Current Window** (tray menu), as in PGP Desktop: highlight text in any program — a mail you are writing,
  Notepad, a web form — then choose Current Window > *Encrypt*, *Sign*, *Encrypt & Sign* or *Decrypt & Verify*.
  Encrypted or signed text replaces what you highlighted; decrypted text opens in the Text Viewer. It works with
  GnuPG and RFC 9580 keys alike, and your clipboard is put back afterwards (text only; a copied picture or files
  are not).
- Tested in Windows 11 Notepad, Chrome (web mail) and Outlook, for messages to GnuPG and RFC 9580 keys. Standard
  Windows text boxes are read directly, without simulated keystrokes; other programs get Ctrl+C / Ctrl+V, and only
  into the window that is in front.
- Good to know: Windows does not let CryptLok reach a program that runs as administrator; CryptLok says so, and
  Clipboard still works there. If nothing is highlighted, CryptLok asks you to highlight the text first.

## 0.4.0 — RFC 9580 (version 6) and post-quantum ML-KEM / ML-DSA keys

CryptLok now works with **RFC 9580 (version 6) keys**, the new OpenPGP standard used by PGPony, Proton and
Sequoia, including their **post-quantum** keys (ML-DSA signatures and ML-KEM encryption, each combined with a
classic curve). GnuPG can't read these keys, so CryptLok runs a second engine for them, **Sequoia's `sq` 1.5.0**,
which is included. Your GnuPG keys keep working exactly as before; both keyrings show as one key list.

- **Talk to v6 users:** import their keys (file or clipboard), see them in Key Properties ("Quantum-safe: Yes,
  ML-KEM-1024 + X448 (RFC 9580)"), export and delete them, encrypt text and files to them, and verify their
  signed messages and detached signatures.
- **Be a v6 user:** New Key Pair > Key type *RFC 9580: ML-DSA-65 + ML-KEM-768*, or the strong *ML-DSA-87 +
  ML-KEM-1024*. Decrypt, sign and change the passphrase as with any other key. A revocation certificate is made
  with every new key (CryptLok tells you where), and Backup Keyring / Keyring Location include the new keyring.
- **One message, one kind of key:** a message goes either to RFC 9580 keys or to GnuPG keys. Mixing them (also
  through master keys) is refused with a clear message, because neither engine can read the other's keys.
  The recipient window marks v6 keys "(PQ, v6)".
- **Trust for v6 keys:** Key Properties > Validity > Trust works for other people's RFC 9580 keys too. CryptLok
  also records it in Sequoia's web of trust (Complete = fully trusted, Marginal = partly), so their signatures count as
  authenticated there. Your own RFC 9580 keys are always Implicit.
- Passphrases reach `sq` through a one-shot named pipe, never a file, and `sq` runs with its own folder
  (`.cryptlok\sequoia`) so it never touches another Sequoia or GnuPG setup on the computer.
- **New key icons:** post-quantum keys show a blue key, your key pairs a gold key, in the key list and the
  recipient window (same size everywhere). A classic key that only gained a Kyber part keeps its usual icon.
- **Also:** Disk volumes can use RFC 9580 keys; the Text Viewer wraps long lines; Key Properties fits the long
  algorithm names.

Tested with another program: messages between CryptLok and PGPony (iPad) with RFC 9580 post-quantum keys,
encrypted and signed both ways, decrypt and verify.

Not yet for RFC 9580 keys: PGP Zip and self-decrypting archives, signing other people's keys, extra
user IDs, photo IDs and key preferences.

## 0.3.0 — Post-quantum keys

CryptLok can now make **post-quantum key pairs**. Messages to these keys are encrypted with **Kyber** (ML-KEM)
combined with a classic elliptic curve ("hybrid"), so they stay safe even against a future quantum computer,
and are never weaker than today's keys. This uses the GnuPG 2.5 engine CryptLok already includes (LibrePGP).

- **New Key Pair > Key type:** *Post-quantum: Ed25519 + Kyber-768*, or *Post-quantum (strong): Ed448 +
  Kyber-1024*, next to the RSA sizes.
- **Add Post-Quantum Key...** (Key Properties > General, your own keys): adds a Kyber encryption part to a key you
  already have. Your fingerprint and the signatures on your key stay the same; people with CryptLok 0.3+ or
  GnuPG 2.5+ encrypt to the new part, older programs keep using your current encryption key.
- **Shown clearly:** "Quantum-safe: Yes, Kyber-768 + X25519" in Key Properties, "EdDSA/Kyber key pair" in the key
  list, and "(PQ)" next to quantum-safe keys in the recipient window.

Tested with another program: a CryptLok post-quantum key imports into PGPony (iPad), and PGPony's post-quantum
encrypted reply decrypts in CryptLok.

Good to know: only CryptLok 0.3+ and GnuPG 2.5+ can encrypt to these keys (Gpg4win 4.x has GnuPG 2.4 and cannot).
Signatures stay classic (Ed25519/Ed448) for now. These are LibrePGP keys, not RFC 9580 (version 6) keys such as
those from Proton or PGPony; support for those is planned with a second engine (Sequoia).

## 0.2.1 — 2026-11-19
- Key Management pages: the text wraps to the window width and the layout is more compact.
- New Virtual Disk page: fields start further left and the folder box and key list fit narrower windows.
- Tray icon: the padlock is cropped to fill the tray slot, so it is as big as other tray icons.

## 0.2.0 — 2026-11-18
Thanks to **Astro** for suggesting keyring backup, keyring location and passphrase caching.

**Key Management** (new section in the sidebar)
- **Backup Keyring:** saves your public and private keys, trust settings and CryptLok settings to one `.zip` file
  (private keys stay protected by their passphrases). **Restore from a Backup** unpacks a backup into a folder you
  choose and switches CryptLok to it; your current keyring is left untouched.
- **Keyring Location:** keep the keyring in any folder you choose, for example on another drive or a USB stick.
  CryptLok copies it, checks the copy with GnuPG, restarts with it and offers to remove the old copy. A folder that
  already holds a CryptLok keyring is used as it is. If a keyring on a removable drive is not connected at start,
  CryptLok asks you to connect it instead of opening an empty keyring.

**Passphrase caching** (Tools > Options > Passphrase), as in the classic PGP tray
- Do not cache (default), cache while you are logged on, or cache for 2 minutes up to 8 hours.
- Only passphrases that worked are kept, encrypted in memory inside CryptLok and forgotten when it exits.
  Used for decrypting, signing, Zip, Viewer, signing files and keys, and mounting disks; changing a passphrase,
  photos and preferences always ask. **Clear Passphrase Cache** in the tray menu forgets them at once.

**Look**
- New padlock program and tray icon.

## 0.1.0 — 2026-11-17, first public release

CryptLok is my attempt to bring back the look and feel of the legacy PGP Desktop suite, built on the free GnuPG
engine (GnuPG 2.5 is included in the installer). Independent project, not affiliated with Broadcom/Symantec.

**Keys**
- Key list with validity, trust, size, key ID and dates; Key Properties with photo IDs and preferred algorithms.
- New key pairs, import (including classic `pubring.pkr` / `secring.skr`), export, delete, trust levels.
- Sign Key certifies someone else's key with one of yours (exportable or local only); Key Properties > Signatures
  lists who has signed a key and whether each signature checks out.
- Edit your own key's preferences (ciphers, hashes, compression, keyserver).
- Default key and Master Keys (keys added to everything you encrypt) in Tools > Options.
- Keys made with algorithms GnuPG cannot read yet (post-quantum / version 6 keys) get a clear message instead of a
  silent failure.

**Clipboard and tray**
- Encrypt, Sign, Encrypt & Sign, Decrypt & Verify from the tray. Decrypted text opens in a Text Viewer window and is
  never put back on the clipboard.
- The X button keeps CryptLok running in the tray (can be switched off in Tools > Options > General).
- Optional `Version:` and `Comment:` lines in the PGP blocks CryptLok makes.

**Files**
- Zip wizard: encrypt files and folders to a `.pgp` archive with keys or a passphrase, optionally signed; Sign Only.
- Self-decrypting archives (`.exe`) that open on any Windows PC with a passphrase.
- Viewer for encrypted/signed text, with signature check and Compare with original.
- Detached signatures: Tools > Sign a File (`.sig` or `.asc`), and double-click a `.sig` to verify it.
- Shredder and Wipe Free Space.

**Disks**
- Encrypted virtual disks on the installed VeraCrypt, unlocked with your GnuPG key (VeraCrypt is not included).
  Large disks (tested with 200 GB) are written in full; CryptLok shows the elapsed time and checks free space first.

**Windows integration**
- Installer option "Add CryptLok to Explorer": right-click Encrypt, Shred, Sign and Verify, plus a `.sig` file type with
  its own icon. Per user, no system-wide changes; the uninstaller removes it again. Can also be turned on or off later
  in Tools > Explorer Integration.

**Known limits**
- OpenPGP version 6 / RFC 9580 keys (for example post-quantum keys from newer programs) cannot be imported; GnuPG does
  not support them yet.
- No email-client plug-in; use the clipboard with any mail program.
