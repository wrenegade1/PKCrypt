# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Warren Zajac
"""PKCrypt command line interface.

Author: Warren Zajac

Two logical apps in one command:

  * ``pkcrypt encrypt <recipient.pub> <file>``  -- anything, run anywhere, needs
    only the recipient's PUBLIC key.
  * ``pkcrypt decrypt <private.key> <file.pkcrypt>``  -- runs on the recipient's
    machine with their PRIVATE key.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
import tempfile
import zipfile

from cryptography.exceptions import InvalidTag

from . import __version__
from . import archive, core, files, keys

# Exit codes (the same in the C++ binary).
EXIT_OK = 0
EXIT_FAILURE = 1        # runtime/security error: nothing was produced
EXIT_USAGE = 2          # bad arguments, or an unusable key file
EXIT_PARTIAL = 3        # --salvage recovered only part of the input


def _display_safe(text) -> str:
    """Make a string safe to print to a terminal: escape C0 control bytes and
    DEL as \\xHH (so a crafted archive filename can't inject terminal escape
    sequences), leaving printable and UTF-8 bytes intact, and neutralize any
    un-encodable/surrogate-escaped bytes so print() cannot raise."""
    out = "".join(c if (0x20 <= ord(c) != 0x7F) else f"\\x{ord(c):02x}"
                  for c in str(text))
    enc = sys.stdout.encoding or "utf-8"
    return out.encode(enc, "backslashreplace").decode(enc, "replace")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pkcrypt",
        description=(
            "Encrypt files so only the holder of an Ed25519 SSH private key can "
            "decrypt them (public/private key model, like SSH)."
        ),
        epilog=(
            "examples:\n"
            "  pkcrypt encrypt alice_id_ed25519.pqpub secret.tgz\n"
            "         -> secret.tgz.pqc       (needs only alice's PUBLIC key)\n"
            "  pkcrypt decrypt ~/.ssh/id_ed25519 secret.tgz.pqc\n"
            "         -> secret.tgz           (run on alice's Mac with her PRIVATE key)\n"
            "  pkcrypt encrypt alice_id_ed25519.pqpub photos/\n"
            "         -> photos.pqc           (a folder is zipped, then encrypted)\n"
            "  pkcrypt decrypt ~/.ssh/id_ed25519 photos.pqc\n"
            "         -> photos/              (and recreated as a folder)\n"
            "\n"
            "quantum-safe keys (hybrid X25519 + ML-KEM-768, the default):\n"
            "  encrypt needs the recipient's .pqpub key. Each recipient makes one\n"
            "  once per Ed25519 key (and for every new key they create):\n"
            "  ssh-keygen -t ed25519                     (only if they have no key yet)\n"
            "  pkcrypt pq-pubkey ~/.ssh/id_ed25519\n"
            "         -> ~/.ssh/id_ed25519.pqpub   (alice shares this with her .pub)\n"
            "  pkcrypt encrypt alice_id_ed25519.pqpub secret.tgz\n"
            "  A .pqpub next to the .pub (alice_id_ed25519.pqpub beside\n"
            "  alice_id_ed25519.pub) is used automatically. --classic encrypts to a\n"
            "  plain .pub without quantum protection (output: .pkcrypt).\n"
            "\n"
            "exit status: 0 success, 1 failed (nothing written), 2 usage or key\n"
            "error, 3 partial result (decrypt --salvage)\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version",
                        version=f"pkcrypt {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt", help="encrypt a file or folder for a recipient")
    enc.add_argument("recipient_public_key",
                     help="recipient's public key: id_ed25519.pqpub (post-quantum "
                          "hybrid), or an OpenSSH id_ed25519.pub / id_rsa.pub")
    enc.add_argument("input_file", help="file or folder to encrypt")
    enc.add_argument("output_file", nargs="?", default=None,
                     help="output path (default: <input>.pqc, or <input>.pkcrypt "
                          "with --classic)")
    enc.add_argument("--classic", action="store_true",
                     help="allow encrypting to a plain Ed25519 or RSA key without "
                          "post-quantum protection (refused by default)")
    enc.add_argument("--skip-large", action="store_true",
                     help="when encrypting a folder, leave out files too large for "
                          "its ZIP archive (over 2 GiB) instead of failing; each "
                          "one is listed as a warning")

    pq = sub.add_parser(
        "pq-pubkey",
        help="make your post-quantum hybrid public key from an Ed25519 private key",
        description="Derive the post-quantum hybrid public key (X25519 + "
                    "ML-KEM-768) for an Ed25519 SSH private key. Share the "
                    ".pqpub file instead of the .pub file; files encrypted to it "
                    "are decrypted with the same private key as before.")
    pq.add_argument("private_key", help="your OpenSSH Ed25519 private key (~/.ssh/id_ed25519)")
    pq.add_argument("output_file", nargs="?", default=None,
                    help="output path (default: <private_key>.pqpub)")
    pq.add_argument("--passphrase", action="store_true",
                    help="prompt for the private key passphrase")

    dec = sub.add_parser("decrypt", help="decrypt a file with your private key")
    dec.add_argument("private_key",
                     help="your OpenSSH private key (~/.ssh/id_ed25519)")
    dec.add_argument("input_file", help="the .pqc or .pkcrypt file to decrypt")
    dec.add_argument("output_file", nargs="?", default=None,
                     help="output path (default: strips .pqc / .pkcrypt)")
    dec.add_argument("--passphrase", action="store_true",
                     help="prompt for the private key passphrase")
    dec.add_argument("--salvage", action="store_true",
                     help="recover what still verifies from a damaged file (every "
                          "intact file of a folder, or the verified start of a "
                          "file) instead of refusing it; a partial result goes to "
                          "<name>.partial and exits with status 3")
    return parser


def _human_size(n: int) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1000
    return ""  # unreachable


def _quantum_warning(key_type: str) -> str:
    """Warning shown when the recipient key is not quantum-safe (Ed25519, RSA)."""
    algo = {"rsa": "RSA-OAEP", "ed25519": "X25519 elliptic-curve"}[key_type]
    fix = ("ask the recipient for an Ed25519 key and its .pqpub file"
           if key_type == "rsa" else
           "ask the recipient to run 'pkcrypt pq-pubkey <private key>' and send\n"
           "warning: you the .pqpub file, then encrypt to that instead")
    return (f"warning: --classic: this file's key is protected with {algo} key exchange, "
            f"which is NOT quantum-safe.\n"
            f"warning: a future quantum computer could recover the key from a copy of "
            f"the .pkcrypt file made today.\n"
            f"warning: for post-quantum protection, {fix}.")


def _pq_sibling(pub_path: str):
    """alice.pqpub for alice.pub (where pq-pubkey puts it), or None."""
    return pub_path[:-4] + ".pqpub" if pub_path.endswith(".pub") else None


def pq_setup_help(pub_path: str, key_type: str) -> str:
    """Why a plain key is refused, and how the recipient makes a .pqpub key.
    Kept word for word the same as the C++ binary."""
    if key_type == "rsa":
        head = (f"error: {pub_path} is an RSA key, which is not quantum-safe and cannot be\n"
                f"made quantum-safe.\n"
                f"To fix this, the recipient makes an Ed25519 key and its .pqpub key once:\n"
                f"    ssh-keygen -t ed25519\n"
                f"    pkcrypt pq-pubkey ~/.ssh/id_ed25519\n"
                f"and sends you ~/.ssh/id_ed25519.pqpub to encrypt to.\n")
    else:
        sibling = _pq_sibling(pub_path) or pub_path + ".pqpub"
        head = (f"error: {pub_path} is not quantum-safe on its own, and there is no\n"
                f"{sibling} next to it.\n"
                f"To fix this, the recipient makes a .pqpub key once (and again for any\n"
                f"new key they create), using their PRIVATE key:\n"
                f"    pkcrypt pq-pubkey ~/.ssh/id_ed25519      (add --passphrase if it has one)\n"
                f"and sends you the .pqpub file. Encrypt to it, or save it as\n"
                f"{sibling} so it is used automatically.\n")
    return head + "To encrypt without quantum protection anyway, add --classic."


def _resolve_recipient(pub_path: str, classic: bool):
    """The key to encrypt to: a .pqpub (given, or found next to the .pub), or
    a plain key with --classic. Returns (key, pqpub path used or None), or
    (None, None) after printing why a plain key is refused."""
    key = keys.load_public_key(pub_path)
    if key.type == "hybrid" or classic:
        return key, None
    sibling = _pq_sibling(pub_path)
    if key.type == "ed25519" and sibling and os.path.exists(sibling):
        pq = keys.load_public_key(sibling)
        if pq.type != "hybrid" or pq.key.ed25519_public != key.key.public_bytes_raw():
            raise keys.KeyError_(
                f"{sibling} does not belong to the same key as {pub_path}; ask the "
                f"recipient for a fresh .pqpub file")
        return pq, sibling
    print(_display_safe_lines(pq_setup_help(pub_path, key.type)), file=sys.stderr)
    return None, None


def _display_safe_lines(text: str) -> str:
    return "\n".join(_display_safe(line) for line in text.split("\n"))


def cmd_encrypt(args) -> int:
    recipient_pub, pq_used = _resolve_recipient(args.recipient_public_key, args.classic)
    if recipient_pub is None:
        return EXIT_USAGE
    hybrid = recipient_pub.key if recipient_pub.type == "hybrid" else None
    if not hybrid:
        print(_quantum_warning(recipient_pub.type), file=sys.stderr)
    rsa_pub = recipient_pub.key if recipient_pub.type == "rsa" else None
    pub_bytes = None if rsa_pub or hybrid else recipient_pub.key.public_bytes_raw()

    def folder_writer(sink):
        if hybrid:
            return core.HybridStreamEncryptor(sink, hybrid.ed25519_public,
                                              hybrid.mlkem_public,
                                              payload_type=core.PAYLOAD_ARCHIVE)
        if rsa_pub:
            return core.RSAStreamEncryptor(sink, rsa_pub,
                                           payload_type=core.PAYLOAD_ARCHIVE)
        return core.StreamEncryptor(sink, pub_bytes, payload_type=core.PAYLOAD_ARCHIVE)

    def file_stream(src):
        if hybrid:
            return core.encrypt_stream_hybrid(src, hybrid.ed25519_public,
                                              hybrid.mlkem_public)
        if rsa_pub:
            return core.encrypt_stream_rsa(src, rsa_pub)
        return core.encrypt_stream(src, pub_bytes)

    is_dir = os.path.isdir(args.input_file)
    if is_dir and not args.output_file and not archive.has_usable_name(args.input_file):
        print(f"error: give an output path when encrypting {args.input_file!r}",
              file=sys.stderr)
        return EXIT_USAGE
    out_path = args.output_file or files.encrypted_output_path(
        args.input_file, files.QUANTUM_SAFE_EXT if hybrid else files.CLASSIC_EXT)
    stats = archive.ArchiveStats()
    # Stream chunk-by-chunk so large inputs never load into memory. A folder
    # is zipped straight into the encryptor; no plaintext archive touches disk.
    with files.AtomicOutput(out_path) as out:
        if is_dir:
            writer = folder_writer(out.write)
            try:
                own = os.fstat(out.fileno())
                archive.pack_directory(args.input_file, writer, stats,
                                       skip_large=args.skip_large,
                                       exclude=(own.st_dev, own.st_ino))
                writer.close()
            except archive.FileTooLarge as exc:
                raise archive.FileTooLarge(
                    f"{exc} - pass --skip-large to leave such files out, or "
                    f"encrypt the large file on its own (single files have no "
                    f"size limit)") from None
            finally:
                writer.abort()
        else:
            with open(args.input_file, "rb") as src:
                for piece in file_stream(src):
                    out.write(piece)
    container_size = os.path.getsize(out_path)

    for path in stats.skipped:
        print(f"warning: skipped {_display_safe(path)} (symbolic link or special file)",
              file=sys.stderr)
    for path, size in stats.too_large:
        print(f"warning: skipped {_display_safe(path)} ({_human_size(size)}, over the "
              f"2 GiB ZIP limit) - it is NOT in {out_path}", file=sys.stderr)
    print(f"Encrypted {args.input_file} -> {out_path}")
    print(f"  recipient : {args.recipient_public_key}"
          + (f" (quantum-safe key {pq_used})" if pq_used else ""))
    if hybrid:
        print("  protection: post-quantum hybrid (X25519 + ML-KEM-768)")
    if is_dir:
        print(f"  contents  : {stats.files} files, {stats.directories} folders, "
              f"{stats.bytes} bytes before compression")
        if stats.too_large:
            print(f"  left out  : {len(stats.too_large)} large file(s) - see warnings")
    print(f"  size      : {container_size} bytes")
    print(f"Send {out_path} to the recipient. Only they can decrypt it.")
    return 0


def cmd_decrypt(args) -> int:
    password = None
    if args.passphrase:
        password = getpass.getpass("Private key passphrase: ").encode()
    private_key = keys.load_private_key(args.private_key, password=password)

    out_path = args.output_file or files.decrypted_output_path(args.input_file)
    # Where a partial (salvaged) result goes: never the real name by default.
    partial_path = args.output_file or files.unused_path(
        (out_path.rstrip("/") or out_path) + ".partial")

    with open(args.input_file, "rb") as src:
        kind = core.peek_container_kind(src)
        # A stream decryptor for this container + key (yields plaintext chunks,
        # with optional salvage). Matches the container scheme to the key type.
        if kind == "rsa":
            if private_key.type != "rsa":
                raise keys.KeyError_(
                    f"this file is RSA-encrypted; the key provided is "
                    f"{private_key.type} - supply the matching RSA private key")
            ds = lambda s, sv=False: core.decrypt_stream_rsa(s, private_key.key, salvage=sv)
        elif kind in ("ed25519", "hybrid"):
            if private_key.type != "ed25519":
                raise keys.KeyError_(
                    f"this file is Ed25519-encrypted; the key provided is "
                    f"{private_key.type} - supply the matching Ed25519 private key")
            seed = private_key.key.private_bytes_raw()
            public = private_key.key.public_key().public_bytes_raw()
            stream = core.decrypt_stream_hybrid if kind == "hybrid" else core.decrypt_stream
            ds = lambda s, sv=False: stream(s, seed, public, salvage=sv)
        else:
            raise ValueError("not a PKCrypt file (bad header)")

        if core.peek_payload_type(src) == core.PAYLOAD_ARCHIVE:
            return _decrypt_folder(args.input_file, src, ds, out_path,
                                   args.salvage, partial_path)
        if args.salvage:
            return _salvage_file(args.input_file, src, ds, out_path, partial_path)
        # Stream the container chunk-by-chunk so large files never load into memory.
        with files.AtomicOutput(out_path) as out:
            for piece in ds(src):
                out.write(piece)
    plaintext_size = os.path.getsize(out_path)
    print(f"Decrypted {args.input_file} -> {out_path}")
    print(f"  size: {plaintext_size} bytes")
    return EXIT_OK


def cmd_pq_pubkey(args) -> int:
    password = None
    if args.passphrase:
        password = getpass.getpass("Private key passphrase: ").encode()
    private_key = keys.load_private_key(args.private_key, password=password)
    if private_key.type != "ed25519":
        raise keys.KeyError_(
            "post-quantum hybrid keys are derived from an Ed25519 key; "
            "make one with: ssh-keygen -t ed25519")
    seed = private_key.key.private_bytes_raw()
    public = private_key.key.public_key().public_bytes_raw()
    text = keys.format_hybrid_public_key(core.hybrid_public_key(seed, public),
                                         _ssh_comment(args.private_key + ".pub"))
    out_path = args.output_file or args.private_key + ".pqpub"
    with files.AtomicOutput(out_path) as out:
        out.write(text.encode())
    os.chmod(out_path, 0o644)   # a public key: readable like id_ed25519.pub
    print(f"Wrote post-quantum hybrid public key {out_path}")
    print("  protection: X25519 + ML-KEM-768 (NIST FIPS 203)")
    print(f"Next: send {out_path} to everyone who encrypts files for you, along")
    print("with your .pub. If they save it next to your .pub, it is used automatically.")
    print(f"You decrypt with {args.private_key} as before. Run pq-pubkey again whenever")
    print("you make a new Ed25519 key, and send the new .pqpub.")
    return EXIT_OK


def _ssh_comment(pub_path: str) -> str:
    """The comment field of an OpenSSH .pub file, or "" if there is none."""
    try:
        fields = open(pub_path, encoding="utf-8", errors="replace").read().split(None, 2)
    except OSError:
        return ""
    return fields[2].strip().replace("\n", " ") if len(fields) == 3 else ""


def _decrypt_error(exc: Exception) -> str:
    return core.DECRYPT_FAILED if isinstance(exc, InvalidTag) else str(exc)


def _salvage_file(in_path: str, src, ds, out_path: str, partial_path: str) -> int:
    """Decrypt a single file, publishing its verified start as a partial
    result if the rest fails to verify."""
    out = files.AtomicOutput(out_path)
    written = 0
    try:
        for piece in ds(src, sv=True):
            out.write(piece)
            written += len(piece)
    except (InvalidTag, ValueError) as exc:
        if not written:
            out.abort()
            raise
        out.retarget(partial_path)
        out.close()
        print(f"Salvaged {in_path} -> {partial_path}")
        print(f"  recovered: the first {written} bytes (verified)")
        print(f"warning: the rest of the file is lost: {_display_safe(_decrypt_error(exc))}\n"
              "warning: this is a PARTIAL result", file=sys.stderr)
        return EXIT_PARTIAL
    except BaseException:
        out.abort()
        raise
    out.close()
    print(f"Decrypted {in_path} -> {out_path}")
    print(f"  size: {written} bytes")
    return EXIT_OK


def _decrypt_folder(in_path: str, src, ds, out_path: str,
                    salvage: bool = False, partial_path: str = "") -> int:
    """Decrypt an archive container and recreate the folder at ``out_path``.

    ZIP needs random access (its index is at the end), so the decrypted archive
    goes to a private 0600 temp file beside the destination, which is always
    removed afterwards. Nothing is extracted unless every chunk verified -
    or, with ``salvage``, whatever verified is recovered as a partial result.
    """
    if os.path.lexists(out_path):
        raise FileExistsError(f"refusing to overwrite existing path: {out_path}")
    parent = os.path.dirname(os.path.abspath(out_path))
    fd, tmp_zip = tempfile.mkstemp(prefix=".pkcrypt-", suffix=".zip", dir=parent)
    try:
        failure = None
        with os.fdopen(fd, "wb") as tmp:
            try:
                for piece in ds(src, sv=salvage):
                    tmp.write(piece)
            except (InvalidTag, ValueError) as exc:
                if not salvage:
                    raise
                failure = exc
            salvaged_bytes = tmp.tell()
        if not salvage:
            stats = archive.ArchiveStats()
            archive.extract_archive(tmp_zip, out_path, stats)
            print(f"Decrypted {in_path} -> {out_path}/")
            print(f"  contents: {stats.files} files, {stats.directories} folders, "
                  f"{stats.bytes} bytes")
            return EXIT_OK
        if failure is not None and not salvaged_bytes:
            raise failure                       # nothing authenticated to salvage
        report = archive.salvage_archive(tmp_zip, failure is None, out_path, partial_path)
    finally:
        os.unlink(tmp_zip)
    _print_salvage_report(in_path, out_path if report.complete else partial_path, report,
                          "" if failure is None else _decrypt_error(failure))
    return EXIT_OK if report.complete else EXIT_PARTIAL


def _print_salvage_report(in_path: str, dest: str, report: archive.SalvageReport,
                          decrypt_error: str) -> None:
    """What --salvage recovered and lost, in the same format as the C++ CLI."""
    s = report.stats
    if report.complete:
        print(f"Decrypted {in_path} -> {dest}/")
        print(f"  contents: {s.files} files, {s.directories} folders, {s.bytes} bytes")
        return
    print(f"Salvaged {in_path} -> {dest}/")
    print(f"  recovered: {s.files} files, {s.directories} folders, {s.bytes} bytes")
    if not report.verified_whole:
        print(f"warning: the encrypted file is damaged: {_display_safe(decrypt_error)}", file=sys.stderr)
    for name, why in report.lost:
        # Most reasons already start with the name.
        why = why[len(name) + 2:] if why.startswith(f"{name}: ") else why
        print(f"lost: {_display_safe(name)} ({_display_safe(why)})", file=sys.stderr)
    if report.tail_problem:
        print(f"lost: everything after that point ({_display_safe(report.tail_problem)})", file=sys.stderr)
    print("warning: this is a PARTIAL result", file=sys.stderr)


def main(argv=None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "encrypt":
            return cmd_encrypt(args)
        if args.command == "decrypt":
            return cmd_decrypt(args)
        if args.command == "pq-pubkey":
            return cmd_pq_pubkey(args)
    except keys.KeyError_ as exc:
        print(f"error: {_display_safe(exc)}", file=sys.stderr)
        return EXIT_USAGE
    except InvalidTag:
        print(f"error: {core.DECRYPT_FAILED}", file=sys.stderr)
        return EXIT_FAILURE
    except ValueError as exc:
        print(f"error: {_display_safe(exc)}", file=sys.stderr)
        return EXIT_FAILURE
    except zipfile.BadZipFile as exc:
        print(f"error: corrupt archive: {_display_safe(exc)}", file=sys.stderr)
        return EXIT_FAILURE
    except OSError as exc:
        print(f"error: {_display_safe(exc)}", file=sys.stderr)
        return EXIT_FAILURE
    parser.error(f"unknown command: {args.command}")
    return EXIT_USAGE  # unreachable


if __name__ == "__main__":
    sys.exit(main())
