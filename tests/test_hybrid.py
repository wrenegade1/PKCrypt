# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Warren Zajac
"""Tests for post-quantum hybrid recipient keys (the "PKCRYPT\\x04" container).

Author: Warren Zajac

The file key is derived from an X25519 shared secret AND an ML-KEM-768 (NIST
FIPS 203) shared secret, so an attacker must break both. The recipient's
ML-KEM key is derived from their Ed25519 seed; they share a one-line .pqpub
file and decrypt with their usual OpenSSH private key. The Python package and
the C++ binary must agree byte-for-byte on the .pqpub file and read each
other's containers.
"""

from __future__ import annotations

import base64
import hashlib
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from pkcrypt_lib import cli, core, keys

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "pkcrypt"
PY = [sys.executable, "-m", "pkcrypt_lib"]
needs_cpp = pytest.mark.skipif(not BIN.exists(), reason="C++ binary not built (run make)")


def _cpp_has_mlkem() -> bool:
    if not BIN.exists():
        return False
    out = subprocess.run([str(BIN), "version"], capture_output=True, text=True).stdout
    return "ML-KEM-768): yes" in out


# C++ tests that need ML-KEM: a binary built against OpenSSL < 3.5 (e.g. the
# Ubuntu CI runner's 3.0) supports only --classic, by design.
needs_cpp_pq = pytest.mark.skipif(not _cpp_has_mlkem(),
                                  reason="C++ binary lacks ML-KEM (OpenSSL < 3.5)")

# Known-answer vectors for the Ed25519 seed bytes(range(32)). They pin down the
# ML-KEM key derivation: changing it would orphan every published .pqpub file.
KAT_SEED = bytes(range(32))
KAT_MLKEM_SEED = bytes.fromhex(
    "6034a0011c3df85a057959339b642feac9f534bd743271a9ff1086b5b4b1b467"
    "7d58362b38d901fcaff2408678a4270bb327ffa1a8de89caaa25a44cf65bff72")
KAT_HYBRID_PUB_SHA256 = "62e4af931bef6431b9f55ff4288e0428cf741d6c07c3907da1c531935d734534"


def run(*args):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True,
                          cwd=ROOT)


def _write_openssh_key(path: Path, key: ed25519.Ed25519PrivateKey, comment: str) -> None:
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.OpenSSH,
                                       serialization.NoEncryption()))
    path.chmod(0o600)
    pub = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                        serialization.PublicFormat.OpenSSH)
    Path(str(path) + ".pub").write_bytes(pub + b" " + comment.encode() + b"\n")


@pytest.fixture()
def alice(tmp_path):
    """An Ed25519 keypair with its .pqpub made by the Python CLI."""
    priv = tmp_path / "id_ed25519"
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(priv),
                    "-C", "alice@example.com"], check=True)
    assert cli.main(["pq-pubkey", str(priv)]) == 0
    k = serialization.load_ssh_private_key(priv.read_bytes(), password=None)
    return {"priv": priv, "pqpub": Path(str(priv) + ".pqpub"),
            "seed": k.private_bytes_raw(), "public": k.public_key().public_bytes_raw()}


# --- format and key derivation --------------------------------------------

def test_known_answer_vectors():
    pub = ed25519.Ed25519PrivateKey.from_private_bytes(KAT_SEED).public_key().public_bytes_raw()
    assert core.mlkem_seed_from_ed25519_seed(KAT_SEED) == KAT_MLKEM_SEED
    blob = core.hybrid_public_key(KAT_SEED, pub)
    assert len(blob) == 32 + 1184
    assert hashlib.sha256(blob).hexdigest() == KAT_HYBRID_PUB_SHA256


def test_pqpub_file_format(alice):
    text = alice["pqpub"].read_text()
    kind, b64, comment = text.split()
    assert kind == "pkcrypt-hybrid-v1" and comment == "alice@example.com"
    assert base64.b64decode(b64) == core.hybrid_public_key(alice["seed"], alice["public"])
    assert alice["pqpub"].stat().st_mode & 0o777 == 0o644
    loaded = keys.load_public_key(alice["pqpub"])
    assert loaded.type == "hybrid" and loaded.key.ed25519_public == alice["public"]


def test_header_layout(alice):
    ed, ek = core.split_hybrid_public_key(core.hybrid_public_key(alice["seed"], alice["public"]))
    ct = core.encrypt_bytes_hybrid(b"hi", ed, ek)
    assert ct[:8] == b"PKCRYPT\x04"
    # magic, cipher, payload, eph_pub, kem_ct, 12-byte nonce, chunk_len; then 2+16
    assert len(ct) == 8 + 1 + 1 + 32 + 1088 + 12 + 4 + 2 + 16


# --- round trips and rejection --------------------------------------------

@pytest.mark.parametrize("cipher", [0x00, 0x01])
@pytest.mark.parametrize("size", [0, 1, 999, 1000, 3007])
def test_roundtrip(alice, cipher, size):
    ed, ek = core.split_hybrid_public_key(core.hybrid_public_key(alice["seed"], alice["public"]))
    data = bytes(i % 251 for i in range(size))
    ct = core.encrypt_bytes_hybrid(data, ed, ek, cipher=cipher, chunk_len=1000)
    assert core.decrypt_bytes_hybrid(ct, alice["seed"], alice["public"]) == data


def test_wrong_key_rejected(alice):
    ed, ek = core.split_hybrid_public_key(core.hybrid_public_key(alice["seed"], alice["public"]))
    ct = core.encrypt_bytes_hybrid(b"secret", ed, ek)
    other = ed25519.Ed25519PrivateKey.generate()
    with pytest.raises((InvalidTag, ValueError)):
        core.decrypt_bytes_hybrid(ct, other.private_bytes_raw(),
                                  other.public_key().public_bytes_raw())


@pytest.mark.parametrize("offset", [20, 42 + 500, 42 + 1087])  # eph_pub, kem_ct
def test_header_tamper_rejected(alice, offset):
    ed, ek = core.split_hybrid_public_key(core.hybrid_public_key(alice["seed"], alice["public"]))
    ct = bytearray(core.encrypt_bytes_hybrid(b"secret", ed, ek))
    ct[offset] ^= 0x01
    with pytest.raises((InvalidTag, ValueError)):
        core.decrypt_bytes_hybrid(bytes(ct), alice["seed"], alice["public"])


def test_mlkem_half_matters(alice, monkeypatch):
    """A file whose ML-KEM secret differs must not decrypt even though the
    X25519 half is intact: both secrets feed the key."""
    ed, ek = core.split_hybrid_public_key(core.hybrid_public_key(alice["seed"], alice["public"]))
    ct = core.encrypt_bytes_hybrid(b"secret", ed, ek)
    real = core._derive_hybrid_key
    monkeypatch.setattr(core, "_derive_hybrid_key",
                        lambda ss_x, ss_kem, *a: real(ss_x, bytes(32), *a))
    with pytest.raises((InvalidTag, ValueError)):
        core.decrypt_bytes_hybrid(ct, alice["seed"], alice["public"])


# --- CLI ------------------------------------------------------------------

def test_cli_hybrid_has_no_quantum_warning(alice, tmp_path):
    src = tmp_path / "f.txt"
    src.write_bytes(b"hello")
    r = run(*PY, "encrypt", alice["pqpub"], src, tmp_path / "f.pkcrypt")
    assert r.returncode == 0, r.stderr
    assert "NOT quantum-safe" not in r.stderr
    assert "ML-KEM-768" in r.stdout
    r = run(*PY, "decrypt", alice["priv"], tmp_path / "f.pkcrypt", tmp_path / "out")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "out").read_bytes() == b"hello"


TOOLS = {"py": PY, "cpp": [BIN]}
both_tools = pytest.mark.parametrize(
    "tool", ["py", pytest.param("cpp", marks=needs_cpp)])
both_tools_pq = pytest.mark.parametrize(
    "tool", ["py", pytest.param("cpp", marks=needs_cpp_pq)])


def _plain_ed25519(tmp_path, name="bob"):
    priv = tmp_path / name
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(priv)],
                   check=True)
    return priv, Path(str(priv) + ".pub")


@both_tools
def test_plain_key_refused_by_default_with_instructions(tool, tmp_path):
    priv, pub = _plain_ed25519(tmp_path)
    src = tmp_path / "f.txt"
    src.write_bytes(b"hello")
    r = run(*TOOLS[tool], "encrypt", pub, src, tmp_path / "f.pkcrypt")
    assert r.returncode == 2
    assert not (tmp_path / "f.pkcrypt").exists()
    assert "not quantum-safe" in r.stderr
    assert "pkcrypt pq-pubkey ~/.ssh/id_ed25519" in r.stderr
    assert f"{tmp_path}/bob.pqpub" in r.stderr and "--classic" in r.stderr


def test_refusal_text_identical_in_both_tools(tmp_path):
    if not BIN.exists():
        pytest.skip("C++ binary not built")
    _, pub = _plain_ed25519(tmp_path)
    rsa_priv = tmp_path / "r"
    subprocess.run(["ssh-keygen", "-t", "rsa", "-b", "2048", "-N", "", "-q",
                    "-f", str(rsa_priv)], check=True)
    for key in (pub, str(rsa_priv) + ".pub"):
        a = run(*PY, "encrypt", key, pub, tmp_path / "x")
        b = run(BIN, "encrypt", key, pub, tmp_path / "x")
        assert a.returncode == b.returncode == 2
        assert a.stderr == b.stderr


@both_tools
def test_rsa_refused_by_default(tool, tmp_path):
    rsa_priv = tmp_path / "id_rsa"
    subprocess.run(["ssh-keygen", "-t", "rsa", "-b", "2048", "-N", "", "-q",
                    "-f", str(rsa_priv)], check=True)
    r = run(*TOOLS[tool], "encrypt", str(rsa_priv) + ".pub", rsa_priv, tmp_path / "x")
    assert r.returncode == 2
    assert "RSA key" in r.stderr and "ssh-keygen -t ed25519" in r.stderr


@both_tools
def test_classic_flag_warns_and_makes_classic_file(tool, tmp_path):
    priv, pub = _plain_ed25519(tmp_path)
    src = tmp_path / "f.txt"
    src.write_bytes(b"hello")
    r = run(*TOOLS[tool], "encrypt", "--classic", pub, src, tmp_path / "f.pkcrypt")
    assert r.returncode == 0, r.stderr
    assert "--classic" in r.stderr and "NOT quantum-safe" in r.stderr
    assert (tmp_path / "f.pkcrypt").read_bytes()[:8] == b"PKCRYPT\x02"


@both_tools_pq
def test_pqpub_beside_pub_used_automatically(tool, alice, tmp_path):
    src = tmp_path / "f.txt"
    src.write_bytes(b"hello")
    r = run(*TOOLS[tool], "encrypt", str(alice["priv"]) + ".pub", src, tmp_path / "f.pkcrypt")
    assert r.returncode == 0, r.stderr
    assert "NOT quantum-safe" not in r.stderr
    assert "quantum-safe key" in r.stdout and "ML-KEM-768" in r.stdout
    assert (tmp_path / "f.pkcrypt").read_bytes()[:8] == b"PKCRYPT\x04"
    r = run(*TOOLS[tool], "decrypt", alice["priv"], tmp_path / "f.pkcrypt", tmp_path / "out")
    assert r.returncode == 0 and (tmp_path / "out").read_bytes() == b"hello"


@both_tools
def test_mismatched_pqpub_beside_pub_rejected(tool, alice, tmp_path):
    _, bob_pub = _plain_ed25519(tmp_path)
    (tmp_path / "bob.pqpub").write_bytes(alice["pqpub"].read_bytes())   # wrong key
    r = run(*TOOLS[tool], "encrypt", bob_pub, bob_pub, tmp_path / "x")
    assert r.returncode == 2 and "does not belong to the same key" in r.stderr
    assert not (tmp_path / "x").exists()


def test_cli_pq_pubkey_refuses_rsa_and_overwrite(alice, tmp_path):
    rsa_priv = tmp_path / "id_rsa"
    subprocess.run(["ssh-keygen", "-t", "rsa", "-b", "2048", "-N", "", "-q",
                    "-f", str(rsa_priv)], check=True)
    assert cli.main(["pq-pubkey", str(rsa_priv)]) == cli.EXIT_USAGE
    before = alice["pqpub"].read_bytes()
    assert cli.main(["pq-pubkey", str(alice["priv"])]) == cli.EXIT_FAILURE
    assert alice["pqpub"].read_bytes() == before


def test_cli_pq_pubkey_with_passphrase(tmp_path, monkeypatch):
    priv = tmp_path / "prot"
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "pw", "-q", "-f", str(priv)],
                   check=True)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "pw")
    assert cli.main(["pq-pubkey", "--passphrase", str(priv)]) == 0
    assert keys.load_public_key(str(priv) + ".pqpub").type == "hybrid"


# --- C++ interop ----------------------------------------------------------

@needs_cpp_pq
def test_cpp_pqpub_identical_and_matches_kat(tmp_path):
    priv = tmp_path / "kat"
    _write_openssh_key(priv, ed25519.Ed25519PrivateKey.from_private_bytes(KAT_SEED), "kat")
    assert run(*PY, "pq-pubkey", priv, tmp_path / "py.pqpub").returncode == 0
    r = run(BIN, "pq-pubkey", priv, tmp_path / "cpp.pqpub")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "py.pqpub").read_bytes() == (tmp_path / "cpp.pqpub").read_bytes()
    blob = base64.b64decode((tmp_path / "cpp.pqpub").read_text().split()[1])
    assert hashlib.sha256(blob).hexdigest() == KAT_HYBRID_PUB_SHA256


@needs_cpp_pq
@pytest.mark.parametrize("folder", [False, True])
@pytest.mark.parametrize("enc_tool,dec_tool", [("py", "cpp"), ("cpp", "py"), ("cpp", "cpp")])
def test_cpp_interop(alice, tmp_path, folder, enc_tool, dec_tool):
    tool = {"py": PY, "cpp": [BIN]}
    if folder:
        src = tmp_path / "dir"
        (src / "sub").mkdir(parents=True)
        (src / "a.txt").write_bytes(b"alpha")
        (src / "sub" / "b.bin").write_bytes(bytes(range(256)) * 9000)
    else:
        src = tmp_path / "f.bin"
        src.write_bytes(bytes(range(256)) * 9000)       # > 2 chunks
    r = run(*tool[enc_tool], "encrypt", alice["pqpub"], src, tmp_path / "c.pkcrypt")
    assert r.returncode == 0, r.stderr
    assert "NOT quantum-safe" not in r.stderr
    out = tmp_path / "out"
    r = run(*tool[dec_tool], "decrypt", alice["priv"], tmp_path / "c.pkcrypt", out)
    assert r.returncode == 0, r.stderr
    if folder:
        assert (out / "a.txt").read_bytes() == b"alpha"
        assert (out / "sub" / "b.bin").read_bytes() == bytes(range(256)) * 9000
    else:
        assert out.read_bytes() == src.read_bytes()


@needs_cpp_pq
def test_cpp_rejects_wrong_key_and_tamper(alice, tmp_path):
    src = tmp_path / "f"
    src.write_bytes(b"secret")
    assert run(BIN, "encrypt", alice["pqpub"], src, tmp_path / "c").returncode == 0
    other = tmp_path / "other"
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(other)],
                   check=True)
    assert run(BIN, "decrypt", other, tmp_path / "c", tmp_path / "o1").returncode == 1
    ct = bytearray((tmp_path / "c").read_bytes())
    ct[600] ^= 1                                        # inside kem_ct
    (tmp_path / "t").write_bytes(bytes(ct))
    assert run(BIN, "decrypt", alice["priv"], tmp_path / "t", tmp_path / "o2").returncode == 1
    assert not (tmp_path / "o1").exists() and not (tmp_path / "o2").exists()


# --- file names: .pqc for quantum-safe, .pkcrypt for --classic -------------

@both_tools_pq
def test_default_extensions(tool, alice, tmp_path):
    for name, classic, ext in (("q.txt", False, ".pqc"), ("c.txt", True, ".pkcrypt")):
        src = tmp_path / name
        src.write_bytes(b"data " + name.encode())
        flags = ["--classic"] if classic else []
        r = run(*TOOLS[tool], "encrypt", *flags, str(alice["priv"]) + ".pub", src)
        assert r.returncode == 0, r.stderr
        enc = Path(str(src) + ext)
        assert enc.exists()
        src.unlink()
        r = run(*TOOLS[tool], "decrypt", alice["priv"], enc)    # strips the extension
        assert r.returncode == 0, r.stderr
        assert src.read_bytes() == b"data " + name.encode()


@both_tools_pq
def test_folder_gets_pqc(tool, alice, tmp_path):
    d = tmp_path / "photos"
    d.mkdir()
    (d / "a.jpg").write_bytes(b"jpeg")
    r = run(*TOOLS[tool], "encrypt", alice["pqpub"], str(d) + "/")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "photos.pqc").exists()


def test_type_comes_from_header_not_name(alice, tmp_path):
    """A quantum-safe file renamed to .pkcrypt (or the reverse) still decrypts."""
    src = tmp_path / "f"
    src.write_bytes(b"x")
    assert run(*PY, "encrypt", alice["pqpub"], src, tmp_path / "f.pkcrypt").returncode == 0
    r = run(*PY, "decrypt", alice["priv"], tmp_path / "f.pkcrypt", tmp_path / "out")
    assert r.returncode == 0 and (tmp_path / "out").read_bytes() == b"x"
