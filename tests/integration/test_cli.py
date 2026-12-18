import subprocess
import sys
import os
import tempfile
import pytest


def _run_cli(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "src.cli_parser"] + args,
        capture_output=True,
        text=True,
    )


class TestCLIEncryptDecrypt:

    @pytest.mark.parametrize("mode", ["ecb", "cbc", "cfb", "ofb", "ctr"])
    def test_roundtrip_modes(self, mode, tmp_path):
        key = "000102030405060708090a0b0c0d0e0f"
        plaintext = b"Hello, CryptoCore CLI!"

        in_file = tmp_path / "in.txt"
        enc_file = tmp_path / "enc.bin"
        dec_file = tmp_path / "dec.txt"
        in_file.write_bytes(plaintext)

        # Encrypt
        r = _run_cli([
            "--algorithm", "aes", "--mode", mode, "--encrypt",
            "--key", key, "--input", str(in_file), "--output", str(enc_file),
        ])
        assert r.returncode == 0, r.stderr

        # Decrypt
        r = _run_cli([
            "--algorithm", "aes", "--mode", mode, "--decrypt",
            "--key", key, "--input", str(enc_file), "--output", str(dec_file),
        ])
        assert r.returncode == 0, r.stderr

        assert dec_file.read_bytes() == plaintext

    def test_gcm_roundtrip_with_aad(self, tmp_path):
        key = "000102030405060708090a0b0c0d0e0f"
        aad = "aabbccddeeff"
        plaintext = b"Secret GCM data"

        in_file = tmp_path / "in.txt"
        enc_file = tmp_path / "enc.bin"
        dec_file = tmp_path / "dec.txt"
        in_file.write_bytes(plaintext)

        r = _run_cli([
            "--algorithm", "aes", "--mode", "gcm", "--encrypt",
            "--key", key, "--input", str(in_file), "--output", str(enc_file),
            "--aad", aad,
        ])
        assert r.returncode == 0, r.stderr

        r = _run_cli([
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", key, "--input", str(enc_file), "--output", str(dec_file),
            "--aad", aad,
        ])
        assert r.returncode == 0, r.stderr
        assert dec_file.read_bytes() == plaintext


class TestCLIDgst:
    def test_sha256_hash(self, tmp_path):
        f = tmp_path / "test.txt"
        f.write_bytes(b"abc")
        r = _run_cli(["dgst", "--algorithm", "sha256", "--input", str(f)])
        assert r.returncode == 0, r.stderr
        assert "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" in r.stdout

    def test_hmac_verify(self, tmp_path):
        key = "0b" * 20
        f = tmp_path / "msg.txt"
        f.write_bytes(b"Hi There")
        hmac_file = tmp_path / "hmac.txt"

        r = _run_cli([
            "dgst", "--algorithm", "sha256", "--hmac",
            "--key", key, "--input", str(f), "--output", str(hmac_file),
        ])
        assert r.returncode == 0, r.stderr

        r = _run_cli([
            "dgst", "--algorithm", "sha256", "--hmac",
            "--key", key, "--input", str(f), "--verify", str(hmac_file),
        ])
        assert r.returncode == 0
        assert "OK" in r.stdout


class TestCLIDerive:
    def test_derive(self):
        r = _run_cli([
            "derive", "--password", "password",
            "--salt", "73616c74", "--iterations", "1",
            "--length", "20",
        ])
        assert r.returncode == 0, r.stderr
        assert "120fb6cffcf8b32c43e7225256c4f837a86548c9" in r.stdout

    def test_derive_from_file(self, tmp_path):
        pw_file = tmp_path / "pw.txt"
        pw_file.write_text("secret")
        r = _run_cli([
            "derive", "--password-file", str(pw_file),
            "--salt", "00112233445566778899aabbccddeeff",
            "--iterations", "10", "--length", "32",
        ])
        assert r.returncode == 0, r.stderr
        assert len(r.stdout.split()[0]) == 64


class TestCLINegative:

    def test_missing_key_decrypt(self, tmp_path):
        f = tmp_path / "f.bin"
        f.write_bytes(b"data")
        r = _run_cli([
            "--algorithm", "aes", "--mode", "cbc", "--decrypt",
            "--input", str(f), "--output", str(tmp_path / "out.txt"),
        ])
        assert r.returncode != 0

    def test_wrong_aad_fails(self, tmp_path):
        key = "000102030405060708090a0b0c0d0e0f"
        in_file = tmp_path / "in.txt"
        enc_file = tmp_path / "enc.bin"
        dec_file = tmp_path / "dec.txt"
        in_file.write_bytes(b"secret")

        _run_cli([
            "--algorithm", "aes", "--mode", "gcm", "--encrypt",
            "--key", key, "--input", str(in_file), "--output", str(enc_file),
            "--aad", "aabb",
        ])

        r = _run_cli([
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", key, "--input", str(enc_file), "--output", str(dec_file),
            "--aad", "ccdd",
        ])
        assert r.returncode != 0
        assert not dec_file.exists()  # выходной файл не создан