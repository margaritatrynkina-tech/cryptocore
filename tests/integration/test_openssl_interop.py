import shutil
import subprocess
import sys
import pytest


OPENSSL = shutil.which("openssl")
pytestmark = pytest.mark.skipif(OPENSSL is None, reason="OpenSSL not installed")


def _run_cryptocore(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "src.cli_parser"] + args,
        capture_output=True,
        text=True,
    )


def _run_openssl(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [OPENSSL] + args,
        capture_output=True,
        text=True,
    )


class TestOpenSSLInteropCBC:
    def test_our_to_openssl(self, tmp_path):
        key = "000102030405060708090a0b0c0d0e0f"
        plaintext = b"Hello, OpenSSL interop!"
        in_file = tmp_path / "in.txt"
        enc_file = tmp_path / "enc.bin"
        in_file.write_bytes(plaintext)

        # Encrypt with cryptocore
        r = _run_cryptocore([
            "--algorithm", "aes", "--mode", "cbc", "--encrypt",
            "--key", key, "--input", str(in_file), "--output", str(enc_file),
        ])
        assert r.returncode == 0

        # Extract IV (first 16 bytes) and ciphertext
        data = enc_file.read_bytes()
        iv = data[:16].hex()
        ct = data[16:]
        ct_file = tmp_path / "ct.bin"
        ct_file.write_bytes(ct)

        # Decrypt with OpenSSL
        dec_file = tmp_path / "dec.txt"
        r = _run_openssl([
            "enc", "-aes-128-cbc", "-d",
            "-K", key, "-iv", iv,
            "-in", str(ct_file), "-out", str(dec_file),
        ])
        assert r.returncode == 0, r.stderr
        assert dec_file.read_bytes() == plaintext


class TestOpenSSLInteropCTR:
    def test_our_to_openssl(self, tmp_path):
        key = "000102030405060708090a0b0c0d0e0f"
        plaintext = b"Hello, CTR interop!"
        in_file = tmp_path / "in.txt"
        enc_file = tmp_path / "enc.bin"
        in_file.write_bytes(plaintext)

        r = _run_cryptocore([
            "--algorithm", "aes", "--mode", "ctr", "--encrypt",
            "--key", key, "--input", str(in_file), "--output", str(enc_file),
        ])
        assert r.returncode == 0

        data = enc_file.read_bytes()
        iv = data[:16].hex()
        ct = data[16:]
        ct_file = tmp_path / "ct.bin"
        ct_file.write_bytes(ct)

        dec_file = tmp_path / "dec.txt"
        r = _run_openssl([
            "enc", "-aes-128-ctr", "-d",
            "-K", key, "-iv", iv,
            "-in", str(ct_file), "-out", str(dec_file),
        ])
        assert r.returncode == 0, r.stderr
        assert dec_file.read_bytes() == plaintext


class TestOpenSSLInteropGCM:
    def test_gcm_via_pycryptodome(self):
        """OpenSSL enc не поддерживает GCM — сверяем с PyCryptodome."""
        from Crypto.Cipher import AES as PyCryptoAES
        from src.modes.gcm import GCMMode

        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        nonce = bytes.fromhex("00112233445566778899aabb")
        pt = b"Hello, GCM interop!"
        aad = b"header"

        gcm = GCMMode()
        ct_ours = gcm.encrypt(pt, key, nonce, aad)

        cipher = PyCryptoAES.new(key, PyCryptoAES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        ct_pycrypto, tag_pycrypto = cipher.encrypt_and_digest(pt)
        ct_pycrypto_full = nonce + ct_pycrypto + tag_pycrypto

        assert ct_ours == ct_pycrypto_full