import sys
import pytest
from src import cli_parser


def _run_main(monkeypatch, args: list[str]) -> int:
    """Вызвать cli_parser.main() с подменённым sys.argv."""
    monkeypatch.setattr(sys, "argv", ["cryptocore"] + args)
    try:
        cli_parser.main()
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 1
    return 0


class TestMainEncryptDecrypt:
    def test_ecb_roundtrip(self, monkeypatch, tmp_path):
        key = "000102030405060708090a0b0c0d0e0f"
        in_file = tmp_path / "in.txt"
        enc_file = tmp_path / "enc.bin"
        dec_file = tmp_path / "dec.txt"
        in_file.write_bytes(b"Hello, CLI!")

        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "ecb", "--encrypt",
            "--key", key, "--input", str(in_file), "--output", str(enc_file),
        ])
        assert rc == 0 and enc_file.exists()

        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "ecb", "--decrypt",
            "--key", key, "--input", str(enc_file), "--output", str(dec_file),
        ])
        assert rc == 0 and dec_file.read_bytes() == b"Hello, CLI!"

    def test_gcm_with_aad(self, monkeypatch, tmp_path):
        key = "000102030405060708090a0b0c0d0e0f"
        in_file = tmp_path / "in.txt"
        enc_file = tmp_path / "enc.bin"
        dec_file = tmp_path / "dec.txt"
        in_file.write_bytes(b"GCM payload")

        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "gcm", "--encrypt",
            "--key", key, "--input", str(in_file), "--output", str(enc_file),
            "--aad", "aabb",
        ])
        assert rc == 0

        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", key, "--input", str(enc_file), "--output", str(dec_file),
            "--aad", "aabb",
        ])
        assert rc == 0 and dec_file.read_bytes() == b"GCM payload"

    def test_gcm_wrong_aad_fails(self, monkeypatch, tmp_path):
        key = "000102030405060708090a0b0c0d0e0f"
        in_file = tmp_path / "in.txt"
        enc_file = tmp_path / "enc.bin"
        dec_file = tmp_path / "dec.txt"
        in_file.write_bytes(b"secret")

        _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "gcm", "--encrypt",
            "--key", key, "--input", str(in_file), "--output", str(enc_file),
            "--aad", "aabb",
        ])
        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", key, "--input", str(enc_file), "--output", str(dec_file),
            "--aad", "ccdd",
        ])
        assert rc == 1
        assert not dec_file.exists()

    def test_auto_key_generation(self, monkeypatch, tmp_path):
        in_file = tmp_path / "in.txt"
        enc_file = tmp_path / "enc.bin"
        in_file.write_bytes(b"data")
        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "ctr", "--encrypt",
            "--input", str(in_file), "--output", str(enc_file),
        ])
        assert rc == 0 and enc_file.exists()

    def test_decrypt_without_key_fails(self, monkeypatch, tmp_path):
        in_file = tmp_path / "in.bin"
        in_file.write_bytes(b"data")
        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "cbc", "--decrypt",
            "--input", str(in_file), "--output", str(tmp_path / "out.txt"),
        ])
        assert rc == 1

    def test_iv_with_encrypt_fails(self, monkeypatch, tmp_path):
        in_file = tmp_path / "in.txt"
        in_file.write_bytes(b"data")
        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "cbc", "--encrypt",
            "--key", "000102030405060708090a0b0c0d0e0f",
            "--iv", "00112233445566778899aabbccddeeff",
            "--input", str(in_file), "--output", str(tmp_path / "out.bin"),
        ])
        assert rc == 1

    def test_weak_key_warning(self, monkeypatch, tmp_path, capsys):
        in_file = tmp_path / "in.txt"
        in_file.write_bytes(b"data")
        _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "ecb", "--encrypt",
            "--key", "00000000000000000000000000000000",
            "--input", str(in_file), "--output", str(tmp_path / "out.bin"),
        ])
        captured = capsys.readouterr()
        assert "слабым" in captured.err


class TestMainDgst:
    def test_sha256(self, monkeypatch, tmp_path, capsys):
        in_file = tmp_path / "in.txt"
        in_file.write_bytes(b"abc")
        _run_main(monkeypatch, [
            "dgst", "--algorithm", "sha256", "--input", str(in_file),
        ])
        out = capsys.readouterr().out
        assert "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" in out

    def test_hmac_verify_ok(self, monkeypatch, tmp_path):
        in_file = tmp_path / "in.txt"
        in_file.write_bytes(b"Hi There")
        hmac_file = tmp_path / "hmac.txt"
        key = "0b" * 20

        _run_main(monkeypatch, [
            "dgst", "--algorithm", "sha256", "--hmac",
            "--key", key, "--input", str(in_file), "--output", str(hmac_file),
        ])
        rc = _run_main(monkeypatch, [
            "dgst", "--algorithm", "sha256", "--hmac",
            "--key", key, "--input", str(in_file), "--verify", str(hmac_file),
        ])
        assert rc == 0

    def test_hmac_verify_fail(self, monkeypatch, tmp_path):
        in_file = tmp_path / "in.txt"
        in_file.write_bytes(b"Hi There")
        hmac_file = tmp_path / "hmac.txt"
        key = "0b" * 20

        _run_main(monkeypatch, [
            "dgst", "--algorithm", "sha256", "--hmac",
            "--key", key, "--input", str(in_file), "--output", str(hmac_file),
        ])
        # Изменяем файл
        in_file.write_bytes(b"Tampered")
        rc = _run_main(monkeypatch, [
            "dgst", "--algorithm", "sha256", "--hmac",
            "--key", key, "--input", str(in_file), "--verify", str(hmac_file),
        ])
        assert rc == 1

    def test_hmac_missing_key(self, monkeypatch, tmp_path):
        in_file = tmp_path / "in.txt"
        in_file.write_bytes(b"data")
        rc = _run_main(monkeypatch, [
            "dgst", "--algorithm", "sha256", "--hmac",
            "--input", str(in_file),
        ])
        assert rc == 1

    def test_invalid_key_hex(self, monkeypatch, tmp_path):
        in_file = tmp_path / "in.txt"
        in_file.write_bytes(b"data")
        rc = _run_main(monkeypatch, [
            "dgst", "--algorithm", "sha256", "--hmac",
            "--key", "zzzz", "--input", str(in_file),
        ])
        assert rc == 1


class TestMainDerive:
    def test_basic(self, monkeypatch, capsys):
        _run_main(monkeypatch, [
            "derive", "--password", "password",
            "--salt", "73616c74", "--iterations", "1", "--length", "20",
        ])
        out = capsys.readouterr().out
        assert "120fb6cffcf8b32c43e7225256c4f837a86548c9" in out

    def test_password_from_file(self, monkeypatch, tmp_path):
        pw = tmp_path / "pw.txt"
        pw.write_text("secret")
        rc = _run_main(monkeypatch, [
            "derive", "--password-file", str(pw),
            "--salt", "00112233445566778899aabbccddeeff",
            "--iterations", "10", "--length", "32",
        ])
        assert rc == 0

    def test_password_from_env(self, monkeypatch):
        monkeypatch.setenv("TEST_PW", "secret")
        rc = _run_main(monkeypatch, [
            "derive", "--password-env", "TEST_PW",
            "--salt", "00112233445566778899aabbccddeeff",
            "--iterations", "10", "--length", "32",
        ])
        assert rc == 0

    def test_output_file(self, monkeypatch, tmp_path):
        out = tmp_path / "key.bin"
        rc = _run_main(monkeypatch, [
            "derive", "--password", "pw",
            "--salt", "00112233445566778899aabbccddeeff",
            "--iterations", "10", "--length", "32",
            "--output", str(out),
        ])
        assert rc == 0 and out.stat().st_size == 32

    def test_missing_password(self, monkeypatch):
        rc = _run_main(monkeypatch, ["derive", "--iterations", "10"])
        assert rc == 1