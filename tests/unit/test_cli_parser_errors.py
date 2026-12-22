
import sys
import pytest
from src import cli_parser


def _run_main(monkeypatch, args: list[str]) -> int:
    monkeypatch.setattr(sys, "argv", ["cryptocore"] + args)
    try:
        cli_parser.main()
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 1
    return 0


KEY = "000102030405060708090a0b0c0d0e0f"


class TestMainErrorPaths:
    def test_nonexistent_input(self, monkeypatch, tmp_path):
        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "ecb", "--encrypt",
            "--key", KEY, "--input", str(tmp_path / "no.txt"),
            "--output", str(tmp_path / "out.bin"),
        ])
        assert rc == 1

    def test_invalid_key_hex(self, monkeypatch, tmp_path):
        f = tmp_path / "in.txt"
        f.write_bytes(b"data")
        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "ecb", "--encrypt",
            "--key", "not_hex_at_all",
            "--input", str(f), "--output", str(tmp_path / "out.bin"),
        ])
        assert rc == 1

    def test_short_key(self, monkeypatch, tmp_path):
        f = tmp_path / "in.txt"
        f.write_bytes(b"data")
        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "ecb", "--encrypt",
            "--key", "00112233",
            "--input", str(f), "--output", str(tmp_path / "out.bin"),
        ])
        assert rc == 1

    def test_invalid_iv_hex(self, monkeypatch, tmp_path):
        f = tmp_path / "in.bin"
        f.write_bytes(b"data")
        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "cbc", "--decrypt",
            "--key", KEY, "--iv", "zzzz",
            "--input", str(f), "--output", str(tmp_path / "out.txt"),
        ])
        assert rc == 1

    def test_cbc_short_ciphertext(self, monkeypatch, tmp_path):
        f = tmp_path / "in.bin"
        f.write_bytes(b"tiny")
        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "cbc", "--decrypt",
            "--key", KEY,
            "--input", str(f), "--output", str(tmp_path / "out.txt"),
        ])
        assert rc == 1

    def test_cbc_not_multiple_of_block(self, monkeypatch, tmp_path):
        f = tmp_path / "in.bin"
        f.write_bytes(b"x" * 21)  # IV 16 + 5 (не кратно 16)
        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "cbc", "--decrypt",
            "--key", KEY,
            "--input", str(f), "--output", str(tmp_path / "out.txt"),
        ])
        assert rc == 1

    def test_cbc_invalid_padding(self, monkeypatch, tmp_path):
        f = tmp_path / "in.bin"
        f.write_bytes(bytes(16))  # 16 нулей → после расшифровки невалидный padding
        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "ecb", "--decrypt",
            "--key", KEY,
            "--input", str(f), "--output", str(tmp_path / "out.txt"),
        ])
        assert rc == 1

    def test_gcm_short_ciphertext(self, monkeypatch, tmp_path):
        f = tmp_path / "in.bin"
        f.write_bytes(b"short")
        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", KEY,
            "--input", str(f), "--output", str(tmp_path / "out.txt"),
        ])
        assert rc == 1

    def test_gcm_invalid_nonce_length(self, monkeypatch, tmp_path):
        f = tmp_path / "in.bin"
        f.write_bytes(b"x" * 40)
        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", KEY, "--iv", "00112233",  # 4 байта, а нужно 12
            "--input", str(f), "--output", str(tmp_path / "out.txt"),
        ])
        assert rc == 1

    def test_aad_invalid_hex(self, monkeypatch, tmp_path):
        f = tmp_path / "in.txt"
        f.write_bytes(b"data")
        rc = _run_main(monkeypatch, [
            "--algorithm", "aes", "--mode", "gcm", "--encrypt",
            "--key", KEY, "--aad", "not_hex",
            "--input", str(f), "--output", str(tmp_path / "out.bin"),
        ])
        assert rc == 1


class TestDgstErrorPaths:
    def test_missing_input_file(self, monkeypatch, tmp_path):
        rc = _run_main(monkeypatch, [
            "dgst", "--algorithm", "sha256",
            "--input", str(tmp_path / "nope.txt"),
        ])
        assert rc == 1

    def test_verify_missing_file(self, monkeypatch, tmp_path):
        f = tmp_path / "in.txt"
        f.write_bytes(b"data")
        rc = _run_main(monkeypatch, [
            "dgst", "--algorithm", "sha256",
            "--input", str(f),
            "--verify", str(tmp_path / "no_hmac.txt"),
        ])
        assert rc == 1

    def test_output_to_bad_dir(self, monkeypatch, tmp_path):
        f = tmp_path / "in.txt"
        f.write_bytes(b"data")
        rc = _run_main(monkeypatch, [
            "dgst", "--algorithm", "sha256",
            "--input", str(f),
            "--output", str(tmp_path / "no_dir" / "out.txt"),
        ])
        assert rc == 1


class TestDeriveErrorPaths:
    def test_invalid_salt_hex(self, monkeypatch):
        rc = _run_main(monkeypatch, [
            "derive", "--password", "pw",
            "--salt", "not_hex",
            "--iterations", "10", "--length", "32",
        ])
        assert rc == 1

    def test_iterations_zero(self, monkeypatch):
        rc = _run_main(monkeypatch, [
            "derive", "--password", "pw",
            "--salt", "00112233445566778899aabbccddeeff",
            "--iterations", "0", "--length", "32",
        ])
        assert rc == 1

    def test_length_zero(self, monkeypatch):
        rc = _run_main(monkeypatch, [
            "derive", "--password", "pw",
            "--salt", "00112233445566778899aabbccddeeff",
            "--iterations", "10", "--length", "0",
        ])
        assert rc == 1

    def test_missing_password_file(self, monkeypatch, tmp_path):
        rc = _run_main(monkeypatch, [
            "derive",
            "--password-file", str(tmp_path / "no_such.txt"),
            "--salt", "00112233445566778899aabbccddeeff",
            "--iterations", "10", "--length", "32",
        ])
        assert rc == 1

    def test_unset_env_var(self, monkeypatch):
        monkeypatch.delenv("NO_SUCH_VAR_XYZ", raising=False)
        rc = _run_main(monkeypatch, [
            "derive",
            "--password-env", "NO_SUCH_VAR_XYZ",
            "--salt", "00112233445566778899aabbccddeeff",
            "--iterations", "10", "--length", "32",
        ])
        assert rc == 1

    def test_empty_password(self, monkeypatch):
        rc = _run_main(monkeypatch, [
            "derive", "--password", "",
            "--salt", "00112233445566778899aabbccddeeff",
            "--iterations", "10", "--length", "32",
        ])
        assert rc == 1

    def test_output_to_bad_dir(self, monkeypatch, tmp_path):
        rc = _run_main(monkeypatch, [
            "derive", "--password", "pw",
            "--salt", "00112233445566778899aabbccddeeff",
            "--iterations", "10", "--length", "32",
            "--output", str(tmp_path / "no_dir" / "key.bin"),
        ])
        assert rc == 1