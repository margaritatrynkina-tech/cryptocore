import os
import subprocess
import sys
import time

import pytest

from src.kdf import pbkdf2_hmac_sha256, derive_key


# ---------------- RFC / NIST vectors (SHA-256) ----------------

class TestPBKDF2Vectors:
    def test_case_1(self):
        result = pbkdf2_hmac_sha256(b"password", b"salt", 1, 20)
        assert result == bytes.fromhex("120fb6cffcf8b32c43e7225256c4f837a86548c9")

    def test_case_2(self):
        result = pbkdf2_hmac_sha256(b"password", b"salt", 2, 20)
        assert result == bytes.fromhex("ae4d0c95af6b46d32d0adff928f06dd02a303f8e")

    def test_case_3(self):
        result = pbkdf2_hmac_sha256(b"password", b"salt", 4096, 20)
        assert result == bytes.fromhex("c5e478d59288c841aa530db6845c4c8d962893a0")

    def test_case_4(self):
        result = pbkdf2_hmac_sha256(
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            25,
        )
        assert result == bytes.fromhex(
            "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c"
        )

    def test_empty_password(self):
        result = pbkdf2_hmac_sha256(b"", b"salt", 1, 32)
        assert len(result) == 32


# ---------------- Свойства PBKDF2 ----------------

class TestPBKDF2Properties:
    def test_deterministic(self):
        a = pbkdf2_hmac_sha256(b"pass", b"salt", 100, 32)
        b = pbkdf2_hmac_sha256(b"pass", b"salt", 100, 32)
        assert a == b

    def test_different_salt_different_key(self):
        a = pbkdf2_hmac_sha256(b"pass", b"salt1", 10, 32)
        b = pbkdf2_hmac_sha256(b"pass", b"salt2", 10, 32)
        assert a != b

    def test_different_iterations_different_key(self):
        a = pbkdf2_hmac_sha256(b"pass", b"salt", 10, 32)
        b = pbkdf2_hmac_sha256(b"pass", b"salt", 20, 32)
        assert a != b

    @pytest.mark.parametrize("length", [1, 16, 32, 64, 100])
    def test_length(self, length):
        result = pbkdf2_hmac_sha256(b"pass", b"salt", 10, length)
        assert len(result) == length

    def test_invalid_iterations(self):
        with pytest.raises(ValueError):
            pbkdf2_hmac_sha256(b"pass", b"salt", 0, 32)

    def test_invalid_length(self):
        with pytest.raises(ValueError):
            pbkdf2_hmac_sha256(b"pass", b"salt", 10, 0)


# ---------------- Иерархия ключей ----------------

class TestKeyHierarchy:
    def test_deterministic(self):
        master = b"0" * 32
        assert derive_key(master, "encryption", 32) == derive_key(master, "encryption", 32)

    def test_different_context_different_key(self):
        master = b"0" * 32
        a = derive_key(master, "encryption", 32)
        b = derive_key(master, "authentication", 32)
        assert a != b

    def test_different_length(self):
        master = b"0" * 32
        a = derive_key(master, "ctx", 16)
        b = derive_key(master, "ctx", 32)
        assert a == b[:16]

    @pytest.mark.parametrize("length", [1, 16, 32, 64, 100])
    def test_length(self, length):
        assert len(derive_key(b"0" * 32, "ctx", length)) == length


# ---------------- Salt uniqueness (TEST-7) ----------------

class TestSaltUniqueness:
    def test_1000_unique_salts(self):
        from src.csprng import generate_random_bytes
        salts = {generate_random_bytes(16) for _ in range(1000)}
        assert len(salts) == 1000


# ---------------- CLI: --password-file / --password-env (CLI-5) ----------------

def _run_derive(args: list[str]) -> subprocess.CompletedProcess:
    """Запустить `python -m src.cli_parser derive ...`."""
    return subprocess.run(
        [sys.executable, "-m", "src.cli_parser", "derive"] + args,
        capture_output=True,
        text=True,
    )


class TestDeriveCLI:
    def test_password_from_file(self, tmp_path):
        pw_file = tmp_path / "pw.txt"
        pw_file.write_text("secret")
        result = _run_derive([
            "--password-file", str(pw_file),
            "--salt", "00112233445566778899aabbccddeeff",
            "--iterations", "10",
            "--length", "32",
        ])
        assert result.returncode == 0, result.stderr
        # stdout: "<key_hex>  <salt_hex>"
        assert len(result.stdout.split()[0]) == 64

    def test_password_from_env(self, monkeypatch):
        monkeypatch.setenv("TEST_PASSWORD", "secret")
        result = _run_derive([
            "--password-env", "TEST_PASSWORD",
            "--salt", "00112233445566778899aabbccddeeff",
            "--iterations", "10",
            "--length", "32",
        ])
        assert result.returncode == 0, result.stderr

    def test_missing_password(self):
        result = _run_derive(["--iterations", "10"])
        assert result.returncode != 0
        assert "пароль" in result.stderr.lower() or "password" in result.stderr.lower()


# ---------------- TEST-8: производительность (Should) ----------------

class TestPBKDF2Performance:
    """
    Замер производительности PBKDF2-HMAC-SHA256 для разных чисел итераций.

    Не проверяет «правильность», только выводит время. Запускается вручную:
        pytest tests/test_kdf.py::TestPBKDF2Performance -v -s

    Или через CLI:
        Measure-Command { cryptocore derive --password test --iterations 10000 }
    """

    @pytest.mark.parametrize("iterations", [10_000, 100_000, 1_000_000])
    def test_performance(self, iterations):
        # Чтобы CI не страдал — пропускаем 1M по умолчанию,
        # но включаем, если задано окружение RUN_PERF=1.
        if iterations >= 1_000_000 and os.environ.get("RUN_PERF") != "1":
            pytest.skip("Set RUN_PERF=1 to run 1M-iteration benchmark")

        start = time.perf_counter()
        pbkdf2_hmac_sha256(b"password", b"salt", iterations, 32)
        elapsed = time.perf_counter() - start

        rate = iterations / elapsed if elapsed > 0 else float("inf")
        print(
            f"\nPBKDF2-HMAC-SHA256: {iterations} iterations "
            f"in {elapsed:.3f} s ({rate:.0f} iter/s)"
        )