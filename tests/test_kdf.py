import pytest
from src.kdf import pbkdf2_hmac_sha256, derive_key


class TestPBKDF2RFC6070:
    def test_case_1(self):
        # RFC 6070: P="password", S="salt", c=1, dkLen=20
        # Но RFC 6070 — для SHA-1. Для SHA-256 используем RFC 7914 / известные значения.
        result = pbkdf2_hmac_sha256(b"password", b"salt", 1, 20)
        expected = bytes.fromhex("120fb6cffcf8b32c43e7225256c4f837a86548c9")
        assert result == expected

    def test_case_2(self):
        result = pbkdf2_hmac_sha256(b"password", b"salt", 2, 20)
        expected = bytes.fromhex("ae4d0c95af6b46d32d0adff928f06dd02a303f8e")
        assert result == expected

    def test_case_3(self):
        result = pbkdf2_hmac_sha256(b"password", b"salt", 4096, 20)
        expected = bytes.fromhex("c5e478d59288c841aa530db6845c4c8d962893a0")
        assert result == expected

    def test_case_4(self):
        result = pbkdf2_hmac_sha256(
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            25,
        )
        expected = bytes.fromhex("348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c")
        assert result == expected

    def test_empty_password(self):
        result = pbkdf2_hmac_sha256(b"", b"salt", 1, 32)
        assert len(result) == 32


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


class TestKeyHierarchy:
    def test_deterministic(self):
        master = b"0" * 32
        a = derive_key(master, "encryption", 32)
        b = derive_key(master, "encryption", 32)
        assert a == b

    def test_different_context_different_key(self):
        master = b"0" * 32
        a = derive_key(master, "encryption", 32)
        b = derive_key(master, "authentication", 32)
        assert a != b

    def test_different_length(self):
        master = b"0" * 32
        a = derive_key(master, "ctx", 16)
        b = derive_key(master, "ctx", 32)
        assert a == b[:16]  # первые 16 байт совпадают

    @pytest.mark.parametrize("length", [1, 16, 32, 64, 100])
    def test_length(self, length):
        master = b"0" * 32
        result = derive_key(master, "ctx", length)
        assert len(result) == length


class TestSaltUniqueness:
    def test_1000_unique_salts(self):
        from src.csprng import generate_random_bytes
        salts = {generate_random_bytes(16) for _ in range(1000)}
        assert len(salts) == 1000