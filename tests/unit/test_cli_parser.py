import pytest
from src.cli_parser import (
    parse_hex_key,
    validate_key_length,
    parse_hex_iv,
    is_weak_key,
    create_parser,
)


class TestParseHexKey:
    def test_valid_key(self):
        key = parse_hex_key("000102030405060708090a0b0c0d0e0f")
        assert len(key) == 16

    def test_invalid_hex(self):
        with pytest.raises(SystemExit):
            parse_hex_key("zzzz")


class TestValidateKeyLength:
    def test_valid_length(self):
        validate_key_length(bytes(16))  # не должно падать

    def test_short_key(self):
        with pytest.raises(SystemExit):
            validate_key_length(bytes(8))

    def test_long_key(self):
        with pytest.raises(SystemExit):
            validate_key_length(bytes(32))


class TestParseHexIv:
    def test_valid_iv(self):
        iv = parse_hex_iv("00112233445566778899aabbccddeeff")
        assert len(iv) == 16

    def test_invalid_iv_length(self):
        with pytest.raises(SystemExit):
            parse_hex_iv("0011")

    def test_invalid_hex(self):
        with pytest.raises(SystemExit):
            parse_hex_iv("zzzz")


class TestIsWeakKey:
    def test_all_zeros(self):
        weak, reason = is_weak_key(bytes(16))
        assert weak is True
        assert "одинаковые" in reason

    def test_sequential(self):
        key = bytes(range(16))
        weak, reason = is_weak_key(key)
        assert weak is True
        assert "последовательно" in reason

    def test_random_key(self):
        key = bytes.fromhex("a1b2c3d4e5f601234567890123456789")
        weak, _ = is_weak_key(key)
        assert weak is False


class TestCreateParser:
    def test_parser_has_gcm_mode(self):
        parser = create_parser()
        args = parser.parse_args([
            "--algorithm", "aes", "--mode", "gcm",
            "--encrypt", "--input", "in.txt",
        ])
        assert args.mode == "gcm"

    def test_parser_has_aad(self):
        parser = create_parser()
        args = parser.parse_args([
            "--algorithm", "aes", "--mode", "gcm",
            "--encrypt", "--input", "in.txt", "--aad", "aabb",
        ])
        assert args.aad == "aabb"