import pytest
from src.aead.encrypt_then_mac import (
    encrypt_then_mac_encrypt,
    encrypt_then_mac_decrypt,
    EncryptThenMACError,
)


class TestEncryptThenMAC:
    def test_roundtrip(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = b"Hello, EtM!"
        aad = b"header"
        ct = encrypt_then_mac_encrypt(pt, key, aad)
        assert encrypt_then_mac_decrypt(ct, key, aad) == pt

    def test_wrong_aad_fails(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = b"Secret"
        ct = encrypt_then_mac_encrypt(pt, key, b"good")
        with pytest.raises(EncryptThenMACError):
            encrypt_then_mac_decrypt(ct, key, b"bad")

    def test_tampered_ciphertext_fails(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = b"Secret"
        ct = bytearray(encrypt_then_mac_encrypt(pt, key, b""))
        ct[10] ^= 0x01  # flip a bit in ciphertext
        with pytest.raises(EncryptThenMACError):
            encrypt_then_mac_decrypt(bytes(ct), key, b"")

    def test_tampered_tag_fails(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = b"Secret"
        ct = bytearray(encrypt_then_mac_encrypt(pt, key, b""))
        ct[-1] ^= 0x01  # flip a bit in tag
        with pytest.raises(EncryptThenMACError):
            encrypt_then_mac_decrypt(bytes(ct), key, b"")

    def test_different_keys_different_tag(self):
        key1 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        key2 = bytes.fromhex("ff0102030405060708090a0b0c0d0e0f")
        pt = b"Secret"
        ct1 = encrypt_then_mac_encrypt(pt, key1, b"")
        ct2 = encrypt_then_mac_encrypt(pt, key2, b"")
        # Different keys → different ciphertext and/or tag
        assert ct1 != ct2