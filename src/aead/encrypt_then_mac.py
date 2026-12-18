from __future__ import annotations

import os
from Crypto.Cipher import AES

from src.mac.hmac import HMAC
from src.hash.sha256 import SHA256

ETM_NONCE_SIZE = 12
ETM_TAG_SIZE = 32

class EncryptThenMACError(ValueError):
    """Raised when Encrypt-then-MAC authentication fails."""


def _derive_keys(master_key: bytes) -> tuple[bytes, bytes]:
    """Derive separate encryption and MAC keys from master key via KDF."""
    from src.kdf.hkdf import derive_key
    enc_key = derive_key(master_key, "encryption", 16)
    mac_key = derive_key(master_key, "authentication", 32)
    return enc_key, mac_key


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    return HMAC(key, SHA256).compute(data)


def encrypt_then_mac_encrypt(plaintext: bytes, master_key: bytes,
                             aad: bytes = b"") -> bytes:
    """
    Encrypt-then-MAC: AES-CTR + HMAC-SHA256.

    Output: nonce (12 bytes) || ciphertext || tag (32 bytes)
    """
    enc_key, mac_key = _derive_keys(master_key)

    nonce = os.urandom(ETM_NONCE_SIZE)
    cipher = AES.new(enc_key, AES.MODE_CTR, nonce=nonce)
    ciphertext = cipher.encrypt(plaintext)

    # MAC over nonce || ciphertext || aad (Encrypt-then-MAC: MAC the ciphertext)
    mac_input = nonce + ciphertext + aad
    tag = _hmac_sha256(mac_key, mac_input)

    return nonce + ciphertext + tag


def encrypt_then_mac_decrypt(data: bytes, master_key: bytes,
                             aad: bytes = b"") -> bytes:
    """
    Verify MAC first, then decrypt.

    Raises EncryptThenMACError if authentication fails.
    """
    if len(data) < ETM_NONCE_SIZE + ETM_TAG_SIZE:
        raise ValueError("Data too short")

    nonce = data[:ETM_NONCE_SIZE]
    tag = data[-ETM_TAG_SIZE:]
    ciphertext = data[ETM_NONCE_SIZE:-ETM_TAG_SIZE]

    enc_key, mac_key = _derive_keys(master_key)

    # Verify MAC BEFORE decryption (critical for security)
    mac_input = nonce + ciphertext + aad
    expected_tag = _hmac_sha256(mac_key, mac_input)

    if not _constant_time_eq(tag, expected_tag):
        raise EncryptThenMACError("Authentication failed: MAC mismatch")

    cipher = AES.new(enc_key, AES.MODE_CTR, nonce=nonce)
    return cipher.decrypt(ciphertext)


def _constant_time_eq(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    result = 0
    for x, y in zip(a, b):
        result |= x ^ y
    return result == 0