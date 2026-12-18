from __future__ import annotations

import os
from Crypto.Cipher import AES

from .base import ModeBase, BLOCK_SIZE, KEY_SIZE


GCM_NONCE_SIZE = 12
GCM_TAG_SIZE = 16


class AuthenticationError(ValueError):
    """Raised when GCM authentication tag verification fails."""


def _bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _int_to_bytes(n: int, length: int = 16) -> bytes:
    return n.to_bytes(length, "big")


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _gf_mult(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ (0xE1 << 120)
        else:
            v >>= 1
    return z


def _ghash(h: int, data: bytes) -> int:
    y = 0
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        if len(block) < 16:
            block = block + b"\x00" * (16 - len(block))
        y = _gf_mult(y ^ _bytes_to_int(block), h)
    return y

def _pad16(data: bytes) -> bytes:
    """Pad data with zeros to a multiple of 16 bytes."""
    if len(data) % 16 == 0:
        return data
    return data + b"\x00" * (16 - (len(data) % 16))


def _inc32(block: bytes) -> bytes:
    """
    Increment the rightmost 32 bits of a 16-byte block, modulo 2^32.
    """
    prefix = block[:12]
    counter = (int.from_bytes(block[12:], "big") + 1) & 0xFFFFFFFF
    return prefix + counter.to_bytes(4, "big")


def _compute_j0(h: int, nonce: bytes) -> bytes:
    """
    Compute the initial counter block J0.

    - If len(nonce) == 12: J0 = nonce || 0x00000001
    - Otherwise:            J0 = GHASH_H(nonce || pad || len(nonce) * 8)
    """
    if len(nonce) == GCM_NONCE_SIZE:
        return nonce + b"\x00\x00\x00\x01"

    # General case (NIST SP 800-38D, section 7.1, step 2)
    padded = _pad16(nonce)
    length_block = (0).to_bytes(8, "big") + (len(nonce) * 8).to_bytes(8, "big")
    j0 = _ghash(h, padded + length_block)
    return _int_to_bytes(j0)


def _ghash_with_aad(h: int, aad: bytes, ciphertext: bytes) -> int:
    """
    GHASH_H(A || pad || C || pad || len(A)*8 || len(C)*8)
    """
    # A || pad16(A)
    if len(aad) % 16 != 0:
        aad_padded = aad + b"\x00" * (16 - (len(aad) % 16))
    else:
        aad_padded = aad

    # C || pad16(C)
    if len(ciphertext) % 16 != 0:
        ct_padded = ciphertext + b"\x00" * (16 - (len(ciphertext) % 16))
    else:
        ct_padded = ciphertext

    # [len(A)]_64 || [len(C)]_64
    len_block = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")

    return _ghash(h, aad_padded + ct_padded + len_block)
def _ctr_encrypt(key: bytes, j0: bytes, data: bytes) -> bytes:
    """
    CTR-encrypt `data` using counter blocks J0+1, J0+2, ...
    """
    cipher = AES.new(key, AES.MODE_ECB)
    counter = j0
    output = bytearray()
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        counter = _inc32(counter)
        keystream = cipher.encrypt(counter)
        output.extend(_xor_bytes(block, keystream[:len(block)]))
    return bytes(output)


class GCMMode(ModeBase):

    name = "gcm"
    needs_padding = False
    needs_iv = True  # nonce, but the flag is --iv for backward compatibility
    is_aead = True

    def _prepare(self, key: bytes) -> tuple[AES, int]:
        if len(key) != KEY_SIZE:
            raise ValueError(
                f"Key must be {KEY_SIZE} bytes (AES-128), got {len(key)}"
            )
        cipher = AES.new(key, AES.MODE_ECB)
        h = _bytes_to_int(cipher.encrypt(b"\x00" * 16))
        return cipher, h

    def _tag(self, cipher: AES, h: int, j0: bytes, aad: bytes, ciphertext: bytes) -> bytes:
        s = _ghash_with_aad(h, aad, ciphertext)
        ek_j0 = _bytes_to_int(cipher.encrypt(j0))
        tag_int = s ^ ek_j0
        return _int_to_bytes(tag_int)

    def encrypt(self, plaintext: bytes, key: bytes, nonce: bytes | None = None,
                aad: bytes = b"") -> bytes:
        """Encrypt. Returns nonce || ciphertext || tag."""
        if nonce is None:
            nonce = os.urandom(GCM_NONCE_SIZE)
        if not isinstance(aad, (bytes, bytearray)):
            raise ValueError("AAD must be bytes")

        cipher, h = self._prepare(key)
        j0 = _compute_j0(h, nonce)
        ciphertext = _ctr_encrypt(key, j0, plaintext)
        tag = self._tag(cipher, h, j0, bytes(aad), ciphertext)
        return nonce + ciphertext + tag

    def decrypt(self, data: bytes, key: bytes, nonce: bytes | None = None,
                aad: bytes = b"") -> bytes:
        """
        Decrypt `data`. If `nonce` is None, the first 12 bytes of `data` are
        used as the nonce, and the last 16 bytes as the tag.
        Raises AuthenticationError if the tag does not match.
        """
        if not isinstance(aad, (bytes, bytearray)):
            raise ValueError("AAD must be bytes")

        if nonce is None:
            if len(data) < GCM_NONCE_SIZE + GCM_TAG_SIZE:
                raise ValueError("Ciphertext too short to contain nonce and tag")
            nonce = data[:GCM_NONCE_SIZE]
            body = data[GCM_NONCE_SIZE:]
        else:
            if len(nonce) != GCM_NONCE_SIZE:
                raise ValueError(f"Nonce must be {GCM_NONCE_SIZE} bytes")
            body = data

        if len(body) < GCM_TAG_SIZE:
            raise ValueError("Ciphertext too short to contain tag")

        ciphertext = body[:-GCM_TAG_SIZE]
        expected_tag = body[-GCM_TAG_SIZE:]

        cipher, h = self._prepare(key)
        j0 = _compute_j0(h, nonce)
        computed_tag = self._tag(cipher, h, j0, bytes(aad), ciphertext)

        # Constant-time comparison
        if not _constant_time_eq(computed_tag, expected_tag):
            raise AuthenticationError(
                "Authentication failed: AAD mismatch or ciphertext/tag tampered"
            )

        plaintext = _ctr_encrypt(key, j0, ciphertext)
        return plaintext

    def encrypt_stream(self, plaintext_chunks, key: bytes, nonce: bytes | None = None,
                       aad_chunks=None) -> bytes:
        """
        Streaming encrypt: plaintext_chunks and aad_chunks are iterables of bytes.
        Returns nonce || ciphertext || tag.
        """
        if nonce is None:
            nonce = os.urandom(GCM_NONCE_SIZE)

        cipher, h = self._prepare(key)
        j0 = _compute_j0(h, nonce)

        # GHASH streaming
        ghash = GHASH(h)

        # Process AAD chunks
        if aad_chunks:
            for chunk in aad_chunks:
                ghash.update(chunk)
            # Pad AAD to 16-byte boundary
            # (GHASH.update buffers internally; finalize pads)

        # CTR encrypt plaintext chunks
        counter = j0
        ciphertext = bytearray()
        for chunk in plaintext_chunks:
            for i in range(0, len(chunk), 16):
                block = chunk[i:i + 16]
                counter = _inc32(counter)
                keystream = cipher.encrypt(counter)
                ciphertext.extend(_xor_bytes(block, keystream[:len(block)]))

        # GHASH ciphertext
        ghash.update(bytes(ciphertext))

        # Length block
        aad_len = sum(len(c) for c in aad_chunks) if aad_chunks else 0
        len_block = (aad_len * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
        ghash.update(len_block)

        s = ghash.finalize()
        ek_j0 = _bytes_to_int(cipher.encrypt(j0))
        tag = _int_to_bytes(s ^ ek_j0)

        return nonce + bytes(ciphertext) + tag

class GHASH:
    """Streaming GHASH: update() can be called multiple times."""

    def __init__(self, h: int):
        self._h = h
        self._y = 0
        self._buffer = bytearray()

    def update(self, data: bytes) -> None:
        self._buffer.extend(data)
        while len(self._buffer) >= 16:
            block = bytes(self._buffer[:16])
            self._y = _gf_mult(self._y ^ _bytes_to_int(block), self._h)
            del self._buffer[:16]

    def finalize(self) -> int:
        if self._buffer:
            block = bytes(self._buffer) + b"\x00" * (16 - len(self._buffer))
            self._y = _gf_mult(self._y ^ _bytes_to_int(block), self._h)
        return self._y

def _constant_time_eq(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    result = 0
    for x, y in zip(a, b):
        result |= x ^ y
    return result == 0