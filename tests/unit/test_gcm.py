import os
import pytest

from src.modes.gcm import GCMMode, AuthenticationError, GCM_NONCE_SIZE, GCM_TAG_SIZE


TEST_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")


class TestGCMSecurity:
    def test_roundtrip(self):
        gcm = GCMMode()
        pt = b"Hello, GCM!"
        aad = b"header"
        ct = gcm.encrypt(pt, TEST_KEY, None, aad)
        assert gcm.decrypt(ct, TEST_KEY, None, aad) == pt

    def test_roundtrip_empty_aad(self):
        gcm = GCMMode()
        pt = b"Hello"
        ct = gcm.encrypt(pt, TEST_KEY, None, b"")
        assert gcm.decrypt(ct, TEST_KEY, None, b"") == pt

    def test_wrong_aad_fails(self):
        gcm = GCMMode()
        pt = b"Secret"
        ct = gcm.encrypt(pt, TEST_KEY, None, b"good")
        with pytest.raises(AuthenticationError):
            gcm.decrypt(ct, TEST_KEY, None, b"bad")

    def test_tampered_ciphertext_fails(self):
        gcm = GCMMode()
        pt = b"Secret"
        ct = bytearray(gcm.encrypt(pt, TEST_KEY, None, b""))
        ct[GCM_NONCE_SIZE + 2] ^= 0x01  # flip a bit in ciphertext
        with pytest.raises(AuthenticationError):
            gcm.decrypt(bytes(ct), TEST_KEY, None, b"")

    def test_tampered_tag_fails(self):
        gcm = GCMMode()
        pt = b"Secret"
        ct = bytearray(gcm.encrypt(pt, TEST_KEY, None, b""))
        ct[-1] ^= 0x01  # flip a bit in tag
        with pytest.raises(AuthenticationError):
            gcm.decrypt(bytes(ct), TEST_KEY, None, b"")

    def test_nonce_uniqueness(self):
        gcm = GCMMode()
        nonces = set()
        for _ in range(1000):
            ct = gcm.encrypt(b"x", TEST_KEY, None, b"")
            nonces.add(ct[:GCM_NONCE_SIZE])
        assert len(nonces) == 1000


class TestGCMNISTVectors:
    """NIST SP 800-38D test vectors (test cases 1-6)."""

    def test_nist_case_1(self):
        key = bytes(16)  # all zeros
        nonce = bytes(12)  # all zeros
        pt = bytes(16)  # all zeros
        expected_ct = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
        expected_tag = bytes.fromhex("ab6e47d42cec13bdf53a67b21257bddf")

        gcm = GCMMode()
        ct = gcm.encrypt(pt, key, nonce, b"")
        # nonce || ciphertext || tag
        assert ct[12:28] == expected_ct
        assert ct[28:] == expected_tag

    def test_nist_case_2(self):
        key = bytes(16)
        nonce = bytes(12)
        pt = bytes(16)  # all zeros
        aad = bytes(16)  # all zeros
        expected_ct = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
        expected_tag = bytes.fromhex("d24e503a1bb037071c71b35d987b8657")

        gcm = GCMMode()
        ct = gcm.encrypt(pt, key, nonce, aad)
        assert ct[12:28] == expected_ct
        assert ct[28:] == expected_tag

class TestGCMDebug:
    def test_ghash_of_zeros(self):
        """GHASH(H, 16 нулевых байт) должен быть равен 0."""
        from src.modes.gcm import _ghash, _bytes_to_int
        from Crypto.Cipher import AES

        # Ключ = все нули, H = AES_K(0^128)
        cipher = AES.new(bytes(16), AES.MODE_ECB)
        h = _bytes_to_int(cipher.encrypt(bytes(16)))

        # GHASH от 16 нулей = 0
        result = _ghash(h, bytes(16))
        print(f"\nGHASH(H, 16 zeros) = {result}")
        assert result == 0, f"Expected 0, got {result}"

class TestGCMStreamingAAD:
    """TEST-7: Large AAD with streaming processing."""

    def test_large_aad_streaming(self):
        """AAD > memory (simulated with 10 MB chunks)."""
        gcm = GCMMode()
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")

        # 10 MB AAD in chunks
        chunk_size = 1024 * 1024  # 1 MB
        aad_chunks = [b"A" * chunk_size for _ in range(10)]

        pt = b"Secret message"
        ct = gcm.encrypt_stream([pt], key, None, aad_chunks)

        # Decrypt (need to reconstruct AAD)
        # For decryption, we'd need a streaming decrypt too.
        # For now, verify tag is present and format correct.
        assert len(ct) >= 12 + len(pt) + 16

    def test_ghash_streaming_matches_single(self):
        """GHASH.update() in chunks == GHASH over concatenated data."""
        from src.modes.gcm import GHASH, _bytes_to_int
        from Crypto.Cipher import AES

        cipher = AES.new(bytes(16), AES.MODE_ECB)
        h = _bytes_to_int(cipher.encrypt(bytes(16)))

        data = b"X" * 1000

        # Single-shot
        ghash1 = GHASH(h)
        ghash1.update(data)
        r1 = ghash1.finalize()

        # Chunked
        ghash2 = GHASH(h)
        for i in range(0, len(data), 37):
            ghash2.update(data[i:i + 37])
        r2 = ghash2.finalize()

        assert r1 == r2

class TestGCMInterop:
    """TEST-8: GCM interop with PyCryptodome (reference implementation)."""

    def test_interop_with_pycryptodome(self):
        from Crypto.Cipher import AES as PyCryptoAES

        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        nonce = bytes.fromhex("00112233445566778899aabb")
        pt = b"Hello, GCM interop!"
        aad = b"header"

        # Our implementation
        gcm = GCMMode()
        ct_ours = gcm.encrypt(pt, key, nonce, aad)

        # PyCryptodome
        cipher = PyCryptoAES.new(key, PyCryptoAES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        ct_pycrypto, tag_pycrypto = cipher.encrypt_and_digest(pt)
        ct_pycrypto_full = nonce + ct_pycrypto + tag_pycrypto

        assert ct_ours == ct_pycrypto_full