import shutil
import subprocess
import pytest

class TestPBKDF2OpenSSLInterop:
    """TEST-4: PBKDF2 interop with OpenSSL (skipped if openssl not available)."""

    @pytest.mark.skipif(
        shutil.which("openssl") is None,
        reason="OpenSSL not installed"
    )
    def test_pbkdf2_matches_openssl(self):
        """Compare our PBKDF2 output with OpenSSL."""
        password = "test"
        salt = "1234567890abcdef"
        iterations = 1000
        keylen = 32

        # Our implementation
        from src.kdf import pbkdf2_hmac_sha256
        our_key = pbkdf2_hmac_sha256(
            password.encode(), salt.encode(), iterations, keylen
        )

        # OpenSSL
        result = subprocess.run(
            [
                "openssl", "kdf", "-keylen", str(keylen),
                "-kdfopt", f"digest:SHA256",
                "-kdfopt", f"pass:{password}",
                "-kdfopt", f"salt:{salt}",
                "-kdfopt", f"iter:{iterations}",
                "PBKDF2",
            ],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr

        # OpenSSL outputs hex with colons or spaces; normalize
        openssl_hex = result.stdout.strip().replace(":", "").replace(" ", "")
        openssl_key = bytes.fromhex(openssl_hex)

        assert our_key == openssl_key