from src.kdf import pbkdf2_hmac_sha256


class TestPBKDF2Vectors:
    def test_case_1(self):
        assert pbkdf2_hmac_sha256(b"password", b"salt", 1, 20) == \
            bytes.fromhex("120fb6cffcf8b32c43e7225256c4f837a86548c9")

    def test_case_2(self):
        assert pbkdf2_hmac_sha256(b"password", b"salt", 2, 20) == \
            bytes.fromhex("ae4d0c95af6b46d32d0adff928f06dd02a303f8e")

    def test_case_3(self):
        assert pbkdf2_hmac_sha256(b"password", b"salt", 4096, 20) == \
            bytes.fromhex("c5e478d59288c841aa530db6845c4c8d962893a0")

    def test_case_4(self):
        assert pbkdf2_hmac_sha256(
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096, 25
        ) == bytes.fromhex("348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c")