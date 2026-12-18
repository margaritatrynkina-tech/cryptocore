from src.modes.gcm import GCMMode


class TestNISTGCM:
    def test_case_1(self):
        key = bytes(16)
        nonce = bytes(12)
        pt = bytes(16)
        expected_ct = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
        expected_tag = bytes.fromhex("ab6e47d42cec13bdf53a67b21257bddf")

        gcm = GCMMode()
        ct = gcm.encrypt(pt, key, nonce, b"")
        assert ct[12:28] == expected_ct
        assert ct[28:] == expected_tag

    def test_case_2(self):
        key = bytes(16)
        nonce = bytes(12)
        pt = bytes(16)
        aad = bytes(16)
        expected_ct = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
        expected_tag = bytes.fromhex("d24e503a1bb037071c71b35d987b8657")

        gcm = GCMMode()
        ct = gcm.encrypt(pt, key, nonce, aad)
        assert ct[12:28] == expected_ct
        assert ct[28:] == expected_tag