from src.hash import get_hasher


class TestSHA256Vectors:
    def test_empty(self):
        h = get_hasher("sha256")
        assert h.hexdigest() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    def test_abc(self):
        h = get_hasher("sha256")
        h.update(b"abc")
        assert h.hexdigest() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

    def test_long(self):
        msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        h = get_hasher("sha256")
        h.update(msg)
        assert h.hexdigest() == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"


class TestSHA3_256Vectors:
    def test_empty(self):
        h = get_hasher("sha3-256")
        assert h.hexdigest() == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"

    def test_abc(self):
        h = get_hasher("sha3-256")
        h.update(b"abc")
        assert h.hexdigest() == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"