from src.mac.hmac import HMAC


class TestRFC4231:
    def test_case_1(self):
        assert HMAC(bytes.fromhex("0b" * 20)).hexdigest(b"Hi There") == \
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"

    def test_case_2(self):
        assert HMAC(b"Jefe").hexdigest(b"what do ya want for nothing?") == \
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"

    def test_case_3(self):
        assert HMAC(bytes.fromhex("aa" * 20)).hexdigest(bytes.fromhex("dd" * 50)) == \
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"

    def test_case_4(self):
        key = bytes.fromhex("0102030405060708090a0b0c0d0e0f10111213141516171819")
        data = bytes.fromhex("cd" * 50)
        assert HMAC(key).hexdigest(data) == \
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"