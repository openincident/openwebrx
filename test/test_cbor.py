from unittest import TestCase
from owrx.cbor import loads, loads_prefix, CborError, CborTag, UNDEFINED


# Vectors from RFC 8949 Appendix A
class CborDecoderTest(TestCase):
    def check(self, hexstr, expected):
        self.assertEqual(loads(bytes.fromhex(hexstr)), expected, hexstr)

    def testUnsignedIntegers(self):
        for h, v in [("00", 0), ("17", 23), ("1818", 24), ("1903e8", 1000),
                     ("1a000f4240", 1000000), ("1b000000e8d4a51000", 1000000000000),
                     ("1bffffffffffffffff", 18446744073709551615)]:
            self.check(h, v)

    def testNegativeIntegers(self):
        for h, v in [("20", -1), ("29", -10), ("3863", -100), ("3903e7", -1000)]:
            self.check(h, v)

    def testFloats(self):
        for h, v in [("f90000", 0.0), ("f93c00", 1.0), ("f93e00", 1.5), ("f97bff", 65504.0),
                     ("f90001", 5.960464477539063e-08), ("f9c400", -4.0),
                     ("fa47c35000", 100000.0), ("fb3ff199999999999a", 1.1)]:
            self.check(h, v)
        self.assertEqual(loads(bytes.fromhex("f97c00")), float("inf"))

    def testSimpleValues(self):
        self.check("f4", False)
        self.check("f5", True)
        self.check("f6", None)
        self.assertIs(loads(bytes.fromhex("f7")), UNDEFINED)

    def testStrings(self):
        self.check("40", b"")
        self.check("4401020304", b"\x01\x02\x03\x04")
        self.check("60", "")
        self.check("6449455446", "IETF")
        self.check("62c3bc", "ü")
        self.check("5f42010243030405ff", b"\x01\x02\x03\x04\x05")
        self.check("7f657374726561646d696e67ff", "streaming")

    def testArraysAndMaps(self):
        self.check("80", [])
        self.check("83010203", [1, 2, 3])
        self.check("8301820203820405", [1, [2, 3], [4, 5]])
        self.check("a0", {})
        self.check("a201020304", {1: 2, 3: 4})
        self.check("a26161016162820203", {"a": 1, "b": [2, 3]})
        self.check("9f018202039f0405ffff", [1, [2, 3], [4, 5]])
        self.check("bf61610161629f0203ffff", {"a": 1, "b": [2, 3]})

    def testTags(self):
        self.check("c11a514b67b0", CborTag(1, 1363896240))

    def testTruncatedRaises(self):
        for h in ["19", "1a0000", "62c3", "8301", "a201", "5f42", "9f01"]:
            with self.assertRaises(CborError, msg=h):
                loads(bytes.fromhex(h))

    def testTrailingBytesRaise(self):
        with self.assertRaises(CborError):
            loads(bytes.fromhex("0000"))
        self.assertEqual(loads_prefix(bytes.fromhex("0102")), (1, 1))

    def testReservedAndBadInputRaise(self):
        # Includes mixed or nested indefinite chunks, tag(break), simple(<32) in two bytes
        for h in ["1c", "ff", "7f01ff", "62fffe", "1f", "3f", "df00",
                  "7f4161ff", "5f6161ff", "5f5f4101ffff", "c1ff", "f818"]:
            with self.assertRaises(CborError, msg=h):
                loads(bytes.fromhex(h))

    def testUnhashableMapKeysBecomeText(self):
        # {simple(0): 0} and {[1]: 2}: keys that Python cannot hash
        self.assertEqual(loads(bytes.fromhex("a1e000")), {"CborTag(-1, 0)": 0})
        self.assertEqual(loads(bytes.fromhex("a1810102")), {"[1]": 2})

    def testDeepNestingRaises(self):
        with self.assertRaises(CborError):
            loads(b"\x81" * 100 + b"\x00")
