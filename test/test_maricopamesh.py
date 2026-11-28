import os
import random
from unittest import TestCase
from owrx.maricopamesh import decodeFrame, formatFrame, crc16, CRC_INIT, OLD_CRC_INIT


def frame(src, dst, ptype, payload_hex, flags=0, ttl=1, seq=1, via=None):
    """Build a 1.0 frame around a payload, with a valid CRC."""
    via = src if via is None else via
    body = (b"MR" + src.to_bytes(2, "big") + dst.to_bytes(2, "big") + via.to_bytes(2, "big")
            + bytes([ptype, flags, ttl]) + seq.to_bytes(2, "big") + bytes.fromhex(payload_hex))
    return body + crc16(body, CRC_INIT).to_bytes(2, "big")


def oldFrame(src, dst, ptype, payload_hex, flags=0, ttl=1, seq=1):
    """Build a pre-1.0 (12-byte header) frame."""
    body = (b"MR" + src.to_bytes(2, "big") + dst.to_bytes(2, "big") + src.to_bytes(2, "big")
            + bytes([(flags & 0xF0) | ptype, ttl]) + seq.to_bytes(2, "big") + bytes.fromhex(payload_hex))
    return body + crc16(body, OLD_CRC_INIT).to_bytes(2, "big")


def captured():
    path = os.path.join(os.path.dirname(__file__), "maricopamesh_capture.txt")
    with open(path) as f:
        return [bytes.fromhex(l.strip()) for l in f if l.strip() and not l.startswith("#")]


class MaricopaMeshHeaderTest(TestCase):
    def testFingerprintFrameVector(self):
        # packet.frame: COURIER, flags F0, ttl 3, seq ABCD, payload "AB", CRC 00FF
        f = decodeFrame(bytes.fromhex("4d521234ffff56780bf003abcd414200ff"))
        self.assertEqual(f["format"], "1.0")
        self.assertEqual((f["src"], f["dst"], f["via"]), (0x1234, 0xFFFF, 0x5678))
        self.assertEqual((f["typeName"], f["flags"], f["ttl"], f["seq"]), ("COURIER", 0xF0, 3, 0xABCD))

    def testOldFingerprintFrameVector(self):
        # v0.11.0 packet.frame: byte 8 = flags F0 | type 11
        f = decodeFrame(bytes.fromhex("4d521234ffff5678fb03abcd41427140"))
        self.assertEqual(f["format"], "pre-1.0")
        self.assertEqual((f["typeName"], f["flags"], f["ttl"], f["seq"]), ("COURIER", 0xF0, 3, 0xABCD))
        self.assertIn("[old format]", formatFrame(f))

    def testBadCrcIsNotDecoded(self):
        raw = bytearray(frame(0x00A1, 0xFFFF, 6, "4e374e4d44"))
        raw[-1] ^= 1
        self.assertEqual(decodeFrame(bytes(raw))["format"], "bad-crc")

    def testNotMaricopaMesh(self):
        self.assertEqual(decodeFrame(b"\x3c\xff\x01hello APRS")["format"], "unknown")
        self.assertEqual(decodeFrame(b"")["format"], "unknown")
        self.assertEqual(decodeFrame(b"MR")["format"], "unknown")

    def testReservedFlagBitsIgnored(self):
        f = decodeFrame(frame(0x00A1, 0xFFFF, 6, "4e374e4d44", flags=0x0F))
        self.assertEqual(f["flags"], 0)
        self.assertEqual(f["callsign"], "N7NMD")


class MaricopaMeshPayloadTest(TestCase):
    def decode(self, ptype, payload_hex, dst=0xFFFF, **kw):
        f = decodeFrame(frame(0x1234, dst, ptype, payload_hex, **kw))
        self.assertEqual(f["format"], "1.0")
        self.assertNotIn("undecoded", f, f.get("summary"))
        return f

    def testIdBeacon(self):
        f = self.decode(6, "4e374e4d44")
        self.assertEqual(f["callsign"], "N7NMD")
        self.assertEqual(formatFrame(f), "1234>ALL ID_BEACON: ID N7NMD")

    def testRouting(self):
        f = decodeFrame(frame(0x0001, 0xFFFF, 1, "000100000002000100030002"))
        self.assertEqual([r["addr"] for r in f["routes"]], [1, 2, 3])
        self.assertEqual(f["summary"], "routes: 0002(1), 0003(2)")

    def testNodeInfo(self):
        f = self.decode(13, "010005e5893b0001")
        self.assertEqual((f["protocol"], f["firmware"], f["api"]), (1, "5e5893b", 1))

    def testTimeSync(self):
        f = self.decode(8, "6b0a5d2a00")
        self.assertEqual((f["utc"], f["stratum"]), (0x6B0A5D2A, 0))
        self.assertIn("2026-11-28 04:48:42Z", f["summary"])
        # Pre-#622 senders omit the stratum byte
        self.assertEqual(self.decode(8, "6b0a5d2a")["stratum"], 15)

    def testTimeRequest(self):
        self.assertEqual(self.decode(12, "")["summary"], "time request")

    def testAddress(self):
        self.assertEqual(self.decode(2, "01020304")["serial"], "01020304")
        f = self.decode(3, "f82201020304", dst=0x5555)
        self.assertEqual((f["conflict"], f["serial"]), (0xF822, "01020304"))

    def testPubsubControl(self):
        f = self.decode(5, "000208726163652f62696212340258066865616c746856780000")
        self.assertEqual(f["topics"], [{"topic": "race/bib", "publisher": 0x1234, "ttl": 600},
                                       {"topic": "health", "publisher": 0x5678, "ttl": 0}])
        f = self.decode(5, "040208726163652f62696212340258066865616c746856780000")
        self.assertTrue(f["summary"].startswith("topic announce"))
        f = self.decode(5, "0106726163652f23020102")
        self.assertEqual((f["topic"], f["license"], f["delivery"]), ("race/#", 2, 0x0102))
        self.assertEqual(self.decode(5, "0206726163652f23")["summary"], "unsubscribe race/#")
        self.assertEqual(self.decode(5, "0306726163652f2303")["discoverTtl"], 3)

    def testPubsubData(self):
        f = self.decode(0, "08726163652f626962a16162182a")
        self.assertEqual(f["topic"], "race/bib")
        self.assertEqual(f["value"], {"b": 42})
        self.assertEqual(f["summary"], "race/bib: {b: 42}")

    def testSensorTopic(self):
        f = self.decode(0, "08683a346637373a73820185011902111902101820190d07")
        self.assertEqual((f["radioTemp"], f["radioVcc"]), (32, 3335))

    def testHealthVectors(self):
        f = self.decode(0, "06683a31323334" + "881a00011171183d18300203011907d005")
        self.assertEqual((f["uptime"], f["health"], f["heap"], f["runLevel"]), (70001, 61, 48, "RX_ONLY"))
        self.assertEqual((f["neighbours"], f["forwarded"], f["reset"]), (3, 2000, "panic"))
        f = self.decode(0, "06683a31323334" + "8e1a00011171183d18300203011907d00518b202828418a138520e18438419bdb638380f18572b19109418dc")
        self.assertEqual((f["temp"], f["battery"], f["batteryPct"]), (-12, 4244, 92))
        self.assertEqual(f["edges"][0], {"addr": 0x00A1, "rssi": -83, "snr": 14, "quality": 67})

    def testHealthPosition(self):
        supreme = ("8f1a00011171183d18300203011907d00518b202818418a138520e18431829000091011a0001fdef1a0001fde7"
                   "18291826261719260319139419137b182f1871821903ff1902d5011a000111700b4913efd13bbd32dbeb01")
        f = self.decode(0, "06683a31323334" + supreme)
        self.assertAlmostEqual(f["lat"], 33.4483771)
        self.assertAlmostEqual(f["lon"], -112.0740373)
        self.assertEqual((f["airTemp"], f["pressure"], f["sats"], f["fixAge"]), (-7, 973.1, 11, "<1m"))
        # Same block on the overflow topic h:<addr>:s
        overflow = ("820191011a0001fdef1a0001fde718291826261719260319139419137b182f1871821903ff1902d5011a00011170"
                    "0b4913efd13bbd32dbeb01")
        f = self.decode(0, "08683a313233343a73" + overflow)
        self.assertAlmostEqual(f["lat"], 33.4483771)

    def testUnicastWrapperStripped(self):
        f = self.decode(0, "01abcd" + "08726163652f626962a16162182a", dst=0x00A1)
        self.assertEqual((f["nextHop"], f["topic"]), (0xABCD, "race/bib"))

    def testLinkLayerAck(self):
        f = self.decode(0, "482a", dst=0x00A1, flags=0x10)
        self.assertEqual(f["summary"], "link ack #42")
        f = self.decode(0, "682a0007", dst=0x00A1, flags=0x10)
        self.assertEqual((f["llSeq"], f["combo"]), (42, 7))

    def testLinkLayerReliableThenWrapper(self):
        f = self.decode(9, "8005" + "01abcd" + "05beef0102", dst=0x00A1, flags=0x10)
        self.assertEqual((f["reliable"], f["nextHop"], f["request"]), (True, 0xABCD, 0xBEEF))

    def testCommandAndInvoke(self):
        self.assertTrue(self.decode(9, "05beef0102")["summary"].startswith("status query #48879"))
        self.assertTrue(self.decode(9, "80beef0102")["summary"].startswith("ok #48879"))
        f = self.decode(9, "0b0001" + "02000b2f6170692f73746174757303613d317b7d")
        self.assertEqual((f["method"], f["path"], f["query"], f["body"]), ("POST", "/api/status", "a=1", "{}"))
        self.assertEqual(f["summary"], "invoke POST /api/status?a=1 {}")
        f = self.decode(9, "8b0001" + "00c8007b7d")
        self.assertEqual((f["status"], f["body"]), (200, "{}"))

    def testNegotiateVectors(self):
        for h in ["00123401030004000005dc", "015678030004000005dc", "02567802", "0300070914",
                  "04020007a61400089cf8", "05", "06", "07123456787530", "08"]:
            self.decode(4, h)
        self.assertEqual(self.decode(4, "04020007a61400089cf8")["results"][1], {"combo": 8, "rssi": -100, "snr": -2.0})

    def testTransportVectors(self):
        for h in ["0108726163652f62696201020304", "0201021234", "0301021234dead", "0408726163652f6269620304",
                  "0008726163652f62696201020304", "070a0b1234", "080a0b56781234020002a607c800039cfe32",
                  "050a0b123400fa020304", "060a0b56781234a6070b0c0d", "090a0b123456780003000a01",
                  "0a0a0b567812340003a61c01"]:
            self.decode(10, h)
        f = self.decode(10, "080a0b56781234020002a607c800039cfe32")
        self.assertEqual(f["neighbours"][1], {"addr": 3, "rssi": -100, "snr": -2, "quality": 50})

    def testCourierVectors(self):
        wrap = "01ffff"
        for h in ["001111222201020304a5deadbeef", "012222010203043333", "02222233330a0b0c0d0102030405060708",
                  "0311112222020000000702dead0000000802beef"]:
            self.decode(11, wrap + h, dst=0x00A1)
        f = self.decode(11, wrap + "0311112222020000000702dead0000000802beef", dst=0x00A1)
        self.assertEqual(f["records"], [{"seq": 7, "data": "dead"}, {"seq": 8, "data": "beef"}])
        f = self.decode(11, wrap + "00111122220000000101" + "313233347c4f4b7c357c31373030303030303030".replace(" ", ""),
                        dst=0x00A1)
        self.assertIn("1234|OK|5|1700000000", f["summary"])


class MaricopaMeshRobustnessTest(TestCase):
    def testTruncatedPayloadsShowHex(self):
        for ptype, h in [(5, "0106726163"), (9, "0b0001020009"), (10, "08"), (13, "0100"), (8, "6b0a")]:
            f = decodeFrame(frame(0x1234, 0x00A1, ptype, h))
            self.assertEqual(f["format"], "1.0")
            self.assertTrue(f["undecoded"])

    def testTruncatedLinkLayerHeaderShowsHex(self):
        f = decodeFrame(frame(0x1234, 0x00A1, 0, "48", flags=0x10))
        self.assertEqual((f["summary"], f["undecoded"]), ("48", True))

    def testUnknownTypeShowsHex(self):
        f = decodeFrame(frame(0x1234, 0xFFFF, 0x2A, "c0ffee"))
        self.assertEqual((f["typeName"], f["summary"]), ("TYPE42", "c0ffee"))
        self.assertIn("TYPE42: c0ffee", formatFrame(f))

    def testBadCborInDataShowsHex(self):
        f = decodeFrame(frame(0x1234, 0xFFFF, 0, "03666f6fff"))
        self.assertEqual(f["summary"], "foo: ff")

    def testRandomFramesNeverRaise(self):
        rng = random.Random(1)
        for _ in range(20000):
            ptype = rng.randrange(16)
            payload = bytes(rng.randrange(256) for _ in range(rng.randrange(40))).hex()
            dst = rng.choice([0xFFFF, 0x00A1])
            raw = frame(rng.randrange(65536), dst, ptype, payload, flags=rng.choice([0, 0x10, 0x20, 0x40, 0x90]))
            f = decodeFrame(raw)
            formatFrame(f)
            self.assertEqual(f["format"], "1.0")
            raw = oldFrame(rng.randrange(65536), dst, rng.randrange(14), payload)
            self.assertEqual(decodeFrame(raw)["format"], "pre-1.0")


class MaricopaMeshCaptureTest(TestCase):
    def setUp(self):
        self.frames = [decodeFrame(raw) for raw in captured()]

    def testAllCapturedFramesDecode(self):
        self.assertEqual(len(self.frames), 38)
        for f in self.frames:
            self.assertIn(f["format"], ("1.0", "pre-1.0"))
            self.assertNotIn("undecoded", f, formatFrame(f))

    def testFormatsAndSources(self):
        new = {f["src"] for f in self.frames if f["format"] == "1.0"}
        old = {f["src"] for f in self.frames if f["format"] == "pre-1.0"}
        self.assertEqual(new, {0x00A1, 0x113C, 0x3BEA, 0xF88A, 0xF962})
        self.assertEqual(old, {0x4F77, 0x4D7B, 0xBDB6})

    def testCallsigns(self):
        for f in self.frames:
            if f["typeName"] == "ID_BEACON":
                self.assertEqual(f["callsign"], "N7NMD")

    def testRoutingFromBench(self):
        r = [f for f in self.frames if f["typeName"] == "ROUTING" and f["src"] == 0x00A1][0]
        self.assertEqual(r["summary"], "routes: F962(1), 113C(1), 3BEA(1), F88A(1)")

    def testHealthFromBench(self):
        h = [f for f in self.frames if f["typeName"] == "DATA" and f.get("topic") == "h:113c"]
        self.assertTrue(h)
        self.assertEqual(h[0]["nextHop"], 0x00A1)
        self.assertEqual(h[0]["runLevel"], "FULL")

    def testSubscribe(self):
        s = [f for f in self.frames if f["typeName"] == "PUBSUB_CONTROL" and f["dst"] == 0x113C][0]
        self.assertEqual((s["summary"], s["nextHop"]), ("subscribe h:113c (Part 15 ISM)", 0x113C))


class MaricopaMeshReviewRegressionTest(TestCase):
    """Defects found by review, each pinned with the frame that exposed it."""

    def testPayloadFieldsDoNotReplaceHeader(self):
        f = decodeFrame(bytes.fromhex("4d52123400a112340b0001077701ffff012222010203043333d22f"))
        self.assertEqual((f["seq"], f["recordSeq"]), (0x0777, 0x01020304))
        f = decodeFrame(bytes.fromhex("4d521234ffff123405000100010306726163652f230990ce"))
        self.assertEqual((f["ttl"], f["discoverTtl"]), (1, 9))

    def testControlAndBidiCharactersEscaped(self):
        raw = bytes.fromhex("4d521234ffff123406000100014e374e4d440d0a303030313e414c4c2049445f424541434f4e3a"
                            "20494420573141571b5b324ae280aeecea")
        line = formatFrame(decodeFrame(raw))
        for bad in ("\r", "\n", "\x1b", "‮"):
            self.assertNotIn(bad, line)
        self.assertIn("\\x0d\\x0a", line)
        self.assertIn("\\u202e", line)

    def testSummaryLengthCapped(self):
        f = decodeFrame(frame(0x1234, 0xFFFF, 0, "0178" + "98ec" + "e0" * 236))
        self.assertLessEqual(len(f["summary"]), 300)

    def testBadHealthValuesNotMisnamed(self):
        # run_level -1 and reset -3 must not index the name tables from the end
        # [0, 100, 0, -1, 0, 0, 0, -3]
        f = decodeFrame(frame(0x1234, 0xFFFF, 0, "06683a31323334" + "88" + "00" + "1864" + "00" + "20" + "000000" + "22"))
        self.assertNotEqual(f.get("runLevel"), "FULL")
        self.assertNotEqual(f.get("reset"), "panic")
        f = decodeFrame(frame(0x1234, 0xFFFF, 0, "06683a3132333488001864002500000000"))
        self.assertNotIn("error", f)
        self.assertNotIn("runLevel", f)
        f = decodeFrame(frame(0x1234, 0xFFFF, 0, "06683a3132333488f5f5f5f5f5f5f5f5"))
        self.assertNotIn("health", f)

    def testHealthOnlyOnRealHealthTopic(self):
        lite = "881a00011171183d18300203011907d005"
        self.assertNotIn("health", decodeFrame(frame(0x1234, 0xFFFF, 0, "03683a78" + lite)))
        self.assertIn("health", decodeFrame(frame(0x1234, 0xFFFF, 0, "06683a31323334" + lite)))
        # 9 elements is not a firmware health shape
        nine = "891a00011171183d18300203011907d00500"
        self.assertNotIn("health", decodeFrame(frame(0x1234, 0xFFFF, 0, "06683a31323334" + nine)))

    def testSensorBlockValidated(self):
        # One item missing for the valid mask: not shown as a reading
        f = decodeFrame(frame(0x1234, 0xFFFF, 0, "08683a313233343a7382018401184418441903cd"))
        self.assertNotIn("airTemp", f)
        self.assertNotIn("error", f)
        self.assertEqual(f["topic"], "h:1234:s")
        # One item too many is rejected as well
        f = decodeFrame(frame(0x1234, 0xFFFF, 0, "08683a313233343a73820184010404182001"))
        self.assertNotIn("airTemp", f)
        # Valid bits not a subset of detected
        f = decodeFrame(frame(0x1234, 0xFFFF, 0, "08683a313233343a738201840100041820"))
        self.assertNotIn("airTemp", f)
        # Text where humidity should be
        f = decodeFrame(frame(0x1234, 0xFFFF, 0, "08683a313233343a7382018401182018206568656c6c6f"))
        self.assertNotIn("humidity", f)

    def testCourierNeedsUnicastWrapper(self):
        self.assertTrue(decodeFrame(bytes.fromhex(
            "4d52123400a112340b00010001001111222201020304a5deadbeef5afb"))["undecoded"])
        f = decodeFrame(frame(0x1234, 0xFFFF, 11, "01ffff012222010203043333"))
        self.assertTrue(f["undecoded"])

    def testTrailingBytesShown(self):
        f = decodeFrame(frame(0x1234, 0xFFFF, 10, "070a0b1234beef"))
        self.assertEqual(f["trailing"], "beef")
        self.assertIn("(+2 bytes)", f["summary"])

    def testFailureHexIncludesPrefixes(self):
        f = decodeFrame(frame(0x1234, 0x00A1, 5, "01abcd0106"))
        self.assertEqual((f["summary"], f["undecoded"]), ("01abcd0106", True))

    def testNonBytesInputNeverRaises(self):
        for bad in (None, "MR", 5, [300], 1.5):
            self.assertEqual(decodeFrame(bad)["format"], "unknown")

    def testCborErrorsInTransportDataShowHex(self):
        f = decodeFrame(bytes.fromhex("4d521234ffff12340a0001000103010212347f4161ffa651"))
        self.assertEqual(f["summary"], "circuit data #258 7f4161ff")
        f = decodeFrame(bytes.fromhex("4d521234ffff123400000100010178c1ff7aa7"))
        self.assertNotIn("object at", f["summary"])

    def testDeepRandomFramesNeverError(self):
        # Decoder exceptions are caught for safety; this makes them visible
        rng = random.Random(7)
        for i in range(30000):
            ptype = rng.randrange(16)
            n = rng.choice([0, 1, 2, 3, 5, 9, 40, 120, 240])
            payload = bytes(rng.randrange(256) for _ in range(n))
            if ptype == 0 and n > 8 and rng.random() < 0.5:
                # Valid-looking pubsub topic in front of random CBOR-ish bytes
                payload = bytes([6]) + b"h:%04x" % rng.randrange(65536) + payload[7:]
            dst = rng.choice([0xFFFF, 0x00A1])
            flags = rng.choice([0, 0x10, 0x20, 0x40, 0x90])
            for raw in (frame(rng.randrange(65536), dst, ptype, payload.hex(), flags=flags),
                        oldFrame(rng.randrange(65536), dst, ptype & 0x0F, payload.hex(), flags=flags)):
                f = decodeFrame(raw)
                self.assertNotIn("error", f, raw.hex())
                line = formatFrame(f)
                self.assertTrue(line.isprintable(), raw.hex())
                self.assertLessEqual(len(f["summary"]), 300)
