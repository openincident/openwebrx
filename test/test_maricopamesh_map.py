import base64
import json
import sys
import types
from unittest import TestCase, mock

from test.test_maricopamesh import frame


def _importLora():
    """Import owrx.lora; stub the native pycsdr modules if they are not installed."""
    try:
        import pycsdr.modules  # noqa: F401
    except ImportError:
        class Anything:
            def __init__(self, *args, **kwargs):
                pass

        for name in ("pycsdr", "pycsdr.modules", "pycsdr.types"):
            stub = types.ModuleType(name)
            stub.__getattr__ = lambda attr: Anything
            sys.modules[name] = stub
    import owrx.lora
    return owrx.lora


lora = _importLora()

# Supreme Full health frame (from test_maricopamesh): health 61, up 19h26m,
# battery none, sensor block with a GPS position 33.4483771,-112.0740373
FULL = ("8f1a00011171183d18300203011907d00518b202818418a138520e18431829000091011a0001fdef1a0001fde7"
        "18291826261719260319139419137b182f1871821903ff1902d5011a000111700b4913efd13bbd32dbeb01")
# The same sensor block on its own frame, topic h:fe82:s
SENSORS = ("820191011a0001fdef1a0001fde718291826261719260319139419137b182f1871821903ff1902d5011a000111700b"
           "4913efd13bbd32dbeb01")
# Full health frame without a sensor block (test_maricopamesh vector): battery 4244 mV
HEALTH_BATT = "8e1a00011171183d18300203011907d00518b202828418a138520e18438419bdb638380f18572b19109418dc"


def topic(name: str) -> str:
    return "{0:02x}".format(len(name)) + name.encode().hex()


class MaricopaMeshMapTest(TestCase):
    def setUp(self):
        self.updates = []
        fakeMap = mock.Mock()
        fakeMap.updateLocation.side_effect = lambda key, loc, mode, band, **kw: self.updates.append(
            (key, mode, loc.__dict__())
        )
        config = {"map_position_retention_time": 7200}
        patches = [
            mock.patch.object(lora.Map, "getSharedInstance", return_value=fakeMap),
            mock.patch.object(lora.ReportingEngine, "getSharedInstance", return_value=mock.Mock()),
            mock.patch.object(lora.Config, "get", return_value=config),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.parser = lora.MaricopaMeshParser()

    def receive(self, src, payload_hex, seq):
        raw = frame(src, 0x00A1, 0, payload_hex, seq=seq)
        msg = json.dumps({"net": 0x4D, "crc": 1, "payload": base64.b64encode(raw).decode()})
        return self.parser.parse(msg.encode())

    def testPositionInHealthFrame(self):
        self.receive(0xFE82, topic("h:fe82") + FULL, 1)
        self.assertEqual(len(self.updates), 1)
        key, mode, loc = self.updates[0]
        self.assertEqual((key, mode, loc["type"]), ("MM-FE82", "MaricopaMesh", "latlon"))
        self.assertAlmostEqual(loc["lat"], 33.4483771)
        self.assertAlmostEqual(loc["lon"], -112.0740373)
        self.assertEqual(loc["nickName"], "FE82")
        self.assertEqual(loc["uptime"], 70001)
        self.assertTrue(loc["comment"].startswith("h:fe82: health 61"))
        self.assertIn("pos 33.44838,-112.07404", loc["comment"])
        # No battery in this frame: the key is absent, never null
        self.assertNotIn("battery", loc)

    def testNoPositionNoMarker(self):
        self.receive(0xFE82, topic("h:fe82") + HEALTH_BATT, 1)
        self.assertEqual(self.updates, [])

    def testSensorFrameShowsLatestHealth(self):
        # Health (with battery) first, then the position on h:fe82:s
        self.receive(0xFE82, topic("h:fe82") + HEALTH_BATT, 1)
        self.receive(0xFE82, topic("h:fe82:s") + SENSORS, 2)
        self.assertEqual(len(self.updates), 1)
        _, _, loc = self.updates[0]
        self.assertAlmostEqual(loc["lat"], 33.4483771)
        # Battery travels in mV; the popup shows volts
        self.assertAlmostEqual(loc["battery"], 4.244)
        self.assertEqual(loc["uptime"], 70001)
        self.assertTrue(loc["comment"].startswith("h:fe82: health 61"), loc["comment"])
        self.assertTrue(loc["comment"].endswith(", air -7C, 23%RH, 973.1 hPa, 11 sats, pos 33.44838,-112.07404"),
                        loc["comment"])
        self.assertNotIn("h:fe82:s", loc["comment"])

    def testSensorFrameWithoutHealth(self):
        self.receive(0xFE82, topic("h:fe82:s") + SENSORS, 1)
        _, _, loc = self.updates[0]
        self.assertTrue(loc["comment"].startswith("h:fe82:s: "))
        self.assertNotIn("uptime", loc)
        self.assertNotIn("battery", loc)

    def testStaleHealthNotShown(self):
        with mock.patch.object(lora.time, "monotonic", return_value=1000.0):
            self.receive(0xFE82, topic("h:fe82") + HEALTH_BATT, 1)
        with mock.patch.object(lora.time, "monotonic", return_value=1000.0 + lora.MaricopaMeshParser.HEALTH_TTL + 1):
            self.receive(0xFE82, topic("h:fe82:s") + SENSORS, 2)
        _, _, loc = self.updates[0]
        self.assertNotIn("battery", loc)
        self.assertTrue(loc["comment"].startswith("h:fe82:s: "))

    def testOtherNodesHealthNotBorrowed(self):
        self.receive(0x113C, topic("h:113c") + HEALTH_BATT, 1)
        self.receive(0xFE82, topic("h:fe82:s") + SENSORS, 1)
        _, _, loc = self.updates[0]
        self.assertNotIn("battery", loc)
        self.assertNotIn("113c", loc["comment"])
