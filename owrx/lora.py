from owrx.toolbox import TextParser
from owrx.reporting import ReportingEngine
from owrx.aprs import AprsParser, thirdpartyeRegex
from owrx.maricopamesh import decodeFrame, formatFrame, addr, BROADCAST
from owrx.color import ColorCache
from owrx.map import Map, LatLngLocation
from owrx.bands import Bandplan
from owrx.config import Config
from datetime import datetime, timezone

import base64
import json
import time

import logging

logger = logging.getLogger(__name__)


class LoraParser(TextParser):
    def __init__(self, service: bool = False):
        # Construct parent object
        super().__init__(filePrefix="LORA", service=service)
        self.aprsParser = AprsParser()

    def setDialFrequency(self, frequency: int) -> None:
        super().setDialFrequency(frequency)
        self.aprsParser.setDialFrequency(frequency)

    def parse(self, msg: bytes):
        try:
            # Try parsing as JSON first
            out = json.loads(msg)
        except Exception as e:
            # Not JSON, return as string
            return msg.decode("utf-8") + "\n"

        # Add mode name
        out["mode"] = "LORA"

        # Add frequency, if known
        if self.frequency:
            out["freq"] = self.frequency

        # Try decoding payload
        if "payload" in out:
            try:
                payload = self.parsePayload(out, base64.b64decode(out["payload"]))
                if payload:
                    return payload
            except Exception as e:
                logger.error("Exception parsing LoRa payload: %s", str(e))

        # Report message
        ReportingEngine.getSharedInstance().spot(out)

        # Return JSON data
        return out

    # Parse LoRa payload by type
    def parsePayload(self, out, data: bytes):
        if len(data) > 3 and data[0] == 0x3C and data[1] == 0xFF and data[2] == 0x01:
            return self.parseAprs(out, data[3:])
        else:
            return None

    # Parse LoRa APRS payload
    def parseAprs(self, out, data: bytes):
        payload = data.decode("utf-8").strip()
        matches = thirdpartyeRegex.match(payload)
        if not matches:
            logger.warning("Couldn't parse LoRa APRS payload: '%s'", text)
        else:
            path = matches.group(2).split(",")
            info = matches.group(6)
            if "\x00" in info:
                info = info.split("\x00", 1)[0]
            return self.aprsParser.process({
                "source"      : matches.group(1).upper(),
                "destination" : path[0] if path else "",
                "path"        : path[1:] if len(path) > 1 else [],
                "data"        : info.encode("utf-8"),
                "raw"         : "".join("{:02X}".format(x) for x in data),
            })


class MaricopaMeshLocation(LatLngLocation):
    def __init__(self, data):
        super().__init__(data["lat"], data["lon"])
        # Keys left out when unknown, so the map popup skips them rather
        # than showing "null"
        self.data = { k: v for k, v in data.items() if v is not None and k in [
            "symbol", "nickName", "comment", "battery", "uptime"
        ]}
        # Using same TTL as other semi-static map objects
        pm  = Config.get()
        ttl = pm["map_position_retention_time"]
        self.data["ttl"] = data["timestamp"] + ttl * 1000

    def __dict__(self):
        res = super().__dict__()
        res.update(self.data)
        return res


class MaricopaMeshParser(TextParser):
    SYNC_WORD = 0x4D
    DEDUP_TTL = 60
    DEDUP_MAX = 4096
    # A health line older than this is not shown next to a new position
    # (three 5-minute health periods)
    HEALTH_TTL = 900

    def __init__(self, service: bool = False):
        super().__init__(filePrefix="MMSH", service=service)
        self.colors    = ColorCache()
        self.band      = None
        self.seen      = {}
        self.callsigns = {}
        # Last health report per node: {src: (monotonic time, summary, uptime, battery V)}.
        # A node whose sensor block does not fit in its health frame sends the
        # position separately on h:<addr>:s, so the health part reaches the
        # map popup from here.
        self.health    = {}

    def setDialFrequency(self, frequency: int) -> None:
        super().setDialFrequency(frequency)
        self.band = Bandplan.getSharedInstance().findBand(frequency)

    # Return TRUE if this frame was already shown (relayed copies)
    def isDuplicate(self, frame) -> bool:
        now = time.monotonic()
        key = (frame["format"], frame["src"], frame["seq"], frame["type"])
        if key in self.seen and now - self.seen[key] < self.DEDUP_TTL:
            return True
        self.seen[key] = now
        if len(self.seen) > self.DEDUP_MAX:
            cutoff = now - self.DEDUP_TTL
            self.seen = { k: v for k, v in self.seen.items() if v > cutoff }
        return False

    def nodeName(self, node: int) -> str:
        if node == BROADCAST:
            return "ALL"
        name = addr(node)
        return self.callsigns[node] + "-" + name if node in self.callsigns else name

    def rememberHealth(self, frame) -> None:
        # Health battery is in mV; the map popup shows volts
        battery = frame["battery"] / 1000 if "battery" in frame else None
        self.health[frame["src"]] = (time.monotonic(), frame.get("summary", ""), frame.get("uptime"), battery)
        if len(self.health) > self.DEDUP_MAX:
            cutoff = time.monotonic() - self.HEALTH_TTL
            self.health = { k: v for k, v in self.health.items() if v[0] > cutoff }

    # Comment, uptime and battery for the map popup of a frame that carries a position
    def popupDetails(self, frame) -> dict:
        if "health" in frame:
            # Position inside the health frame: everything is in this frame
            _, summary, uptime, battery = self.health[frame["src"]]
            return { "comment": summary, "uptime": uptime, "battery": battery }
        # Position on its own sensor frame (h:<addr>:s): show it after the
        # node's latest health line, as the single-frame route would read
        summary = frame.get("summary", "")
        last = self.health.get(frame["src"])
        if last is None or time.monotonic() - last[0] > self.HEALTH_TTL:
            return { "comment": summary }
        prefix = frame.get("topic", "") + ": "
        sensors = summary[len(prefix):] if summary.startswith(prefix) else summary
        return { "comment": last[1] + ", " + sensors, "uptime": last[2], "battery": last[3] }

    # Parse a MaricopaMesh frame received by LoraRX
    def parse(self, msg: bytes):
        # Must be LoraRX JSON with the MaricopaMesh sync word and valid LoRa CRC
        try:
            data = json.loads(msg)
        except Exception:
            return None
        if data.get("net") != self.SYNC_WORD or data.get("crc", 0) < 1 or "payload" not in data:
            return None
        try:
            frame = decodeFrame(base64.b64decode(data["payload"]))
        except Exception as e:
            logger.error("Failed decoding MaricopaMesh frame: %s", str(e))
            return None

        known = frame["format"] in ("1.0", "pre-1.0")
        if known and self.isDuplicate(frame):
            return None

        # Remember station identification for labelling
        if known and frame.get("callsign"):
            self.callsigns[frame["src"]] = frame["callsign"]

        out = {
            "mode":      "MaricopaMesh",
            "timestamp": round(datetime.now(timezone.utc).timestamp() * 1000),
            "format":    frame["format"],
            "summary":   frame.get("summary", ""),
            "message":   formatFrame(frame),
        }
        if known:
            out.update({
                "src":     frame["src"],
                "dst":     frame["dst"],
                "via":     frame["via"],
                "type":    frame["typeName"] + (" " + frame["announceKind"] if "announceKind" in frame else ""),
                "srcName": self.nodeName(frame["src"]),
                "dstName": self.nodeName(frame["dst"]),
                "color":   self.colors.getColor(frame["src"]),
                "symbol":  { "symbol": "r", "table": "/", "index": ord("r") - 33, "tableindex": ord("/") - 33 },
            })
        if frame.get("oldType"):
            out["oldType"] = True
        for key in ["level", "snr"]:
            if key in data:
                out[key] = data[key]
        if self.frequency:
            out["freq"] = self.frequency

        # Remember the node's latest health report for its map popup
        if known and "health" in frame:
            self.rememberHealth(frame)

        # Nodes that report a position go on the map
        if known and "lat" in frame and "lon" in frame:
            loc = dict(out)
            loc.update({
                "lat":      frame["lat"],
                "lon":      frame["lon"],
                "nickName": self.nodeName(frame["src"]),
            })
            loc.update(self.popupDetails(frame))
            ts = datetime.fromtimestamp(out["timestamp"] / 1000, timezone.utc)
            Map.getSharedInstance().updateLocation(
                "MM-" + addr(frame["src"]), MaricopaMeshLocation(loc), "MaricopaMesh", self.band, timestamp=ts
            )

        # Report received frame
        ReportingEngine.getSharedInstance().spot(out)
        return out
