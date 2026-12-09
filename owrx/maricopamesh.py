#
# MaricopaMesh frame decoder (receive only).
#
# Decodes MaricopaMesh 1.x LoRa frames, as delivered by LoraRX, into a
# dictionary with a one-line human readable summary. Pre-1.0 frames
# (12-byte header) are recognised and labelled, as are frame types that
# format 1.1 retired (the old ROUTING broadcast, replaced by ROUTE_ANNOUNCE). Nothing here raises on
# bad input: unknown or malformed payloads are reported as hex.
#
# Frame (1.0): "MR", src u16, dst u16, via u16, type u8, flags u8, ttl u8,
# seqno u16, payload, CRC-16 (poly 0x1021, init 0xFFFE) over everything
# before it. All integers are big-endian.
#

from owrx import cbor

import re

MAGIC = b"MR"
BROADCAST = 0xFFFF
HEADER_LEN = 13
OLD_HEADER_LEN = 12
CRC_INIT = 0xFFFE      # 0xFFFF ^ format generation 1
OLD_CRC_INIT = 0xFFFF  # firmware 0.4 .. 0.14

TYPE_NAMES = [
    "DATA", "ROUTING", "ADDRESS_CLAIM", "ADDRESS_CONFLICT", "NEGOTIATE",
    "PUBSUB_CONTROL", "ID_BEACON", "ACK", "TIME_SYNC", "COMMAND",
    "TRANSPORT", "COURIER", "TIME_REQUEST", "NODE_INFO", "ROUTE_ANNOUNCE",
]
(DATA, ROUTING, ADDRESS_CLAIM, ADDRESS_CONFLICT, NEGOTIATE, PUBSUB_CONTROL,
 ID_BEACON, ACK, TIME_SYNC, COMMAND, TRANSPORT, COURIER, TIME_REQUEST,
 NODE_INFO, ROUTE_ANNOUNCE) = range(15)

# Types that format 1.1 firmware no longer sends: heard only from nodes
# still running an older 1.x image, so they are tagged as old
RETIRED_TYPES = (ROUTING,)

FLAG_PRIORITY    = 0x80
FLAG_COMPRESSED  = 0x40
FLAG_REQUIRE_P95 = 0x20
FLAG_LINK_LAYER  = 0x10

LL_RELIABLE  = 0x80
LL_ACK       = 0x40
LL_SWITCH    = 0x20
LL_DONE      = 0x10
LL_HEARS_YOU = 0x08

# Unicast frames of these types carry a [ver=1][next_hop u16] wrapper
WRAPPED_TYPES = (DATA, PUBSUB_CONTROL, TIME_SYNC, COMMAND, TRANSPORT, COURIER, TIME_REQUEST)

RUN_LEVELS = ["OFF", "STATIONKEEPING", "RX_ONLY", "BASE", "FULL"]
RESET_REASONS = ["power-on", "watchdog", "deep-sleep", "software", "brownout", "panic", "external", "unknown"]
LICENSE_CLASSES = ["Part 97", "Part 95 FRS", "Part 95 MURS", "Part 15 ISM", "unlicensed",
                   "Part 95 GMRS", "Part 95 CB", "Part 90"]
INVOKE_METHODS = {1: "GET", 2: "POST", 3: "PUT", 4: "DELETE"}
FIX_AGES = ["<10s", "<1m", "<10m", "<1h", "old"]


class Truncated(Exception):
    pass


class Refused(Exception):
    """A payload that is well delimited but breaks its format's rules: the
    frame is shown as hex with the reason, never half decoded."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class _Buf:
    """Bounds-checked big-endian reader over a payload."""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def left(self) -> int:
        return len(self.data) - self.pos

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise Truncated()
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def s8(self) -> int:
        v = self.u8()
        return v - 256 if v >= 128 else v

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "big")

    def text(self, n: int) -> str:
        return _text(self.take(n))

    def ptext(self) -> str:
        """u8 length followed by that many bytes of text."""
        return self.text(self.u8())

    def rest(self) -> bytes:
        return self.take(self.left())


def crc16(data: bytes, init: int) -> int:
    crc = init
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


MAX_SUMMARY = 300
HEALTH_TOPIC = re.compile(r"^h:[0-9a-f]{4}$")
SENSOR_TOPIC = re.compile(r"^h:[0-9a-f]{4}:s$")


def clean(s: str) -> str:
    """Make received text safe to show on one line: escape control, format
    (bidi) and other non-printable characters, and cap the length."""
    out = "".join(c if c.isprintable() else "\\x{0:02x}".format(ord(c)) if ord(c) < 256
                  else "\\u{0:04x}".format(ord(c)) for c in s)
    return out if len(out) <= MAX_SUMMARY else out[:MAX_SUMMARY - 3] + "..."


def _text(raw: bytes) -> str:
    return clean(raw.decode("utf-8", errors="replace"))


def _int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _name(table, v) -> str:
    return table[v] if _int(v) and 0 <= v < len(table) else str(v)


def addr(a: int) -> str:
    return "ALL" if a == BROADCAST else "{0:04X}".format(a)


def _printable(raw: bytes) -> bool:
    # Printable ASCII only: short binary values are often valid UTF-8 by accident
    return all(0x20 <= c < 0x7F for c in raw)


#
# Payload decoders. Each takes a _Buf positioned at the application
# payload and returns (summary, fields). Truncated propagates up and the
# frame is then shown as hex.
#

def _routing(b: _Buf, hdr):
    routes = []
    while b.left() >= 4:
        dest, cost = b.u16(), b.u16()
        routes.append({"addr": dest, "cost": cost})
    own = routes[0] if routes and routes[0]["addr"] == hdr["src"] else None
    peers = routes[1:] if own else routes
    text = ", ".join(
        "{0}({1})".format(addr(r["addr"]), "poison" if r["cost"] == 0xFFFF else r["cost"]) for r in peers
    )
    return "routes: " + (text or "none"), {"routes": routes}


# ROUTE_ANNOUNCE (type 14, format 1.1). Every kind starts with 4 bytes:
# kind (bits 0-1, the rest reserved), stated gap (high nibble exponent,
# low nibble count: count * 2^exponent seconds, count 0 invalid), the
# sender's channel occupancy (0..100 percent, 255 not known yet, 101..254
# ignored) and a reserved byte. Then, by kind:
#   whole table part: version u16, check u16, part byte (high nibble index,
#                     low nibble count-1), 0..57 entries
#   short:            version u16, check u16 (later bytes ignored)
#   request:          1..16 addresses whose tables are wanted
#   withdrawal:       1..59 entries, every one unreachable
# An entry is destination u16 then a cost word whose low 10 bits are the
# cost, 0x3FF meaning unreachable. A partial trailing entry is not used.
ANNOUNCE_KINDS = ["whole", "short", "request", "withdrawal"]
ANNOUNCE_UNREACHABLE = 0x3FF
ANNOUNCE_MAX_ITEMS = {0: 57, 2: 16, 3: 59}
OCCUPANCY_UNKNOWN = 255


def announceGap(code: int) -> int:
    """Seconds stated by a gap byte; 0 for an invalid byte (count 0)."""
    return (code & 0x0F) << (code >> 4)


def _announce_entry(b: _Buf):
    dest, word = b.u16(), b.u16()
    cost = word & ANNOUNCE_UNREACHABLE
    return {"addr": dest, "cost": None if cost == ANNOUNCE_UNREACHABLE else cost}


def _route_announce(b: _Buf, hdr):
    if b.left() < 4:
        raise Refused("too short")
    first, gap, occupancy = b.u8(), b.u8(), b.u8()
    b.u8()  # reserved
    kind = first & 0x03
    if not announceGap(gap):
        raise Refused("stated gap 0")
    fields = {"announceKind": ANNOUNCE_KINDS[kind], "gap": announceGap(gap),
              "occupancy": occupancy if occupancy <= 100 else None}
    tail = ["gap {0} s".format(fields["gap"])]
    if occupancy <= 100:
        tail.append("occupancy {0}%".format(occupancy))
    elif occupancy == OCCUPANCY_UNKNOWN:
        tail.append("occupancy warming up")
    else:
        tail.append("occupancy unreadable ({0})".format(occupancy))

    if kind in (0, 1):
        if b.left() < (5 if kind == 0 else 4):
            raise Refused("too short")
        fields["version"], fields["check"] = b.u16(), b.u16()
        tail.append("check {0:04X}".format(fields["check"]))
    if kind == 1:
        # Bytes after the 8th are room for later additions: left for the
        # caller to show as extra bytes
        return "no change, table v{0}, {1}".format(fields["version"], ", ".join(tail)), fields
    if kind == 0:
        part = b.u8()
        fields["part"], fields["parts"] = part >> 4, (part & 0x0F) + 1
        if fields["part"] >= fields["parts"]:
            raise Refused("part {0} of {1}".format(fields["part"] + 1, fields["parts"]))

    size = 2 if kind == 2 else 4
    count = b.left() // size
    if count < (0 if kind == 0 else 1):
        raise Refused("empty")
    if count > ANNOUNCE_MAX_ITEMS[kind]:
        raise Refused("{0} items, at most {1}".format(count, ANNOUNCE_MAX_ITEMS[kind]))
    # A partial trailing item stays in the buffer and is shown as extra bytes

    if kind == 2:
        names = [b.u16() for _ in range(count)]
        fields["names"] = names
        return ("table request to {0}, {1}".format(", ".join(addr(n) for n in names), ", ".join(tail)),
                fields)

    entries = [_announce_entry(b) for _ in range(count)]
    if kind == 3:
        if any(e["cost"] is not None for e in entries):
            raise Refused("withdrawal with a live cost")
        fields["withdrawn"] = [e["addr"] for e in entries]
        return ("withdrawn: {0}, {1}".format(", ".join(addr(e["addr"]) for e in entries), ", ".join(tail)),
                fields)

    fields["routes"] = entries
    text = ", ".join(
        "{0}({1})".format(addr(e["addr"]), "unreachable" if e["cost"] is None else e["cost"]) for e in entries
    )
    return ("table v{0} part {1}/{2}, {3}: {4}".format(
        fields["version"], fields["part"] + 1, fields["parts"], ", ".join(tail), text or "no routes"), fields)


def _id_beacon(b: _Buf, hdr):
    callsign = b.text(b.left())
    return "ID " + callsign, {"callsign": callsign}


def _node_info(b: _Buf, hdr):
    proto, flags, fw, api = b.u8(), b.u8(), b.u32(), b.u16()
    b.rest()
    fw_hex = "{0:07x}".format(fw)
    return ("node info: protocol {0}, firmware {1}, API {2}".format(proto, fw_hex, api),
            {"protocol": proto, "firmware": fw_hex, "api": api})


def _time_sync(b: _Buf, hdr):
    import datetime
    utc = b.u32()
    stratum = b.u8() if b.left() else 15
    when = datetime.datetime.fromtimestamp(utc, datetime.timezone.utc)
    return ("time {0}Z stratum {1}".format(when.strftime("%Y-%m-%d %H:%M:%S"), stratum),
            {"utc": utc, "stratum": stratum})


def _time_request(b: _Buf, hdr):
    return "time request", {}


def _address_claim(b: _Buf, hdr):
    serial = b.rest().hex()
    return "address claim, serial " + serial, {"serial": serial}


def _address_conflict(b: _Buf, hdr):
    conflict = b.u16()
    serial = b.rest().hex()
    return ("address conflict on {0}".format(addr(conflict)) + (", serial " + serial if serial else ""),
            {"conflict": conflict, "serial": serial})


def _ack(b: _Buf, hdr):
    fp = b.u32()
    return "ack {0:08x}".format(fp), {"fingerprint": fp}


def _topics(b: _Buf):
    out = []
    for _ in range(b.u8()):
        topic = b.ptext()
        out.append({"topic": topic, "publisher": b.u16(), "ttl": b.u16()})
    return out


def _pubsub_control(b: _Buf, hdr):
    sub = b.u8()
    if sub in (0, 4):
        topics = _topics(b)
        name = "advertise" if sub == 0 else "topic announce"
        text = ", ".join("{0}@{1}".format(t["topic"], addr(t["publisher"])) for t in topics)
        return "{0}: {1}".format(name, text or "none"), {"topics": topics}
    if sub == 1:
        topic, lic, delivery = b.ptext(), b.u8(), b.u16()
        lic_name = LICENSE_CLASSES[lic] if lic < len(LICENSE_CLASSES) else str(lic)
        return ("subscribe {0} ({1})".format(topic, lic_name),
                {"topic": topic, "license": lic, "delivery": delivery})
    if sub == 2:
        topic = b.ptext()
        return "unsubscribe " + topic, {"topic": topic}
    if sub == 3:
        topic, ttl = b.ptext(), b.u8()
        return "discover {0} (ttl {1})".format(topic, ttl), {"topic": topic, "discoverTtl": ttl}
    return None


def _command(b: _Buf, hdr):
    cmd, req = b.u8(), b.u16()
    fields = {"command": cmd, "request": req}
    if cmd == 0x0B:
        method = b.u8()
        b.u8()  # flags
        path = b.ptext()
        query = b.ptext()
        body = b.text(b.left())
        fields.update({"method": INVOKE_METHODS.get(method, str(method)), "path": path, "query": query, "body": body})
        url = path + ("?" + query if query else "")
        return "invoke {0} {1} {2}".format(fields["method"], url, body).rstrip(), fields
    if cmd == 0x8B:
        status, flags = b.u16(), b.u8()
        body = b.text(b.left())
        notes = [n for bit, n in ((1, "truncated"), (2, "refused")) if flags & bit]
        fields.update({"status": status, "body": body})
        return "invoke reply {0}{1} {2}".format(status, " " + ",".join(notes) if notes else "", body).rstrip(), fields
    params = b.rest()
    names = {0x05: "status query", 0x07: "module enable", 0x08: "module disable", 0x0A: "time request",
             0x80: "ok", 0x81: "error", 0x82: "auth required", 0x8A: "time reply"}
    name = names.get(cmd, "command 0x{0:02X}".format(cmd))
    if cmd in (0x07, 0x08):
        arg = _text(params.split(b"\x00", 1)[0])
    elif cmd == 0x8A and len(params) >= 4:
        arg = str(int.from_bytes(params[:4], "big"))
    elif params and _printable(params):
        arg = _text(params)
    else:
        arg = params.hex()
    return "{0} #{1}{2}".format(name, req, " " + arg if arg else ""), fields


def _negotiate(b: _Buf, hdr):
    sub = b.u8()
    simple = {5: "results ack", 6: "combo ready", 8: "sweep done"}
    if sub in simple:
        return "negotiate " + simple[sub], {}
    if sub == 0:
        who, flags, chips, ver, start = b.u16(), b.u8(), b.u8(), b.u16(), b.u32()
        return "negotiate request from {0}".format(addr(who)), {"initiator": who, "table": ver}
    if sub == 1:
        who, chips, ver, start = b.u16(), b.u8(), b.u16(), b.u32()
        return "negotiate accept from {0}".format(addr(who)), {"responder": who, "table": ver}
    if sub == 2:
        who, reason = b.u16(), b.u8()
        reasons = ["busy", "cooldown", "table skew"]
        return ("negotiate reject from {0}: {1}".format(addr(who), reasons[reason] if reason < 3 else reason),
                {"responder": who, "reason": reason})
    if sub == 3:
        combo, seq, power = b.u16(), b.u8(), b.u8()
        return "negotiate test combo {0:04X} #{1} {2} dBm".format(combo, seq, power), {"testCombo": combo}
    if sub == 4:
        results = []
        for _ in range(b.u8()):
            results.append({"combo": b.u16(), "rssi": b.s8(), "snr": b.s8() / 4})
        text = ", ".join("{0:04X} {1}dBm".format(r["combo"], r["rssi"]) for r in results)
        return "negotiate results: " + (text or "none"), {"results": results}
    if sub == 7:
        sweeper, peer, ms = b.u16(), b.u16(), b.u16()
        return "sweep busy {0}<->{1} {2} ms".format(addr(sweeper), addr(peer), ms), {}
    return None


def _transport(b: _Buf, hdr):
    sub = b.u8()
    if sub in (0, 1):
        topic, circuit, delivery = b.ptext(), b.u16(), b.u16()
        name = "request" if sub == 0 else "accept"
        return "circuit {0} {1} #{2}".format(name, topic, circuit), {"topic": topic, "circuit": circuit}
    if sub == 2:
        circuit, initiator = b.u16(), b.u16()
        return "circuit close #{0}".format(circuit), {"circuit": circuit}
    if sub == 3:
        circuit, initiator = b.u16(), b.u16()
        data = b.rest()
        return "circuit data #{0} {1}".format(circuit, _render_cbor_or_hex(data)), {"circuit": circuit}
    if sub == 4:
        topic, delivery = b.ptext(), b.u16()
        return "circuit discover " + topic, {"topic": topic}
    if sub == 5:
        req, orig, hold, ts = b.u16(), b.u16(), b.u16(), b.u24()
        return "placement ping #{0}".format(req), {}
    if sub == 6:
        req, resp, orig, rssi, snr, ts = b.u16(), b.u16(), b.u16(), b.s8(), b.s8(), b.u24()
        return "placement pong #{0} {1} dBm, SNR {2} dB".format(req, rssi, snr), {"rssi": rssi, "snr": snr}
    if sub == 7:
        req, orig = b.u16(), b.u16()
        return "neighbour query #{0}".format(req), {}
    if sub == 8:
        req, resp, orig = b.u16(), b.u16(), b.u16()
        peers = []
        for _ in range(b.u8()):
            peers.append({"addr": b.u16(), "rssi": b.s8(), "snr": b.s8(), "quality": b.u8()})
        text = ", ".join("{0} {1}dBm".format(addr(p["addr"]), p["rssi"]) for p in peers)
        return "neighbours: " + (text or "none"), {"neighbours": peers}
    if sub == 9:
        req, orig, target, seq, total, flags = b.u16(), b.u16(), b.u16(), b.u16(), b.u16(), b.u8()
        return "survey ping {0}/{1} to {2}".format(seq, total, addr(target)), {}
    if sub == 10:
        req, resp, orig, seq, rssi, snr4, flags = b.u16(), b.u16(), b.u16(), b.u16(), b.s8(), b.s8(), b.u8()
        return "survey pong {0} {1} dBm, SNR {2} dB".format(seq, rssi, snr4 / 4), {"rssi": rssi, "snr": snr4 / 4}
    return None


def _courier_payload(raw: bytes) -> str:
    return raw.decode("ascii") if raw and _printable(raw) else raw.hex()


def _courier(b: _Buf, hdr):
    # Firmware only accepts unicast COURIER behind the version-1 wrapper
    if "nextHop" not in hdr:
        return None
    sub = b.u8()
    if sub == 0:
        sink, origin, seq, flags = b.u16(), b.u16(), b.u32(), b.u8()
        data = b.rest()
        return ("courier record {0}#{1} {2}".format(addr(origin), seq, _courier_payload(data)),
                {"sink": sink, "origin": origin, "recordSeq": seq})
    if sub == 1:
        origin, seq, sink = b.u16(), b.u32(), b.u16()
        return "courier receipt {0}#{1}".format(addr(origin), seq), {"origin": origin, "recordSeq": seq}
    if sub == 2:
        origin, sink, mark, window = b.u16(), b.u16(), b.u32(), b.u64()
        return "courier receipt {0} up to #{1}".format(addr(origin), mark), {"origin": origin, "watermark": mark}
    if sub == 3:
        sink, origin = b.u16(), b.u16()
        records = []
        for _ in range(b.u8()):
            seq = b.u32()
            records.append({"seq": seq, "data": _courier_payload(b.take(b.u8()))})
        text = ", ".join("#{0} {1}".format(r["seq"], r["data"]) for r in records)
        return "courier bundle {0}: {1}".format(addr(origin), text), {"origin": origin, "records": records}
    return None


def _render_value(v) -> str:
    if isinstance(v, bytes):
        return v.hex()
    if isinstance(v, str):
        return clean(v)
    if isinstance(v, float):
        return "{0:g}".format(v)
    if isinstance(v, list):
        return "[" + ", ".join(_render_value(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join("{0}: {1}".format(_render_value(k), _render_value(x)) for k, x in v.items()) + "}"
    if v is None:
        return "null"
    if v is True or v is False:
        return str(v).lower()
    return str(v)


def _render_cbor_or_hex(raw: bytes) -> str:
    try:
        return _render_value(cbor.loads(raw))
    except cbor.CborError:
        return raw.hex()


# Sensor block items by bit: (field name, expected type)
SENSOR_ITEMS = {
    0: ("chipTemp", int), 1: ("pmuTemp", int), 2: ("airTemp", int), 3: ("imuTemp", int),
    4: ("radioTemp", int), 5: ("humidity", int), 6: ("pressure", int), 7: ("vbus", int),
    8: ("vsys", int), 9: ("radioVcc", int), 10: ("tilt", int), 11: ("heading", int),
    12: ("sensorFlags", list), 13: ("sdState", int), 14: ("sdFree", int), 15: ("sats", int),
    16: ("position", bytes),
}


def _sensor_block(block, fields):
    """Decode a sensor block [ver, detected, valid, items...] into fields; return text parts."""
    # Same acceptance rules as the firmware: version 1, valid a subset of
    # detected, exactly one item per valid bit. Anything else is not a block.
    if not isinstance(block, list) or len(block) < 3 or block[0] != 1:
        return None
    detected, valid = block[1], block[2]
    if not _int(detected) or not _int(valid) or valid < 0 or valid & ~detected:
        return None
    if len(block) != 3 + bin(valid).count("1"):
        return None
    parts = []
    items = iter(block[3:])
    for bit in range(valid.bit_length()):
        if not valid & (1 << bit):
            continue
        item = next(items)
        if bit not in SENSOR_ITEMS:
            continue
        name, kind = SENSOR_ITEMS[bit]
        if not (_int(item) if kind is int else isinstance(item, kind)):
            return None
        if bit == 2:
            fields[name] = item
            parts.append("air {0}C".format(item))
        elif bit == 5:
            fields[name] = item
            parts.append("{0}%RH".format(item))
        elif bit == 6:
            fields[name] = item / 10
            parts.append("{0:.1f} hPa".format(item / 10))
        elif bit == 11:
            fields[name] = item * 2
        elif bit == 15:
            fields[name] = item
            parts.append("{0} sats".format(item))
        elif bit == 16:
            if len(item) < 9:
                return None
            lat = int.from_bytes(item[0:4], "big", signed=True) / 1e7
            lon = int.from_bytes(item[4:8], "big", signed=True) / 1e7
            if -90 <= lat <= 90 and -180 <= lon <= 180:
                fields["lat"], fields["lon"] = lat, lon
                fields["fixAge"] = FIX_AGES[item[8]] if item[8] < len(FIX_AGES) else "old"
                parts.append("pos {0:.5f},{1:.5f}".format(lat, lon))
        else:
            fields[name] = item
    return parts


def _health(arr, fields):
    """Render a health array (topic h:<addr>); returns text or None if not a health shape."""
    # Firmware accepts 8 (Lite), 10 (Full) or 11+ elements
    if not isinstance(arr, list) or not (len(arr) in (8, 10) or len(arr) >= 11):
        return None
    if not all(_int(x) and x >= 0 for x in arr[:len(arr) if len(arr) < 10 else 10]):
        return None
    up, score, heap, rl, nbrs, phantoms, fwd, reset = arr[:8]
    fields.update({"uptime": up, "health": score, "heap": heap, "neighbours": nbrs, "forwarded": fwd,
                   "runLevel": _name(RUN_LEVELS, rl), "reset": _name(RESET_REASONS, reset)})
    parts = ["health {0}".format(score), "up {0}h{1:02d}m".format(up // 3600, up % 3600 // 60),
             fields["runLevel"], "{0} nbrs".format(nbrs), "heap {0}K".format(heap)]
    if len(arr) > 11 and _int(arr[11]):
        fields["temp"] = arr[11]
        parts.append("{0}C".format(arr[11]))
    if len(arr) > 13 and _int(arr[12]) and arr[12] > 0 and _int(arr[13]) and arr[13] >= 0:
        fields["battery"] = arr[12]
        fields["batteryPct"] = arr[13] & 0x7F
        parts.append("batt {0}mV {1}%{2}".format(arr[12], arr[13] & 0x7F, "?" if arr[13] & 0x80 else ""))
    if len(arr) > 10 and isinstance(arr[10], list):
        edges = [e for e in arr[10] if isinstance(e, list) and len(e) >= 4 and all(_int(x) for x in e[:4])]
        fields["edges"] = [{"addr": e[0], "rssi": e[1], "snr": e[2], "quality": e[3]} for e in edges]
    if len(arr) > 14:
        sensors = _sensor_block(arr[14], fields)
        if sensors is not None:
            parts += sensors
    return ", ".join(parts)


def _data(b: _Buf, hdr):
    topic = b.ptext()
    raw = b.rest()
    fields = {"topic": topic}
    try:
        value = cbor.loads(raw)
    except cbor.CborError:
        return "{0}: {1}".format(topic, raw.hex()), fields
    text = None
    if SENSOR_TOPIC.match(topic):
        if isinstance(value, list) and len(value) == 2 and value[0] == 1 and value[0] is not True:
            sensors = _sensor_block(value[1], fields)
            if sensors is not None:
                text = ", ".join(sensors) or "sensors: none valid"
    elif HEALTH_TOPIC.match(topic):
        text = _health(value, fields)
    if text is None:
        text = _render_value(value)
        fields["value"] = value
    return "{0}: {1}".format(topic, text), fields


DECODERS = {
    DATA: _data, ROUTING: _routing, ADDRESS_CLAIM: _address_claim, ADDRESS_CONFLICT: _address_conflict,
    NEGOTIATE: _negotiate, PUBSUB_CONTROL: _pubsub_control, ID_BEACON: _id_beacon, ACK: _ack,
    TIME_SYNC: _time_sync, COMMAND: _command, TRANSPORT: _transport, COURIER: _courier,
    TIME_REQUEST: _time_request, NODE_INFO: _node_info, ROUTE_ANNOUNCE: _route_announce,
}


def _header(raw: bytes, old: bool):
    src = int.from_bytes(raw[2:4], "big")
    dst = int.from_bytes(raw[4:6], "big")
    via = int.from_bytes(raw[6:8], "big")
    if old:
        ptype, flags, ttl, seq = raw[8] & 0x0F, raw[8] & 0xF0, raw[9], int.from_bytes(raw[10:12], "big")
    else:
        ptype, flags, ttl, seq = raw[8], raw[9] & 0xF0, raw[10], int.from_bytes(raw[11:13], "big")
    return {"src": src, "dst": dst, "via": via, "type": ptype,
            "typeName": TYPE_NAMES[ptype] if ptype < len(TYPE_NAMES) else "TYPE{0}".format(ptype),
            "flags": flags, "ttl": ttl, "seq": seq}


HEADER_KEYS = ("format", "length", "src", "dst", "via", "type", "typeName", "flags", "ttl", "seq", "oldType")


def _payload(out: dict, payload: bytes):
    """Decode the payload into out; anything malformed is shown as hex."""
    try:
        _payloadPrefixes(out, payload)
    except Exception as e:
        # Should not happen: a decoder bug must not lose the frame
        out["summary"] = payload.hex() or "(empty)"
        out["undecoded"] = True
        out["error"] = repr(e)
    out["summary"] = clean(out["summary"])


def _payloadPrefixes(out: dict, payload: bytes):
    """Strip link-layer and next-hop prefixes, then decode by type into out."""
    b = _Buf(payload)
    ptype, flags = out["type"], out["flags"]
    try:
        if flags & FLAG_LINK_LAYER:
            ll = b.u8()
            out["llSeq"] = b.u8()
            if ll & LL_SWITCH:
                out["combo"] = b.u16()
            if ll & LL_ACK:
                out["summary"] = "link ack #{0}".format(out["llSeq"])
                if b.left():
                    out["trailing"] = b.rest().hex()
                return
            if ll & LL_RELIABLE:
                out["reliable"] = True
    except Truncated:
        out["summary"] = payload.hex() or "(empty)"
        out["undecoded"] = True
        return
    if out["dst"] != BROADCAST and ptype in WRAPPED_TYPES and b.left() >= 3 and b.data[b.pos] == 1:
        b.u8()
        out["nextHop"] = b.u16()
    if flags & FLAG_COMPRESSED:
        out["summary"] = "compressed: " + b.rest().hex()
        return
    decoder = DECODERS.get(ptype)
    result = None
    if decoder is not None:
        try:
            result = decoder(b, out)
        except Truncated:
            result = None
        except Refused as e:
            out["summary"] = "refused ({0}): {1}".format(e.reason, payload.hex() or "(empty)")
            out["undecoded"] = True
            out["refused"] = e.reason
            return
    if result is None:
        out["summary"] = payload.hex() or "(empty)"
        out["undecoded"] = True
        return
    summary, fields = result
    # Payload fields never replace header fields
    out.update({k: v for k, v in fields.items() if k not in HEADER_KEYS})
    if b.left():
        out["trailing"] = b.rest().hex()
        summary += " (+{0} bytes)".format(len(out["trailing"]) // 2)
    out["summary"] = summary


def decodeFrame(raw) -> dict:
    """Decode one LoRa payload (bytes-like). Never raises."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        return {"length": 0, "format": "unknown", "summary": ""}
    raw = bytes(raw)
    out = {"length": len(raw)}
    if len(raw) < OLD_HEADER_LEN + 2 or raw[:2] != MAGIC:
        out.update({"format": "unknown", "summary": raw.hex()})
        return out
    want = int.from_bytes(raw[-2:], "big")
    body = raw[:-2]
    if crc16(body, CRC_INIT) == want and len(raw) >= HEADER_LEN + 2:
        out["format"] = "1.0"
        out.update(_header(raw, old=False))
        if out["type"] in RETIRED_TYPES:
            out["oldType"] = True
        _payload(out, body[HEADER_LEN:])
    elif crc16(body, OLD_CRC_INIT) == want:
        out["format"] = "pre-1.0"
        out.update(_header(raw, old=True))
        _payload(out, body[OLD_HEADER_LEN:])
    else:
        out.update({"format": "bad-crc", "summary": raw.hex()})
    return out


def formatFrame(frame: dict) -> str:
    """One line for the messages panel."""
    if frame.get("format") in ("1.0", "pre-1.0"):
        line = "{0}>{1} {2}: {3}".format(addr(frame["src"]), addr(frame["dst"]), frame["typeName"], frame["summary"])
        if frame["via"] != frame["src"]:
            line = "{0}>{1} via {2} {3}: {4}".format(addr(frame["src"]), addr(frame["dst"]), addr(frame["via"]),
                                                      frame["typeName"], frame["summary"])
        if frame["format"] == "pre-1.0" or frame.get("oldType"):
            line += " [old format]"
        return line
    return "{0} frame: {1}".format(frame.get("format", "unknown"), frame.get("summary", ""))
