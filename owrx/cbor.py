#
# Minimal CBOR (RFC 8949) decoder, read-only, no external dependencies.
#
# Covers what small embedded encoders emit: integers, byte and text strings
# (definite and indefinite length), arrays, maps, tags, simple values, and
# half/single/double floats. Raises CborError on malformed or truncated input.
#

import struct


class CborError(Exception):
    pass


class CborTag:
    def __init__(self, tag: int, value):
        self.tag = tag
        self.value = value

    def __eq__(self, other):
        return isinstance(other, CborTag) and self.tag == other.tag and self.value == other.value

    __hash__ = None

    def __repr__(self):
        return "CborTag({0}, {1!r})".format(self.tag, self.value)


class CborUndefined:
    def __repr__(self):
        return "undefined"


UNDEFINED = CborUndefined()
_BREAK = object()
MAX_DEPTH = 32


def _half(value: int) -> float:
    sign = -1.0 if value & 0x8000 else 1.0
    exp  = (value >> 10) & 0x1F
    frac = value & 0x3FF
    if exp == 0:
        return sign * frac * 2.0 ** -24
    if exp == 31:
        return sign * float("inf") if frac == 0 else float("nan")
    return sign * (1 + frac / 1024.0) * 2.0 ** (exp - 15)


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos  = 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise CborError("truncated at offset {0}".format(self.pos))
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def argument(self, info: int):
        if info < 24:
            return info
        if info == 24:
            return self.take(1)[0]
        if info == 25:
            return int.from_bytes(self.take(2), "big")
        if info == 26:
            return int.from_bytes(self.take(4), "big")
        if info == 27:
            return int.from_bytes(self.take(8), "big")
        if info == 31:
            return None
        raise CborError("reserved additional info {0}".format(info))

    def item(self, depth: int = 0):
        if depth > MAX_DEPTH:
            raise CborError("nesting too deep")
        initial = self.take(1)[0]
        major   = initial >> 5
        info    = initial & 0x1F

        if major == 7:
            if info < 20:
                return CborTag(-1, info)  # unassigned simple value
            if info == 20:
                return False
            if info == 21:
                return True
            if info == 22:
                return None
            if info == 23:
                return UNDEFINED
            if info == 24:
                value = self.take(1)[0]
                if value < 32:
                    raise CborError("two-byte simple value {0}".format(value))
                return CborTag(-1, value)
            if info == 25:
                return _half(int.from_bytes(self.take(2), "big"))
            if info == 26:
                return struct.unpack(">f", self.take(4))[0]
            if info == 27:
                return struct.unpack(">d", self.take(8))[0]
            if info == 31:
                return _BREAK
            raise CborError("reserved simple value {0}".format(info))

        arg = self.argument(info)
        if arg is None and major not in (2, 3, 4, 5):
            raise CborError("indefinite length on major type {0}".format(major))

        if major == 0:
            return arg
        if major == 1:
            return -1 - arg
        if major == 6:
            if arg is None:
                raise CborError("indefinite tag")
            value = self.item(depth + 1)
            if value is _BREAK:
                raise CborError("break inside tag")
            return CborTag(arg, value)

        if major in (2, 3):
            if arg is None:
                # Chunks must be definite-length strings of the same major type
                chunks = []
                while True:
                    if self.pos < len(self.data) and self.data[self.pos] == 0xFF:
                        self.pos += 1
                        break
                    head = self.take(1)[0]
                    if head >> 5 != major or head & 0x1F == 31:
                        raise CborError("bad chunk in indefinite string")
                    self.pos -= 1
                    chunks.append(self.item(depth + 1))
                return b"".join(chunks) if major == 2 else "".join(chunks)
            raw = self.take(arg)
            if major == 2:
                return raw
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                raise CborError("invalid UTF-8 in text string")

        if major == 4:
            out = []
            while arg is None or len(out) < arg:
                value = self.item(depth + 1)
                if value is _BREAK:
                    if arg is not None:
                        raise CborError("unexpected break")
                    break
                out.append(value)
            return out

        if major == 5:
            out = {}
            count = 0
            while arg is None or count < arg:
                key = self.item(depth + 1)
                if key is _BREAK:
                    if arg is not None:
                        raise CborError("unexpected break")
                    break
                value = self.item(depth + 1)
                if value is _BREAK:
                    raise CborError("break inside map pair")
                try:
                    hash(key)
                except TypeError:
                    # Arrays, maps or tags used as keys: keep them readable
                    key = repr(key)
                out[key] = value
                count += 1
            return out

        raise CborError("unknown major type {0}".format(major))


def loads(data: bytes):
    """Decode exactly one CBOR item; trailing bytes are an error."""
    item, used = loads_prefix(data)
    if used != len(data):
        raise CborError("{0} trailing bytes".format(len(data) - used))
    return item


def loads_prefix(data: bytes):
    """Decode one CBOR item from the start of data; return (item, bytes used)."""
    reader = _Reader(bytes(data))
    item = reader.item()
    if item is _BREAK:
        raise CborError("unexpected break")
    return item, reader.pos
