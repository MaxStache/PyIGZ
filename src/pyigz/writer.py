import struct
from io import BytesIO
from typing import Any


class Writer:
    f: BytesIO

    def __init__(self, endian: str = "little"):
        self.f = BytesIO()
        self.setEndianess(endian)

    def setEndianess(self, endian: str = "little"):
        if endian in ("little", "l", "<"):
            self.endian = "<"
        elif endian in ("big", "b", ">"):
            self.endian = ">"
        else:
            raise ValueError("endian must be 'little,l,<' or 'big,b,>' ")

    # -------------------------
    # Core helpers
    # -------------------------

    def _write(self, fmt: str, val: Any) -> bytes:
        data = struct.pack(fmt, val)
        self.f.write(data)

        return data

    def _writeE(self, fmt: str, val: Any) -> bytes:
        return self._write(f"{self.endian}{fmt}", val)

    def tell(self) -> int:
        return self.f.tell()

    def writeBytes(self, data: bytes) -> bytes:
        self.f.write(data)
        return data

    def toBytes(self) -> bytes:
        return self.f.getvalue()

    # -------------------------
    # Integer writes
    # -------------------------

    def writeUint8(self, v: int):
        return self._writeE(self.endian + "B", v)

    def writeInt8(self, v: int):
        return self._writeE(self.endian + "b", v)

    def writeUint16(self, v: int):
        return self._writeE("H", v)

    def writeInt16(self, v: int):
        return self._writeE("h", v)

    def writeUint32(self, v: int):
        return self._writeE("I", v)

    def writeInt32(self, v: int):
        return self._writeE("i", v)

    def writeUint64(self, v: int):
        return self._writeE("Q", v)

    def writeInt64(self, v: int):
        return self._writeE("q", v)

    # -------------------------
    # Floating point
    # -------------------------

    def writeFloat(self, v: float):
        return self._writeE("f", v)

    def writeFloat16(self, v: float):
        return self._writeE("e", v)

    def writeDouble(self, v: float):
        return self._writeE("d", v)

    def writeCString(self, v: str, encoding="latin-1") -> bytes:
        raw = v.encode(encoding)

        if b"\0" in raw:
            raise ValueError("String contains embedded null byte")

        raw += b"\0"

        self.writeBytes(raw)

        return raw