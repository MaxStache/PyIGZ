import struct
import uuid
from typing import Any, Literal


class Parser:
    def __init__(self, data: bytes, endian: str = "little"):
        self.data = data
        self.offset = 0

        self.setEndianess(endian)

    def setEndianess(self, endian: str = "little"):
        if endian == "little" or endian == "l" or endian == "<":
            self.endian = "<"
        elif endian == "big" or endian == "b" or endian == ">":
            self.endian = ">"
        else:
            raise ValueError("endian must be 'little', 'l' or 'big','b' ")

    # -------------------------
    # Core helpers
    # -------------------------

    def _peek(self, fmt: str) -> Any:
        size = struct.calcsize(fmt)
        if self.offset + size > len(self.data):
            raise EOFError("Attempt to peek past end of buffer")

        value = struct.unpack_from(fmt, self.data, self.offset)[0]
        return value
    
    def _read(self, fmt: str) -> Any:
        size = struct.calcsize(fmt)
        if self.offset + size > len(self.data):
            raise EOFError("Attempt to read past end of buffer")

        value = struct.unpack_from(fmt, self.data, self.offset)[0]
        self.offset += size
        return value

    def _readTuple(self, fmt: str) -> tuple[Any, ...]:
        size = struct.calcsize(fmt)
        if self.offset + size > len(self.data):
            raise EOFError("Attempt to read past end of buffer")

        value = struct.unpack_from(fmt, self.data, self.offset)
        self.offset += size
        return value

    def read(self, size: int) -> bytes:
        if self.offset + size > len(self.data):
            return b""

        chunk = self.data[self.offset : self.offset + size]
        self.offset += size
        return chunk

    def readAt(self, offset: int, size: int) -> bytes:
        if offset + size > len(self.data):
            return b""

        chunk = self.data[offset : offset + size]
        return chunk

    def seek(self, offset: int):
        if offset < 0 or offset > len(self.data):
            raise ValueError("Invalid seek offset")
        self.offset = offset

    def tell(self) -> int:
        return self.offset

    def remaining(self) -> int:
        return len(self.data) - self.offset

    def readRemaining(self) -> bytes:
        return self.read(self.remaining())

    def skip(self, size: int):
        self.seek(self.offset + size)

    def canRead(self, size: int) -> bool:
        return self.offset + size <= len(self.data)

    # -------------------------
    # Integer reads
    # -------------------------

    def readBool(self) -> bool:
        return self._read(self.endian + "?")

    def readUint8(self) -> int:
        return self._read(self.endian + "B")

    def readInt8(self):
        return self._read(self.endian + "b")

    def readUint16(self):
        return self._read(self.endian + "H")

    def readInt16(self):
        return self._read(self.endian + "h")

    def readUint32(self):
        return self._read(self.endian + "I")

    def peekUint32(self):
        return self._peek(self.endian + "I")

    def readInt32(self):
        return self._read(self.endian + "i")

    def readUint64(self):
        return self._read(self.endian + "Q")

    def readInt64(self):
        return self._read(self.endian + "q")

    # -------------------------
    # Floating point
    # -------------------------

    def readFloat(self):
        return self._read(self.endian + "f")

    def readFloat16(self):
        return self._read(self.endian + "e")

    def readDouble(self):
        return self._read(self.endian + "d")

    # -------------------------
    # Raw / strings
    # -------------------------

    def readBytes(self, size: int) -> bytes:
        if self.offset + size > len(self.data):
            raise EOFError("Attempt to read past end of buffer")

        b = self.data[self.offset : self.offset + size]
        self.offset += size
        return b

    def readCString(self, encoding="latin-1") -> str:
        start = self.offset
        while self.offset < len(self.data) and self.data[self.offset] != 0:
            self.offset += 1

        if self.offset >= len(self.data):
            raise EOFError("Unterminated C string")

        s = self.data[start : self.offset].decode(encoding)
        self.offset += 1  # skip null byte
        return s

    def readPaddedCString(self, alignment=4, encoding="latin-1") -> str:
        start = self.offset
        s = self.readCString(encoding)
        byte_length = self.offset - start  # actual bytes consumed including null byte
        remainder = byte_length % alignment
        if remainder:
            self.offset += alignment - remainder
        return s

    def readString(self, length: int, encoding="latin-1") -> str:
        b = self.readBytes(length)
        return b.decode(encoding)

    def readGUID(self):
        guid_bytes = self.readBytes(16)

        if self.endian == ">":
            return uuid.UUID(bytes=guid_bytes)
        else:
            return uuid.UUID(bytes_le=guid_bytes)

    def clone(self):
        """Creates a new Parser with same data and endianess"""
        return Parser(self.data, self.endian)

    def detectEndianess(
        self,
        magic: int,
        size: int = 4,
    ) -> Literal["little", "big"]:
        raw = self.readBytes(size)

        is_little = int.from_bytes(raw, "little") == magic
        is_big = int.from_bytes(raw, "big") == magic

        if is_little and is_big:
            raise ValueError(
                f"Magic 0x{magic:0{size * 2}X} is symmetric; endianness is ambiguous"
            )
        if is_little:
            return "little"
        if is_big:
            return "big"

        raise ValueError(
            f"Magic mismatch: expected 0x{magic:0{size * 2}X}, got {raw.hex(' ').upper()}"
        )

    def at(self, pos: int) -> "Parser":
        self.seek(pos)
        return self