from dataclasses import dataclass, field
from enum import IntEnum, IntFlag
from pathlib import Path
from typing import Self
import lzma

from .parser import Parser

EXPECTED_MAGIC = 0x1A414749
CHUNK_SIZE = 0x8000


class IGA_Compression(IntEnum):
    LZMA = 0x20
    NONE = 0xFF


class IGA_Flags(IntFlag):
    HASH_CASE_INSENSITIVE = 1 << 0  # path lowercased before hashing
    HASH_FILENAME_ONLY = 1 << 1  # only file name + extension hashed, no directories


@dataclass
class _IGA_FileDescriptor:
    startOffset: int = field()
    uncompressedSize: int = field()
    mode: int = field()

    @property
    def compression(self) -> IGA_Compression:
        return IGA_Compression(self.mode >> 24)

    @property
    def chunkIndex(self) -> int:
        return self.mode & 0xFFFFFF

    @property
    def chunkCount(self) -> int:
        return -(-self.uncompressedSize // CHUNK_SIZE)


@dataclass
class IGA:
    data: bytes = field(repr=False)
    version: int
    chunkAlignment: int
    flags: IGA_Flags
    names: list[str]
    fileDescriptors: list[_IGA_FileDescriptor]
    chunkInfo32: list[int]
    chunkInfo16: list[int]
    chunkInfo8: list[int]

    @classmethod
    def load(cls, data: bytes) -> Self:
        parser = Parser(data, "b")

        parser.setEndianess(parser.detectEndianess(EXPECTED_MAGIC))

        version = parser.readUint32()  # +0x04

        if version not in [0x08]:
            raise NotImplementedError(f"IGA version {version} maybe unsupported")

        _tocSize = parser.readUint32()  # 0x34 + tocSize = end of toc

        fileCount = parser.readUint32()

        chunkAlignment = parser.readUint32()

        _hashSearchDivider = parser.readBytes(4)  # 0xFFFFFFFF // numFiles
        _hashSearchSlop = parser.readBytes(4)

        nametable_offset = parser.readUint32()
        _nametable_size = parser.readUint32()

        chunkInfo32Count = parser.readUint32()
        chunkInfo16Count = parser.readUint32()
        chunkInfo8Count = parser.readUint32()
        flags = IGA_Flags(parser.readUint32())

        _nameHashes = [parser.readUint32() for _ in range(fileCount)]

        fileDescriptors = [
            _IGA_FileDescriptor(
                parser.readUint32(),
                parser.readUint32(),
                parser.readUint32(),
            )
            for _ in range(fileCount)
        ]

        chunkInfo32 = [parser.readUint32() for _ in range(chunkInfo32Count)]
        chunkInfo16 = [parser.readUint16() for _ in range(chunkInfo16Count)]
        chunkInfo8 = [parser.readUint8() for _ in range(chunkInfo8Count)]

        names = []
        for i in range(fileCount):
            parser.offset = nametable_offset + 4 * i
            p = nametable_offset + parser.readUint32()
            names.append(data[p : data.index(b"\0", p)].decode("ascii"))

        return cls(
            data,
            version,
            chunkAlignment,
            flags,
            names,
            fileDescriptors,
            chunkInfo32,
            chunkInfo16,
            chunkInfo8,
        )

    def _chunkTable(self, fd: _IGA_FileDescriptor) -> tuple[list[int], int]:
        sectors = fd.chunkCount * (CHUNK_SIZE // self.chunkAlignment) + 1
        if sectors <= 0x80:
            return self.chunkInfo8, 8
        if sectors <= 0x8000:
            return self.chunkInfo16, 16
        return self.chunkInfo32, 32

    def readFile(self, index: int) -> bytes:
        fd = self.fileDescriptors[index]

        p = Parser(self.data, "little")
        p.offset = fd.startOffset

        if fd.compression == IGA_Compression.NONE:
            return p.readBytes(fd.uncompressedSize)

        table, bits = self._chunkTable(fd)
        isCompressed = 1 << (bits - 1)
        entries = table[fd.chunkIndex : fd.chunkIndex + fd.chunkCount + 1]

        out = bytearray()
        for entry in entries[:-1]:  # last entry = end sector
            want = min(CHUNK_SIZE, fd.uncompressedSize - len(out))

            p.offset = (
                fd.startOffset + (entry & (isCompressed - 1)) * self.chunkAlignment
            )

            if entry & isCompressed:
                compSize = p.readUint16()
                props = p.readBytes(5)
                payload = p.readBytes(compSize)

                out += lzma.decompress(
                    props + want.to_bytes(8, "little") + payload,
                    format=lzma.FORMAT_ALONE,
                )
            else:
                out += p.readBytes(want)

        return bytes(out)

    def extractAll(self, directory: Path | str) -> None:
        outDir = Path(directory)

        for i, name in enumerate(self.names):
            rel = (
                name[2:] if len(name) > 1 and name[1] == ":" else name
            )  # C:\game\data.bld becomes \game\data.bld

            path = outDir / rel.replace("\\", "/").lstrip(
                "/"
            )  # \game\data.bld -> game/data.bld

            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(self.readFile(i))

    def getIndexFromName(self, name: str) -> int | None:
        for i, n in enumerate(self.names):
            if n == name:
                return i
        return None
 
    def fileByName(self, name: str) -> bytes:
        idx = self.getIndexFromName(name)
        if idx is None:
            raise ValueError(f"Archive does not contain a file named {name}") 
        return self.readFile(idx)


def read_iga(filename: Path | str) -> IGA:
    with open(filename, "rb") as f:
        return IGA.load(f.read())
