from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import TYPE_CHECKING, ClassVar

from ..parser import Parser
from ..writer import Writer

from .constants import EXPECTED_MAGIC

if TYPE_CHECKING:
    from .igz import IGZ


class IGZ_FIXUP_Tag(IntEnum):
    TMET = 0x00  # type names                       body: char[] × count
    TSTR = 0x01  # string pool for EXNM             body: char[] × count
    EXID = 0x02  # imports                          body: IGZ_Import[count]
    EXNM = 0x03  # named references                 body: IGZ_NamedRef[count]
    RVTB = 0x05  # object list                      body: packed
    ROFS = 0x06  # pointer fields                   body: packed
    REXT = 0x07  # import-handle fields             body: packed
    ROOT = 0x08  # root object                      body: IGZ_Ref
    TMHN = 0x0A  # memory blocks                    body: IGZ_MemBlock[count]
    RMHN = 0x0B  # memory-block index fields        body: packed
    MTSZ = 0x0C  # type sizes                       body: [count]
    RSTR = 0x0E  # string-ref fields                body: packed
    RPID = 0x0F  # memory-ref size-word fields      body: packed
    RNEX = 0x10  # class-number fields              body: packed


class _IGZ_RefType(Enum):
    NULL = 0
    IMPORT = 1
    REF = 2


@dataclass
class _IGZ_Reference:
    ref: int = 0x00  # encoded (section << 24) | offset
    type: _IGZ_RefType = _IGZ_RefType.NULL
    filePos: int = 0x00  # absolute position in the file
    typeName: str = ""
    size: int = 0x0

    importData: tuple[int, int] | None = None  # only set if  type == IMPORT

    @classmethod
    def unpack(cls, data: int, file: "IGZ"):
        obj = cls(data, _IGZ_RefType.NULL, 0, "", 0)

        if data == 0:
            obj.type = _IGZ_RefType.NULL
            return obj

        if data & 0x80000000:  # import handle -> EXID
            obj.type = _IGZ_RefType.IMPORT

            assert file.fixups != None

            imp_fx = file.fixups.imports
            assert imp_fx
            obj.importData = imp_fx.imports[data & 0x7FFFFFFF]
            # print(f"<import {nameHash:#010x} ns {nsHash:#010x}>")
            return obj

        obj.type = _IGZ_RefType.REF

        sec = data >> 24
        off = data & 0xFFFFFF

        obj.filePos = file.sections[sec + 1].offset + off
        return obj

    def pack(self, file: "IGZ") -> int:
        if self.type == _IGZ_RefType.NULL:
            return 0

        if self.type == _IGZ_RefType.IMPORT:
            assert file.fixups != None
            imp_fx = file.fixups.imports
            assert imp_fx
            assert self.importData != None

            if self.ref & 0x80000000:
                idx = self.ref & 0x7FFFFFFF
                if idx < len(imp_fx.imports) and imp_fx.imports[idx] == self.importData:
                    return self.ref

            return 0x80000000 | imp_fx.imports.index(self.importData)

        # REF
        if self.ref and not self.ref & 0x80000000:
            sec = self.ref >> 24
            if (
                sec + 1 < len(file.sections)
                and file.sections[sec + 1].offset + (self.ref & 0xFFFFFF)
                == self.filePos
            ):
                return self.ref

        return file.serializeOffset(self.filePos)


def _nibbles(data: bytes):
    """Yields nibbles of one byte at a time, first low"""
    for byte in data:
        yield byte & 0xF
        yield byte >> 4


def unpack_compressed_offsets(body: bytes, count: int) -> list[int]:
    """PURE MAGIC."""
    out, prev = [], 0
    nibbles = _nibbles(body)

    for _ in range(count):
        value = shift = 0

        while True:
            nib = next(nibbles)
            value |= (nib & 7) << shift
            shift += 3
            if not nib & 8:
                break

        prev += value * 4 + 4

        out.append(prev)

    return out


def pack_compressed_offsets(offsets: list[int]) -> bytes:
    nibbles: list[int] = []
    prev = 0

    for off in offsets:
        delta = off - prev
        if delta < 4 or delta % 4:
            raise ValueError(
                f"offset {off:#x} after {prev:#x} cannot be packed (must be increasing and 4-byte aligned)"
            )
        value = (delta - 4) // 4
        prev = off

        while True:
            nib = value & 7
            value >>= 3
            if value:
                nibbles.append(nib | 8)
            else:
                nibbles.append(nib)
                break

    if len(nibbles) % 2:
        nibbles.append(0)

    out = bytearray(
        nibbles[i] | (nibbles[i + 1] << 4) for i in range(0, len(nibbles), 2)
    )
    out += b"\x00" * (-len(out) % 4)
    return bytes(out)


@dataclass
class _IGZ_Fixup:
    tag: ClassVar[IGZ_FIXUP_Tag]
    unk04: int = 0
    unk08: int = 0
    count: int = 0

    _parse_bodySize: int = 0

    @property
    def headerSize(self):
        return 0x18

    def size(self, file: "IGZ"):
        return self.headerSize + len(self.writeBody(file))

    def parse(self, parser: Parser, file: "IGZ"):
        _readTag = IGZ_FIXUP_Tag(parser.readUint32())
        if _readTag != self.tag:
            raise ValueError(
                f"Read tag: {_readTag.name}, but class {self.__class__.__name__} is meant for reading a {self.tag.name} fixup"
            )

        self.unk04 = parser.readUint32()
        self.unk08 = parser.readUint32()
        self.count = parser.readUint32()
        _size = parser.readUint32()

        _headerSize = parser.readUint32()
        if _headerSize != 0x18:
            raise ValueError(f"read fixup header size is not 0x18: {_headerSize}")

        self._parse_bodySize = _size - _headerSize

    def writeBody(self, file: "IGZ") -> bytes:
        return b""

    def write(self, file: "IGZ") -> bytes:
        # WRITE HEADER
        buf = Writer()

        out = self.writeBody(file)

        buf.writeUint32(self.tag.value)
        buf.writeUint32(self.unk04)
        buf.writeUint32(self.unk08)
        buf.writeUint32(self.count)
        buf.writeUint32(
            len(out)
        )  # We could also call .size but it calls write again so its more expensive!
        buf.writeUint32(self.headerSize)
        buf.writeBytes(out)

        return buf.toBytes()


@dataclass
class _IGZ_FU_TSTR(_IGZ_Fixup):
    tag = IGZ_FIXUP_Tag.TSTR

    strings: list = field(default_factory=list)

    def parse(self, parser: Parser, file: "IGZ"):
        super().parse(parser, file)

        self.strings = [parser.readCString() for _ in range(self.count)]

    def writeBody(self, file: "IGZ") -> bytes:
        buf = Writer()

        for s in self.strings:
            buf.writeCString(s)

        return buf.toBytes()


@dataclass
class _IGZ_FU_TMET(_IGZ_Fixup):
    tag = IGZ_FIXUP_Tag.TMET

    typeNames: list = field(default_factory=list)

    def parse(self, parser: Parser, file: "IGZ"):
        super().parse(parser, file)

        self.typeNames = [parser.readCString() for _ in range(self.count)]

    def writeBody(self, file: "IGZ") -> bytes:
        buf = Writer()

        for s in self.typeNames:
            buf.writeCString(s)

        return buf.toBytes()


@dataclass
class _IGZ_FU_MTSZ(_IGZ_Fixup):
    tag = IGZ_FIXUP_Tag.MTSZ

    typeSizes: list = field(default_factory=list)

    def parse(self, parser: Parser, file: "IGZ"):
        super().parse(parser, file)

        self.typeSizes = [parser.readUint32() for _ in range(self.count)]

    def writeBody(self, file: "IGZ") -> bytes:
        buf = Writer()

        for s in self.typeSizes:
            buf.writeUint32(s)

        return buf.toBytes()


@dataclass
class _IGZ_FU_EXID(_IGZ_Fixup):
    tag = IGZ_FIXUP_Tag.EXID

    imports: list[tuple[int, int]] = field(default_factory=list)  # hash, type

    def parse(self, parser: Parser, file: "IGZ"):
        super().parse(parser, file)

        self.imports = [
            (parser.readUint32(), parser.readUint32()) for _ in range(self.count)
        ]

    def writeBody(self, file: "IGZ") -> bytes:
        buf = Writer()

        for im in self.imports:
            buf.writeUint32(im[0])
            buf.writeUint32(im[1])

        return buf.toBytes()


@dataclass
class _IGZ_FU_EXNM(_IGZ_Fixup):
    tag = IGZ_FIXUP_Tag.EXNM

    namedRefs: list[tuple[int, int]] = field(
        default_factory=list
    )  # nameIdx, nameSpaceIdx

    def parse(self, parser: Parser, file: "IGZ"):
        super().parse(parser, file)

        for _ in range(self.count):
            spaceIdx = parser.readUint32()
            nameIdx = parser.readUint32()
            self.namedRefs.append((nameIdx, spaceIdx))

    def writeBody(self, file: "IGZ") -> bytes:
        buf = Writer()

        for nr in self.namedRefs:
            buf.writeUint32(nr[0])
            buf.writeUint32(nr[1])

        return buf.toBytes()


@dataclass
class _IGZ_FU_TMHN(_IGZ_Fixup):
    tag = IGZ_FIXUP_Tag.TMHN

    memBlocks: list[tuple[int, int]] = field(default_factory=list)  # size, ref

    def parse(self, parser: Parser, file: "IGZ"):
        super().parse(parser, file)

        for _ in range(self.count):
            size = parser.readUint32()
            ref = parser.readUint32()
            self.memBlocks.append((size, ref))

    def writeBody(self, file: "IGZ") -> bytes:
        buf = Writer()

        for mb in self.memBlocks:
            buf.writeUint32(mb[0])
            buf.writeUint32(v=mb[1])

        return buf.toBytes()


@dataclass
class _IGZ_FU_ROOT(_IGZ_Fixup):
    tag = IGZ_FIXUP_Tag.ROOT

    root: _IGZ_Reference = field(default_factory=_IGZ_Reference)  # size, ref

    def parse(self, parser: Parser, file: "IGZ"):
        super().parse(parser, file)

        self.root = _IGZ_Reference.unpack(parser.readUint32(), file)

    def writeBody(self, file: "IGZ") -> bytes:
        buf = Writer()

        buf.writeUint32(self.root.pack(file))

        return buf.toBytes()


@dataclass
class _IGZ_FU_PackedOffsetBase(_IGZ_Fixup):
    positions: list[int] = field(default_factory=list)

    def parse(self, parser: Parser, file: "IGZ"):
        super().parse(parser, file)

        body = parser.readBytes(self._parse_bodySize)

        self.positions = [
            file.deserializeOffset(off)
            for off in unpack_compressed_offsets(body, self.count)
        ]

    def writeBody(self, file: "IGZ") -> bytes:
        buf = Writer()

        buf.writeBytes(
            pack_compressed_offsets([file.serializeOffset(p) for p in self.positions])
        )

        return buf.toBytes()


@dataclass
class _IGZ_FU_RVTB(_IGZ_FU_PackedOffsetBase):
    tag = IGZ_FIXUP_Tag.RVTB


@dataclass
class _IGZ_FU_RNEX(_IGZ_FU_PackedOffsetBase):
    tag = IGZ_FIXUP_Tag.RNEX


@dataclass
class _IGZ_FU_RPID(_IGZ_FU_PackedOffsetBase):
    tag = IGZ_FIXUP_Tag.RPID


@dataclass
class _IGZ_FU_RSTR(_IGZ_FU_PackedOffsetBase):
    tag = IGZ_FIXUP_Tag.RSTR


@dataclass
class _IGZ_FU_ROFS(_IGZ_FU_PackedOffsetBase):
    tag = IGZ_FIXUP_Tag.ROFS


@dataclass
class _IGZ_FU_REXT(_IGZ_FU_PackedOffsetBase):
    tag = IGZ_FIXUP_Tag.REXT


@dataclass
class _IGZ_FU_RMHN(_IGZ_FU_PackedOffsetBase):
    tag = IGZ_FIXUP_Tag.RMHN


@dataclass
class _IGZ_Fixups:
    version: int
    platform_idx: int

    typeNames: _IGZ_FU_TMET | None = None
    typeSizes: _IGZ_FU_MTSZ | None = None
    strings: _IGZ_FU_TSTR | None = None
    imports: _IGZ_FU_EXID | None = None
    namedRefs: _IGZ_FU_EXNM | None = None

    memBlocks: _IGZ_FU_TMHN | None = None
    root: _IGZ_FU_ROOT | None = None

    vtables: _IGZ_FU_RVTB | None = None
    offsets: _IGZ_FU_ROFS | None = None
    externals: _IGZ_FU_REXT | None = None
    namedExternals: _IGZ_FU_RNEX | None = None
    poolIds: _IGZ_FU_RPID | None = None
    stringRefs: _IGZ_FU_RSTR | None = None
    memoryHandles: _IGZ_FU_RMHN | None = None

    _fixup_unk0A: int = 0
    _fixup_unk18: int = 0

    @classmethod
    def read(cls, parser: Parser, file: "IGZ") -> "_IGZ_Fixups":
        fx = cls(parser.readUint32(), parser.readUint16())

        fx._fixup_unk0A = parser.readUint16()
        _fixup_headerSize = parser.readUint32()
        fixup_count = parser.readUint32()
        _fixup_headerSize2 = parser.readUint32()
        fx._fixup_unk18 = parser.readUint32()

        for r in range(fixup_count):
            # This technically is optional but we do it for safety
            parser.offset += 16
            _size = parser.peekUint32()
            parser.offset -= 16

            bp = Parser(parser.readBytes(_size), parser.endian)

            tag = bp.peekUint32()
            try:
                tag = IGZ_FIXUP_Tag(tag)
            except ValueError:
                print(f"unknown fixup tag {tag:#x}, skipped")
                continue

            if tag == IGZ_FIXUP_Tag.TMET:
                fx.typeNames = _IGZ_FU_TMET()
                fx.typeNames.parse(bp, file)

            elif tag == IGZ_FIXUP_Tag.TSTR:
                fx.strings = _IGZ_FU_TSTR()
                fx.strings.parse(bp, file)

            elif tag == IGZ_FIXUP_Tag.MTSZ:
                fx.typeSizes = _IGZ_FU_MTSZ()
                fx.typeSizes.parse(bp, file)

            elif tag == IGZ_FIXUP_Tag.EXID:
                fx.imports = _IGZ_FU_EXID()
                fx.imports.parse(bp, file)

            elif tag == IGZ_FIXUP_Tag.EXNM:
                fx.namedRefs = _IGZ_FU_EXNM()
                fx.namedRefs.parse(bp, file)

            elif tag == IGZ_FIXUP_Tag.TMHN:
                fx.memBlocks = _IGZ_FU_TMHN()
                fx.memBlocks.parse(bp, file)

            elif tag == IGZ_FIXUP_Tag.ROOT:
                fx.root = _IGZ_FU_ROOT()
                fx.root.parse(bp, file)
            # --- Fixups below all have same byte layout

            elif tag == IGZ_FIXUP_Tag.RVTB:
                fx.vtables = _IGZ_FU_RVTB()
                fx.vtables.parse(bp, file)

            elif tag == IGZ_FIXUP_Tag.ROFS:
                fx.offsets = _IGZ_FU_ROFS()
                fx.offsets.parse(bp, file)

            elif tag == IGZ_FIXUP_Tag.REXT:
                fx.externals = _IGZ_FU_REXT()
                fx.externals.parse(bp, file)

            elif tag == IGZ_FIXUP_Tag.RNEX:
                fx.namedExternals = _IGZ_FU_RNEX()
                fx.namedExternals.parse(bp, file)

            elif tag == IGZ_FIXUP_Tag.RPID:
                fx.poolIds = _IGZ_FU_RPID()
                fx.poolIds.parse(bp, file)

            elif tag == IGZ_FIXUP_Tag.RSTR:
                fx.stringRefs = _IGZ_FU_RSTR()
                fx.stringRefs.parse(bp, file)

            elif tag == IGZ_FIXUP_Tag.RMHN:
                fx.memoryHandles = _IGZ_FU_RMHN()
                fx.memoryHandles.parse(bp, file)

        return fx

    def _write_collectRecords(self, file: "IGZ") -> list[_IGZ_Fixup | None]:
        """
        Thanks to @nefarioustechsupport for providing this order

        IGZ_TSTR strings
        IGZ_TMET typeNames
        IGZ_MTSZ typeSizes
        IGZ_EXID imports
        IGZ_EXNM namedRefs
        IGZ_TMHN memBlocks
        IGZ_RVTB vtables
        IGZ_RSTR stringRefs
        IGZ_ROFS offsets
        IGZ_RPID poolIds
        IGZ_REXT externals
        IGZ_RHND "fixing up instances of igHandleMetaField"
        IGZ_RNEX namedExternals
        IGZ_RMHN memoryHandles
        IGZ_ROOT root"""

        fxs: list[_IGZ_Fixup | None] = [
            self.strings,
            self.typeNames,
            self.typeSizes,
            self.imports,
            self.namedRefs,
            self.memBlocks,
            self.vtables,
            self.stringRefs,
            self.offsets,
            self.poolIds,
            self.externals,
            # -- RHND
            self.namedExternals,
            self.memoryHandles,
            self.root,
        ]

        return fxs

    def write(self, file: "IGZ", endian: str = "b") -> bytes:
        f = Writer(endian)

        records = self._write_collectRecords(file)

        f.writeUint32(EXPECTED_MAGIC)
        f.writeUint32(self.version)
        f.writeUint16(self.platform_idx)
        f.writeUint16(self._fixup_unk0A)
        f.writeUint32(0x1C)
        f.writeUint32(len(records))
        f.writeUint32(0x1C)

        for r in records:
            if r is None:
                continue

            f.writeBytes(r.write(file))

        return f.toBytes()
