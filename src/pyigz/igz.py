import struct
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from pathlib import Path
from typing import Any, Self
from collections.abc import Iterator

from .utils import split_cstrings
from .parser import Parser
from .metahelper import MetaHelper

EXPECTED_MAGIC = 0x49475A01

IGZ_HEADER_SIZE = 0x800
IGZ_POOL_NAMES = 0x56C
IGZ_EMPTY = 0xFFFFFFFF  # size of empty pool

# IG_CORE_PLATFORM enum (metaenums.xml) -> platform name used in metafields.xml
IGZ_PLATFORMS = {
    1: "IG_CORE_PLATFORM_WIN32",
    2: "IG_CORE_PLATFORM_WII",
    3: "IG_CORE_PLATFORM_CTR",
    4: "IG_CORE_PLATFORM_ASPEN",
    5: "IG_CORE_PLATFORM_XENON",
    6: "IG_CORE_PLATFORM_PS3",
    7: "IG_CORE_PLATFORM_OSX",
}

# metafield type -> struct format (32-bit platforms)
PRIMITIVE_FORMATS = {
    "igBoolMetaField": "?",
    "igCharMetaField": "b",
    "igUnsignedCharMetaField": "B",
    "igShortMetaField": "h",
    "igUnsignedShortMetaField": "H",
    "igIntMetaField": "i",
    "igUnsignedIntMetaField": "I",
    "igEnumMetaField": "i",
    "igSizeTypeMetaField": "I",
    "igLongMetaField": "q",
    "igUnsignedLongMetaField": "Q",
    "igFloatMetaField": "f",
    "igDoubleMetaField": "d",
}

# memory flags (32-bit): [31] optimal cpu r/w, [30:27] alignment, [26:0] size
MEMORY_SIZE_MASK = 0x07FFFFFF


class IGZ_Tag(IntEnum):
    IGZ_TMET = 0x00  # type names                       body: char[] × count
    IGZ_TSTR = 0x01  # string pool for EXNM             body: char[] × count
    IGZ_EXID = 0x02  # imports                          body: IGZ_Import[count]
    IGZ_EXNM = 0x03  # named references                 body: IGZ_NamedRef[count]
    IGZ_RVTB = 0x05  # object list                      body: packed
    IGZ_ROFS = 0x06  # pointer fields                   body: packed
    IGZ_REXT = 0x07  # import-handle fields             body: packed
    IGZ_ROOT = 0x08  # root object                      body: IGZ_Ref
    IGZ_TMHN = 0x0A  # memory blocks                    body: IGZ_MemBlock[count]
    IGZ_RMHN = 0x0B  # memory-block index fields        body: packed
    IGZ_MTSZ = 0x0C  # type sizes                       body: [count]
    IGZ_RSTR = 0x0E  # string-ref fields                body: packed
    IGZ_RPID = 0x0F  # memory-ref size-word fields      body: packed
    IGZ_RNEX = 0x10  # class-number fields              body: packed


def unpack_offsets(body: bytes, count: int) -> list[int]:
    """Nibble varints, low nibble first, 3 data bits + continue bit; delta * 4 + 4."""
    out, pos, prev = [], 0, 0
    for _ in range(count):
        value = shift = 0
        while True:
            b = body[pos >> 1]
            nib = (b & 0xF) if pos % 2 == 0 else (b >> 4)
            pos += 1
            value |= (nib & 7) << shift
            shift += 3
            if not nib & 8:
                break
        prev += value * 4 + 4
        out.append(prev)
    return out


class _IGZ_Reference_RefType(Enum):
    NULL = 0
    IMPORT = 1
    REF = 2


@dataclass
class _IGZ_Reference:
    ref: int  # encoded (section << 24) | offset
    type: _IGZ_Reference_RefType
    filePos: int  # absolute position in the file
    typeName: str
    size: int

    importData: tuple[int, int] | None = None  # only set if  type == IMPORT

    @classmethod
    def unpack(cls, data: int, file: "IGZ"):
        obj = cls(data, _IGZ_Reference_RefType.NULL, 0, "", 0)

        if data == 0:
            obj.type = _IGZ_Reference_RefType.NULL
            # print("<null>")
            return obj

        if data & 0x80000000:  # import handle -> EXID
            obj.type = _IGZ_Reference_RefType.IMPORT

            assert file.fixups != None

            obj.importData = file.fixups.imports[data & 0x7FFFFFFF]
            # print(f"<import {nameHash:#010x} ns {nsHash:#010x}>")
            return obj

        obj.type = _IGZ_Reference_RefType.REF

        sec = data >> 24
        off = data & 0xFFFFFF

        obj.filePos = file.sections[sec + 1].offset + off
        return obj


@dataclass
class _IGZ_Fixups:
    typeNames: list[str] = field(default_factory=list)  # TMET
    typeSizes: list[int] = field(default_factory=list)  # MTSZ
    strings: list[str] = field(default_factory=list)  # TSTR
    imports: list[tuple[int, int]] = field(default_factory=list)  # EXID
    namedRefs: list[tuple[int, int]] = field(default_factory=list)  # EXNM
    memBlocks: list[tuple[int, int]] = field(default_factory=list)  # TMHN
    root: _IGZ_Reference | None = None  # ROOT

    # runtime fixups, all stored as absolute file positions
    vtables: set[int] = field(default_factory=set)  # RVTB: object starts
    offsets: set[int] = field(default_factory=set)  # ROFS: fields holding an offset
    externals: set[int] = field(default_factory=set)  # REXT: fields holding an EXID index
    namedExternals: set[int] = field(default_factory=set)  # RNEX: fields holding an EXNM index
    poolIds: set[int] = field(default_factory=set)  # RPID: memory refs holding only a pool id
    stringRefs: set[int] = field(default_factory=set)  # RSTR: fields holding a string offset
    memoryHandles: set[int] = field(default_factory=set)  # RMHN

    @classmethod
    def read(cls, parser: Parser, file: "IGZ") -> "_IGZ_Fixups":
        fx = cls()

        _fixup_version = parser.readUint32()
        _fixup_platform = parser.readUint16()
        _fixup_unk0A = parser.readUint16()
        _fixup_headerSize = parser.readUint32()
        _fixup_numRecords = parser.readUint32()
        _fixup_unk14 = parser.readUint32()
        _fixup_unk18 = parser.readUint32()

        records = []
        for i in range(_fixup_numRecords):
            records.append(_IGZ_Record.read(parser))

        for r in records:
            bp = Parser(r.body, parser.endian)

            try:
                tag = IGZ_Tag(r.tag)
            except ValueError:
                print(f"unknown fixup tag {r.tag:#x}, skipped")
                continue

            if tag == IGZ_Tag.IGZ_TMET:
                fx.typeNames = split_cstrings(r.body, r.count)
            elif tag == IGZ_Tag.IGZ_TSTR:
                fx.strings = split_cstrings(r.body, r.count)
            elif tag == IGZ_Tag.IGZ_MTSZ:
                fx.typeSizes = [bp.readUint32() for _ in range(r.count)]
            elif tag == IGZ_Tag.IGZ_EXID:
                fx.imports = [
                    (bp.readUint32(), bp.readUint32()) for _ in range(r.count)
                ]
            elif tag == IGZ_Tag.IGZ_EXNM:
                # u64: high = namespace string index, low = name string index
                fx.namedRefs = [
                    ((raw := bp.readUint64()) >> 32, raw & 0xFFFFFFFF)
                    for _ in range(r.count)
                ]
            elif tag == IGZ_Tag.IGZ_TMHN:
                fx.memBlocks = [
                    (bp.readUint32(), bp.readUint32()) for _ in range(r.count)
                ]
            elif tag == IGZ_Tag.IGZ_ROOT:
                fx.root = _IGZ_Reference.unpack(bp.readUint32(), file)
            elif tag in _RUNTIME_FIXUPS:
                positions = {
                    file.deserializeOffset(off)
                    for off in unpack_offsets(r.body, r.count)
                }
                setattr(fx, _RUNTIME_FIXUPS[tag], positions)

        return fx


_RUNTIME_FIXUPS = {
    IGZ_Tag.IGZ_RVTB: "vtables",
    IGZ_Tag.IGZ_ROFS: "offsets",
    IGZ_Tag.IGZ_REXT: "externals",
    IGZ_Tag.IGZ_RNEX: "namedExternals",
    IGZ_Tag.IGZ_RPID: "poolIds",
    IGZ_Tag.IGZ_RSTR: "stringRefs",
    IGZ_Tag.IGZ_RMHN: "memoryHandles",
}


@dataclass
class _IGZ_Section:
    nameOffset: int
    offset: int  # absoloute in file
    size: int  # 0xFFFFFFFF = empty / unused pool
    alignment: int

    read_name: str | None


@dataclass
class _IGZ_Record:
    tag: IGZ_Tag
    unk04: int  # 0
    unk08: int  # 0
    count: int  # number of entries in the body
    size: int  # whole record incl. header
    headerSize: int  # 0x18, body = (uint8_t*)rec + headerSize
    body: bytes = b""  # body[size - headerSize];   padded to 4 bytes

    @classmethod
    def read(cls, p: Parser):
        record = cls(
            IGZ_Tag(p.readUint32()),
            p.readUint32(),
            p.readUint32(),
            p.readUint32(),
            p.readUint32(),
            p.readUint32(),
        )

        record.body = p.readBytes(record.size - record.headerSize)

        return record


@dataclass(eq=False)
class IGZExternal:
    """Reference to an object living in another file (EXID / EXNM)."""

    kind: str  # "EXID" or "EXNM"
    index: int
    name: str | int  # string for EXNM, hash for EXID
    namespace: str | int


@dataclass(eq=False)
class IGZMemory:
    """Value of an igMemoryRefMetaField."""

    filePos: int | None  # absolute position of the data, None if not stored
    size: int  # in bytes
    alignment: int
    items: list[Any] | bytes = field(default_factory=list)
    poolIndex: int | None = None  # set if the field only names a memory pool (RPID)

    def __len__(self) -> int:
        return len(self.items)

    def __iter__(self) -> Iterator[Any]:
        return iter(self.items)

    def __getitem__(self, i):
        return self.items[i]


@dataclass(eq=False)
class IGZUnsupportedField:
    type: str
    raw: bytes


class IGZObject:
    def __init__(self, typeName: str, filePos: int) -> None:
        self.typeName = typeName
        self.filePos = filePos
        self.fields: dict[str, Any] = {}

    def __getattr__(self, name: str) -> Any:
        fields = self.__dict__.get("fields")
        if fields is not None and name in fields:
            return fields[name]
        raise AttributeError(f"{self.typeName} has no field {name!r}")

    def __repr__(self) -> str:
        return f"<{self.typeName} @{self.filePos:#x}>"

class IGZDataList(IGZObject):
    @property
    def items(self) -> list[Any] | bytes:
        data = self.fields.get("_data")
        if not isinstance(data, IGZMemory):
            return []
        return data.items[: self.fields.get("_count", len(data.items))]

    def __len__(self) -> int:
        return len(self.items)

    def __iter__(self) -> Iterator[Any]:
        return iter(self.items)

    def __getitem__(self, i):
        return self.items[i]

    def __repr__(self) -> str:
        return f"<{self.typeName} count={len(self)} @{self.filePos:#x}>"


class IGZObjectList(IGZDataList):
    def __init__(self, typeName: str, filePos: int, elementType: str) -> None:
        super().__init__(typeName, filePos)
        self.elementType = elementType

    def __repr__(self) -> str:
        return f"<{self.typeName}[{self.elementType}] count={len(self)} @{self.filePos:#x}>"


@dataclass
class IGZ:
    data: bytes = field(repr=False, default=b"")
    version: int = 0
    typeHash: int = 0
    sections: list[_IGZ_Section] = field(default_factory=list)
    fixups: _IGZ_Fixups | None = None

    metaHelper: MetaHelper | None = None
    endian: str = ">"
    platform: str = "IG_CORE_PLATFORM_WII"

    objects: dict[int, IGZObject] = field(default_factory=dict, repr=False)  # by file pos
    root: IGZObject | None = None

    @classmethod
    def load(cls, data: bytes) -> Self:
        igz = cls()
        igz.data = data

        igz.metaHelper = MetaHelper("EV_SkylandersGiantsB1")

        parser = Parser(data, "b")

        parser.setEndianess(parser.detectEndianess(EXPECTED_MAGIC))
        igz.endian = parser.endian

        version = parser.readUint32()  # +0x04
        igz.version = version

        if version not in [0x06]:
            raise NotImplementedError(f"IGZ version {version} maybe unsupported")

        typeHash = parser.readUint32()
        igz.typeHash = typeHash

        sections = []
        for _ in range(86):  # TODO: Why 86 and even if 86
            section = _IGZ_Section(
                parser.readUint32(),
                parser.readUint32(),
                parser.readUint32(),
                parser.readUint32(),
                None,
            )
            if section.offset == 0:
                break
            sections.append(section)

        snp = parser.clone()  # snp = section name parser
        for sec in sections:
            snp.offset = IGZ_POOL_NAMES + sec.nameOffset
            sec.read_name = snp.readCString()

        igz.sections = sections

        # platform is stored at fixup header + 0x08
        snp.offset = IGZ_HEADER_SIZE + 0x08
        platformId = snp.readUint16()
        if platformId not in IGZ_PLATFORMS:
            raise NotImplementedError(f"IGZ platform {platformId} unsupported")
        igz.platform = IGZ_PLATFORMS[platformId]

        parser.offset = IGZ_HEADER_SIZE  # fixups
        parser.setEndianess(parser.detectEndianess(EXPECTED_MAGIC))

        fixups = _IGZ_Fixups.read(parser, igz)
        igz.fixups = fixups
        assert fixups != None
        assert fixups.root != None

        for pos in sorted(fixups.vtables):
            igz._instantiateObject(pos)
        for obj in list(igz.objects.values()):
            igz._readObjectFields(obj)

        igz.root = igz.objects.get(fixups.root.filePos)

        return igz

    # ------------------------------------------------------------------
    # offsets
    # ------------------------------------------------------------------

    def deserializeOffset(self, offset: int) -> int:
        """(section << 24) | offset  ->  absolute file position (version <= 6)."""
        return self.sections[(offset >> 24) + 1].offset + (offset & 0x00FFFFFF)

    def _u32(self, pos: int) -> int:
        return struct.unpack_from(self.endian + "I", self.data, pos)[0]

    # ------------------------------------------------------------------
    # objects
    # ------------------------------------------------------------------

    def _instantiateObject(self, pos: int) -> IGZObject:
        assert self.fixups != None
        assert self.metaHelper != None

        typeName = self.fixups.typeNames[self._u32(pos)]

        try:
            meta = self.metaHelper.getMetaObject(typeName)
        except KeyError:
            meta = None

        obj: IGZObject
        if meta and self.metaHelper.isSubclassOf(typeName, "igObjectList"):
            obj = IGZObjectList(typeName, pos, meta["elementType"] or "igObject")
        elif meta and self.metaHelper.isSubclassOf(typeName, "igDataList"):
            obj = IGZDataList(typeName, pos)
        else:
            obj = IGZObject(typeName, pos)

        self.objects[pos] = obj
        return obj

    def _readObjectFields(self, obj: IGZObject) -> None:
        assert self.metaHelper != None

        try:
            meta = self.metaHelper.getMetaObject(obj.typeName)
        except KeyError:
            print(f"no meta object info for {obj.typeName}, fields skipped")
            return

        for f in meta["fields"]:
            if f["type"] == "igStaticMetaField" or f["offset"] is None:
                continue  # not stored in the instance
            obj.fields[f["name"]] = self._readField(f, obj.filePos + int(f["offset"], 16))

        if isinstance(obj, IGZObjectList):
            self._checkObjectListElements(obj)

    def _checkObjectListElements(self, lst: IGZObjectList) -> None:
        assert self.metaHelper != None

        for i, item in enumerate(lst):
            if (
                isinstance(item, IGZObject)
                and self.metaHelper.hasMetaObject(item.typeName)
                and not self.metaHelper.isSubclassOf(item.typeName, lst.elementType)
            ):
                print(
                    f"{lst!r}[{i}] is {item.typeName}, expected {lst.elementType}"
                )

    # ------------------------------------------------------------------
    # fields
    # ------------------------------------------------------------------

    def _readField(self, meta: dict, pos: int) -> Any:
        assert self.metaHelper != None

        fieldType = meta["type"]

        fmt = PRIMITIVE_FORMATS.get(fieldType)
        if fmt is not None:
            return struct.unpack_from(self.endian + fmt, self.data, pos)[0]

        if fieldType == "igObjectRefMetaField":
            return self._readObjectRef(pos)
        if fieldType == "igMemoryRefMetaField":
            return self._readMemoryRef(meta, pos)
        if fieldType == "igStringMetaField":
            return self._readString(pos)

        try:
            _, size = self.metaHelper.getFieldInfo(fieldType, self.platform)
        except KeyError:
            return IGZUnsupportedField(fieldType, b"")
        return IGZUnsupportedField(fieldType, self.data[pos : pos + size])

    def _readObjectRef(self, pos: int) -> IGZObject | IGZExternal | IGZUnsupportedField | None:
        assert self.fixups != None

        raw = self._u32(pos)

        if pos in self.fixups.offsets:
            target = self.deserializeOffset(raw)
            obj = self.objects.get(target)
            if obj is None:  # not listed in RVTB, should not happen
                obj = self._instantiateObject(target)
                self._readObjectFields(obj)
            return obj

        if pos in self.fixups.namedExternals:
            index = raw & 0x7FFFFFFF
            nsIdx, nameIdx = self.fixups.namedRefs[index]
            strings = self.fixups.strings
            return IGZExternal(
                "EXNM",
                index,
                strings[nameIdx & 0x7FFFFFFF],
                strings[nsIdx & 0x7FFFFFFF],
            )

        if pos in self.fixups.externals:
            index = raw & 0x7FFFFFFF
            nameHash, nsHash = self.fixups.imports[index]
            return IGZExternal("EXID", index, nameHash, nsHash)

        if raw != 0:
            return IGZUnsupportedField("igObjectRefMetaField", self.data[pos : pos + 4])
        return None

    def _readMemoryRef(self, meta: dict, pos: int) -> IGZMemory:
        assert self.fixups != None
        assert self.metaHelper != None

        flags = self._u32(pos)
        raw = self._u32(pos + 4)

        if pos in self.fixups.poolIds:
            return IGZMemory(None, 0, 0, poolIndex=flags & 0xFFFFFF)

        size = flags & MEMORY_SIZE_MASK
        alignment = 1 << (((flags >> 27) & 0xF) + 2)

        if pos + 4 not in self.fixups.offsets:  # no data pointer
            return IGZMemory(None, size, alignment)

        dataPos = self.deserializeOffset(raw)
        memType = meta.get("memType")

        if memType is None or memType["type"] == "igUnsignedCharMetaField":
            return IGZMemory(dataPos, size, alignment, self.data[dataPos : dataPos + size])

        try:
            _, elemSize = self.metaHelper.getFieldInfo(memType["type"], self.platform)
        except KeyError:
            return IGZMemory(dataPos, size, alignment, self.data[dataPos : dataPos + size])

        items = [
            self._readField(memType, dataPos + i * elemSize)
            for i in range(size // elemSize)
        ]
        return IGZMemory(dataPos, size, alignment, items)

    def _readString(self, pos: int) -> str | None:
        assert self.fixups != None

        if pos not in self.fixups.stringRefs:
            return None

        start = self.deserializeOffset(self._u32(pos))
        end = self.data.index(b"\0", start)
        return self.data[start:end].decode("latin-1")


def read_igz(filename: Path | str) -> IGZ:
    with open(filename, "rb") as f:
        return IGZ.load(f.read())
