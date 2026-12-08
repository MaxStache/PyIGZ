from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Self

from ..parser import Parser
from ..metahelper import MetaHelper
from ..writer import Writer

from .constants import (
    EXPECTED_MAGIC,
    IGZ_HEADER_SIZE,
    IGZ_POOL_NAMES,
    IGZ_PLATFORMS,
    MEMORY_SIZE_MASK,
)
from .fields import PRIMITIVE_READERS
from .fixups import _IGZ_Fixups
from .objects import (
    IGZDataList,
    IGZExternal,
    IGZMemory,
    IGZObject,
    IGZObjectList,
    IGZUnsupportedField,
)


@dataclass
class _IGZ_Section:
    nameOffset: int
    offset: int  # absoloute in file
    size: int  # 0xFFFFFFFF = empty / unused pool
    alignment: int

    read_name: str | None


@dataclass
class IGZ:
    metaHelper: MetaHelper = field()
    parser: Parser = field(repr=False)

    typeHash: int = field()
    fixups: _IGZ_Fixups | None = None
    root: IGZObject | None = field(default=None)
    objects: dict[int, IGZObject] = field(
        default_factory=dict, repr=False
    )  # filePos, obj

    sections: list[_IGZ_Section] = field(default_factory=list)
    platform: str = "IG_CORE_PLATFORM_WII"
    version: int = field(default=6)

    @classmethod
    def load(cls, data: bytes) -> Self:
        metaHelper = MetaHelper("EV_SkylandersGiantsB1")
        parser = Parser(data, "b")

        # region Header
        parser.setEndianess(parser.detectEndianess(EXPECTED_MAGIC))

        version = parser.readUint32()  # +0x04

        if version not in [0x06]:
            raise NotImplementedError(f"IGZ version {version} maybe unsupported")

        typeHash = parser.readUint32()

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
            snp.seek(IGZ_POOL_NAMES + sec.nameOffset)
            sec.read_name = snp.readCString()

        # endregion

        # platform is stored at fixup header + 0x08
        snp.seek(IGZ_HEADER_SIZE + 0x08)
        platformId = snp.readUint16()
        if platformId not in IGZ_PLATFORMS:
            raise NotImplementedError(f"IGZ platform {platformId} unsupported")
        platform = IGZ_PLATFORMS[platformId]

        parser.seek(IGZ_HEADER_SIZE)  # fixups
        parser.setEndianess(parser.detectEndianess(EXPECTED_MAGIC))

        igz = cls(
            metaHelper=metaHelper,
            parser=parser,
            typeHash=typeHash,
            version=version,
            platform=platform,
            sections=sections,
        )

        fixups = _IGZ_Fixups.read(parser, igz)
        igz.fixups = fixups
        assert fixups != None
        assert fixups.root != None

        igz.parser = parser

        assert fixups.vtables
        for pos in sorted(fixups.vtables.positions):
            igz._instantiateObject(pos)
        for obj in list(igz.objects.values()):
            igz._readObjectFields(obj)

        assert fixups.root
        igz.root = igz.objects.get(fixups.root.root.filePos)

        return igz

    def write(self, endian: str = "b") -> bytes:
        f = Writer(endian)

        # region Header
        f.writeUint32(EXPECTED_MAGIC)
        f.writeUint32(self.version)

        f.writeUint32(self.typeHash)

        usedSectionNames = []  # We dont use a set to preserve order
        for s in self.sections:
            f.writeUint32(s.nameOffset)
            f.writeUint32(s.offset)
            f.writeUint32(s.size)
            f.writeUint32(s.alignment)

            if s.read_name not in usedSectionNames:
                usedSectionNames.append(s.read_name)

        # region PAD UNTIL END OF SECTIONS ---
        sizeToBePadded = IGZ_POOL_NAMES - f.tell()
        if sizeToBePadded < 0:
            raise MemoryError(
                "IGZ writing - Header too big, max size is 0x56C, try to reduce amount of section"
            )
        f.writeBytes(sizeToBePadded * b"\x00")
        # endregion ---

        for n in usedSectionNames:
            f.writeCString(n)

        # region PAD UNTIL END OF HEADER ---
        sizeToBePadded = IGZ_HEADER_SIZE - f.tell()
        if sizeToBePadded < 0:
            raise MemoryError(
                "IGZ writing - Header too big, max size is 0x800, try to reduce amount section names"
            )
        f.writeBytes(sizeToBePadded * b"\x00")
        # endregion ---

        # endregion

        # region Fixups
        assert self.fixups != None
        f.writeBytes(self.fixups.write(self, endian))
        # endregion

        return f.toBytes()

    def saveToFile(self, path: Path | str, endian: str = "b"):
        Path(path).write_bytes(self.write(endian))

    # ------------------------------------------------------------------
    # offsets
    # ------------------------------------------------------------------

    def deserializeOffset(self, offset: int) -> int:
        """(section << 24) | offset  ->  absolute file position (version <= 6)."""
        return self.sections[(offset >> 24) + 1].offset + (offset & 0x00FFFFFF)

    def serializeOffset(self, filePos: int) -> int:
        """absolute file position  ->  (section << 24) | offset (version <= 6)."""
        for i, s in enumerate(self.sections[1:]):
            if s.size == 0xFFFFFFFF:  # empty / unused pool
                continue
            if s.offset <= filePos < s.offset + s.size:
                off = filePos - s.offset
                if i > 0x7F or off > 0x00FFFFFF:
                    raise ValueError(
                        f"file position {filePos:#x} cannot be encoded (section {i}, offset {off:#x})"
                    )
                return (i << 24) | off

        raise ValueError(f"no section contains file position {filePos:#x}")

    # ------------------------------------------------------------------
    # objects
    # ------------------------------------------------------------------

    def _instantiateObject(self, pos: int) -> IGZObject:
        assert self.fixups != None
        assert self.metaHelper != None

        assert self.fixups.typeNames
        typeName = self.fixups.typeNames.typeNames[self.parser.at(pos).readUint32()]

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

        obj.refCount = self.parser.at(pos + 4).readUint32()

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

            obj.fields[f["name"]] = self._readField(
                f, obj.filePos + int(f["offset"], 16)
            )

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
                print(f"{lst!r}[{i}] is {item.typeName}, expected {lst.elementType}")

    # ------------------------------------------------------------------
    # fields
    # ------------------------------------------------------------------

    def _readField(self, meta: dict, pos: int) -> Any:
        assert self.metaHelper != None

        fieldType = meta["type"]

        reader = PRIMITIVE_READERS.get(fieldType)
        if reader is not None:
            return reader(self.parser.at(pos))

        if fieldType == "igObjectRefMetaField":
            return self._readObjectRef(pos)
        if fieldType == "igMemoryRefMetaField":
            return self._readMemoryRef(meta, pos)
        if fieldType == "igStringMetaField":
            return self._readString(pos)

        try:
            size = self._fieldSize(meta)
        except KeyError:
            print(f"Metadata for field type could not be found: {fieldType}")
            return IGZUnsupportedField(fieldType, b"")

        return IGZUnsupportedField(fieldType, self.parser.at(pos).readBytes(size))

    def _fieldSize(self, meta: dict) -> int:
        assert self.metaHelper != None

        if meta.get("typeSize"):
            size = int(meta["typeSize"], 16)
        else:
            size = self.metaHelper.getFieldInfo(meta["type"], self.platform)[1]
        return size * int(meta.get("num") or 1)  # ig*ArrayMetaField: num elements

    def _readObjectRef(
        self, pos: int
    ) -> IGZObject | IGZExternal | IGZUnsupportedField | None:
        assert self.fixups != None

        raw = self.parser.at(pos).readUint32()

        assert self.fixups.offsets
        if pos in self.fixups.offsets.positions:
            target = self.deserializeOffset(raw)
            obj = self.objects.get(target)
            if obj is None:  # not listed in RVTB, should not happen
                obj = self._instantiateObject(target)
                self._readObjectFields(obj)
            return obj

        assert self.fixups.namedExternals
        assert self.fixups.namedRefs
        assert self.fixups.strings
        if pos in self.fixups.namedExternals.positions:
            index = raw & 0x7FFFFFFF
            nsIdx, nameIdx = self.fixups.namedRefs.namedRefs[index]
            strings = self.fixups.strings.strings
            return IGZExternal(
                "EXNM",
                index,
                strings[nameIdx & 0x7FFFFFFF],
                strings[nsIdx & 0x7FFFFFFF],
            )

        assert self.fixups.externals
        assert self.fixups.imports
        if pos in self.fixups.externals.positions:
            index = raw & 0x7FFFFFFF
            nameHash, nsHash = self.fixups.imports.imports[index]
            return IGZExternal("EXID", index, nameHash, nsHash)

        if raw != 0:
            return IGZUnsupportedField(
                "igObjectRefMetaField", self.parser.at(pos).readBytes(4)
            )
        return None

    def _readMemoryRef(self, meta: dict, pos: int) -> IGZMemory:
        assert self.fixups != None
        assert self.metaHelper != None

        p = self.parser.at(pos)
        flags = p.readUint32()
        raw = p.readUint32()

        assert self.fixups.poolIds
        if pos in self.fixups.poolIds.positions:
            return IGZMemory(None, 0, 0, poolIndex=flags & 0xFFFFFF)

        size = flags & MEMORY_SIZE_MASK
        alignment = 1 << (((flags >> 27) & 0xF) + 2)

        assert self.fixups.offsets
        if pos + 4 not in self.fixups.offsets.positions:  # no data pointer
            return IGZMemory(None, size, alignment)

        dataPos = self.deserializeOffset(raw)
        memType = meta.get("memType")

        if memType is None or memType["type"] == "igUnsignedCharMetaField":
            return IGZMemory(
                dataPos, size, alignment, self.parser.at(dataPos).readBytes(size)
            )

        try:
            elemSize = self._fieldSize(memType)
        except KeyError:
            return IGZMemory(
                dataPos, size, alignment, self.parser.at(dataPos).readBytes(size)
            )

        items = [
            self._readField(memType, dataPos + i * elemSize)
            for i in range(size // elemSize)
        ]
        return IGZMemory(dataPos, size, alignment, items)

    def _readString(self, pos: int) -> str | IGZUnsupportedField | None:
        assert self.fixups != None
        assert self.fixups.stringRefs

        raw = self.parser.at(pos).readUint32()

        if pos not in self.fixups.stringRefs.positions:
            if raw != 0:  # not a null string, but no RSTR entry either
                return IGZUnsupportedField("igStringMetaField", self.parser.at(pos).readBytes(4))
            return None

        start = self.deserializeOffset(raw)
        return self.parser.at(start).readCString()


def read_igz(filename: Path | str) -> IGZ:
    with open(filename, "rb") as f:
        return IGZ.load(f.read())
