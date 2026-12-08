from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any


@dataclass(eq=False)
class IGZExternal:
    """Reference to an object in other file (EXID / EXNM)."""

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
        self.refCount = 0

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
