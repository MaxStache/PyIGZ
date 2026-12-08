from __future__ import annotations
import copy
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

RESOURCE_ROOT = Path(Path(__file__).resolve().parent.parent.parent, "resources")
assert RESOURCE_ROOT.exists() == True

METAOBJECT_FIELD_ATTRIBUTES = [
    "name",
    "offset",
    "type",
    # "copymethod",
    # "isAlikeMethod",
    # "itemsCopyMethod",
    # "keysCopyMethod",
    "persistent",
    "default",
    "mutable",
    "implicitAlignment",
    "requiredAlignment",
    # "construct",
    # "destruct",
    # "reconstruct",
    "refCounted",
    "metaobject",
    "typeSize",  # per-field size, e.g. for igStructMetaField (metafields.xml says 1)
    "num",  # element count of ig*ArrayMetaField
]

OBJECTLIST_DATA_FIELD = "_data"


class MetaHelper:
    folder: Path
    metaobjects_tree: ET.ElementTree[ET.Element[str]]
    metafields_tree: ET.ElementTree[ET.Element[str]]

    def __init__(self, name: str) -> None:
        self.folder = Path(RESOURCE_ROOT, "meta", name)

        self.metaobjects_tree = self._load("metaobjects.xml")
        self.metafields_tree = self._load("metafields.xml")

        self._metaObjectCache: dict[str, dict] = {}
        self._fieldInfoCache: dict[tuple[str, str], tuple[int, int]] = {}

        #print(self.getFieldInfo("igIntMetaField"))
        #print(self.getMetaObject("igObjectList"))

    def _load(self, filename: str) -> ET.ElementTree[ET.Element[str]]:
        path = self.folder / filename
        if not path.is_file():
            raise FileNotFoundError(f"Missing {filename} in {self.folder}")
        return ET.parse(path)

    def getFieldInfo(
        self, fieldName: str, platform: str = "IG_CORE_PLATFORM_WII"
    ) -> tuple[int, int]:
        """Returns (align, size)"""

        key = (fieldName, platform)
        if key in self._fieldInfoCache:
            return self._fieldInfoCache[key]

        root = self.metafields_tree.getroot()

        field = root.find(f"metafield[@name='{fieldName}']")
        if field is None:
            raise KeyError(f"metafields.xml - field {fieldName} not found")

        platformInfo = field.find(f"platforminfo[@platform='{platform}']")
        if platformInfo is None:
            raise KeyError(
                f"metafields.xml - platform {platform} for field {fieldName} not found"
            )

        info = (
            int(platformInfo.attrib["align"], 16),  # 0xXX
            int(platformInfo.attrib["size"], 16),  # 0xXX
        )
        self._fieldInfoCache[key] = info
        return info

    @staticmethod
    def _parseField(field: ET.Element) -> dict:
        info: dict[str, Any] = {
            name: field.attrib.get(name, None) for name in METAOBJECT_FIELD_ATTRIBUTES
        }

        child = field.find("metafield")
        if child is not None:
            info["memType"] = MetaHelper._parseField(child)

        return info

    def hasMetaObject(self, refName: str) -> bool:
        try:
            self.getMetaObject(refName)
        except KeyError:
            return False
        return True

    def isSubclassOf(self, refName: str, baseName: str) -> bool:
        """True if refName is baseName or (indirectly) derives from it."""
        name: str | None = refName
        while name:
            if name == baseName:
                return True
            name = self.getMetaObject(name)["basetype"]
        return False

    def getMetaObject(self, refName: str) -> dict:
        """Returns a shared, cached description. Do not mutate the result."""
        cached = self._metaObjectCache.get(refName)
        if cached is not None:
            return cached

        result = self._buildMetaObject(refName)
        self._metaObjectCache[refName] = result
        return result

    def _buildMetaObject(self, refName: str) -> dict:
        root = self.metaobjects_tree.getroot()

        obj = root.find(f"metaobject[@refname='{refName}']")
        if obj is None:
            raise KeyError(f"metaobjects.xml - object refname={refName} not found")

        fields = []

        basetypeName = obj.attrib.get("basetype", None)
        if basetypeName:
            basetype = self.getMetaObject(basetypeName)
            fields = copy.deepcopy(basetype.get("fields", [])) + fields

        metafields = obj.find("metafields")
        overriddenmetafields = obj.find("overriddenmetafields")

        if not metafields is None:
            for field in metafields.findall("metafield"):
                fields.append(self._parseField(field))

        if not overriddenmetafields is None:
            for field in overriddenmetafields.findall("metafield"):
                new = self._parseField(field)
                fields = [new if d["name"] == new["name"] else d for d in fields]

        elementType = None
        if basetypeName:
            elementType = self.getMetaObject(basetypeName).get("elementType")

        objectlist = obj.find("objectlist")
        if objectlist is not None:
            elementType = objectlist.attrib.get("elementtype")
            if not elementType:
                raise KeyError(
                    f"metaobjects.xml - objectlist of {refName} has no elementtype"
                )

            dataField = next(
                (f for f in fields if f["name"] == OBJECTLIST_DATA_FIELD), None
            )
            if dataField is None or "memType" not in dataField:
                raise KeyError(
                    f"metaobjects.xml - objectlist {refName} has no {OBJECTLIST_DATA_FIELD} memory field"
                )
            dataField["memType"]["metaobject"] = elementType

        return {
            "refname": obj.attrib["refname"],
            "type": obj.attrib["type"],
            "basetype": basetypeName,
            "fields": fields,
            "elementType": elementType,
        }
