from ..parser import Parser

PRIMITIVE_READERS = {
    "igBoolMetaField": Parser.readBool,
    "igCharMetaField": Parser.readInt8,
    "igUnsignedCharMetaField": Parser.readUint8,
    "igShortMetaField": Parser.readInt16,
    "igUnsignedShortMetaField": Parser.readUint16,
    "igIntMetaField": Parser.readInt32,
    "igUnsignedIntMetaField": Parser.readUint32,
    "igEnumMetaField": Parser.readInt32,
    "igSizeTypeMetaField": Parser.readUint32,
    "igLongMetaField": Parser.readInt64,
    "igUnsignedLongMetaField": Parser.readUint64,
    "igFloatMetaField": Parser.readFloat,
    "igDoubleMetaField": Parser.readDouble,
}


class FieldReader:
    pass
