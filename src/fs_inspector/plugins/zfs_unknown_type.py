from caterpillar.py import unpack

from fs_inspector.plugins.zfs_caterpillar import UnknownType
from fs_inspector.plugins.zfs_struct_interface import ZfsStruct
from fs_inspector.core.models import Field

class UnknownTypeStruct(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "Unknown type"
        self.kind = "unknown"
        self.name = "Unknown type"
        self.key = "unknown"
        self.relation = "TODO: relation"
        self.hasLinks = False
        self.instance = instance
        self.address = address
        self.fields = (
            Field("raw data", self.instance.data.hex(" ", 4), "", ()),
        )
        self.children = []

def decode_unknown_type(data, address, key):
    return UnknownTypeStruct(unpack(UnknownType, data, order=address.endian), address, key)
