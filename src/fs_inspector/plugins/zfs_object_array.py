from caterpillar.py import unpack

from fs_inspector.plugins.zfs_caterpillar import ObjectArray
from fs_inspector.plugins.zfs_struct_interface import ZfsStruct
from fs_inspector.core.models import Field

class ObjectArrayStruct(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "Object array"
        self.kind = "objarr"
        self.name = f"Object array ({key})"
        self.key = f"objarr{key}"
        self.relation = "TODO: relation"
        self.hasLinks = False
        self.instance = instance
        self.address = address
        self.fields = tuple([
            Field("object number", self.instance.object_numbers[index], "", ())
            for index in range(len(self.instance.object_numbers))
        ])
        self.children = []

def decode_object_array(data, address, key):
    return ObjectArrayStruct(unpack(ObjectArray, data, order=address.endian), address, key)
