from caterpillar.py import *

from fs_inspector.plugins.zfs_struct_interface import Address, ZfsStruct
from fs_inspector.plugins.zfs_vdev_label import VDevLabel, decode_vdev_label

"""@struct
class ZfsPhysVDev:
    label1 : VDevLabel
    label2 : VDevLabel
    data   : Bytes(...)
    label3 : VDevLabel
    label4 : VDevLabel

class ZfsPhysVDevStruct(ZfsStruct):
    def __init__(self, address, key):
        self.title = "Physical (leaf) virtual device"
        self.kind = "phys_vdev"
        self.name = f"Physical (leaf) virtual device {key}"
        self.key = f"phys_vdev{key}"
        self.relation = "TODO: relation"
        self.hasLinks = False
        self.address = address
        self.fields = ()
        self.children = []
"""

class ZfsPhysVDevStruct(ZfsStruct):
    def __init__(self, input_set, source_id):
        self.title = "Physical (leaf) virtual device"
        self.kind = "phys_vdev"
        self.name = "Physical (leaf) virtual device"
        self.key = "phys_vdev"
        self.relation = "TODO: relation"
        self.hasLinks = False
        self.address = Address(input_set, source_id, 0, input_set.size_of(source_id), False, None)
        self.fields = ()
        self.children = [
            decode_vdev_label(
                input_set.read_at(source_id, 0, 0x40_000),
                self.address.set_length(0x40_000),
                0
            ),
            decode_vdev_label(
                input_set.read_at(source_id, 0x40_000, 0x40_000),
                (self.address + 0x40_000).set_length(0x40_000),
                1
            ),
            decode_vdev_label(
                input_set.read_at(source_id, self.address.length - 0x80_000, 0x40_000),
                (self.address + (self.address.length - 0x80_000)).set_length(0x40_000),
                2
            ),
            decode_vdev_label(
                input_set.read_at(source_id, self.address.length - 0x40_000, 0x40_000),
                (self.address + (self.address.length - 0x40_000)).set_length(0x40_000),
                3
            ),
        ]
