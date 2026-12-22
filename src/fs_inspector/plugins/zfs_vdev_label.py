from caterpillar.py import *

from fs_inspector.plugins.zfs_uberblock import Uberblock, UberblockStruct
from fs_inspector.plugins.zfs_struct_interface import ZfsStruct
from fs_inspector.plugins.zfs_nvpairs import PackedNVList, PackedNVList2

class BlankSpace(ZfsStruct):
    def __init__(self, address):
        self.title = "Blank space"
        self.kind = "blank_space"
        self.name = "Blank space"
        self.key = "blank_space"
        self.relation = "TODO: relation"
        self.hasLinks = False
        self.address = address
        self.fields = ()
        self.children = []

class BootHeader(ZfsStruct):
    def __init__(self, address):
        self.title = "Boot header"
        self.kind = "boot_hdr"
        self.name = "Boot header"
        self.key = "boot_hdr"
        self.relation = "TODO: relation"
        self.hasLinks = False
        self.address = address
        self.fields = ()
        self.children = []

@struct
class VDevLabel:
    blank_space : Bytes(0x2000)
    boot_header : Bytes(0x2000)
    nv_pairs    : Bytes(0x1C000)
    ub_array    : Uberblock[128]

class VDevLabelStruct(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "Virtual device (vdev) label"
        self.kind = "vdevlabel"
        self.name = f"Virtual device (vdev) label {key}"
        self.key = f"vdevlabel{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.fields = ()
        self.children = [
            BlankSpace(address.set_length(0x2000)),
            BootHeader((address + 0x2000).set_length(0x2000)),
            PackedNVList2(unpack(PackedNVList, self.instance.nv_pairs), (address + 0x4000).set_length(0x1C000), ""),
        ] + sorted([
            UberblockStruct(self.instance.ub_array[index], (address + 0x20000 + 0x400 * index).set_length(0x400), index)
            for index in range(128)
        ], key=lambda u: u.instance.txg, reverse=True)

def decode_vdev_label(data, address, key):
    return VDevLabelStruct(unpack(VDevLabel, data), address, key)
