from caterpillar.py import *

from fs_inspector.core.models import Field, Link, Node, NodeRef, SourceRange
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.plugins.zfs_caterpillar import BlkPtr
from fs_inspector.plugins.zfs_timestamp_display_format import display_timestamp
from fs_inspector.plugins.zfs_struct_interface import ZfsStruct
from fs_inspector.plugins.zfs_structures import BlockPointer

MAGIC_BIG_ENDIAN    = b"\x00\xba\xb1\x0c\x00\x00\x00\x00"
MAGIC_LITTLE_ENDIAN = b"\x0c\xb1\xba\x00\x00\x00\x00\x00"

@struct(order=Dynamic, align_to=AlignTo(0x400, strict=False))
class Uberblock:
    magic             : Bytes(8)
    version           : DynByteOrder(key=(this.magic==MAGIC_LITTLE_ENDIAN)) + uint64
    txg               : uint64
    guid_sum          : uint64
    timestamp         : uint64
    rootbp            : BlkPtr
    software_version  : uint64
    mmp_magic         : Bytes(8)
    mmp_delay         : uint64
    mmp_config        : uint64
    checkpoint_txg    : uint64
    raidz_reflow_info : uint64

    def _get_fields(self, source_id, offset, endian):
        return (
            Field("magic", "0x" + self.magic.hex(), "", (SourceRange(source_id, offset, 8),)),
            Field("version", self.version, "", (SourceRange(source_id, offset + 8, 8),)),
            Field("txg", self.txg, "", (SourceRange(source_id, offset + 16, 8),)),
            Field("guid sum", self.guid_sum, "", (SourceRange(source_id, offset + 24, 8),)),
            Field("timestamp", display_timestamp(self.timestamp), "", (SourceRange(source_id, offset + 32, 8),)),
            Field("software version", self.software_version, "", (SourceRange(source_id, offset + 168, 8),)),
            Field("MMP magic", "0x" + self.mmp_magic.hex(), "", (SourceRange(source_id, offset + 176, 8),)),
            Field("MMP delay", self.mmp_delay, "", (SourceRange(source_id, offset + 184, 8),)),
            Field("MMP config", self.mmp_config, "", (SourceRange(source_id, offset + 192, 8),)),
            Field("checkpoint txg", self.checkpoint_txg, "", (SourceRange(source_id, offset + 200, 8),)),
            Field("raidz reflow info", self.raidz_reflow_info, "", (SourceRange(source_id, offset + 208, 8),)),
        )

    def get_own_node(self, ref, address):
        return Node(
            ref,
            "Uberblock",
            "uberblock",
            self._get_fields(address.source_id, address.offset, address.endian),
            (SourceRange(address.source_id, address.offset, 216),)
        )

    def get_children(self):
        return [
            Child(lambda key, address: self.rootbp, "Block pointer", "bp", "TODO: relation")
        ]

    def get_child_address(self, key, address):
        return Address(address.input_set, address.source_id, address.offset + 40, 128, False, address.endian)

class UberblockStruct(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "Uberblock"
        self.kind = "uberblock"
        self.name = f"Uberblock {key}"
        self.key = f"uberblock{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.children = [
            BlockPointer(
                self.instance.rootbp,
                (self.address + 40).set_length(128),
                0
            ),
        ]

    def get_fields(self, ref):
        return self.instance._get_fields(self.address.source_id, self.address.offset, self.address.endian)

    def get_children(self):
        return self.children

def decode_uberblock(data, endian, key):
    return UberblockStruct(unpack(UberblockStruct, data, order=address.endian), endian, key)
