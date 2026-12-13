from caterpillar.py import *

from datetime import datetime

from fs_inspector.core.models import Field, Link, Node, NodeRef, SourceRange
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.plugins.zfs_blkptr_struct import BlkPtr, decode_blkptr
from fs_inspector.plugins.zfs_struct import Struct, Child, Address

@struct(order=Dynamic)
class UberblockStruct(Struct):
    magic             : uint64
    version           : uint64
    txg               : uint64
    guid_sum          : uint64
    timestamp         : uint64
    rootbp            : BlkPtr
    software_version  : uint64
    mmp_magic         : uint64
    mmp_delay         : uint64
    mmp_config        : uint64
    checkpoint_txg    : uint64
    raidz_reflow_info : uint64

    def _get_fields(self, source_id, offset, endian):
        return (
            Field("magic", self.magic, "", (SourceRange(source_id, offset, 8),)),
            Field("version", self.version, "", (SourceRange(source_id, offset + 8, 8),)),
            Field("txg", self.txg, "", (SourceRange(source_id, offset + 16, 8),)),
            Field("guid sum", self.guid_sum, "", (SourceRange(source_id, offset + 24, 8),)),
            Field("timestamp", datetime.utcfromtimestamp(self.timestamp).strftime('%Y-%m-%d %H:%M:%S'), "", (SourceRange(source_id, offset + 32, 8),)),
            Field("software version", self.software_version, "", (SourceRange(source_id, offset + 168, 8),)),
            Field("MMP magic", self.mmp_magic, "", (SourceRange(source_id, offset + 176, 8),)),
            Field("MMP delay", self.mmp_delay, "", (SourceRange(source_id, offset + 184, 8),)),
            Field("MMP config", self.mmp_config, "", (SourceRange(source_id, offset + 192, 8),)),
            Field("checkpoint txg", self.checkpoint_txg, "", (SourceRange(source_id, offset + 200, 8),)),
            Field("raidz reflow info", self.raidz_reflow_info, "", (SourceRange(source_id, offset + 208, 8),)),
        )

    def _get_self_node(self, ref, address):
        return Node(
            ref,
            "Uberblock",
            "uberblock",
            self._get_fields(address.source_id, address.offset, address.endian),
            (SourceRange(address.source_id, address.offset, 216),)
        )

    def children(self):
        return [
            Child(lambda key, address: self.rootbp, "Block pointer", "block_pointer", "TODO: relation")
        ]

    def get_child_address(self, key, address):
        return Address(address.input_set, address.source_id, address.offset + 40, address.endian)

def decode_uberblock(data, endian):
    return unpack(UberblockStruct, data, order=endian)
