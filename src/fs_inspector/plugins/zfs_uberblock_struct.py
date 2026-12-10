from caterpillar.py import *

from datetime import datetime

from fs_inspector.core.models import Field, Link, Node, NodeRef, SourceRange
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.plugins.zfs_blkptr_struct import BlkPtr, decode_blkptr

@struct(order=Dynamic)
class UberblockStruct:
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

    def _get_self_node(self, ref, source_id, offset, endian):
        return Node(
            ref,
            "Uberblock",
            "uberblock",
            self._get_fields(source_id, offset, endian),
            (SourceRange(source_id, offset, 216),)
        )

    def get_node(self, ref, key, source_id, offset, endian):
        if key == "":
            return self._get_self_node(ref, source_id, offset, endian)
        key_split = key.split(":", maxsplit=1)
        if key_split[0] == "block_pointer":
            return self.rootbp.get_node(ref, key_split[1], source_id, offset + 40, endian)
        print(key_split[0])
        raise NotImplementedError

    def _get_children_links(self, ref):
        return LinkPage((
            Link("Block pointer", "TODO", NodeRef(ref.session_id, ref.context_id, f"{ref.key}block_pointer:")),
        ))

    def list_links(self, ref, key):
        print(f"uberblock_struct list_links key={key}")
        if key == "":
            return self._get_children_links(ref)
        key_split = key.split(":", maxsplit=1)
        if key_split[0] == "block_pointer":
            return self.rootbp.list_links(ref, key_split[1])


def decode_uberblock(data, endian):
    return unpack(UberblockStruct, data, order=endian)



#+ self.rootbp.get_fields(source_id, offset + 40, endian)

