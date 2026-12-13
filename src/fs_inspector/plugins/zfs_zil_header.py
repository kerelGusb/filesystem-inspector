from caterpillar.py import *

from fs_inspector.plugins.zfs_struct import Address, Child, Struct
from fs_inspector.core.models import Field, Node, SourceRange

@struct(order=Dynamic)
class ZilHeader(Struct):
    zh_claim_txg     : uint64
    zh_replay_seq    : uint64
    zh_log           : Bytes(128) # TODO: actually a block pointer
    zh_claim_blk_seq : uint64
    zh_flags         : uint64
    zh_claim_lr_seq  : uint64
    zh_pad           : uint64[3]

    def _get_fields(self):
        return (
            Field("claim txg", self.zh_claim_txg, "txg in which log blocks were claimed", ()),
            Field("replay seq", self.zh_replay_seq, "highest replayed sequence number", ()),
            Field("log", self.zh_log, "log chain", ()),
            Field("claim blk seq", self.zh_claim_blk_seq, "highest claimed block sequence number", ()),
            Field("flagss", self.zh_flags, "header flags", ()),
            Field("claim lr seq", self.zh_claim_lr_seq, "highest claimed lr sequence number", ()),
            Field("pad", self.zh_pad, "", ()),
        )

    def _get_self_node(self, ref, address):
        return Node(
            ref,
            "ZIL header",
            "zil_header",
            self._get_fields(),
            (),
        )

    def children(self):
        return [] # TODO: log has to be a child

def decode_zil_header(data, endian):
    return unpack(ZilHeader, data, order=endian)
