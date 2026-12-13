import lz4.block
from caterpillar.py import *

from fs_inspector.plugins.zfs_struct import Address, Child, Struct
from fs_inspector.core.models import Field, Node, SourceRange
from fs_inspector.plugins.zfs_objset import decode_objset

@struct(order = BigEndian) # the standard for LZ4 says little endian but ZFS uses big endian here
class LZ4CompressedBlock(Struct):
    length: uint32
    data: Bytes(this.length)

    def _get_fields(self, source_id, offset):
        return (
            Field("length", self.length, "length of the compressed data", (SourceRange(source_id, offset, 4),)),
            Field("data", self.data, "", (SourceRange(source_id, offset + 4, self.length),)),
        )

    def _get_self_node(self, ref, address):
        return Node(
            ref,
            "LZ4 compressed block",
            "lz4_compressed_block",
            self._get_fields(address.source_id, address.offset),
            (SourceRange(address.source_id, address.offset, 4 + self.length),)
        )

    def _decompress(self, endian):
        # uncompressed size is an upper bound, not an absolute value
        # maximum achivable compression ratio for LZ4 is about 250, so self.length*256 should be enough
        # TODO: is there a better upper bound?
        decomp_data = lz4.block.decompress(self.data, uncompressed_size=self.length*256)
        return decode_objset(decomp_data, endian)

    def children(self):
        return [
            Child(
                lambda key, address: self._decompress(address.endian),
                "Decompressed data",
                "decompressed_data",
                "TODO: relation",
            ),
        ]

    def get_child_address(self, key, address):
        return address

def decode_lz4_compressed_block(data):
    return unpack(LZ4CompressedBlock, data)
