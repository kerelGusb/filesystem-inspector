from datetime import datetime

from fs_inspector.core.models import Link, NodeRef
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.core.models import Field, Node, SourceRange
from fs_inspector.plugins.zfs_uberblock_struct import UberblockStruct, decode_uberblock
from fs_inspector.plugins.zfs_struct import Struct, Child, Address

class UberblockArray(Struct):
    def __init__(self, input_set, source_id, offset):
        self._input_set = input_set
        self._source_id = source_id
        self._offset = offset
        self._endian = None
        self._uberblocks = [None] * 128

    def check_magic(self):
        ub_magic = self._input_set.read_at(self._source_id, self._offset, 8)
        if ub_magic == b"\x00\xba\xb1\x0c\x00\x00\x00\x00":
            self._endian = "big"
            return True
        if ub_magic == b"\x0c\xb1\xba\x00\x00\x00\x00\x00":
            self._endian = "little"
            return True
        return False

    def endian(self):
        if self._endian != None:
            return self._endian
        if self.check_magic():
            return self._endian
        raise ValueError("Wrong uberblock magic")

    def _get_self_node(self, ref, address):
        return Node(
            ref,
            "Uberblock array",
            "uberblock_array",
            (),
            (SourceRange(address.source_id, address.offset, 2048),),
        )

    def _get_uberblock(self, key):
        index = int(key[len("uberblock"):])
        if self._uberblocks[index] == None:
            self._uberblocks[index] = decode_uberblock(
                    self._input_set.read_at(self._source_id, self._offset + 1024 * index, 216),
                    self.endian() == "little"
                )
        return self._uberblocks[index]

    def children(self):
        return [
            Child(
                lambda key, address: self._get_uberblock(key),
                f"uberblock{index}",
                f"Uberblock {index}",
                "TODO: relation"
            )
            for index in range(128)
        ]

    def get_child_address(self, key, address):
        index = int(key[len("uberblock"):])
        return Address(address.input_set, address.source_id, address.offset + 1024 * index, self.endian() == "little")
