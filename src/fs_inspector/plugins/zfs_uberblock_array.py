from datetime import datetime

from fs_inspector.core.models import Link, NodeRef
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.core.models import Field, Node, SourceRange
from fs_inspector.plugins.zfs_uberblock import decode_uberblock
from fs_inspector.plugins.zfs_struct import Struct, Child, Address

MAGIC_BIG_ENDIAN    = b"\x00\xba\xb1\x0c\x00\x00\x00\x00"
MAGIC_LITTLE_ENDIAN = b"\x0c\xb1\xba\x00\x00\x00\x00\x00"

class UberblockArray(Struct):
    def __init__(self, input_set, source_id, offset):
        self._input_set = input_set
        self._source_id = source_id
        self._offset = offset
        self._endian = None
        self._uberblocks = [None] * 128
        self._non_holes_indices = []

    def check_magic(self):
        ub_magic = self._input_set.read_at(self._source_id, self._offset, 8)
        if ub_magic == MAGIC_BIG_ENDIAN:
            self._endian = "big"
            for index in range(128):
                if self._input_set.read_at(self._source_id, self._offset + 1024 * index, 8) == MAGIC_BIG_ENDIAN:
                    self._non_holes_indices.append(index)
            return True
        if ub_magic == MAGIC_LITTLE_ENDIAN:
            self._endian = "little"
            for index in range(128):
                if self._input_set.read_at(self._source_id, self._offset + 1024 * index, 8) == MAGIC_LITTLE_ENDIAN: #!= b"\x00\x00\x00\x00\x00\x00\x00\x00"
                    self._non_holes_indices.append(index)
            return True
        return False

    def endian(self):
        if self._endian != None:
            return self._endian
        if self.check_magic():
            return self._endian
        raise ValueError("Wrong uberblock magic")

    def get_own_node(self, ref, address):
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

    def get_children(self):
        self.check_magic()
        return [
            Child(
                lambda key, address: self._get_uberblock(key),
                f"Uberblock {index}",
                f"uberblock{index}",
                "TODO: relation"
            )
            for index in self._non_holes_indices #range(128)
        ]

    def get_child_address(self, key, address):
        index = int(key[len("uberblock"):])
        return Address(address.input_set, address.source_id, address.offset + 1024 * index, self.endian() == "little")
