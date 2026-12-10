from datetime import datetime

from fs_inspector.core.models import Link, NodeRef
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.core.models import Field, Node, SourceRange
from fs_inspector.plugins.zfs_block_pointer import BlockPointer
from fs_inspector.plugins.zfs_uberblock_struct import UberblockStruct, decode_uberblock

class UberblockArray:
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

    def _get_self_node(self, ref):
        return Node(
            ref,
            "Uberblock array",
            "uberblock_array",
            (),
            (SourceRange(self._source_id, self._offset, 2048),),
        )

    def get_node(self, ref, key):
        if self._uberblocks == None:
            self._read_fields()
        if key == "":
            return self._get_self_node(ref)
        key_split = key.split(":", maxsplit=1)

        if key_split[0].startswith("uberblock"):
            index = int(key_split[0][len("uberblock"):])
            if self._uberblocks[index] == None:
                self._uberblocks[index] = decode_uberblock(
                    self._input_set.read_at(self._source_id, self._offset + 1024 * index, 216),
                    self.endian() == "little"
                )
            return self._uberblocks[index].get_node(
                ref,
                key_split[1],
                self._source_id,
                self._offset + 1024 * index,
                self.endian() == "little"
            )
        raise NotImplementedError

    def _get_children_links(self, ref):
        print(f"_get_children_links in uberblock: '{ref.key}uberblock0:'")
        return LinkPage(tuple([
            Link(f"Uberblock {index}", "TODO", NodeRef(ref.session_id, ref.context_id, f"{ref.key}uberblock{index}:"))
            for index in range(128)
        ]))

    def list_links(self, ref, key):
        print(f"list_links in uberblock: key='{key}'")
        if key == "":
            return self._get_children_links(ref)
        key_split = key.split(":", maxsplit=1)
        if key_split[0].startswith("uberblock"):
            index = int(key_split[0][len("uberblock"):])
            if self._uberblocks[index] == None:
                self._uberblocks[index] = decode_uberblock(
                    self._input_set.read_at(self._source_id, self._offset + 1024 * index, 216),
                    self.endian() == "little"
                )
            return self._uberblocks[index].list_links(ref, key_split[1])
        return LinkPage(())

    def _read_fields(self):
        data = self._input_set.read_at(self._source_id, self._offset, 1024 + 216)
        if data[0:8] == b"\x00\xba\xb1\x0c\x00\x00\x00\x00":
            self._endian = "big"
        if data[0:8] == b"\x0c\xb1\xba\x00\x00\x00\x00\x00":
            self._endian = "little"
        self._uberblocks = [
            decode_uberblock(data[0:216], self._endian == "little"),
            decode_uberblock(data[1024:1024+216], self._endian == "little"),
        ]
