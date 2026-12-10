from datetime import datetime

from fs_inspector.core.models import Link, NodeRef
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.core.models import Field, Node, SourceRange
from fs_inspector.plugins.zfs_block_pointer import BlockPointer

class Uberblock:
    def __init__(self, input_set, source_id, offset):
        self._input_set = input_set
        self._source_id = source_id
        self._offset = offset
        self._endian = None
        self._ub_magic = None
        self._ub_version = None
        self._ub_txg = None
        self._ub_guid_sum = None
        self._ub_timestamp = None
        self._ub_rootbp = None
        self._ub_software_version = None
        self._ub_mmp_magic = None
        self._ub_mmp_delay = None
        self._ub_mmp_config = None
        self._ub_checkpoint_txg = None
        self._ub_raidz_reflow_info = None

    def check_magic(self):
        ub_magic = self._input_set.read_at(self._source_id, self._offset, 8)
        if ub_magic == b"\x00\xba\xb1\x0c\x00\x00\x00\x00": #0x00bab10c:
            self._endian = "big"
            return True
        if ub_magic == b"\x0c\xb1\xba\x00\x00\x00\x00\x00":
            self._endian = "little"
            return True
        return False

    def _get_self_node(self, ref):
        fields = (
            Field("magic", self._ub_magic, "", (SourceRange(self._source_id, self._offset, 8),)),
            Field("version", self._ub_version, "", (SourceRange(self._source_id, self._offset + 8, 8),)),
            Field("txg", self._ub_txg, "", (SourceRange(self._source_id, self._offset + 16, 8),)),
            Field("guid sum", self._ub_guid_sum, "", (SourceRange(self._source_id, self._offset + 24, 8),)),
            Field("timestamp", datetime.utcfromtimestamp(self._ub_timestamp).strftime('%Y-%m-%d %H:%M:%S'), "", (SourceRange(self._source_id, self._offset + 32, 8),)),
            Field("software version", self._ub_software_version, "", (SourceRange(self._source_id, self._offset + 168, 8),)),
            Field("MMP magic", self._ub_mmp_magic, "", (SourceRange(self._source_id, self._offset + 176, 8),)),
            Field("MMP delay", self._ub_mmp_delay, "", (SourceRange(self._source_id, self._offset + 184, 8),)),
            Field("MMP config", self._ub_mmp_config, "", (SourceRange(self._source_id, self._offset + 192, 8),)),
            Field("checkpoint txg", self._ub_checkpoint_txg, "", (SourceRange(self._source_id, self._offset + 200, 8),)),
            Field("raidz reflow info", self._ub_raidz_reflow_info, "", (SourceRange(self._source_id, self._offset + 208, 8),)),
        )
        return Node(ref, "Uberblock", "uberblock", fields, (SourceRange(self._source_id, self._offset, 128 * 1024),))

    def get_node(self, ref, key):
        if self._ub_magic == None:
            self._read_fields()
        if key == "":
            return self._get_self_node(ref)
        key_split = key.split(":", maxsplit=1)
        if key_split[0] == "block_pointer":
            return self._ub_rootbp.get_node(ref, key_split[1])
        raise NotImplementedError

    def _get_children_links(self, ref):
        return LinkPage((
            #Link("Magic"),
            Link("Block pointer", "TODO", NodeRef(ref.session_id, ref.context_id, f"{ref.key}block_pointer:")),
        ))

    def list_links(self, ref, key):
        if self._ub_magic == None:
            self._read_fields()
        if key == "":
            return self._get_children_links(ref)
        key_split = key.split(":", maxsplit=1)
        if key_split[0] == "block_pointer":
            return self._ub_rootbp.list_links(ref, key_split[1])
        #     return self._ub_rootbp._get
        #raise NotImplementedError
        return LinkPage(())

    def _read_fields(self):
        data = self._input_set.read_at(self._source_id, self._offset, 216)
        if data[0:8] == b"\x00\xba\xb1\x0c\x00\x00\x00\x00":
            self._endian = "big"
        if data[0:8] == b"\x0c\xb1\xba\x00\x00\x00\x00\x00":
            self._endian = "little"
        self._ub_magic = int.from_bytes(data[0:8], self._endian)
        self._ub_version = int.from_bytes(data[8:16], self._endian)
        self._ub_txg = int.from_bytes(data[16:24], self._endian)
        self._ub_guid_sum = int.from_bytes(data[24:32], self._endian)
        self._ub_timestamp = int.from_bytes(data[32:40], self._endian)
        self._ub_rootbp = BlockPointer(data[40:168], self._endian, self._source_id, self._offset + 40)
        self._ub_software_version = int.from_bytes(data[168:176], self._endian)
        self._ub_mmp_magic = int.from_bytes(data[176:184], self._endian)
        self._ub_mmp_delay = int.from_bytes(data[184:192], self._endian)
        self._ub_mmp_config = int.from_bytes(data[192:200], self._endian)
        self._ub_checkpoint_txg = int.from_bytes(data[200:208], self._endian)
        self._ub_raidz_reflow_info = int.from_bytes(data[208:216], self._endian)
