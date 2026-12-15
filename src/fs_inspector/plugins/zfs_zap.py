from caterpillar.py import *

from fs_inspector.core.models import Field, Link, Node, NodeRef, SourceRange
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.plugins.zfs_struct import Address, Child, Struct

ZAP_CHUNK_ARRAY = 251
ZAP_CHUNK_ENTRY = 252
ZAP_CHUNK_FREE  = 253

CHAIN_END = 0xFFFF

ZBT_LEAF_LE   = b"\x00\x00\x00\x00\x00\x00\x00\x80"
ZBT_HEADER_LE = b"\x01\x00\x00\x00\x00\x00\x00\x80"
ZBT_MICRO_LE  = b"\x03\x00\x00\x00\x00\x00\x00\x80"
ZBT_LEAF_BE   = b"\x80\x00\x00\x00\x00\x00\x00\x00"
ZBT_HEADER_BE = b"\x80\x00\x00\x00\x00\x00\x00\x01"
ZBT_MICRO_BE  = b"\x80\x00\x00\x00\x00\x00\x00\x03"

@struct(order=Dynamic)
class MicroZapEntry(Struct):
    mze_value : uint64
    mze_cd    : uint32
    mze_pad   : uint16
    mze_name  : String(50)

    def _get_fields(self):
        return (
            Field("value", self.mze_value, "", ()),
            Field("collision differentiator", self.mze_cd, "", ()),
            Field("pad", self.mze_pad, "", ()),
            Field("name", self.mze_name, "", ()),
        )

    def get_own_node(self, ref, address):
        return Node(
            ref,
            "Micro ZAP object entry",
            "mzapobjentry",
            self._get_fields(),
            ()
        )

@struct(order=Dynamic)
class MicroZap(Struct):
    mz_block_type : uint64
    mz_salt       : uint64
    mz_normflags  : uint64
    mz_pad        : uint64[5]
    mz_chunk      : MicroZapEntry[...]

    def _get_fields(self):
        return (
            Field("block type", self.mz_block_type, "", ()),
            Field("salt", self.mz_salt, "", ()),
            Field("normflags", self.mz_normflags, "", ()),
            Field("pad", self.mz_pad, "", ()),
        )

    def get_own_node(self, ref, address):
        return Node(
            ref,
            "Micro ZAP object",
            "mzapobj",
            self._get_fields(),
            ()
        )

    def _get_child(self, key):
        index = int(key[len("entry"):])
        return self.mz_chunk[index]

    def get_children(self):
        return [
            Child(
                lambda key, address: self._get_child(key),
                f"Entry {index}",
                f"entry{index}",
                "TODO: relation",
            )
            for index in range(len(self.mz_chunk))
        ]

def decode_microzap(data, endian):
    return unpack(MicroZap, data, order=endian)

@struct(order=Dynamic)
class ZapTable(Struct):
    zt_blk         : uint64
    zt_numblks     : uint64
    zt_shift       : uint64
    zt_nextblk     : uint64
    zt_blks_copied : uint64

    def _get_fields(self):
        return (
            Field("blk", self.zt_blk, "starting block number", ()),
            Field("numblks", self.zt_numblks, "number of blocks", ()),
            Field("shift", self.zt_shift, "bits to index it", ()),
            Field("nextblk", self.zt_nextblk, "next (larger) copy start block", ()),
            Field("blks copied", self.zt_blks_copied, "number of source blocks copied", ()),
        )

    def get_own_node(self, ref, address):
        return Node(
            ref,
            "ZAP table",
            "zap_table",
            self._get_fields(),
            (),
        )

# The first block of a fatzap
@struct(order=Dynamic)
class ZapPhys(Struct):
    zap_block_type  : uint64
    zap_magic       : uint64
    zap_ptrtbl      : ZapTable
    zap_freeblk     : uint64
    zap_num_leaves  : uint64
    zap_num_entries : uint64
    zap_salt        : uint64
    zap_normflags   : uint64
    zap_flags       : uint64

    def _get_fields(self):
        return (
            Field("block type", self.zap_block_type, "", ()),
            Field("magic", self.zap_magic, "", ()),
            Field("pointer table", self.zap_ptrtbl, "", ()),
            Field("freeblk", self.zap_freeblk, "the next free block", ()),
            Field("num leaves", self.zap_num_leaves, "number of leaves", ()),
            Field("num entries", self.zap_num_entries, "number of entries", ()),
            Field("salt", self.zap_salt, "salt to stir into hash function", ()),
            Field("normflags", self.zap_normflags, "", ()),
            Field("flags", self.zap_flags, "", ()),
        )

    def get_own_node(self, ref, address):
        return Node(
            ref,
            "Zap header",
            "zap_phys",
            self._get_fields(),
            (),
        )

@struct(order=Dynamic)
class ZapLeafHeader(Struct):
    lh_block_type : uint64
    lh_pad1       : uint64
    lh_prefix     : uint64
    lh_magic      : uint32
    lh_nfree      : uint16
    lh_nentries   : uint16
    lh_prefix_len : uint16
    lh_freelist   : uint16
    lh_flags      : uint8
    lh_pad2       : uint8[11]

    def _get_fields(self):
        return (
            Field("block type", self.lh_block_type, "", ()),
            Field("pad1", self.lh_pad1, "", ()),
            Field("prefix", self.lh_prefix, "hash prefix of this leaf", ()),
            Field("magic", self.lh_magic, "", ()),
            Field("nfree", self.lh_nfree, "number of free chunks", ()),
            Field("nentries", self.lh_nentries, "number of entries", ()),
            Field("prefix length", self.lh_prefix_len, "number of bits used to identify this", ()),
            Field("freelist", self.lh_freelist, "chunk head of free list", ()),
            Field("flags", self.lh_flags, "", ()),
            Field("pad2", self.lh_pad2, "", ()),
        )

    def get_own_node(self, ref, address):
        return Node(
            ref,
            "ZAP leaf header",
            "zap_leaf_header",
            self._get_fields(),
            (),
        )

@struct(order=Dynamic)
class ZapLeafEntry:
    le_value_intlen  : uint8
    le_next          : uint16
    le_name_chunk    : uint16
    le_name_numints  : uint16
    le_value_chunk   : uint16
    le_value_numints : uint16
    le_cd            : uint32
    le_hash          : uint64

    def _get_fields(self):
        return [
            Field("value intlen", self.le_value_intlen, "size of value's ints", ()),
            Field("next", self.le_next, "next entry in hash chain", ()),
            Field("name chunk", self.le_name_chunk, "first chunk of the name", ()),
            Field("name numints", self.le_name_numints, "ints in name (incl null)", ()),
            Field("value chunk", self.le_value_chunk, "first chunk of the value", ()),
            Field("value numints", self.le_value_numints, "value length in ints", ()),
            Field("cd", self.le_cd, "collision differentiator", ()),
            Field("hash", self.le_hash, "hash value of the name", ()),
        ]

    def _get_value_key(self):
        if self.le_value_numints == 1:
            return f"chunk{self.le_value_chunk}({self.le_value_intlen})"
        return f"chunk{self.le_value_chunk}"

    def get_children(self):
        return [
            Child(
                None,
                "Name",
                f"chunk{self.le_name_chunk}(name)",
                "TODO: relation",
            ),
            Child(
                None,
                "Value",
                self._get_value_key(),
                "TODO: relation",
            ),
        ]

    def list_links(self, ref, key, address):
        ref_key_split = ref.key.rsplit(":", maxsplit=2)
        if key == "":
            return LinkPage(tuple([
                Link(child.name, child.relation, NodeRef(ref.session_id, ref.context_id, f"{ref_key_split[0]}:{child.key}:"))
                for child in self.get_children()
            ]))
        raise NotImplementedError

@struct(order=Dynamic)
class ZapLeafArray:
    la_array : Bytes(21)
    la_next  : uint16

    def _get_fields(self, tag):
        if tag == "name":
            return [
                Field("array", self.la_array.decode(), "", ()),
                Field("next", self.la_next, "next blk or CHAIN_END", ()),
            ]
        if tag == None:
            return [
                Field("array", self.la_array, "", ()),
                Field("next", self.la_next, "next blk or CHAIN_END", ()),
            ]
        intlen = int(tag)
        # ZFS always uses big endian here regardless of the host machine's endianness
        value = int.from_bytes(self.la_array[:intlen], byteorder="big")
        return [
            Field("array", value, "", ()),
            Field("next", self.la_next, "next blk or CHAIN_END", ()),
        ]

    def get_children(self, ref):
        if self.la_next == CHAIN_END:
            return []
        parent_key = ref.key.rsplit(":", maxsplit=2)[1]
        if parent_key.endswith(")"):
            tag = parent_key.split("(")[1][:-1]
            return [
            Child(None, "Next", f"chunk{self.la_next}({tag})", "TODO: relation"),
        ]
        return [
            Child(None, "Next", f"chunk{self.la_next}", "TODO: relation"),
        ]

    def list_links(self, ref, key, address):
        ref_key_split = ref.key.rsplit(":", maxsplit=2)
        if key == "":
            return LinkPage(tuple([
                Link(child.name, child.relation, NodeRef(ref.session_id, ref.context_id, f"{ref_key_split[0]}:{child.key}:"))
                for child in self.get_children(ref)
            ]))
        raise NotImplementedError

@struct(order=Dynamic)
class ZapLeafFree:
    lf_pad  : uint8[21]
    lf_next : uint16

    def _get_fields(self):
        return [
            Field("pad", self.lf_pad, "", ()),
            Field("next", self.lf_next, "next in free list, or CHAIN_END", ()),
        ]

@struct(order=Dynamic)
class ZapChunk(Struct):
    type  : uint8
    chunk : Unnamed[ZapLeafEntry, ZapLeafArray, ZapLeafFree]

    def _get_own_field(self):
        return [
            Field("type", self.type, "", ()),
        ]

    def _get_fields(self, ref):
        parent_key = ref.key.rsplit(":", maxsplit=2)[1]
        if parent_key.endswith(")"):
            tag = parent_key.split("(")[1][:-1]
        else:
            tag = None

        if self.type == ZAP_CHUNK_ENTRY:
            return tuple(self._get_own_field() + self.chunk[0]._get_fields())
        if self.type == ZAP_CHUNK_ARRAY:
            return tuple(self._get_own_field() + self.chunk[1]._get_fields(tag))
        if self.type == ZAP_CHUNK_FREE:
            return tuple(self._get_own_field() + self.chunk[2]._get_fields())
        raise ValueError(f"Invalid type for a ZAP chunk: {self.type}")

    def get_own_node(self, ref, address):
        return Node(
            ref,
            "ZAP chunk",
            "zap_chunk",
            self._get_fields(ref),
            (),
        )

    def list_links(self, ref, key, address):
        if self.type == ZAP_CHUNK_ENTRY:
            return self.chunk[0].list_links(ref, key, address)
        if self.type == ZAP_CHUNK_ARRAY:
            return self.chunk[1].list_links(ref, key, address)
        raise NotImplementedError

@struct(order=Dynamic)
class ZapLeaf(Struct):
    leaf_header : ZapLeafHeader
    leaf_hash   : uint16[512] # compute the size here
    leaf_chunks : ZapChunk[...]

    def get_own_node(self, ref, address):
        return Node(
            ref,
            "Zap leaf",
            "zap_leaf",
            (),
            (),
        )

    def _get_child(self, key):
        index = int(key[len("chunk"):])
        return self.leaf_chunks[index]

    def get_children(self):
        return [
            Child(
                lambda key, address: self.leaf_header,
                "ZAP leaf",
                "zap_leaf",
                "TODO: relation",
            ),
        ] + [
            Child(
                lambda key, address: self._get_child(key),
                f"Chunk {index}",
                f"chunk{index}",
                "TODO: relation",
            )
            for index in range(len(self.leaf_chunks))
        ]

    def get_visible_children(self):
        return [
            Child(
                lambda key, address: self.leaf_header,
                "ZAP leaf",
                "zap_leaf",
                "TODO: relation",
            ),
        ] + [
            Child(
                lambda key, address: self._get_child(key),
                f"Chunk {index}",
                f"chunk{index}",
                "TODO: relation",
            )
            for index in range(len(self.leaf_chunks))
            if self.leaf_chunks[index].type == ZAP_CHUNK_ENTRY
        ]

def decode_zap(data, endian):
    block_type = data[:8]
    if block_type == ZBT_MICRO_LE:
        return unpack(MicroZap, data, order=True)
    if block_type == ZBT_HEADER_LE:
        return unpack(ZapPhys, data, order=True)
    if block_type == ZBT_LEAF_LE:
        return unpack(ZapLeaf, data, order=True)
    if block_type == ZBT_MICRO_BE:
        return unpack(MicroZap, data, order=False)
    if block_type == ZBT_HEADER_BE:
        return unpack(ZapPhys, data, order=False)
    if block_type == ZBT_LEAF_BE:
        return unpack(ZapLeaf, data, order=False)
    raise ValueError(f"Invalid block type: {block_type}")
