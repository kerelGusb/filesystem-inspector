from caterpillar.py import unpack

from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.plugins.zfs_struct import ZfsStruct, Address
from fs_inspector.plugins.zfs_caterpillar import *
from fs_inspector.core.models import Field, Link, Node, NodeRef, SourceRange
from fs_inspector.plugins.zfs_dmu_object_types import DMUObjectType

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

def print_block_type(type):
    if type == 0x8000000000000000:
        return "leaf"
    if type == 0x8000000000000001:
        return "header"
    if type == 0x8000000000000003:
        return "micro"

def print_chunk_type(type):
    if type == ZAP_CHUNK_ARRAY:
        return "array"
    if type == ZAP_CHUNK_ENTRY:
        return "entry"
    if type == ZAP_CHUNK_FREE:
        return "free"

def format_value(value, objtype):
    if objtype == DMUObjectType.DMU_OT_DIRECTORY_CONTENTS:
        # object number is stored in the low 48 bits
        return f"0x{value.to_bytes(8).hex()}, object number = {value & 0x0000FFFFFFFFFFFF}"
    return value

def align(x, y):
    return x // y * y

def path_to_objnum(own_path, objnum):
    own_path_split = own_path.rsplit("objset", maxsplit=1)
    n_levels = own_path_split[1].split("dnode_arr", maxsplit=1)[0].count("bp")
    path = own_path_split[0] + "objset" + own_path_split[1].split(":", maxsplit=1)[0] + ":dnode0:"
    for level in range(n_levels - 1, 0, -1):
        path = path + f"bp{align(objnum, 32 * pow(1024, level))}:indirectDVA0:"
    path = path + f"bp{align(objnum, 32)}:dnode_arrDVA0:dnode{objnum}:"
    return path

class MicroZapEntry2(ZfsStruct):
    def __init__(self, instance, address, key, objtype):
        self.title = "Micro ZAP"
        self.kind = "microzap"
        self.name = f"Micro ZAP {key}"
        self.key = f"microzap{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.fields = (
            Field("value", format_value(self.instance.mze_value, objtype), "", ()),
            Field("collision differentiator", self.instance.mze_cd, "", ()),
            Field("pad", self.instance.mze_pad, "", ()),
            Field("name", self.instance.mze_name, "", ()),
        )
        self.children = []
        self.objtype = objtype

    def list_links(self, ref, key):
        if self.objtype != DMUObjectType.DMU_OT_DIRECTORY_CONTENTS:
            return LinkPage(())
        if key != "":
            raise ValueError(f"Key not found: {ref.key}")
        # object number is stored in the low 48 bits
        path = path_to_objnum(ref.key, self.instance.mze_value & 0x0000FFFFFFFFFFFF)
        return LinkPage((
            Link(
                "Referenced object",
                "TODO: relation",
                NodeRef(ref.session_id, ref.context_id, path),
                None
            ),
        ))

class MicroZap2(ZfsStruct):
    def __init__(self, instance, address, key, objtype):
        self.title = "Micro ZAP"
        self.kind = "microzap"
        self.name = f"Micro ZAP ({key})"
        self.key = f"microzap{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.fields = (
            Field("block type", print_block_type(self.instance.mz_block_type), "", ()),
            Field("salt", self.instance.mz_salt, "", ()),
            Field("normflags", self.instance.mz_normflags, "", ()),
            Field("pad", self.instance.mz_pad, "", ()),
        )
        self.children = [
            MicroZapEntry2(self.instance.mz_chunk[index], self.address.child(), index, objtype)
            for index in range(len(self.instance.mz_chunk))
            if self.instance.mz_chunk[index].mze_name.strip("\x00") != ""
        ]

class ZapHeader2(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "ZAP header"
        self.kind = "zap_header"
        self.name = f"ZAP header ({key})"
        self.key = f"zap_header{key}"
        self.relation = "TODO: relation"
        self.hasLinks = False
        self.instance = instance
        self.address = address
        self.fields = (
            Field("block type", print_block_type(self.instance.zap_block_type), "", ()),
            Field("magic", self.instance.zap_magic, "", ()),
            Field("pointer table", self.instance.zap_ptrtbl, "", ()),
            Field("freeblk", self.instance.zap_freeblk, "the next free block", ()),
            Field("num leaves", self.instance.zap_num_leaves, "number of leaves", ()),
            Field("num entries", self.instance.zap_num_entries, "number of entries", ()),
            Field("salt", self.instance.zap_salt, "salt to stir into hash function", ()),
            Field("normflags", self.instance.zap_normflags, "", ()),
            Field("flags", self.instance.zap_flags, "", ()),
        )
        self.children = []

class ZapLeafHeader2(ZfsStruct):
    def __init__(self, instance, address):
        self.title = "ZAP leaf header"
        self.kind = "zap_leaf_hdr"
        self.name = "ZAP leaf header"
        self.key = "zap_leaf_hdr"
        self.relation = "TODO: relation"
        self.hasLinks = False
        self.instance = instance
        self.address = address
        self.fields = (
            Field("block type", print_block_type(self.instance.lh_block_type), "", ()),
            Field("pad1", self.instance.lh_pad1, "", ()),
            Field("prefix", self.instance.lh_prefix, "hash prefix of this leaf", ()),
            Field("magic", self.instance.lh_magic, "", ()),
            Field("nfree", self.instance.lh_nfree, "number of free chunks", ()),
            Field("nentries", self.instance.lh_nentries, "number of entries", ()),
            Field("prefix length", self.instance.lh_prefix_len, "number of bits used to identify this", ()),
            Field("freelist", self.instance.lh_freelist, "chunk head of free list", ()),
            Field("flags", self.instance.lh_flags, "", ()),
            Field("pad2", self.instance.lh_pad2, "", ()),
        )
        self.children = []

class ZapLeafChunk2(ZfsStruct):
    def __init__(self, instance, address, key, title):
        self.title = title
        self.kind = "zap_leaf_cnk"
        self.name = f"ZAP leaf chunk {key}"
        self.key = f"zap_leaf_cnk{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.children = []

    def get_fields(self, ref):
        if self.instance.type == ZAP_CHUNK_ENTRY:
            return (
                Field("value intlen", self.instance.chunk.le_value_intlen, "size of value's ints", ()),
                Field("next", self.instance.chunk.le_next, "next entry in hash chain", ()),
                Field("name chunk", self.instance.chunk.le_name_chunk, "first chunk of the name", ()),
                Field("name numints", self.instance.chunk.le_name_numints, "ints in name (incl null)", ()),
                Field("value chunk", self.instance.chunk.le_value_chunk, "first chunk of the value", ()),
                Field("value numints", self.instance.chunk.le_value_numints, "value length in ints", ()),
                Field("cd", self.instance.chunk.le_cd, "collision differentiator", ()),
                Field("hash", self.instance.chunk.le_hash, "hash value of the name", ()),
            )
            
        elif self.instance.type == ZAP_CHUNK_ARRAY:
            tag = ref.key.split("(")[1][:-2]
            if tag == "name":
                return (
                    Field("array", self.instance.chunk.la_array.decode(), "", ()),
                    Field("next", self.instance.chunk.la_next, "next blk or CHAIN_END", ()),
                )
            else:
                [intlen, numints] = tag.split(",")
                if int(numints) == 1:
                    return (
                        Field("array", int.from_bytes(self.instance.chunk.la_array[:int(intlen)], byteorder="big"), "", ()),
                        Field("next", self.instance.chunk.la_next, "next blk or CHAIN_END", ()),
                    )
                return (
                    Field("array", self.instance.chunk.la_array, "", ()),
                    Field("next", self.instance.chunk.la_next, "next blk or CHAIN_END", ()),
                )
        elif self.instance.type == ZAP_CHUNK_FREE:
            return (
                Field("pad", self.instance.chunk.lf_pad, "", ()),
                Field("next", self.instance.chunk.lf_next, "next in free list, or CHAIN_END", ()),
            )
        else:
            raise ValueError("ZAP")

    def list_links(self, ref, key):
        if key != "":
            raise ValueError("Key is not empty")
        ref_key_split = ref.key.rsplit(":", maxsplit=2)
        if self.instance.type == ZAP_CHUNK_ENTRY:
            return LinkPage((
                Link(
                    "Name",
                    "TODO: relation",
                    NodeRef(ref.session_id, ref.context_id, f"{ref_key_split[0]}:zap_leaf_cnk{self.instance.chunk.le_name_chunk}(name):"),
                ),
                Link(
                    "Value",
                    "TODO: relation",
                    NodeRef(ref.session_id, ref.context_id, f"{ref_key_split[0]}:zap_leaf_cnk{self.instance.chunk.le_value_chunk}({self.instance.chunk.le_value_intlen},{self.instance.chunk.le_value_numints}):"),
                ),
            ))
        elif self.instance.type == ZAP_CHUNK_ARRAY:
            tag = ref.key.split("(")[1][:-2]
            print(f"Tag: {tag}")
            return LinkPage(
                () if self.instance.chunk.la_next == CHAIN_END else (
                    Link(
                        "Next",
                        "TODO: relation",
                        NodeRef(ref.session_id, ref.context_id, f"{ref_key_split[0]}:zap_leaf_cnk{self.instance.chunk.la_next}({tag}):")
                    ),
                )
            )
        else:
            return LinkPage(())

class ZapLeaf2(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "ZAP leaf"
        self.kind = "zap_leaf"
        self.name = f"ZAP leaf ({key})"
        self.key = f"zap_leaf{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.fields = ()
        self.children = [
            ZapLeafHeader2(self.instance.leaf_header, self.address.child())
        ] + [
            ZapLeafChunk2(self.instance.leaf_chunks[index], self.address.child(), index, f"Entry {index}")
            for index in range(len(self.instance.leaf_chunks))
        ]

    def get_visible_children(self):
        return [self.children[0]] + [
            self.children[index]
            for index in range(1, len(self.children)-1)
            if self.instance.leaf_chunks[index-1].type == ZAP_CHUNK_ENTRY
        ]

def decode_zap(data, address, key, objtype):
    block_type = data[:8]
    if block_type == ZBT_MICRO_LE:
        return MicroZap2(unpack(MicroZap, data, order=True), address, key, objtype)
    if block_type == ZBT_HEADER_LE:
        return ZapHeader2(unpack(ZapPhys, data, order=True), address, key)
    if block_type == ZBT_LEAF_LE:
        return ZapLeaf2(unpack(ZapLeaf, data, order=True), address, key)
    if block_type == ZBT_MICRO_BE:
        return MicroZap2(unpack(MicroZap, data, order=False), address, key, objtype)
    if block_type == ZBT_HEADER_BE:
        return ZapHeader2(unpack(ZapPhys, data, order=False), address, key)
    if block_type == ZBT_LEAF_BE:
        return ZapLeaf2(unpack(ZapLeaf, data, order=False), address, key)
    raise ValueError(f"Invalid block type: {block_type}")
