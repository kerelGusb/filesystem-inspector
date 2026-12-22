from caterpillar.py import unpack

from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.plugins.zfs_struct_interface import Address, ZfsStruct
from fs_inspector.plugins.zfs_caterpillar import *
from fs_inspector.core.models import Field, Link, NodeRef
from fs_inspector.plugins.zfs_dmu_object_types import DMUObjectType
from fs_inspector.plugins.zfs_object_numbers import path_to_objnum

ZAP_CHUNK_ARRAY = 0xFB
ZAP_CHUNK_ENTRY = 0xFC
ZAP_CHUNK_FREE  = 0xFD

CHAIN_END = 0xFFFF

ZBT_LEAF_LE   = b"\x00\x00\x00\x00\x00\x00\x00\x80"
ZBT_HEADER_LE = b"\x01\x00\x00\x00\x00\x00\x00\x80"
ZBT_MICRO_LE  = b"\x03\x00\x00\x00\x00\x00\x00\x80"
ZBT_LEAF_BE   = b"\x80\x00\x00\x00\x00\x00\x00\x00"
ZBT_HEADER_BE = b"\x80\x00\x00\x00\x00\x00\x00\x01"
ZBT_MICRO_BE  = b"\x80\x00\x00\x00\x00\x00\x00\x03"

def print_block_type(type):
    if type == 0x8000000000000000:
        return "leaf (0x8000000000000000)"
    if type == 0x8000000000000001:
        return "header (0x8000000000000001)"
    if type == 0x8000000000000003:
        return "micro (0x8000000000000003)"

def print_chunk_type(type):
    if type == ZAP_CHUNK_ARRAY:
        return "array (0xFB)"
    if type == ZAP_CHUNK_ENTRY:
        return "entry (0xFC)"
    if type == ZAP_CHUNK_FREE:
        return "free (0xFD)"

def format_value(value, objtype):
    if objtype == DMUObjectType.DMU_OT_DIRECTORY_CONTENTS:
        # object number is stored in the low 48 bits
        return f"0x{value.to_bytes(8).hex()}, object number = {value & 0x0000FFFFFFFFFFFF}"
    return value

def is_an_object_number(field_name):
    return field_name in ["free_bpobj", "features_for_write", "feature_descriptions", "config", "root_dataset", "features_for_read", "history", 
    "creation_version", "sync_bplist", "feature_enabled_txg", "empty_bpobj"]

def get_field_description(field_name):
    return ""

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
        match self.objtype:
            case DMUObjectType.DMU_OT_DIRECTORY_CONTENTS:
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
            case DMUObjectType.DMU_OT_DSL_DIR_CHILD_MAP:
                if key != "":
                    raise ValueError(f"Key not found: {ref.key}")
                path = path_to_objnum(ref.key, self.instance.mze_value)
                return LinkPage((
                    Link(
                        "Referenced object",
                        "TODO: relation",
                        NodeRef(ref.session_id, ref.context_id, path),
                        None
                    ),
                ))
            case _:
                return LinkPage(())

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
            #Field("pointer table", self.instance.zap_ptrtbl, "", ()),
            Field("block", self.instance.zap_ptrtbl.zt_blk, "starting block number", ()),
            Field("number of blocks", self.instance.zap_ptrtbl.zt_numblks, "number of blocks", ()),
            Field("shift", self.instance.zap_ptrtbl.zt_shift, "bits to index it", ()),
            Field("next block", self.instance.zap_ptrtbl.zt_nextblk, "next (larger) copy start block", ()),
            Field("blocks copied", self.instance.zap_ptrtbl.zt_blks_copied, "number of source blocks copied", ()),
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
        self.fields = None
        self.children = []

    def get_bytes_from_array_chunks(self, head_index):
        res = b""
        curr_chunk = self.instance.leaf_chunks[head_index].chunk
        while curr_chunk.la_next != CHAIN_END:
            res += curr_chunk.la_array
            curr_chunk = self.instance.leaf_chunks[curr_chunk.la_next].chunk
        res += curr_chunk.la_array
        return res

    def get_fields(self, ref):
        if self.fields != None:
            pass
        fields = []
        for chunk in self.instance.leaf_chunks:
            if chunk.type != ZAP_CHUNK_ENTRY:
                continue
            name = self.get_bytes_from_array_chunks(chunk.chunk.le_name_chunk).decode().strip("\x00")
            value_len_in_bytes = chunk.chunk.le_value_intlen * chunk.chunk.le_value_numints
            value = self.get_bytes_from_array_chunks(chunk.chunk.le_value_chunk)[:value_len_in_bytes]
            if chunk.chunk.le_value_numints == 1:
                value = int.from_bytes(value, byteorder="big")
            if name != "":
                fields.append(Field(name, value, get_field_description(name), ()))
        self.fields = ZapLeafHeader2(self.instance.leaf_header, self.address.child()).fields + tuple(fields)
        return self.fields

    def list_links(self, ref, key):
        print("Hi from list_links!")
        if key != "":
            raise ValueError(f"Key not found: {ref.key}")
        fields = self.get_fields(ref)
        links = []
        for field in fields:
            if is_an_object_number(field.name):
                links.append(
                    Link(
                        field.name,
                        "TODO: relation",
                        NodeRef(ref.session_id, ref.context_id, path_to_objnum(ref.key, field.value)),
                        None
                    )
                )
        return LinkPage(tuple(links))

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
