from caterpillar.py import *
import lz4.block
from datetime import datetime

from fs_inspector.core.models import Field, Link, Node, NodeRef, SourceRange
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.plugins.zfs_blkptr_internals import BlockPointerDefault, BlockPointerEncrypted, BlockPointerEmbedded
from fs_inspector.plugins.zfs_struct import Address, Child, Struct

# TODO:
DNODE_LENGTH = 512

DN_OLD_MAX_BONUSLEN = 320
SIZE_OF_BLKPTR = 216

ZIO_OBJSET_MAC_LEN = 32
OBJSET_PHYS_SIZE_V2 = 2048
OBJSET_PHYS_SIZE_V3 = 4096
ZIL_HEADER_LENGTH = 192 # TODO: define the block poiter size and derive the zil header size from that

@union(order=Dynamic)
class BlkPtr(Struct):
    blkptr : Unnamed[BlockPointerDefault, BlockPointerEncrypted, BlockPointerEmbedded]

    def default(self):
        return self.blkptr[0]

    def embedded(self):
        return self.blkptr[2]

    def is_embedded(self):
        return self.blkptr[0].props.embedded

    def is_encrypted(self):
        return self.blkptr[0].props.encrypted

    def is_hole(self):
        return not self.is_embedded() and self.default().dvas[0].is_zero

    def _get_fields(self, source_id, offset, endian):
        if self.is_embedded():
            return self.embedded()._get_fields(source_id, offset, endian)
        if self.is_encrypted():
            return self.blkptr_encrypted._get_fields(source_id, offset, endian)
        return self.default()._get_fields(source_id, offset, endian)

    def get_own_node(self, ref, address):
        return Node(
            ref,
            "Block pointer",
            "block_pointer",
            self._get_fields(address.source_id, address.offset, address.endian),
            (SourceRange(address.source_id, address.offset, 128),),
        )

    def read_dnode(self, key, address):
        # TODO: what's the real length?
        data = address.input_set.read_at(address.source_id, address.offset, (self.default().props.psize + 2)*512)
        return decode_lz4_compressed_block(data)

    def _get_child_key(self, child_index):
        if self.default().props.level == 0:
            return f"dva{child_index}objtype{self.default().props.type}"
        return f"dva{child_index}indirect"

    def _decode_embedded(self):
        return decode_lz4_compressed_block(self.embedded()._get_payload())

    def get_children(self):
        if self.is_embedded():
            return [
                Child(
                    lambda key, address: self._decode_embedded(),
                    "Payload",
                    f"payloadobjtype{self.embedded().props.type}",
                    "TODO: relation",
                ),
            ]
        return [
            Child(
                lambda key, address: self.read_dnode(key, address),
                f"DVA{index}",
                self._get_child_key(index),
                "TODO: relation",
            )
            for index in range(2 if self.is_encrypted() else 3)
        ]

    def get_child_address(self, key, address):
        if self.is_embedded():
            return address
        if key.startswith("dva"):
            index = int(key[3:4])
            return Address(
                address.input_set,
                address.source_id,
                self.default().dvas[index-1].word2.offset * 512 + 4 * 1024 * 1024,
                address.endian
            )
        raise NotImplementedError

def decode_blkptr(data, endian):
    return unpack(BlkPtr, data, order=endian)

@struct(order=Dynamic)
class DslDirPhys(Struct):
    dd_creation_time      : uint64
    dd_head_dataset_obj   : uint64
    dd_parent_obj         : uint64
    dd_origin_obj         : uint64
    dd_child_dir_zapobj   : uint64
    dd_used_bytes         : uint64
    dd_compressed_bytes   : uint64
    dd_uncompressed_bytes : uint64
    dd_quota              : uint64
    dd_reserved           : uint64
    dd_props_zapobj       : uint64
    dd_deleg_zapobj       : uint64
    dd_flags              : uint64
    dd_used_breakdown     : uint64
    dd_clones             : uint64
    dd_pad                : uint64[13]

    def _get_fields(self, source_id, offset, endian):
        return (
            Field("creation time", datetime.utcfromtimestamp(self.dd_creation_time).strftime('%Y-%m-%d %H:%M:%S'), "", ()),
            Field("head dataset object", self.dd_head_dataset_obj, "", ()),
            Field("parent object", self.dd_parent_obj, "", ()),
            Field("origin object", self.dd_origin_obj, "", ()),
            Field("child dir zapobj", self.dd_child_dir_zapobj, "", ()),
            Field("used bytes", self.dd_used_bytes, "", ()),
            Field("compressed bytes", self.dd_compressed_bytes, "", ()),
            Field("uncompressed bytes", self.dd_uncompressed_bytes, "", ()),
            Field("quota", self.dd_quota, "", ()),
            Field("reserved", self.dd_reserved, "", ()),
            Field("props zapobj", self.dd_props_zapobj, "", ()),
            Field("deleg zapobj", self.dd_deleg_zapobj, "", ()),
            Field("flags", self.dd_flags, "", ()),
            Field("used breakdown", self.dd_used_breakdown, "", ()),
            Field("clones", self.dd_clones, "", ()),
            Field("pad", self.dd_pad, "", ()),
        )

    def get_own_node(self, ref, address):
        return Node(
            ref,
            "DSL directory",
            "dsl_dir",
            self._get_fields(address.source_id, address.offset, address.endian),
            (),
        )

def decode_dsl_dir(data, endian):
    return unpack(DslDirPhys, data, order=endian)

@struct(order=Dynamic)
class DNodePhys(Struct):
    dn_type           : uint8
    dn_indblkshift    : uint8
    dn_nlevels        : uint8
    dn_nblkptr        : uint8
    dn_bonustype      : uint8
    dn_checksum       : uint8
    dn_compress       : uint8
    dn_flags          : uint8
    dn_datablkszsec   : uint16
    dn_bonuslen       : uint16
    dn_extra_slots    : uint8
    dn_pad2           : uint8[3]
    dn_maxblkid       : uint64
    dn_used           : uint64
    dn_pad3           : uint64[4]
    # TODO : dn_spill
    dn_blkptr         : BlkPtr[this.dn_nblkptr]
    dn_bonus          : Bytes(this.dn_bonuslen)
    _                 : Bytes(448 - 128 * this.dn_nblkptr - this.dn_bonuslen)

    def _get_fields(self, source_id, offset, endian):
        return (
            Field("type", self.dn_type, "", ()),
            Field("indirect block shift", self.dn_indblkshift, "", ()),
            Field("number of levels", self.dn_nlevels, "", ()),
            Field("length of block pointer", self.dn_nblkptr, "", ()),
            Field("bonus type", self.dn_bonustype, "", ()),
            Field("checksum function", self.dn_checksum, "", ()),
            Field("compress", self.dn_compress, "", ()),
            Field("flags", self.dn_flags, "", ()),
            Field("data block size in 512b sectors", self.dn_datablkszsec, "", ()),
            Field("bonus length", self.dn_bonuslen, "", ()),
            Field("extra slots", self.dn_extra_slots, "", ()),
            Field("pad2", self.dn_pad2, "", ()),
            Field("largest allocated block id", self.dn_maxblkid, "", ()),
            Field("bytes (or sectors) of disk space", self.dn_used, "", ()),
            Field("pad3", self.dn_pad3, "", ()),

            Field("bonus", self.dn_bonus, "", ()),
        )

    def get_own_node(self, ref, address):
        return Node(
            ref,
            "DNode",
            "dnode",
            self._get_fields(address.source_id, address.offset, address.endian),
            (),
        )

    def _get_blkptr_by_key(self, key):
        index = int(key[len("block_pointer"):])
        return self.dn_blkptr[index]

    def decode_bonus_data(self, endian):
        if self.dn_bonustype == 12:
            return decode_dsl_dir(self.dn_bonus, endian)
        raise NotImplementedError

    def _get_bonus_child(self):
        if self.dn_bonuslen == 0:
            return []
        return [
            Child(
                lambda key, address: self.decode_bonus_data(address.endian),
                f"Bonus",
                f"bonus",
                "TODO: relation"
            ),
        ]

    def get_children(self):
        return [
            Child(
                lambda key, address: self._get_blkptr_by_key(key),
                f"Block pointer #{index}",
                f"block_pointer{index}",
                "TODO: relation",
            )
            for index in range(self.dn_nblkptr)
            if not self.dn_blkptr[index].is_hole()
        ] + self._get_bonus_child()

def decode_dnode_phys(data, endian):
    return unpack(DNodePhys, data, order=endian)

@struct(order=Dynamic)
class IndirectBlock(Struct):
    block_pointers : BlkPtr[...]

    def get_own_node(self, ref, address):
        return Node(ref, "Indirect block", "indirect_block", (), ())

    def _get_child(self, key):
        index = int(key[len("block_pointer"):])
        return self.block_pointers[index]

    def get_children(self):
        return [
            Child(
                lambda key, address: self._get_child(key),
                f"Block pointer {index}",
                f"block_pointer{index}",
                "TODO: relation",
            )
            for index in range(len(self.block_pointers))
            if not self.block_pointers[index].is_hole()
        ]

def decode_indirect_block(data, endian):
    return unpack(IndirectBlock, data, order=endian)

@struct(order = BigEndian) # the standard for LZ4 says little endian but ZFS uses big endian here
class LZ4CompressedBlock(Struct):
    length: uint32
    data: Bytes(this.length)
    #objtype_from_parent: Computed(parent.objtype)

    def _get_fields(self, source_id, offset):
        return (
            Field("length", self.length, "length of the compressed data", (SourceRange(source_id, offset, 4),)),
            Field("data", self.data, "", (SourceRange(source_id, offset + 4, self.length),)),
        )

    def get_own_node(self, ref, address):
        return Node(
            ref,
            "LZ4 compressed block",
            "lz4_compressed_block",
            self._get_fields(address.source_id, address.offset),
            (SourceRange(address.source_id, address.offset, 4 + self.length),)
        )

    def _decompress(self, endian, objtype):
        # uncompressed size is an upper bound, not an absolute value
        # maximum achievable compression ratio for LZ4 is about 250, so self.length*256 should be enough
        # TODO: is there a better upper bound?
        decomp_data = lz4.block.decompress(self.data, uncompressed_size=self.length*256)
        if objtype == 11:
            return decode_objset(decomp_data, endian)
        if objtype == 10:
            return decode_dnode_phys(decomp_data, endian)
        if objtype == 196: # DMU_OTN_ZAP_METADATA
            return decode_microzap(decomp_data, endian)
        raise ValueError(f"Unsupported object type: {objtype}")

    def _decompress_indirect(self, endian):
        decomp_data = lz4.block.decompress(self.data, uncompressed_size=self.length*256)
        return decode_indirect_block(decomp_data, endian)

    def _extract_objtype_from_key(self, parent_key):
        if parent_key.startswith("dva"):
            return int(parent_key[len("dva1objtype"):])
        return int(parent_key[len("payloadobjtype"):])

    def get_children(self, ref, key):
        parent_key = ref.key[:len(ref.key)-len(key)].rsplit(":", maxsplit=2)[1]
        if parent_key.endswith("indirect"):
            return [
                Child(
                    lambda key, address: self._decompress_indirect(address.endian),
                    "Indirect block",
                    "indirect_block",
                    "TODO: relation"
                ),
            ]
        objtype = self._extract_objtype_from_key(parent_key)
        return [
            Child(
                lambda key, address: self._decompress(address.endian, objtype),
                "Decompressed data",
                "decompressed_data",
                "TODO: relation",
            ),
        ]

    def get_node(self, ref, key, address):
        if key == "":
            return self.get_own_node(ref, address)
        key_split = key.split(":", maxsplit=1)
        for child in self.get_children(ref, key):
            if key_split[0] == child.key:
                return child.getter(child.key, address).get_node(ref, key_split[1], address)
        raise ValueError(f"Key not found: {ref.key}")

    def list_links(self, ref, key, address):
        if key == "":
            return LinkPage(tuple([
                Link(child.name, child.relation, NodeRef(ref.session_id, ref.context_id, f"{ref.key}{child.key}:"))
                for child in self.get_children(ref, key)
            ]))
        key_split = key.split(":", maxsplit=1)
        for child in self.get_children(ref, key):
            if key_split[0] == child.key:
                return child.getter(child.key, address).list_links(ref, key_split[1], address)
        raise ValueError(f"Key not found: {ref.key}")

def decode_lz4_compressed_block(data):
    return unpack(LZ4CompressedBlock, data)

@struct(order=Dynamic)
class ZilHeader(Struct):
    zh_claim_txg     : uint64
    zh_replay_seq    : uint64
    zh_log           : BlkPtr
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

    def get_own_node(self, ref, address):
        return Node(
            ref,
            "ZIL header",
            "zil_header",
            self._get_fields(),
            (),
        )

    def get_children(self):
        return [
            Child(
                lambda key, address: self.zh_log,
                "Log",
                "log",
                "TODO: relation",
            ),
        ]

def decode_zil_header(data, endian):
    return unpack(ZilHeader, data, order=endian)

@struct(order=Dynamic)
class ObjsetPhys(Struct):
    meta_dnode           : DNodePhys
    zil_header           : ZilHeader
    os_type              : uint64
    os_flags             : uint64
    os_portable_mac      : uint8[ZIO_OBJSET_MAC_LEN]
    os_local_mac         : uint8[ZIO_OBJSET_MAC_LEN]
    os_pad0              : char[OBJSET_PHYS_SIZE_V2 - DNODE_LENGTH * 3 - ZIL_HEADER_LENGTH - 16 - 2 * ZIO_OBJSET_MAC_LEN]
    os_userused_dnode    : DNodePhys
    os_groupused_dnode   : DNodePhys
    os_projectused_dnode : DNodePhys
    os_pad1              : char[OBJSET_PHYS_SIZE_V3 - OBJSET_PHYS_SIZE_V2 - DNODE_LENGTH]

    def _get_fields(self):
        return (
            Field("meta dnode", self.meta_dnode, "", ()),
            Field("ZIL header", self.zil_header, "", ()),
            Field("type", self.os_type, "", ()),
            Field("flags", self.os_flags, "", ()),
            Field("portable mac", self.os_portable_mac, "", ()),
            Field("local mac", self.os_local_mac, "", ()),
            Field("pad0", self.os_pad0, "", ()),
            Field("userused dnode", self.os_userused_dnode, "", ()),
            Field("groupused dnode", self.os_groupused_dnode, "", ()),
            Field("projectused dnode", self.os_projectused_dnode, "", ()),
            Field("pad1", self.os_pad1, "", ()),
        )

    def get_own_node(self, ref, address):
        return Node(
            ref,
            "Object set",
            "objset",
            self._get_fields(),
            ()
        )

    def get_children(self):
        return [
            Child(
                lambda key, address: self.meta_dnode,
                "Meta dnode",
                "meta_dnode",
                "TODO: relation",
            ),
            Child(
                lambda key, address: self.zil_header,
                "ZIL header",
                "zil_header",
                "TODO: relation",
            ),
        ]

def decode_objset(data, endian):
    return unpack(ObjsetPhys, data, order=endian)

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
