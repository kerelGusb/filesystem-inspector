from caterpillar.py import *

from fs_inspector.plugins.zfs_blkptr_internals import BlockPointerDefault, BlockPointerEncrypted, BlockPointerEmbedded

# TODO:
DNODE_LENGTH = 512

DN_OLD_MAX_BONUSLEN = 320
SIZE_OF_BLKPTR = 216

ZIO_OBJSET_MAC_LEN = 32
OBJSET_PHYS_SIZE_V2 = 2048
OBJSET_PHYS_SIZE_V3 = 4096
ZIL_HEADER_LENGTH = 192 # TODO: define the block poiter size and derive the zil header size from that

ZAP_CHUNK_ARRAY = 251
ZAP_CHUNK_ENTRY = 252
ZAP_CHUNK_FREE  = 253

@union(order=Inherit)
class BlkPtr:
    blkptr : Unnamed[BlockPointerDefault, BlockPointerEncrypted, BlockPointerEmbedded]

@struct(order=Inherit)
class DslDirectory:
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

@struct
class UnknownType:
    data : Bytes(...)

@bitfield(order=Inherit)
class DnodeFlags:
    _                     : 4
    userobjused_accounted : 1
    spill_blkptr          : 1
    userused_accounted    : 1
    used_bytes            : 1

@struct(order=Inherit)
class Dnode:
    dn_type           : uint8
    dn_indblkshift    : uint8
    dn_nlevels        : uint8
    dn_nblkptr        : uint8
    dn_bonustype      : uint8
    dn_checksum       : uint8
    dn_compress       : uint8
    dn_flags          : DnodeFlags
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

@struct(order=Inherit)
class DnodeArray:
    dnodes : Dnode[...]

@struct(order=Inherit)
class IndirectBlock:
    block_pointers : BlkPtr[...]

@struct(order=Inherit)
class ObjectArray:
    object_numbers: uint64[...]

@struct(order=Inherit)
class DslDataset:
    ds_dir_obj            : uint64
    ds_prev_snap_obj      : uint64
    ds_prev_snap_txg      : uint64
    ds_next_snap_obj      : uint64
    ds_snapnames_zapobj   : uint64
    ds_num_children       : uint64
    ds_creation_time      : uint64
    ds_creation_txg       : uint64
    ds_deadlist_obj       : uint64
    ds_referenced_bytes   : uint64
    ds_compressed_bytes   : uint64
    ds_uncompressed_bytes : uint64
    ds_unique_bytes       : uint64
    ds_fsid_guid          : uint64
    ds_guid               : uint64
    ds_flags              : uint64
    ds_bp                 : BlkPtr
    ds_next_clones_obj    : uint64
    ds_props_obj          : uint64
    ds_userrefs_obj       : uint64
    ds_pad                : uint64[5]

@struct(order=Inherit)
class ZilHeader:
    zh_claim_txg     : uint64
    zh_replay_seq    : uint64
    zh_log           : BlkPtr
    zh_claim_blk_seq : uint64
    zh_flags         : uint64
    zh_claim_lr_seq  : uint64
    zh_pad           : uint64[3]

@struct(order=Inherit)
class Objset:
    meta_dnode           : Dnode
    zil_header           : ZilHeader
    os_type              : uint64
    os_flags             : uint64
    os_portable_mac      : Bytes(ZIO_OBJSET_MAC_LEN)
    os_local_mac         : Bytes(ZIO_OBJSET_MAC_LEN)
    os_pad0              : char[OBJSET_PHYS_SIZE_V2 - DNODE_LENGTH * 3 - ZIL_HEADER_LENGTH - 16 - 2 * ZIO_OBJSET_MAC_LEN]
    os_userused_dnode    : Dnode
    os_groupused_dnode   : Dnode
    os_projectused_dnode : Dnode
    os_pad1              : char[OBJSET_PHYS_SIZE_V3 - OBJSET_PHYS_SIZE_V2 - DNODE_LENGTH]

@struct
class PlainFileContent:
    data: Bytes(...)

@struct(order=Inherit)
class MicroZapEntry:
    mze_value : uint64
    mze_cd    : uint32
    mze_pad   : uint16
    mze_name  : String(50)

@struct(order=Inherit)
class MicroZap:
    mz_block_type : uint64
    mz_salt       : uint64
    mz_normflags  : uint64
    mz_pad        : uint64[5]
    mz_chunk      : MicroZapEntry[...]

@struct(order=Inherit)
class ZapTable:
    zt_blk         : uint64
    zt_numblks     : uint64
    zt_shift       : uint64
    zt_nextblk     : uint64
    zt_blks_copied : uint64

# The first block of a fatzap
@struct(order=Inherit)
class ZapPhys:
    zap_block_type  : uint64
    zap_magic       : uint64
    zap_ptrtbl      : ZapTable
    zap_freeblk     : uint64
    zap_num_leaves  : uint64
    zap_num_entries : uint64
    zap_salt        : uint64
    zap_normflags   : uint64
    zap_flags       : uint64

@struct(order=Inherit)
class ZapLeafHeader:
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

@struct(order=Inherit)
class ZapLeafEntry:
    le_value_intlen  : uint8
    le_next          : uint16
    le_name_chunk    : uint16
    le_name_numints  : uint16
    le_value_chunk   : uint16
    le_value_numints : uint16
    le_cd            : uint32
    le_hash          : uint64

@struct(order=Inherit)
class ZapLeafArray:
    la_array : Bytes(21)
    la_next  : uint16

@struct(order=Inherit)
class ZapLeafFree:
    lf_pad  : uint8[21]
    lf_next : uint16

@struct(order=Inherit)
class ZapChunk:
    type  : uint8
    chunk : Branch(
                When(this.type == ZAP_CHUNK_ENTRY, ZapLeafEntry),
                When(this.type == ZAP_CHUNK_ARRAY, ZapLeafArray),
                When(this.type == ZAP_CHUNK_FREE, ZapLeafFree),
                Otherwise(Bytes(23))
            )

@struct(order=Inherit)
class ZapLeaf(Struct):
    leaf_header : ZapLeafHeader
    leaf_hash   : uint16[512] # compute the size here
    leaf_chunks : ZapChunk[...]
