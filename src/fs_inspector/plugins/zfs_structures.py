import lz4.block

from fs_inspector.plugins.zfs_caterpillar import *
from fs_inspector.plugins.zfs_dmu_object_types import DMUObjectType, print_objtype
from fs_inspector.plugins.zfs_dsl_directory import decode_dsl_directory
from fs_inspector.plugins.zfs_formatting_utils import display_timestamp, format_bytes_hex
from fs_inspector.plugins.zfs_nvpairs import decode_packed_nvlist
from fs_inspector.plugins.zfs_object_array import decode_object_array
from fs_inspector.plugins.zfs_object_numbers import objnum_range_by_level, path_to_objnum
from fs_inspector.plugins.zfs_plain_file_content import decode_plain_file
from fs_inspector.plugins.zfs_struct_interface import Address, ZfsStruct, remove_tags
from fs_inspector.plugins.zfs_unknown_type import decode_unknown_type
from fs_inspector.plugins.zfs_zap import decode_zap
from fs_inspector.plugins.zfs_zio import print_checksum_function, print_compress_function
from fs_inspector.core.models import Field, Link, NodeRef
from fs_inspector.core.plugin_api import LinkPage

ZIO_COMPRESS_OFF = 2
ZIO_COMPRESS_LZ4 = 15

class ObjsetType:
    DMU_OST_NONE     = 0
    DMU_OST_META     = 1
    DMU_OST_ZFS      = 2
    DMU_OST_ZVOL     = 3
    DMU_OST_OTHER    = 4
    DMU_OST_ANY      = 5
    DMU_OST_NUMTYPES = 6

def print_objset_type(type):
    match type:
        case ObjsetType.DMU_OST_NONE:
            return "Uninitialised object set"
        case ObjsetType.DMU_OST_META:
            return "DSL (Dataset and Snapshot Layer) object set"
        case ObjsetType.DMU_OST_ZFS:
            return "ZPL (ZFS Posix Layer) object set"
        case ObjsetType.DMU_OST_ZVOL:
            return "ZVOL (ZFS Volume) object set"
        case ObjsetType.DMU_OST_OTHER:
            return "Other"
        case ObjsetType.DMU_OST_ANY:
            return "Any"
        case ObjsetType.DMU_OST_NUMTYPES:
            return "Numtypes"

def decode_as_objtype(data, objtype, address, key, objnum_range):
    match objtype:
        case DMUObjectType.DMU_OT_OBJECT_DIRECTORY:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_OBJECT_ARRAY:
            return decode_object_array(data, address, key)
        case DMUObjectType.DMU_OT_PACKED_NVLIST:
            return decode_packed_nvlist(data, address, key)
        case DMUObjectType.DMU_OT_DNODE:
            return decode_dnode_array(data, address, key, objnum_range)
        case DMUObjectType.DMU_OT_OBJSET:
            return decode_objset(data, address, key)
        case DMUObjectType.DMU_OT_DSL_DIR:
            return decode_dsl_directory(data, address, key)
        case DMUObjectType.DMU_OT_DSL_DIR_CHILD_MAP:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_DSL_DS_SNAP_MAP:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_DSL_PROPS:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_DSL_DATASET:
            return decode_dsl_dataset(data, address, key)
        case DMUObjectType.DMU_OT_PLAIN_FILE_CONTENTS:
            return decode_plain_file(data, address)
        case DMUObjectType.DMU_OT_DIRECTORY_CONTENTS:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_MASTER_NODE:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_UNLINKED_SET:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_ZVOL_PROP:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_ZAP_OTHER:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_ERROR_LOG:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_POOL_PROPS:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_DSL_PERMS:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_NEXT_CLONES:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_SCAN_QUEUE:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_USERGROUP_USED:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_USERGROUP_QUOTA:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_USERREFS:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_DDT_ZAP:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_SA_MASTER_NODE:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_SA_ATTR_REGISTRATION:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_SA_ATTR_LAYOUTS:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_SCAN_XLATE:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_DEADLIST:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_DSL_CLONES:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OTN_ZAP_METADATA:
            return decode_zap(data, address, key, objtype)
    print(f"Unknown type: {objtype} ({print_objtype(objtype)})")
    return decode_unknown_type(data, address, key)

def decode_compressed_as_objtype(data, compress, objtype, address, key, objnum_range):
    if compress == ZIO_COMPRESS_LZ4:
        length = int.from_bytes(data[:4], byteorder="big")
        decomp_data = lz4.block.decompress(data[4:4+length], uncompressed_size=length*256)
        return decode_as_objtype(decomp_data, objtype, address.set_length(length).set_compressed(True), key, objnum_range)
    if compress == ZIO_COMPRESS_OFF:
        return decode_as_objtype(data, objtype, address, key, objnum_range)
    raise NotImplementedError(f"Unsupported compression type: {compress}")

# If a structure is embedded in the compressed data we can't show a source range for it
def decode_compressed_embedded_as_objtype(data, compress, objtype, address, key, objnum_range):
    if compress == ZIO_COMPRESS_LZ4:
        length = int.from_bytes(data[:4], byteorder="big")
        decomp_data = lz4.block.decompress(data[4:4+length], uncompressed_size=length*256)
        return decode_as_objtype(decomp_data, objtype, address.set_length(0).set_compressed(True), key, objnum_range)
    if compress == ZIO_COMPRESS_OFF:
        return decode_as_objtype(data, objtype, address, key, objnum_range)
    raise NotImplementedError(f"Unsupported compression type: {compress}")

def decode_compressed_indirect(data, compress, address, key, objnum_range, level):
    if compress == ZIO_COMPRESS_LZ4:
        length = int.from_bytes(data[:4], byteorder="big")
        decomp_data = lz4.block.decompress(data[4:4+length], uncompressed_size=length*256)
        return decode_indirect_block(decomp_data, address.set_length(length).set_compressed(True), key, objnum_range, level)
    if compress == ZIO_COMPRESS_OFF:
        return decode_indirect_block(data, address, key, objnum, level)
    raise NotImplementedError(f"Unsupported compression type: {compress}")

class BlockPointer(ZfsStruct):
    def __init__(self, blkptr, address, key, objnum_range):
        self.instance = blkptr
        self.objnum_range = objnum_range
        self.title = "Block pointer"
        self.kind = "bp"
        if self.is_hole():
            self.name = "Block pointer (not initialised)"
        elif objnum_range == None:
            self.name = f"Block pointer {key}"
        else:
            self.name = f"Block pointer, objects {self.objnum_range.print()}"
        self.key = f"bp{key}"
        self.relation = "TODO: relation"
        self.address = address
        self.dvas = [None, None, None]
        self.hasLinks = False if self.is_hole() else None

    def default(self):
        return self.instance.blkptr[0]

    def embedded(self):
        return self.instance.blkptr[2]

    def is_embedded(self):
        return self.instance.blkptr[0].props.embedded

    def is_encrypted(self):
        return self.instance.blkptr[0].props.encrypted

    def is_indirect(self):
        return self.default().props.level > 0

    def is_hole(self):
        return not self.is_embedded() and self.default().dvas[0].is_zero

    def get_fields(self, ref):
        if self.is_embedded():
            return self.embedded()._get_fields(self.address)
        if self.is_encrypted():
            return self.blkptr_encrypted._get_fields(self.address)
        return self.default()._get_fields(self.address)

    def get_dva(self, index):
        offset = self.default().dvas[index].word2.offset
        if self.dvas[index] == None:
            data = self.address.input_set.read_at(
                self.address.source_id,
                0x400_000 + 0x200 * self.default().dvas[index].word2.offset,
                (self.default().props.psize + 2)*512
            )
            if self.is_indirect():
                self.dvas[index] = decode_compressed_indirect(
                    data,
                    self.default().props.compress,
                    self.address.set_offset(0x400_000 + 0x200 * self.default().dvas[index].word2.offset),
                    f"DVA{index}",
                    self.objnum_range,
                    self.default().props.level,
                )
            else:
                self.dvas[index] = decode_compressed_as_objtype(
                    data,
                    self.default().props.compress,
                    self.default().props.type,
                    self.address.set_offset(0x400_000 + 0x200 * self.default().dvas[index].word2.offset),
                    f"DVA{index}",
                    self.objnum_range,
                )
        return self.dvas[index]

    def get_children(self):
        if self.is_embedded():
            return [
                decode_compressed_embedded_as_objtype(
                    self.embedded()._get_payload(),
                    self.default().props.compress,
                    self.default().props.type,
                    self.address.set_length(0),
                    "embedded",
                    self.objnum_range,
                )
            ]
        return [
            self.get_dva(index)
            for index in range(3)
            if not self.default().dvas[index].is_zero
        ]

class IndirectBlockStruct(ZfsStruct):
    def __init__(self, instance, address, key, objnum_range, level):
        self.title = "Indirect block"
        self.kind = "indirect"
        self.name = f"Indirect block ({key})"
        self.key = f"indirect{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.fields = ()
        self.children = None
        self.objnum_range = objnum_range
        self.level = level

    def get_children(self):
        if self.children == None:
            self.children = [
                BlockPointer(
                    self.instance.block_pointers[index],
                    (self.address + index * 128).set_length(128).child(),
                    index,
                    self.objnum_range.subrange(index, 1024) if self.objnum_range != None else None,
                )
                for index in range(len(self.instance.block_pointers))
            ]
        return self.children

    def get_visible_children(self):
        return [
            self.children[index]
            for index in range(len(self.get_children()))
            if not self.children[index].is_hole()
        ]

def decode_indirect_block(data, address, key, objnum, level):
    return IndirectBlockStruct(unpack(IndirectBlock, data, order=address.endian), address, key, objnum, level)

class ObjsetStruct(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "Object set"
        self.kind = "objset"
        self.name = f"Object set ({key})"
        self.key = f"objset{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.fields = (
            Field("type", f"{print_objset_type(self.instance.os_type)} ({self.instance.os_type})", "", ()),
            Field("flags", self.instance.os_flags, "", ()),
            Field("portable MAC", format_bytes_hex(self.instance.os_portable_mac), "", ()),
            Field("local MAC", format_bytes_hex(self.instance.os_local_mac), "", ()),
        )
        self.children = [
            DnodeStruct(self.instance.meta_dnode, self.address.child(), "meta", 0),
            ZilHeaderStruct(self.instance.zil_header, self.address.child(), ""),
            DnodeStruct(self.instance.os_userused_dnode, self.address.child(), "userused", 0),
            DnodeStruct(self.instance.os_groupused_dnode, self.address.child(), "groupused", 0),
            DnodeStruct(self.instance.os_projectused_dnode, self.address.child(), "projectused", 0),
        ]

def decode_objset(data, address, key):
    return ObjsetStruct(unpack(Objset, data, order=address.endian), address, key)

DN_TYPE_DESC = "The type of object this dnode describes."
DN_INDBLKSHIFT_DESC = "The binary logarithm of the size of an indirect block in bytes."
DN_NLEVELS_DESC = "The level of indirection. How many block pointers need to be traversed to arrive at the data. For example, if this \
field is set to 1, the block pointers within this dnode point directly to the data."
DN_NBLKPTR_DESC = "The number of block pointers in this dnode."
DN_BONUSTYPE_DESC = "The type of object the data in the bonus buffer of this dnode describes."
DN_FLAG_SPILL_BLKPTR_DESC = "Does this dnode have a SA spill block pointer in the bonus buffer? "
DN_DATABLKSZSEC_DESC = "The size of the data block in 512 byte sectors."
DN_BONUSLEN_DESC = "The size of the bonus buffer."
DN_EXTRA_SLOTS_DESC = "The number of subsequent slots consumed"
DN_MAXBLKID_DESC = "The largest allocated block id"
DN_USED_DESC = "Used disk space, in bytes starting from SPA version 3, in sectors for older versions."

class DnodeStruct(ZfsStruct):
    def __init__(self, instance, address, key, objnum):
        self.title = "Dnode"
        self.kind = "dnode"
        if key == objnum:
            self.name = f"Dnode {objnum}"
        else:
            self.name = f"Dnode ({key})"
        if instance.dn_bonuslen > 0:
            self.name += f" ({print_objtype(instance.dn_type)}, {print_objtype(instance.dn_bonustype)})"
        else:
            self.name += f" ({print_objtype(instance.dn_type)})"
        self.key = f"dnode{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.fields = (
            Field("type", f"{print_objtype(self.instance.dn_type)} ({self.instance.dn_type})", DN_TYPE_DESC, ()),
            Field("indirect block shift", self.instance.dn_indblkshift, DN_INDBLKSHIFT_DESC, ()),
            Field("number of levels", self.instance.dn_nlevels, DN_NLEVELS_DESC, ()),
            Field("length of block pointer", self.instance.dn_nblkptr, DN_NBLKPTR_DESC, ()),
            Field("bonus type", f"{print_objtype(self.instance.dn_bonustype)} ({self.instance.dn_bonustype})", DN_BONUSTYPE_DESC, ()),
            Field("checksum function", f"{print_checksum_function(self.instance.dn_checksum)} ({self.instance.dn_checksum})", "", ()),
            Field("compression function",f"{print_compress_function(self.instance.dn_compress)} ({self.instance.dn_compress})", "", ()),
            Field("used bytes", self.instance.dn_flags.used_bytes, "", ()),
            Field("userused accounted", self.instance.dn_flags.userused_accounted, "", ()),
            Field("spill block pointer", self.instance.dn_flags.spill_blkptr, DN_FLAG_SPILL_BLKPTR_DESC, ()),
            Field("userobjused accounted", self.instance.dn_flags.userobjused_accounted, "", ()),
            Field("data block size", self.instance.dn_datablkszsec, DN_DATABLKSZSEC_DESC, ()),
            Field("bonus length", self.instance.dn_bonuslen, DN_BONUSLEN_DESC, ()),
            Field("extra slots", self.instance.dn_extra_slots, DN_EXTRA_SLOTS_DESC, ()),
            Field("max block id", self.instance.dn_maxblkid, DN_MAXBLKID_DESC, ()),
            Field("used", self.instance.dn_used, DN_USED_DESC, ()),
        )
        self.children = None
        self.objnum = objnum

    def get_children(self):
        if self.children == None:
            self.children = [
                BlockPointer(
                    self.instance.dn_blkptr[index],
                    self.address.child(),
                    index,
                    objnum_range_by_level(index, self.instance.dn_nlevels) if self.instance.dn_type == DMUObjectType.DMU_OT_DNODE else None,
                )
                for index in range(len(self.instance.dn_blkptr))
            ] + ([] if self.instance.dn_bonuslen == 0 else [
                decode_as_objtype(self.instance.dn_bonus, self.instance.dn_bonustype, self.address, "bonus", None)
            ])
        return self.children

class DnodeArrayStruct(ZfsStruct):
    def __init__(self, instance, address, key, objnum_range):
        self.title = "Dnode array"
        self.kind = "dnode_arr"
        self.name = f"Dnode array ({key})"
        self.key = f"dnode_arr{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.fields = ()
        self.children = None
        self.objnum_range = objnum_range

    def get_children(self):
        if self.children == None:
            self.children = [
                DnodeStruct(self.instance.dnodes[index], self.address.child(), self.objnum_range.start + index, self.objnum_range.start + index)
                for index in range(len(self.instance.dnodes))
            ]
        return self.children

    def get_visible_children(self):
        return [
            self.children[index]
            for index in range(len(self.get_children()))
            if self.children[index].instance.dn_type != 0
        ]

def decode_dnode_array(data, address, key, objnum_range):
    return DnodeArrayStruct(unpack(DnodeArray, data, order=address.endian), address, key, objnum_range)

class ZilHeaderStruct(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "ZIL header"
        self.kind = "zil_header"
        self.name = "ZIL header"
        self.key = f"zil_header{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.fields = (
            Field("claim txg", self.instance.zh_claim_txg, "", ()),
            Field("replay seq", self.instance.zh_replay_seq, "", ()),
            Field("claim blk seq", self.instance.zh_claim_blk_seq, "", ()),
            Field("flags", self.instance.zh_flags, "", ()),
            Field("claim lr seq", self.instance.zh_claim_lr_seq, "", ()),
        )
        self.children = [
            BlockPointer(self.instance.zh_log, self.address.child(), 0, None)
        ]

DS_DIR_OBJ_DESC = "The object number of the DSL directory referencing this dataset"
DS_PREV_SNAP_OBJ_DESC = "If this dataset represents a filesystem, volume, or clone, this field contains the 64 bit object number for \
the most recent snapshot taken; this field is zero if no snapshots have been taken.\n\n If this dataset represents a snapshot, this \
field contains the 64 bit object number for the snapshot taken prior to this snapshot. This field is zero if there are no previous \
snapshots."
DS_PREV_SNAP_TXG_DESC = "The transaction group number when the previous snapshot was taken."
DS_NEXT_SNAP_OBJ_DESC = "This field is only used for datasets representing snapshots. It contains the object number of the dataset \
which is the most recent snapshot. This field is always zero for datasets representing clones, volumes, or filesystems."
DS_SNAPNAMES_ZAPOBJ_DESC = "The object number of a ZAP object containing name/value pairs for each snapshot of this dataset. Each pair \
contains the name of the snapshot and the object number associated with its DSL dataset structure."
DS_NUM_CHILDREN_DESC = "Always zero if not a snapshot. For snapshots, this is the number of references to this snapshot: 1 (from the \
next snapshot taken, or from the active dataset if no snapshots have been taken) + the number of clones originating from this snapshot."
DS_CREATION_TIME_DESC = "Seconds since January 1st 1970 (GMT) when this dataset was created."
DS_CREATION_TXG_DESC = "The transaction group number in which this dataset was created."
DS_DEADLIST_OBJ_DESC = "The object number of the deadlist (an array of blkptr's deleted since the last snapshot)."
DS_REFERENCED_BYTES_DESC = "Unique bytes used by the object set represented by this dataset"
DS_COMPRESSED_BYTES_DESC = "Number of compressed bytes in the object set represented by this dataset"
DS_UNCOMPRESSED_BYTES_DESC = "Number of uncompressed bytes in the object set represented by this dataset"
DS_UNIQUE_BYTES_DESC = "When a snapshot is taken, its initial contents are identical to that of the active copy of the data. As the \
data changes in the active copy, more and more data becomes unique to the snapshot (the data diverges from the snapshot). As that \
happens, the amount of data unique to the snapshot increases. The amount of unique snapshot data is stored in this field: it is zero \
for clones, volumes, and filesystems."
DS_FSID_GUID_DESC = "64-bit ID that is guaranteed to be unique amongst all currently open datasets. Note, this ID could change \
between successive dataset opens."
DS_GUID_DESC = "64-bit global ID for this dataset. This value never changes during the lifetime of the object set."
DS_FLAGS_DESC = ""
DS_BP_DESC = "Block pointer containing the location of the object set that this dataset represents."
DS_NEXT_CLONES_OBJ_DESC = ""
DS_PROPS_OBJ_DESC = ""
DS_USERREFS_OBJ_DESC = ""

class DslDatasetStruct(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "DSL dataset"
        self.kind = "dsldataset"
        self.name = "DSL dataset"
        self.key = "dsldataset"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.fields = (
            Field("directory object", self.instance.ds_dir_obj, DS_DIR_OBJ_DESC, ()),
            Field("previous snapshot object", self.instance.ds_prev_snap_obj, DS_PREV_SNAP_OBJ_DESC, ()),
            Field("previous snapshot txg", self.instance.ds_prev_snap_txg, DS_PREV_SNAP_TXG_DESC, ()),
            Field("next snapshot object", self.instance.ds_next_snap_obj, DS_NEXT_SNAP_OBJ_DESC, ()),
            Field("snapnames ZAP object", self.instance.ds_snapnames_zapobj, DS_SNAPNAMES_ZAPOBJ_DESC, ()),
            Field("number of children", self.instance.ds_num_children, DS_NUM_CHILDREN_DESC, ()),
            Field("creation time", display_timestamp(self.instance.ds_creation_time), DS_CREATION_TIME_DESC, ()),
            Field("creation txg", self.instance.ds_creation_txg, DS_CREATION_TXG_DESC, ()),
            Field("deadlist object", self.instance.ds_deadlist_obj, DS_DEADLIST_OBJ_DESC, ()),
            Field("referenced bytes", self.instance.ds_referenced_bytes, DS_REFERENCED_BYTES_DESC, ()),
            Field("compressed bytes", self.instance.ds_compressed_bytes, DS_COMPRESSED_BYTES_DESC, ()),
            Field("uncompressed bytes", self.instance.ds_uncompressed_bytes, DS_UNCOMPRESSED_BYTES_DESC, ()),
            Field("unique bytes", self.instance.ds_unique_bytes, DS_UNIQUE_BYTES_DESC, ()),
            Field("fsid guid", self.instance.ds_fsid_guid, DS_FSID_GUID_DESC, ()),
            Field("guid", self.instance.ds_guid, DS_GUID_DESC, ()),
            Field("flags", self.instance.ds_flags, DS_FLAGS_DESC, ()),
            Field("block pointer", self.instance.ds_bp, DS_BP_DESC, ()),
            Field("next clones object", self.instance.ds_next_clones_obj, DS_NEXT_CLONES_OBJ_DESC, ()),
            Field("properties object", self.instance.ds_props_obj, DS_PROPS_OBJ_DESC, ()),
            Field("userrefs object", self.instance.ds_userrefs_obj, DS_USERREFS_OBJ_DESC, ()),
        )
        self.children = [
            BlockPointer(self.instance.ds_bp, address, 0, None),
        ]

    def list_links(self, ref, key):
        if key == "":
            links = [
                Link(
                    child.name,
                    child.relation,
                    NodeRef(ref.session_id, ref.context_id, f"{ref.key}{child.key}:"),
                    child.hasLinks
                )
                for child in self.get_visible_children()
            ]
            if self.instance.ds_dir_obj != 0:
                links.append(
                    Link(
                        "Directory object",
                        "TODO: relation",
                        NodeRef(ref.session_id, ref.context_id, path_to_objnum(ref.key, self.instance.ds_dir_obj)),
                    )
                )
            if self.instance.ds_prev_snap_obj != 0:
                links.append(
                    Link(
                        "Previous snapshot object",
                        "TODO: relation",
                        NodeRef(ref.session_id, ref.context_id, path_to_objnum(ref.key, self.instance.ds_prev_snap_obj)),
                    )
                )
            if self.instance.ds_next_snap_obj != 0:
                links.append(
                    Link(
                        "Next snapshot object",
                        "TODO: relation",
                        NodeRef(ref.session_id, ref.context_id, path_to_objnum(ref.key, self.instance.ds_next_snap_obj)),
                    )
                )
            if self.instance.ds_snapnames_zapobj != 0:
                links.append(
                    Link(
                        "Snapnames ZAP object",
                        "TODO: relation",
                        NodeRef(ref.session_id, ref.context_id, path_to_objnum(ref.key, self.instance.ds_snapnames_zapobj)),
                    )
                )
            if self.instance.ds_deadlist_obj != 0:
                links.append(
                    Link(
                        "Deadlist object",
                        "TODO: relation",
                        NodeRef(ref.session_id, ref.context_id, path_to_objnum(ref.key, self.instance.ds_deadlist_obj)),
                    )
                )
            return LinkPage(tuple(links))
        key_split = key.split(":", maxsplit=1)
        child_key = remove_tags(key_split[0])
        for child in self.get_children():
            if child_key == remove_tags(child.key):
                return child.list_links(ref, key_split[1])
        raise NotImplementedError(f"Key not found: {ref.key}")


def decode_dsl_dataset(data, address, key):
    return DslDatasetStruct(unpack(DslDataset, data, order=address.endian), address, key)
