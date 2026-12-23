import lz4.block

from fs_inspector.plugins.zfs_caterpillar import *
from fs_inspector.plugins.zfs_dmu_object_types import DMUObjectType, print_objtype
from fs_inspector.plugins.zfs_dsl_directory import decode_dsl_directory
from fs_inspector.plugins.zfs_formatting_utils import display_timestamp, format_bytes_hex
from fs_inspector.plugins.zfs_nvpairs import decode_packed_nvlist
from fs_inspector.plugins.zfs_object_array import decode_object_array
from fs_inspector.plugins.zfs_plain_file_content import decode_plain_file
from fs_inspector.plugins.zfs_struct_interface import Address, ZfsStruct
from fs_inspector.plugins.zfs_unknown_type import decode_unknown_type
from fs_inspector.plugins.zfs_zap import decode_zap
from fs_inspector.core.models import Field
ZIO_COMPRESS_OFF = 2
ZIO_COMPRESS_LZ4 = 15

def decode_as_objtype(data, objtype, address, key, objnum):
    match objtype:
        case DMUObjectType.DMU_OT_OBJECT_DIRECTORY:
            return decode_zap(data, address, key, objtype)
        case DMUObjectType.DMU_OT_OBJECT_ARRAY:
            return decode_object_array(data, address, key)
        case DMUObjectType.DMU_OT_PACKED_NVLIST:
            return decode_packed_nvlist(data, address, key)
        case DMUObjectType.DMU_OT_DNODE:
            return decode_dnode_array(data, address, key, objnum)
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

def decode_compressed_as_objtype(data, compress, objtype, address, key, objnum):
    if compress == ZIO_COMPRESS_LZ4:
        length = int.from_bytes(data[:4], byteorder="big")
        decomp_data = lz4.block.decompress(data[4:4+length], uncompressed_size=length*256)
        return decode_as_objtype(decomp_data, objtype, address.set_length(length).set_compressed(True), key, objnum)
    if compress == ZIO_COMPRESS_OFF:
        return decode_as_objtype(data, objtype, address, key, objnum)
    raise NotImplementedError(f"Unsupported compression type: {compress}")

# If a structure is embedded in the compressed data we can't show a source range for it
def decode_compressed_embedded_as_objtype(data, compress, objtype, address, key, objnum):
    if compress == ZIO_COMPRESS_LZ4:
        length = int.from_bytes(data[:4], byteorder="big")
        decomp_data = lz4.block.decompress(data[4:4+length], uncompressed_size=length*256)
        return decode_as_objtype(decomp_data, objtype, address.set_length(0).set_compressed(True), key, objnum)
    if compress == ZIO_COMPRESS_OFF:
        return decode_as_objtype(data, objtype, address, key, objnum)
    raise NotImplementedError(f"Unsupported compression type: {compress}")

def decode_compressed_indirect(data, compress, address, key, objnum, level):
    if compress == ZIO_COMPRESS_LZ4:
        length = int.from_bytes(data[:4], byteorder="big")
        decomp_data = lz4.block.decompress(data[4:4+length], uncompressed_size=length*256)
        return decode_indirect_block(decomp_data, address.set_length(length).set_compressed(True), key, objnum, level)
    if compress == ZIO_COMPRESS_OFF:
        return decode_indirect_block(data, address, key, objnum, level)
    raise NotImplementedError(f"Unsupported compression type: {compress}")

class BlockPointer(ZfsStruct):
    def __init__(self, blkptr, address, objnum):
        self.title = "Block pointer"
        self.kind = "bp"
        self.key = f"bp{objnum}"
        self.relation = "TODO: relation"
        self.instance = blkptr
        self.address = address
        self.dvas = [None, None, None]
        self.objnum = objnum
        self.hasLinks = False if self.is_hole() else None
        self.name = "Block pointer (not initialised)" if self.is_hole() else f"Block pointer, objnum={objnum}"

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
                0x400000 + 0x200 * self.default().dvas[index].word2.offset,
                (self.default().props.psize + 2)*512
            )
            if self.is_indirect():
                self.dvas[index] = decode_compressed_indirect(
                    data,
                    self.default().props.compress,
                    self.address.set_offset(0x400000 + 0x200 * self.default().dvas[index].word2.offset),
                    f"DVA{index}",
                    self.objnum,
                    self.default().props.level,
                )
            else:
                self.dvas[index] = decode_compressed_as_objtype(
                    data,
                    self.default().props.compress,
                    self.default().props.type,
                    self.address.set_offset(0x400000 + 0x200 * self.default().dvas[index].word2.offset),
                    f"DVA{index}",
                    self.objnum,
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
                    self.objnum,
                )
            ]
        return [
            self.get_dva(index)
            for index in range(3)
            if not self.default().dvas[index].is_zero
        ]

class IndirectBlockStruct(ZfsStruct):
    def __init__(self, instance, address, key, objnum, level):
        self.title = f"Indirect block {objnum}"
        self.kind = "indirect"
        self.name = f"Indirect block, objnum={objnum} ({key})"
        self.key = f"indirect{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.fields = ()
        self.children = None
        self.objnum = objnum
        self.level = level

    def get_children(self):
        if self.children == None:
            self.children = [
                BlockPointer(
                    self.instance.block_pointers[index],
                    (self.address + index * 128).set_length(128).child(),
                    #self.objnum + index * pow(32, self.level)
                    self.objnum + index * 32 * pow(1024, self.level-1)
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
            Field("type", self.instance.os_type, "", ()),
            Field("flags", self.instance.os_flags, "", ()),
            Field("portable MAC", format_bytes_hex(self.instance.os_portable_mac), "", ()),
            Field("local MAC", format_bytes_hex(self.instance.os_local_mac), "", ()),
        )
        self.children = [
            DNodeStruct(self.instance.meta_dnode, self.address.child(), "meta", 0),
            ZilHeaderStruct(self.instance.zil_header, self.address.child(), ""),
            DNodeStruct(self.instance.os_userused_dnode, self.address.child(), "userused", 0),
            DNodeStruct(self.instance.os_groupused_dnode, self.address.child(), "groupused", 0),
            DNodeStruct(self.instance.os_projectused_dnode, self.address.child(), "projectused", 0),
        ]

def decode_objset(data, address, key):
    return ObjsetStruct(unpack(Objset, data, order=address.endian), address, key)

class DNodeStruct(ZfsStruct):
    def __init__(self, instance, address, key, objnum):
        self.title = "DNode"
        self.kind = "dnode"
        if key == objnum:
            self.name = f"DNode {objnum}"
        else:
            self.name = f"DNode ({key})"
        if instance.dn_bonuslen > 0:
            self.name += f" ({print_objtype(instance.dn_type)}, {print_objtype(instance.dn_bonustype)})"
        else:
            self.name += f" ({print_objtype(instance.dn_type)})"
        #self.name = f"DNode {objnum}"
        #self.name = f"DNode {objnum} ({key}) ({print_objtype(instance.dn_type)}{"" if instance.dn_bonuslen == 0 else f", {print_objtype(instance.dn_bonustype)}"})"
        self.key = f"dnode{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.fields = (
            Field("type", self.instance.dn_type, "", ()),
            Field("indirect block shift", self.instance.dn_indblkshift, "", ()),
            Field("number of levels", self.instance.dn_nlevels, "", ()),
            Field("length of block pointer", self.instance.dn_nblkptr, "", ()),
            Field("bonus type", self.instance.dn_bonustype, "", ()),
            Field("checksum function", self.instance.dn_checksum, "", ()),
            Field("compress", self.instance.dn_compress, "", ()),
            Field("flags", self.instance.dn_flags, "", ()),
            Field("data block size in 512b sectors", self.instance.dn_datablkszsec, "", ()),
            Field("bonus length", self.instance.dn_bonuslen, "", ()),
            Field("extra slots", self.instance.dn_extra_slots, "", ()),
            Field("largest allocated block id", self.instance.dn_maxblkid, "", ()),
            Field("bytes (or sectors) of disk space", self.instance.dn_used, "", ()),
        )
        self.children = None
        self.objnum = objnum

    def get_children(self):
        if self.children == None:
            self.children = [
                BlockPointer(self.instance.dn_blkptr[index], self.address.child(), index) #32 * objnum + index)
                for index in range(len(self.instance.dn_blkptr))
            ] + ([] if self.instance.dn_bonuslen == 0 else [
                decode_as_objtype(self.instance.dn_bonus, self.instance.dn_bonustype, self.address, "bonus", self.objnum)
            ])
        return self.children

class DNodeArrayStruct(ZfsStruct):
    def __init__(self, instance, address, key, objnum):
        self.title = "DNode array"
        self.kind = "dnode_arr"
        self.name = f"DNode array, objects {objnum}-{objnum+31} ({key})"
        self.key = f"dnode_arr{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.fields = ()
        self.children = None
        self.objnum = objnum

    def get_children(self):
        if self.children == None:
            self.children = [
                DNodeStruct(self.instance.dnodes[index], self.address.child(), self.objnum + index, self.objnum + index)
                for index in range(len(self.instance.dnodes))
            ]
        return self.children

    def get_visible_children(self):
        return [
            self.children[index]
            for index in range(len(self.get_children()))
            if self.children[index].instance.dn_type != 0
        ]

def decode_dnode_array(data, address, key, objnum):
    return DNodeArrayStruct(unpack(DNodeArray, data, order=address.endian), address, key, objnum)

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
            BlockPointer(self.instance.zh_log, self.address.child(), 0)
        ]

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
            Field("dir obj", self.instance.ds_dir_obj, "Object number of the DSL directory referencing this dataset", ()),
            Field("prev snap obj", self.instance.ds_prev_snap_obj, "If this dataset represents a filesystem, volume, or \
clone, this field contains the 64 bit object number for the most recent snapshot \
taken; this field is zero if no snapshots have been taken.\n\n \
If this dataset represents a snapshot, this field contains the 64 bit object number for \
the snapshot taken prior to this snapshot. This field is zero if there are no previous \
snapshots.", ()),
            Field("prev snap txg", self.instance.ds_prev_snap_txg, "The transaction group number when the previous snapshot was taken.", ()),
            Field("next snap obj", self.instance.ds_next_snap_obj, "This field is only used for datasets representing \
snapshots. It contains the object number of the dataset which is the most recent \
snapshot. This field is always zero for datasets representing clones, volumes, or \
filesystems.", ()),
            Field("snapnames zapobj", self.instance.ds_snapnames_zapobj, "Object number of a ZAP object \
containing name value pairs for each snapshot of this dataset. Each pair contains \
the name of the snapshot and the object number associated with its DSL dataset \
structure.", ()),
            Field("num children", self.instance.ds_num_children, "Always zero if not a snapshot. For snapshots, this is \
the number of references to this snapshot: 1 (from the next snapshot taken, or from \
the active dataset if no snapshots have been taken) + the number of clones \
originating from this snapshot.", ()),
            Field("creation time", display_timestamp(self.instance.ds_creation_time), "Seconds since January 1st 1970 (GMT) when this \
dataset was created.", ()),
            Field("creation txg", self.instance.ds_creation_txg, "The transaction group number in which this dataset \
was created.", ()),
            Field("deadlist obj", self.instance.ds_deadlist_obj, "The object number of the deadlist (an array of blkptr's \
deleted since the last snapshot).", ()),
            Field("referenced bytes", self.instance.ds_referenced_bytes, "Unique bytes used by the object set represented by this \
dataset", ()),
            Field("compressed bytes", self.instance.ds_compressed_bytes, "Number of compressed bytes in the object set \
represented by this dataset", ()),
            Field("uncompressed bytes", self.instance.ds_uncompressed_bytes, "Number of uncompressed bytes in the object set \
represented by this dataset", ()),
            Field("unique bytes", self.instance.ds_unique_bytes, "When a snapshot is taken, its initial contents are identical to that of the active copy \
of the data. As the data changes in the active copy, more and more data becomes \
unique to the snapshot (the data diverges from the snapshot). As that happens, the \
amount of data unique to the snapshot increases. The amount of unique snapshot \
data is stored in this field: it is zero for clones, volumes, and filesystems.", ()),
            Field("fsid guid", self.instance.ds_fsid_guid, "64 bit ID that is guaranteed to be unique amongst all \
currently open datasets. Note, this ID could change between successive dataset \
opens.", ()),
            Field("guid", self.instance.ds_guid, "64 bit global id for this dataset. This value never changes \
during the lifetime of the object set.", ()),
            Field("flags", self.instance.ds_flags, "", ()),
            Field("block pointer", self.instance.ds_bp, "Block pointer containing the location of the object set that this \
dataset represents.", ()),
            Field("next clones obj", self.instance.ds_next_clones_obj, "", ()),
            Field("props obj", self.instance.ds_props_obj, "", ()),
            Field("userrefs obj", self.instance.ds_userrefs_obj, "", ()),
        )
        self.children = [
            BlockPointer(self.instance.ds_bp, address, 0)
        ]

def decode_dsl_dataset(data, address, key):
    return DslDatasetStruct(unpack(DslDataset, data, order=address.endian), address, key)
