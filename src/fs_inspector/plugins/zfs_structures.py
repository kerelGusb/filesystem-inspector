import lz4.block

from fs_inspector.plugins.zfs_struct import ZfsStruct, Address
from fs_inspector.plugins.zfs_dmu_object_types import DMUObjectType, print_objtype
from fs_inspector.plugins.zfs_caterpillar import *
from fs_inspector.core.models import Field
from fs_inspector.plugins.zfs_zap import decode_zap
from fs_inspector.plugins.zfs_timestamp_display_format import display_timestamp
from fs_inspector.plugins.zfs_nvpairs import PackedNVList, PackedNVList2, decode_packed_nvlist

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
            return decode_dsl_dir(data, address, key)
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
                decode_compressed_as_objtype(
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

class IndirectBlock2(ZfsStruct):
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
    return IndirectBlock2(unpack(IndirectBlock, data, order=address.endian), address, key, objnum, level)

class ObjsetPhys2(ZfsStruct):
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
            Field("meta dnode", self.instance.meta_dnode, "", ()),
            Field("ZIL header", self.instance.zil_header, "", ()),
            Field("type", self.instance.os_type, "", ()),
            Field("flags", self.instance.os_flags, "", ()),
            Field("portable mac", self.instance.os_portable_mac, "", ()),
            Field("local mac", self.instance.os_local_mac, "", ()),
            Field("pad0", self.instance.os_pad0, "", ()),
            Field("userused dnode", self.instance.os_userused_dnode, "", ()),
            Field("groupused dnode", self.instance.os_groupused_dnode, "", ()),
            Field("projectused dnode", self.instance.os_projectused_dnode, "", ()),
            Field("pad1", self.instance.os_pad1, "", ()),
        )
        self.children = [
            #decode_dnode(self.instance.meta_dnode, self.address),
            DNode2(self.instance.meta_dnode, self.address.child(), 0),
            # TODO
        ]

def decode_objset(data, address, key):
    return ObjsetPhys2(unpack(ObjsetPhys, data, order=address.endian), address, key)

class DNode2(ZfsStruct):
    def __init__(self, instance, address, objnum):
        self.title = "DNode"
        self.kind = "dnode"
        self.name = f"DNode {objnum} ({print_objtype(instance.dn_type)}{"" if instance.dn_bonuslen == 0 else f", {print_objtype(instance.dn_bonustype)}"})"
        self.key = f"dnode{objnum}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        #self.children = [
        #    BlockPointer(self.instance.dn_blkptr[index], self.address.child(), index) #32 * objnum + index)
        #    for index in range(len(self.instance.dn_blkptr))
        #] + ([] if self.instance.dn_bonuslen == 0 else [
        #    decode_as_objtype(self.instance.dn_bonus, self.instance.dn_bonustype, address, "bonus", objnum)
        #])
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
            Field("pad2", self.instance.dn_pad2, "", ()),
            Field("largest allocated block id", self.instance.dn_maxblkid, "", ()),
            Field("bytes (or sectors) of disk space", self.instance.dn_used, "", ()),
            Field("pad3", self.instance.dn_pad3, "", ()),
            Field("bonus", self.instance.dn_bonus.hex(" ", 4), "", ()),
            Field("bytes after bonus", self.instance._.hex(" ", 4), "", ())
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

def decode_dnode(data, address):
    return DNode2(unpack(DNodePhys, data, order=address.endian), address)

class DNodeArray2(ZfsStruct):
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
        #self.children = [None] * len(self.instance.dnodes)
        self.objnum = objnum

    def get_children(self):
        if self.children == None:
            self.children = [
                DNode2(self.instance.dnodes[index], self.address.child(), self.objnum + index)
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
    return DNodeArray2(unpack(DNodeArray, data, order=address.endian), address, key, objnum)

class ObjectArray2(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "Object array"
        self.kind = "objarr"
        self.name = f"Object array ({key})"
        self.key = f"objarr{key}"
        self.relation = "TODO: relation"
        self.hasLinks = False
        self.instance = instance
        self.address = address
        self.fields = tuple([
            Field("object number", self.instance.object_numbers[index], "", ())
            for index in range(len(self.instance.object_numbers))
        ])
        self.children = []

def decode_object_array(data, address, key):
    return ObjectArray2(unpack(ObjectArray, data, order=address.endian), address, key)

class DslDir2(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "DSL directory"
        self.kind = "dsldir"
        self.name = "DSL directory"
        self.key = "dsldir"
        self.relation = "TODO: relation"
        self.hasLinks = False
        self.instance = instance
        self.address = address
        self.fields = (
            Field("creation time", display_timestamp(self.instance.dd_creation_time), "", ()),
            Field("head dataset object", self.instance.dd_head_dataset_obj, "", ()),
            Field("parent object", self.instance.dd_parent_obj, "", ()),
            Field("origin object", self.instance.dd_origin_obj, "", ()),
            Field("child dir zapobj", self.instance.dd_child_dir_zapobj, "", ()),
            Field("used bytes", self.instance.dd_used_bytes, "", ()),
            Field("compressed bytes", self.instance.dd_compressed_bytes, "", ()),
            Field("uncompressed bytes", self.instance.dd_uncompressed_bytes, "", ()),
            Field("quota", self.instance.dd_quota, "", ()),
            Field("reserved", self.instance.dd_reserved, "", ()),
            Field("props zapobj", self.instance.dd_props_zapobj, "", ()),
            Field("deleg zapobj", self.instance.dd_deleg_zapobj, "", ()),
            Field("flags", self.instance.dd_flags, "", ()),
            Field("used breakdown", self.instance.dd_used_breakdown, "", ()),
            Field("clones", self.instance.dd_clones, "", ()),
            Field("pad", self.instance.dd_pad, "", ()),
        )
        self.children = []

def decode_dsl_dir(data, address, key):
    return DslDir2(unpack(DslDirPhys, data, order=address.endian), address, key)

class UnknownType2(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "Unknown type"
        self.kind = "unknown"
        self.name = "Unknown type"
        self.key = "unknown"
        self.relation = "TODO: relation"
        self.hasLinks = False
        self.instance = instance
        self.address = address
        self.fields = (
            Field("raw data", self.instance.data.hex(" ", 4), "", ()),
        )
        self.children = []

def decode_unknown_type(data, address, key):
    return UnknownType2(unpack(UnknownType, data, order=address.endian), address, key)

class PlainFileContent2(ZfsStruct):
    def __init__(self, instance, address):
        self.title = "Plain file contents"
        self.kind = "plain_file_contents"
        self.name = "Plain file contents"
        self.key = "plain_file_contents"
        self.relation = "TODO: relation"
        self.hasLinks = False
        self.instance = instance
        self.address = address
        self.fields = (
            Field("file contents", self.instance.data.hex(" ", 4), "", ()),
        )
        self.children = []

def decode_plain_file(data, address):
    return PlainFileContent2(unpack(PlainFileContent, data), address)

class DslDataset2(ZfsStruct):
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
            Field("pad", self.instance.ds_pad, "", ()),
        )
        self.children = [
            BlockPointer(self.instance.ds_bp, address, 0)
        ]

def decode_dsl_dataset(data, address, key):
    return DslDataset2(unpack(DslDatasetPhys, data, order=address.endian), address, key)
