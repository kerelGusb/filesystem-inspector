from caterpillar.py import unpack

from fs_inspector.plugins.zfs_caterpillar import DslDirectory
from fs_inspector.plugins.zfs_struct_interface import ZfsStruct
from fs_inspector.plugins.zfs_timestamp_display_format import display_timestamp
from fs_inspector.core.models import Field
from fs_inspector.plugins.zfs_object_numbers import path_to_objnum
from fs_inspector.core.models import Field, Link, NodeRef
from fs_inspector.core.plugin_api import LinkPage

CREATION_TIME_DESC = "Seconds since January 1st, 1970 (GMT) when this DSL directory was created"
HEAD_DATASET_OBJ_DESC = "The 64-bit object number of the active dataset object for this directory. The active dataset represents \
the live filesystem, and is a head of a linked list of DSL datasets representing its snapshots."
PARENT_OBJ_DESC = "The 64-bit object number of the parent directory if it exists, otherwise 0."
ORIGIN_OBJ_DESC = "For cloned object sets, this field contains the object number of snapshot used to create this clone (otherwise 0)."
CHILD_DIR_ZAPOBJ_DESC = "The object number of a ZAP object listing the objects numbers of the children of this directory as \
name/value pairs."
USED_BYTES_DESC = "The total number of bytes used by all datasets within this directory. This includes the bytes used by any \
snapshots and/or child datasets of this dataset, if they exist."
COMPRESSED_BYTES_DESC = "The number of compressed bytes used by all datasets within this directory, does not include the snapshots or \
the child datasets."
UNCOMPRESSED_BYTES_DESC = "The number of uncompressed bytes used by all datasets within this directory, does not include the \
snapshots or the child datasets."
QUOTA_DESC = "Administrative quota setting. A space quota which can not be exceeded by the datasets within this DSL directory, 0 if \
no quota is set."
RESERVED_DESC = "Administrative reservation setting. The amount of space reserved for consumption by the datasets within this DSL \
directory, 0 if no such reservation was made."

class DslDirectoryStruct(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "DSL directory"
        self.kind = "dsldir"
        self.name = "DSL directory"
        self.key = "dsldir"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.fields = (
            Field("creation time", display_timestamp(self.instance.dd_creation_time), CREATION_TIME_DESC, ()),
            Field("head dataset object", self.instance.dd_head_dataset_obj, HEAD_DATASET_OBJ_DESC, ()),
            Field("parent object", self.instance.dd_parent_obj, PARENT_OBJ_DESC, ()),
            Field("origin object", self.instance.dd_origin_obj, ORIGIN_OBJ_DESC, ()),
            Field("child directory ZAP object", self.instance.dd_child_dir_zapobj, CHILD_DIR_ZAPOBJ_DESC, ()),
            Field("used bytes", self.instance.dd_used_bytes, USED_BYTES_DESC, ()),
            Field("compressed bytes", self.instance.dd_compressed_bytes, COMPRESSED_BYTES_DESC, ()),
            Field("uncompressed bytes", self.instance.dd_uncompressed_bytes, UNCOMPRESSED_BYTES_DESC, ()),
            Field("quota", self.instance.dd_quota, QUOTA_DESC, ()),
            Field("reserved", self.instance.dd_reserved, RESERVED_DESC, ()),
            Field("properties ZAP object", self.instance.dd_props_zapobj, "", ()),
            Field("dataset delegation permissions ZAP object", self.instance.dd_deleg_zapobj, "", ()),
            Field("flags", self.instance.dd_flags, "", ()),
            Field("used breakdown", self.instance.dd_used_breakdown, "", ()),
            Field("clones", self.instance.dd_clones, "", ()),
            Field("pad", self.instance.dd_pad, "", ()),
        )
        self.children = []

    def list_links(self, ref, key):
        if key != "":
            raise ValueError(f"Key not found: {ref.key}")
        return LinkPage((
            ((Link(
                "Head dataset object (DSL dataset)",
                "TODO: relation",
                NodeRef(ref.session_id, ref.context_id, path_to_objnum(ref.key, self.instance.dd_head_dataset_obj)),
                None
            ),) if self.instance.dd_head_dataset_obj != 0 else ()) +
            ((Link(
                "Parent object (DSL directory)",
                "TODO: relation",
                NodeRef(ref.session_id, ref.context_id, path_to_objnum(ref.key, self.instance.dd_parent_obj)),
                None
            ),) if self.instance.dd_parent_obj != 0 else ()) +
            ((Link(
                "Origin object (DSL dataset)",
                "TODO: relation",
                NodeRef(ref.session_id, ref.context_id, path_to_objnum(ref.key, self.instance.dd_origin_obj)),
                None
            ),) if self.instance.dd_origin_obj != 0 else ()) +
            ((Link(
                "Child directory ZAP object",
                "TODO: relation",
                NodeRef(ref.session_id, ref.context_id, path_to_objnum(ref.key, self.instance.dd_child_dir_zapobj)),
                None
            ),) if self.instance.dd_child_dir_zapobj != 0 else ())
        ))

def decode_dsl_directory(data, address, key):
    return DslDirectoryStruct(unpack(DslDirectory, data, order=address.endian), address, key)