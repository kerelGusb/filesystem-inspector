from caterpillar.py import unpack

from fs_inspector.plugins.zfs_caterpillar import DslDirectory
from fs_inspector.plugins.zfs_struct_interface import ZfsStruct
from fs_inspector.plugins.zfs_timestamp_display_format import display_timestamp
from fs_inspector.core.models import Field

class DslDirectoryStruct(ZfsStruct):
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

def decode_dsl_directory(data, address, key):
    return DslDirectoryStruct(unpack(DslDirectory, data, order=address.endian), address, key)