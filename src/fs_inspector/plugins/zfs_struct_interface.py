from fs_inspector.core.models import Field, Link, Node, NodeRef, SourceRange
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.plugins.zfs_object_numbers import path_to_objnum

class Address:
    def __init__(self, input_set, source_id, offset, length, compressed, endian):
        self.input_set = input_set
        self.source_id = source_id
        self.offset = offset
        self.length = length
        self.compressed = compressed
        self.endian = endian

    def __add__(self, shift):
        return Address(self.input_set, self.source_id, self.offset + shift, self.length, self.compressed, self.endian)

    def set_offset(self, offset):
        return Address(self.input_set, self.source_id, offset, self.length, self.compressed, self.endian)

    def set_length(self, length):
        return Address(self.input_set, self.source_id, self.offset, length, self.compressed, self.endian)

    def set_compressed(self, compressed):
        return Address(self.input_set, self.source_id, self.offset, self.length, compressed, self.endian)

    def set_endian(self, endian):
        return Address(self.input_set, self.source_id, self.offset, self.length, self.compressed, endian)

    def child(self):
        if self.compressed:
            return self.set_length(0)
        return self

    def get_source_ranges(self):
        if self.length == 0:
            return ()
        return (SourceRange(self.source_id, self.offset, self.length),)

class ObjnumRef:
    def __init__(self, name, relation, objnum, hasLinks=None):
        self.name = name
        self.relation = relation
        self.objnum = objnum
        self.hasLinks = hasLinks

    def get_link(self, ref):
        return Link(
            self.name,
            self.relation,
            NodeRef(ref.session_id, ref.context_id, path_to_objnum(ref.key, self.objnum)),
            self.hasLinks,
        )

def remove_tags(key):
    if not key.endswith(")"):
        return key
    return key.split("(")[0]

class ZfsStruct:
    def get_fields(self, ref):
        return self.fields

    def get_own_node(self, ref):
        return Node(
            ref,
            self.title + (" (compressed)" if self.address.compressed else ""),
            self.kind,
            self.get_fields(ref),
            self.address.get_source_ranges(),
        )

    def get_node(self, ref, key):
        #print(f"ZfsStruct.get_node: ref.key={ref.key}")
        if key == "":
            return self.get_own_node(ref)
        key_split = key.split(":", maxsplit=1)
        child_key = remove_tags(key_split[0])
        for child in self.get_children():
            if child_key == remove_tags(child.key):
                return child.get_node(ref, key_split[1])
        raise NotImplementedError(f"Key not found: {ref.key}")

    def list_links(self, ref, key):
        #print(f"ZfsStruct.list_links: ref.key={ref.key}")
        if key == "":
            return LinkPage(tuple([
                Link(
                    child.name,
                    child.relation,
                    NodeRef(ref.session_id, ref.context_id, f"{ref.key}{child.key}:"),
                    child.hasLinks
                )
                for child in self.get_visible_children()
            ] + self.get_links(ref)))
        key_split = key.split(":", maxsplit=1)
        child_key = remove_tags(key_split[0])
        for child in self.get_children():
            if child_key == remove_tags(child.key):
                return child.list_links(ref, key_split[1])
        raise NotImplementedError(f"Key not found: {ref.key}")

    def get_children(self):
        return self.children

    def get_visible_children(self):
        return self.get_children()

    def get_objnum_refs(self):
        return []

    def get_links(self, ref):
        return [objnum_ref.get_link(ref) for objnum_ref in self.get_objnum_refs() if objnum_ref.objnum != 0]
