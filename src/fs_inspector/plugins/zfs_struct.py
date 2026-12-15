from fs_inspector.core.models import Field, Link, Node, NodeRef, SourceRange
from fs_inspector.core.plugin_api import LinkPage

class Address:
    def __init__(self, input_set, source_id, offset, endian):
        self.input_set = input_set
        self.source_id = source_id
        self.offset = offset
        self.endian = endian

class Child:
    def __init__(self, getter, name, key, relation, hasLinks=None):
        self.getter = getter
        self.name = name
        self.key = key
        self.relation = relation
        self.hasLinks = hasLinks

def remove_tags(key):
    if not key.endswith(")"):
        return key
    return key.split("(")[0]

class Struct:
    def get_node(self, ref, key, address):
        if key == "":
            return self.get_own_node(ref, address)
        key_split = key.split(":", maxsplit=1)
        child_key = remove_tags(key_split[0])
        for child in self.get_children():
            if child_key == remove_tags(child.key):
                child_address = self.get_child_address(child.key, address)
                return child.getter(child.key, child_address).get_node(ref, key_split[1], child_address)
        raise NotImplementedError(f"Key not found: {ref.key}")

    def list_links(self, ref, key, address):
        if key == "":
            return LinkPage(tuple([
                Link(child.name, child.relation, NodeRef(ref.session_id, ref.context_id, f"{ref.key}{child.key}:"))
                for child in self.get_visible_children()
            ]))
        key_split = key.split(":", maxsplit=1)
        child_key = remove_tags(key_split[0])
        for child in self.get_children():
            if child_key == remove_tags(child.key):
                child_address = self.get_child_address(child.key, address)
                return child.getter(child.key, child_address).list_links(ref, key_split[1], child_address)
        raise NotImplementedError(f"Key not found: {ref.key}")

    def get_children(self):
        return []

    def get_visible_children(self):
        return self.get_children()

    def get_child_address(self, key, address):
        return address
