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

class Struct:
    def get_node(self, ref, key, address):
        if key == "":
            return self.get_own_node(ref, address)
        key_split = key.split(":", maxsplit=1)
        for child in self.get_children():
            if key_split[0] == child.key:
                child_address = self.get_child_address(child.key, address)
                return child.getter(child.key, child_address).get_node(ref, key_split[1], child_address)
        raise ValueError(f"Key not found: {ref.key}")

    def list_links(self, ref, key, address):
        if key == "":
            return LinkPage(tuple([
                Link(child.name, child.relation, NodeRef(ref.session_id, ref.context_id, f"{ref.key}{child.key}:"))
                for child in self.get_children()
            ]))
        key_split = key.split(":", maxsplit=1)
        for child in self.get_children():
            if key_split[0] == child.key:
                child_address = self.get_child_address(child.key, address)
                return child.getter(child.key, child_address).list_links(ref, key_split[1], child_address)
        raise ValueError(f"Key not found: {ref.key}")

    def get_children(self):
        return []

    def get_child_address(self, key, address):
        return address
