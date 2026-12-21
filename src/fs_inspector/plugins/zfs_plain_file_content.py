from caterpillar.py import unpack

from fs_inspector.plugins.zfs_caterpillar import PlainFileContent
from fs_inspector.plugins.zfs_struct_interface import ZfsStruct
from fs_inspector.core.models import Field

class PlainFileContentStruct(ZfsStruct):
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
    return PlainFileContentStruct(unpack(PlainFileContent, data), address)
