from caterpillar.py import *

from fs_inspector.plugins.zfs_struct import Address, Child, Struct
from fs_inspector.core.models import Field, Node, SourceRange
from fs_inspector.plugins.zfs_dnode_phys import DNodePhys, decode_dnode_phys, DNODE_LENGTH
from fs_inspector.plugins.zfs_zil_header import decode_zil_header, ZilHeader

ZIO_OBJSET_MAC_LEN = 32
OBJSET_PHYS_SIZE_V2 = 2048
OBJSET_PHYS_SIZE_V3 = 4096
ZIL_HEADER_LENGTH = 192 # TODO: define the block poiter size and derive the zil header size from that

@struct(order=Dynamic)
class ObjsetPhys(Struct):
    meta_dnode           : DNodePhys
    zil_header           : ZilHeader
    os_type              : uint64
    os_flags             : uint64
    os_portable_mac      : uint8[ZIO_OBJSET_MAC_LEN]
    os_local_mac         : uint8[ZIO_OBJSET_MAC_LEN]
    os_pad0              : char[OBJSET_PHYS_SIZE_V2 - DNODE_LENGTH * 3 - ZIL_HEADER_LENGTH - 16 - 1 * ZIO_OBJSET_MAC_LEN]
    os_userused_dnode    : DNodePhys
    os_groupused_dnode   : DNodePhys
    os_projectused_dnode : DNodePhys
    os_pad1              : char[OBJSET_PHYS_SIZE_V3 - OBJSET_PHYS_SIZE_V2 - DNODE_LENGTH]

    def _get_fields(self):
        return (
            Field("meta dnode", self.meta_dnode, "", ()),
            Field("ZIL header", self.zil_header, "", ()),
            Field("type", self.os_type, "", ()),
            Field("flags", self.os_flags, "", ()),
            Field("portable mac", self.os_portable_mac, "", ()),
            Field("local mac", self.os_local_mac, "", ()),
            Field("pad0", self.os_pad0, "", ()),
            Field("userused dnode", self.os_userused_dnode, "", ()),
            Field("groupused dnode", self.os_groupused_dnode, "", ()),
            Field("projectused dnode", self.os_projectused_dnode, "", ()),
            Field("pad1", self.os_pad1, "", ()),
        )

    def _get_self_node(self, ref, address):
        return Node(
            ref,
            "Object set",
            "objset",
            self._get_fields(),
            ()
        )

    def children(self):
        return [
            Child(
                lambda key, address: self.meta_dnode,
                "Meta dnode",
                "meta_dnode",
                "TODO: relation",
            ),
            Child(
                lambda key, address: self.zil_header,
                "ZIL header",
                "zil_header",
                "TODO: relation",
            ),
        ]

    def get_child_address(self, key, address):
        return address

def decode_objset(data, endian):
    return unpack(ObjsetPhys, data, order=endian)
