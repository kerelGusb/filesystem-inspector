from caterpillar.py import *
from caterpillar.types import *

from fs_inspector.core.models import Link, NodeRef
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.core.models import Field, Node, SourceRange
from fs_inspector.plugins.zfs_struct import Address, Child, Struct

# TODO:
DNODE_LENGTH = 512

@struct(order=Dynamic)
class DNodePhys(Struct):
	dn_type           : uint8
	dn_indblkshift    : uint8
	dn_nlevels        : uint8
	dn_nblkptr        : uint8
	dn_bonustype      : uint8
	dn_checksum       : uint8
	dn_compress       : uint8
	dn_flags          : uint8
	dn_datablkszsec   : uint16
	dn_bonuslen       : uint16
	dn_extra_slots    : uint8
	dn_pad2           : uint8[3]
	dn_maxblkid       : uint64
	dn_used           : uint64
	dn_pad3           : uint64[4]
	# TODO

	def _get_fields(self, source_id, offset, endian):
		return (
			Field("type", self.dn_type, "", (SourceRange(source_id, offset, 1),)),
			Field("indirect block shift", self.dn_indblkshift, "", (SourceRange(source_id, offset + 1, 1),)),
			Field("number of levels", self.dn_nlevels, "", (SourceRange(source_id, offset + 2, 1),)),
			Field("length of block pointer", self.dn_nblkptr, "", (SourceRange(source_id, offset + 3, 1),)),
			Field("bonus type", self.dn_bonustype, "", (SourceRange(source_id, offset + 4, 1),)),
			Field("checksum", self.dn_checksum, "", (SourceRange(source_id, offset + 5, 1),)),
			Field("compress", self.dn_compress, "", (SourceRange(source_id, offset + 6, 1),)),
			Field("flags", self.dn_flags, "", (SourceRange(source_id, offset + 7, 1),)),
			Field("data block size in 512b sectors", self.dn_datablkszsec, "", (SourceRange(source_id, offset + 8, 2),)),
			Field("bonus length", self.dn_bonuslen, "", (SourceRange(source_id, offset + 10, 2),)),
			Field("extra slots", self.dn_extra_slots, "", (SourceRange(source_id, offset + 12, 1),)),
			Field("pad2", self.dn_pad2, "", (SourceRange(source_id, offset + 13, 3),)),
			Field("largest allocated block id", self.dn_maxblkid, "", (SourceRange(source_id, offset + 16, 8),)),
			Field("bytes (or sectors) of disk space", self.dn_used, "", (SourceRange(source_id, offset + 24, 8),)),
			Field("pad3", self.dn_pad3, "", (SourceRange(source_id, offset + 32, 8),)),
		)

	def _get_self_node(self, ref, address):
		return Node(
			ref,
			"DNode",
			"dnode",
			self._get_fields(address.source_id, address.offset, address.endian),
			(SourceRange(address.source_id, address.offset, DNODE_LENGTH),)
		)

	def children(self):
		return []

def decode_dnode_phys(data, endian):
	return unpack(DNodePhys, data, order=endian)