from caterpillar.py import *

from fs_inspector.core.models import Link, NodeRef
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.core.models import Field, Node, SourceRange
from fs_inspector.plugins.zfs_struct import Address, Child, Struct
#from fs_inspector.plugins.zfs_blkptr_struct import BlkPtr

# TODO:
DNODE_LENGTH = 512

DN_OLD_MAX_BONUSLEN = 320
SIZE_OF_BLKPTR = 216

"""@struct
class DNodeTailVar1:
	dn_blkptr : BlkPtr[1 + DN_OLD_MAX_BONUSLEN // SIZE_OF_BLKPTR]

@struct
class DNodeTailVar2:
	_dn_ignore1 : BlkPtr
	dn_bonus    : uint8[DN_OLD_MAX_BONUSLEN]

@struct
class DNodeTailVar3:
	_dn_ignore2 : BlkPtr
	_dn_ignore3 : uint8[DN_OLD_MAX_BONUSLEN - SIZE_OF_BLKPTR]
	dn_spill    : BlkPtr

#@struct
#class DNodeTailVar4:
#	_dn_ignore4       : BlkPtr
#	dn_bonus_flexible : uint8[]

@union
class DNodeTail:
	variant1 : DNodeTailVar1
	variant2 : DNodeTailVar2
	variant3 : DNodeTailVar3
#	variant4 : DNodeTailVar4"""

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
	#dn_tail           : DNodeTail

	def _get_fields(self, source_id, offset, endian):
		return (
			Field("type", self.dn_type, "", ()),
			Field("indirect block shift", self.dn_indblkshift, "", ()),
			Field("number of levels", self.dn_nlevels, "", ()),
			Field("length of block pointer", self.dn_nblkptr, "", ()),
			Field("bonus type", self.dn_bonustype, "", ()),
			Field("checksum function", self.dn_checksum, "", ()),
			Field("compress", self.dn_compress, "", ()),
			Field("flags", self.dn_flags, "", ()),
			Field("data block size in 512b sectors", self.dn_datablkszsec, "", ()),
			Field("bonus length", self.dn_bonuslen, "", ()),
			Field("extra slots", self.dn_extra_slots, "", ()),
			Field("pad2", self.dn_pad2, "", ()),
			Field("largest allocated block id", self.dn_maxblkid, "", ()),
			Field("bytes (or sectors) of disk space", self.dn_used, "", ()),
			Field("pad3", self.dn_pad3, "", ()),
		)

	def _get_self_node(self, ref, address):
		return Node(
			ref,
			"DNode",
			"dnode",
			self._get_fields(address.source_id, address.offset, address.endian),
			(),
		)

	def children(self):
		return [] # TODO

def decode_dnode_phys(data, endian):
	return unpack(DNodePhys, data, order=endian)
