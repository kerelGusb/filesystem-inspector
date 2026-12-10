from caterpillar.py import *

from fs_inspector.core.models import Field, Node, SourceRange
from fs_inspector.core.plugin_api import LinkPage

@bitfield(order=Dynamic)
class AsizeAndVdev:
	_: 8
	vdev: 24
	_1: 8
	asize: 24

@bitfield(order=Dynamic)
class OffsetAndGang:
	gang: 1
	offset: 63

@bitfield(order=Dynamic)
class BDXLevelEtc:
	byteorder: 1
	dedup: 1
	encrypted: 1
	level: 5
	type: 8
	checksum: 8
	embedded: 1
	compress: 7
	psize: 16
	lsize: 16

	def _get_source_ranges(self, source_id, offset, endian):
		if endian:
			return [
				SourceRange(source_id, offset + 7, 1),
				SourceRange(source_id, offset + 7, 1),
				SourceRange(source_id, offset + 7, 1),
				SourceRange(source_id, offset + 7, 1),
				SourceRange(source_id, offset + 6, 1),
				SourceRange(source_id, offset + 5, 1),
				SourceRange(source_id, offset + 4, 1),
				SourceRange(source_id, offset + 4, 1),
				SourceRange(source_id, offset + 2, 2),
				SourceRange(source_id, offset, 2),
			]
		else:
			return [
				SourceRange(source_id, offset, 1),
				SourceRange(source_id, offset, 1),
				SourceRange(source_id, offset, 1),
				SourceRange(source_id, offset, 1),
				SourceRange(source_id, offset + 1, 1),
				SourceRange(source_id, offset + 2, 1),
				SourceRange(source_id, offset + 3, 1),
				SourceRange(source_id, offset + 3, 1),
				SourceRange(source_id, offset + 4, 2),
				SourceRange(source_id, offset + 6, 2),
			]

	def get_fields(self, source_id, offset, endian):
		source_ranges = self._get_source_ranges(source_id, offset, endian)
		return [
			Field("byte order", self.byteorder, "", (source_ranges[0],)),
			Field("dedup", self.dedup, "", (source_ranges[1],)),
			Field("encrypted", self.encrypted, "", (source_ranges[2],)),
			Field("level of indirection", self.level, "", (source_ranges[3],)),
			Field("DMU object type", self.type, "", (source_ranges[4],)),
			Field("checksum", self.checksum, "", (source_ranges[5],)),
			Field("is embedded", self.embedded, "", (source_ranges[6],)),
			Field("compress", self.compress, "", (source_ranges[7],)),
			Field("physical size", self.psize, "", (source_ranges[8],)),
			Field("logical size", self.lsize, "", (source_ranges[9],)),
		]

@bitfield(order=Dynamic)
class Rewrite:
	rewrite: 1
	_: 63

	def _get_source_range(self, source_id, offset, endian):
		if endian:
			return SourceRange(source_id, offset + 7, 1)
		else:
			return SourceRange(source_id, offset, 1)

	def get_fields(self, source_id, offset, endian):
		source_range = self._get_source_range(source_id, offset, endian)
		return [
			Field("rewrite", self.rewrite, "", (source_range,))
		]		

@struct(order=Dynamic)
class VDev:
	word1: AsizeAndVdev
	word2: OffsetAndGang

	def _get_source_ranges(self, source_id, offset, endian):
		if endian:
			return [
				SourceRange(source_id, offset + 4, 3),
				SourceRange(source_id, offset, 3),
				SourceRange(source_id, offset + 15, 1),
				SourceRange(source_id, offset + 8, 8),
			]
		else:
			return [
				SourceRange(source_id, offset + 1, 3),
				SourceRange(source_id, offset + 5, 3),
				SourceRange(source_id, offset + 8, 1),
				SourceRange(source_id, offset + 8, 8),
			]

	def get_fields(self, source_id, offset, endian, index):
		source_ranges = self._get_source_ranges(source_id, offset, endian)
		return [
			Field("vdev " + index, self.word1.vdev, "", (source_ranges[0],)),
			Field("allocated size " + index, self.word1.asize, "", (source_ranges[1],)),
			Field("gang " + index, self.word2.gang, "", (source_ranges[2],)),
			Field("offset " + index, self.word2.offset, "", (source_ranges[3],)),
		]

@struct(order=Dynamic)
class BlkPtr:
	vdev1: VDev
	vdev2: VDev
	vdev3: VDev
	props: BDXLevelEtc
	rewrite: Rewrite
	_: int64
	physical_birth_txg: int64
	logical_birth_txg: int64
	fill_count: int64
	checksum: Int(256)

	def _get_fields(self, source_id, offset, endian):
		fields_vdev1 = self.vdev1.get_fields(source_id, offset, endian, "1")
		fields_vdev2 = self.vdev1.get_fields(source_id, offset + 16, endian, "2")
		fields_vdev3 = self.vdev1.get_fields(source_id, offset + 32, endian, "3")
		fields_props = self.props.get_fields(source_id, offset + 48, endian)
		fields_rewrite = self.rewrite.get_fields(source_id, offset + 56, endian)
		return tuple(fields_vdev1 + fields_vdev2 + fields_vdev3 + fields_props + fields_rewrite + [
			Field("physical birth txg", self.physical_birth_txg, "", (SourceRange(source_id, offset + 72, 8),)),
			Field("logical birth txg", self.logical_birth_txg, "", (SourceRange(source_id, offset + 80, 8),)),
			Field("fill count", self.fill_count, "", (SourceRange(source_id, offset + 88, 8),)),
			Field("checksum", self.checksum, "", (SourceRange(source_id, offset + 96, 32),)),
		])

	def _get_self_node(self, ref, source_id, offset, endian):
		return Node(
			ref,
			"Block pointer",
			"blockpointer",
			self._get_fields(source_id, offset, endian),
			(SourceRange(source_id, offset, 128),)
		)

	def get_node(self, ref, key, source_id, offset, endian):
		if key == "":
			return self._get_self_node(ref, source_id, offset, endian)
		raise NotImplementedError

	def list_links(self, ref, key):
		return LinkPage(())

def decode_blkptr(data, endian):
	return unpack(BlkPtr, data, order=endian)
