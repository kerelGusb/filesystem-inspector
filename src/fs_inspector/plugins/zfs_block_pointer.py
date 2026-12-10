from fs_inspector.core.models import Link, NodeRef
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.core.models import Field, Node, SourceRange
from fs_inspector.plugins.zfs_blkptr_struct import BlkPtr, decode_blkptr

class BlockPointer:
	def __init__(self, data, endian, source_id, offset):
		self._data = data
		self._endian = endian
		self._source_id = source_id
		self._offset = offset
		self._blkptr = None

	def _get_field(self, name, description, word, offset, length):
		if self._endian == "big":
			final_offset = word * 8 + offset
		else:
			final_offset = word * 8 + (8 - offset - length)
		value = int.from_bytes(self._data[final_offset : final_offset + length], self._endian)
		return Field(name, value, description, (SourceRange(self._source_id, self._offset + final_offset, length),))

	def _get_fields(self):
		return self._blkptr.get_fields(self._source_id, self._offset, self._endian == "little")

	def _get_self_node(self, ref):
		return Node(ref, "Block pointer", "block_pointer", self._get_fields(), (SourceRange(self._source_id, self._offset, 128),))

	def get_node(self, ref, key):
		self._read_blkptr()
		if key == "":
			return self._get_self_node(ref)
		key_split = key.split(":", maxsplit=1)
		#if key_split[0] == "vdev1":
		#	return Node(ref, "VDev1", "dnode", (), ())
		raise NotImplementedError

	def _get_children_links(self, ref):
		return LinkPage((
			#Link("VDev1", "TODO", NodeRef(ref.session_id, ref.context_id, f"{ref.key}vdev1:")),
			#Link("VDev2", "TODO", NodeRef(ref.session_id, ref.context_id, f"{ref.key}vdev2:")),
		))

	def list_links(self, ref, key):
		if key == "":
			return self._get_children_links(ref)
		return LinkPage(())

	def _read_blkptr(self):
		if self._blkptr == None:
			self._blkptr = decode_blkptr(self._data[0:128], self._endian == "little")
