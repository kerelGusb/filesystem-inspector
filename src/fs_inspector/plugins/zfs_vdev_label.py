from fs_inspector.core.models import Link, NodeRef
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.core.models import Field, Node, SourceRange
from fs_inspector.plugins.zfs_nvpairs import NVListDecoder
from fs_inspector.plugins.zfs_uberblock_array import UberblockArray
from fs_inspector.plugins.zfs_struct import Address

class NVPairs:
	def __init__(self, enc_method_and_host_endian, nvlist):
		self.enc_method_and_host_endian = enc_method_and_host_endian
		self.nvlist = nvlist

class VDevLabel:
	def __init__(self, input_set, source_id, offset):
		self._input_set = input_set
		self._source_id = source_id
		self._offset = offset
		self._nvpairs = None
		self._uberblock_array = UberblockArray(self._input_set, self._source_id, self._offset + 128 * 1024)

	def _get_blank_space_node(self, ref):
		return Node(ref, "Blank space", "blank_space", (), (SourceRange(self._source_id, self._offset, 8 * 1024),))

	def _get_boot_header_node(self, ref):
		return Node(ref, "Boot header", "boot_header", (), (SourceRange(self._source_id, self._offset + 8 * 1024, 8 * 1024),))

	def _get_nvpairs_node(self, ref):
		if self._nvpairs == None:
			self._read_nvpairs()
		fields = (
			Field(
				"encoding method and host endian",
				self._nvpairs.enc_method_and_host_endian,
				"",
				(SourceRange(self._source_id, self._offset + 16 * 1024, 4),)
			),
			Field(
				"nvl_version",
				self._nvpairs.nvlist.value.nvl_version.value,
				"",
				(SourceRange(self._source_id, self._offset + 16 * 1024 + self._nvpairs.nvlist.value.nvl_version.offset, 4),)
			),
			Field(
				"nvl_nvflag",
				self._nvpairs.nvlist.value.nvl_nvflag.value,
				"",
				(SourceRange(self._source_id, self._offset + 16 * 1024 + self._nvpairs.nvlist.value.nvl_nvflag.offset, 4),)
			),
		)
		return Node(ref, "Name/value pairs", "nvpairs", fields, (SourceRange(self._source_id, self._offset + 16 * 1024, 112 * 1024),))

	def _get_self_node(self, ref):
		return Node(ref, "ZFS vdev label", "vdev_label", (), (SourceRange(self._source_id, self._offset, 256 * 1024),))

	def get_node(self, ref, key):
		if key == "":
			return self._get_self_node(ref)
		key_split = key.split(":", maxsplit=1)
		match key_split[0]:
			case "blank_space":
				return self._get_blank_space_node(ref)
			case "boot_header":
				return self._get_boot_header_node(ref)
			case "nvpairs":
				if self._nvpairs == None:
					self._read_nvpairs()
				if key_split[1] == "":
					return self._get_nvpairs_node(ref)
				return self._nvpairs.nvlist.value.get_node(ref, key_split[1], self._source_id, self._offset + 16 * 1024)
			case "uberblock_array":
				return self._uberblock_array.get_node(ref, key_split[1], Address(self._input_set, self._source_id, self._offset + 128 * 1024, None))


	def _get_children_links(self, ref):
		return LinkPage(
                (
                    Link("Blank space", "TODO", NodeRef(ref.session_id, ref.context_id, f"{ref.key}blank_space:"), False),
                    Link("Boot header", "TODO", NodeRef(ref.session_id, ref.context_id, f"{ref.key}boot_header:"), False),
                    Link("Name/value pairs", "TODO", NodeRef(ref.session_id, ref.context_id, f"{ref.key}nvpairs:")),
                    Link("Uberblock array", "TODO", NodeRef(ref.session_id, ref.context_id, f"{ref.key}uberblock_array:")),
                )
            )

	def list_links(self, ref, key):
		if key == "":
			return self._get_children_links(ref)
		key_split = key.split(":", maxsplit=1)
		match key_split[0]:
			case "blank_space":
				return LinkPage(())
			case "boot_header":
				return LinkPage(())
			case "nvpairs":
				if self._nvpairs == None:
					self._read_nvpairs()
				return self._nvpairs.nvlist.value.list_links(ref, key_split[1])
			case "uberblock_array":
				return self._uberblock_array.list_links(ref, key_split[1], Address(self._input_set, self._source_id, self._offset + 128 * 1024, None))

	def _read_nvpairs(self):
		data = self._input_set.read_at(self._source_id, self._offset + 16 * 1024, 112 * 1024)
		enc_method_and_host_endian = int.from_bytes(data[0:4])
		decoder = NVListDecoder(data, 4)
		nvlist = decoder.decode()
		self._nvpairs = NVPairs(enc_method_and_host_endian, nvlist)
