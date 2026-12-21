from uuid import uuid4

from fs_inspector.core.models import Context, Link, NodeRef
from fs_inspector.core.plugin_api import (
    API_VERSION,
    FilesystemPlugin,
    FilesystemSession,
    PluginDescriptor,
    ProbeCandidate,
    ProbeResult,
)
from fs_inspector.plugins.zfs_vdev_label import decode_vdev_label
from fs_inspector.plugins.zfs_uberblock import MAGIC_BIG_ENDIAN, MAGIC_LITTLE_ENDIAN
from fs_inspector.plugins.zfs_physical_vdev import ZfsPhysVDevStruct

CANDIDATE_ID = "vdev"
CONTEXT_ID = "current"
ROOT_KEY = "phys_vdev:"

class ZfsOpenError(ValueError):
    pass

class ZfsPlugin(FilesystemPlugin):
    descriptor = PluginDescriptor("zfs", "ZFS", "0.1.0", API_VERSION)

    def probe(self, input_set, limits):
        source_id = input_set.source_ids[0]
        offset = 0x20000
        for index in range(128):
            magic = input_set.read_at(source_id, offset + 1024 * index, 8)
            if magic == b"\x00\x00\x00\x00\x00\x00\x00\x00":
                continue
            if magic == MAGIC_BIG_ENDIAN or MAGIC_LITTLE_ENDIAN:
                return ProbeResult((
                    ProbeCandidate(
                        CANDIDATE_ID,
                        "zfs vdev",
                        "supported",
                        (),
                    ),
                ))
            break
        return ProbeResult(diagnostics=("Cannot read the ZFS signature",))

    def open(
        self,
        input_set,
        candidate_id,
        options,
    ):
        if candidate_id != CANDIDATE_ID:
            raise ZfsOpenError(f"Unknown ZFS candidate: {candidate_id!r}")
        if options:
            raise ZfsOpenError("ZFS opening options are not supported by this prototype")

        source_id = input_set.source_ids[0]
        source_size = input_set.size_of(source_id)
        if source_size < VDEV_LABEL_SIZE:
            raise ZfsOpenError("Source is too short")
        return ZfsSession(input_set, source_id)

class ZfsSession(FilesystemSession):
    def __init__(
        self, input_set, source_id
    ):
        self._input_set = input_set
        self._source_id = source_id
        self._vdev = ZfsPhysVDevStruct(input_set, source_id)
        self._session_id = uuid4().hex
        self._root_ref = NodeRef(self._session_id, CONTEXT_ID, ROOT_KEY)
        self._closed = False

    def contexts(self):
        self._ensure_open()
        return (Context(CONTEXT_ID, "Current image"),)

    def roots(self, context_id):
        self._ensure_open()
        if context_id != CONTEXT_ID:
            raise KeyError(context_id)
        return (self._root_ref,)

    def get_node(self, ref):
        self._ensure_open()
        if ref.key.startswith("phys_vdev:"):
            return self._vdev.get_node(ref, ref.key[len(ROOT_KEY):])
        raise ValueError(f"Key not found: {ref.key}")

    def list_links(self, ref, cursor, limit):
        self._ensure_open()
        if ref.key.startswith("phys_vdev:"):
            return self._vdev.list_links(ref, ref.key[len(ROOT_KEY):])
        raise ValueError(f"Key not found: {ref.key}")

    def close(self):
        self._closed = True

    def _ensure_open(self):
        if self._closed:
            raise RuntimeError("ZFS session is closed")
