from uuid import uuid4

from fs_inspector.core.models import Context, Link, NodeRef
from fs_inspector.core.plugin_api import (
    API_VERSION,
    FilesystemPlugin,
    FilesystemSession,
    LinkPage,
    PluginDescriptor,
    ProbeCandidate,
    ProbeResult,
)
from fs_inspector.core.models import Field, Node, SourceRange
from fs_inspector.plugins.zfs_vdev_label import VDevLabel
from fs_inspector.plugins.zfs_uberblock_array import UberblockArray

CANDIDATE_ID = "vdev" # which one?
CONTEXT_ID = "current"

VDEV_LABEL_SIZE = 256 * 1024 # bytes

class ZfsOpenError(ValueError):
    pass

class ZfsPlugin(FilesystemPlugin):
    descriptor = PluginDescriptor("zfs", "ZFS", "0.1.0", API_VERSION)

    def probe(self, input_set, limits):
        source_id = input_set.source_ids[0]
        uberblock = UberblockArray(input_set, source_id, 128 * 1024)
        if uberblock.check_magic():
            return ProbeResult((
                ProbeCandidate(
                    CANDIDATE_ID,
                    "zfs vdev",
                    "supported",
                    (),
                ),
            ))
        return ProbeResult(diagnostics=("Cannot read the zfs signature",))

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
        # only parse the first vdev label for now
        self._vdev_labels = [VDevLabel(input_set, source_id, 0)]
        self._session_id = uuid4().hex
        self._root_ref = NodeRef(self._session_id, CONTEXT_ID, "vdev_label:0:")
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
        key_split = ref.key.split(":", maxsplit=2)
        if key_split[0] == "vdev_label":
            return self._vdev_labels[int(key_split[1])].get_node(ref, key_split[2])
        raise NotImplementedError

    def list_links(self, ref, cursor, limit):
        self._ensure_open()
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise ValueError("limit must be a positive integer")
        key_split = ref.key.split(":", maxsplit=2)
        if key_split[0] == "vdev_label":
            return self._vdev_labels[int(key_split[1])].list_links(ref, key_split[2])
        return LinkPage(())

    def close(self):
        self._closed = True

    def _ensure_open(self):
        if self._closed:
            raise RuntimeError("ZFS session is closed")
