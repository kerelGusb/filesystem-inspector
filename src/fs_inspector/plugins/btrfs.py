import base64
import json
import stat
import io
from collections import OrderedDict
from uuid import uuid4

from dissect.btrfs.c_btrfs import c_btrfs
from dissect.btrfs.exceptions import Error as BtrfsError

from fs_inspector.core.models import Context, Diagnostic, Field, Link, Node, NodeRef, SourceRange
from fs_inspector.core.namespace import NamespaceEntry, NamespacePage
from fs_inspector.core.sources import SourceInfo, SourceRequirement
from fs_inspector.core.byte_views import PhysicalLocation
from fs_inspector.core.plugin_api import FilesystemPlugin, FilesystemSession, LinkPage, PluginDescriptor, ProbeCandidate, ProbeLimits, ProbeResult
from fs_inspector.plugins.btrfs_descriptions import checksum, records
from fs_inspector.plugins.btrfs_backend import BtrfsBackend, HEADER_SIZE, SUPER_OFFSET, SUPER_SIZE, read_super
from fs_inspector.plugins.btrfs_views import BtrfsFileView, BtrfsExtentView
from fs_inspector.plugins.btrfs_labels import ITEM_TYPES, TREE_NAMES, TREE_DESCRIPTIONS, chunk_label, chunk_description, key_label, key_description, key_meanings


class BtrfsPlugin(FilesystemPlugin):
    descriptor = PluginDescriptor("btrfs", "btrfs", "0.2.0", 2, frozenset(("contexts", "byte_views", "metadata_validation", "snapshot_counterparts", "namespace", "multiple_sources", "partial_read", "data_validation", "compressed_views", "physical_locations")))

    def probe(self, input_set, limits):
        if len(input_set.source_ids) > limits.max_sources:
            return ProbeResult(diagnostics=("Source count exceeds the probe limit",))
        groups = {}
        candidates = []
        remaining = limits.max_read_bytes
        for source_id in input_set.source_ids:
            if remaining < SUPER_SIZE:
                break
            if input_set.size_of(source_id) < SUPER_OFFSET + SUPER_SIZE:
                continue
            signature = input_set.read_at(source_id, SUPER_OFFSET, SUPER_SIZE)
            remaining -= SUPER_SIZE
            if signature[64:72] != b"_BHRfS_M":
                continue
            try:
                sb, _ = read_super(input_set, source_id, raw=signature)
            except (ValueError, EOFError, BtrfsError) as exc:
                candidates.append(ProbeCandidate(source_id, "btrfs", "unsupported", (str(exc),), (source_id,), open_modes=()))
                continue
            groups.setdefault(sb.fsid.hex(), []).append((source_id, sb))
        for fsid, devices in groups.items():
            sb = max((item[1] for item in devices), key=lambda item: item.generation)
            source_ids = tuple(item[0] for item in devices)
            id = "primary" if len(groups) == 1 else f"fsid:{fsid}"
            if len({item[1].dev_item.devid for item in devices}) != len(devices) or len({bytes(item[1].dev_item.uuid) for item in devices}) != len(devices):
                candidates.append(ProbeCandidate(id, "btrfs", "unsupported", ("Duplicate btrfs device ID or device UUID",), source_ids, fsid, open_modes=()))
                continue
            missing = sb.num_devices - len(devices)
            if missing < 0:
                candidates.append(ProbeCandidate(id, "btrfs", "unsupported", ("Too many devices for this filesystem",), source_ids, fsid, open_modes=()))
                continue
            profiles = []
            chunks = io.BytesIO(bytes(sb.sys_chunk_array[:sb.sys_chunk_array_size]))
            while chunks.tell() < sb.sys_chunk_array_size:
                c_btrfs.btrfs_disk_key(chunks)
                profiles.append(int(c_btrfs.btrfs_chunk(chunks).type) & ~7)
            modes = ("degraded", "metadata_only") if 0x10 in profiles else ("metadata_only", "degraded")
            label = sb.label.rstrip(b"\0").decode("utf-8", "backslashreplace") or fsid[:8]
            label = f"{label} ({fsid[:8]})"
            diagnostics = (f"Incomplete sources: {len(devices)} of {sb.num_devices} devices supplied",) if missing else ()
            required = (SourceRequirement("missing-devices", "device_count", f"{missing} missing device(s)"),) if missing else ()
            if any(profile not in (0, 0x10, 0x20) for profile in profiles):
                candidates.append(ProbeCandidate(id, f"btrfs {label}", "partial", diagnostics + ("Unsupported system chunk profile: metadata-only inspection is available",),
                                                 source_ids, fsid, required, ("metadata_only",)))
                continue
            candidates.append(ProbeCandidate(id, f"btrfs {label}", "needs_sources" if missing else "supported", diagnostics,
                                             source_ids, fsid, required, modes if missing else ("normal", "metadata_only")))
        return ProbeResult(tuple(candidates[:limits.max_candidates]))

    def open(self, input_set, candidate_id, options):
        if set(options) - {"mode"}:
            raise ValueError("Unknown btrfs candidate or opening options")
        supers = [read_super(input_set, id)[0] for id in input_set.source_ids]
        if len({sb.fsid for sb in supers}) != 1 or candidate_id not in ("primary", f"fsid:{supers[0].fsid.hex()}"):
            raise ValueError("Choose devices from one btrfs filesystem")
        mode = options.get("mode", "normal")
        if mode not in ("normal", "metadata_only", "degraded"):
            raise ValueError("Unsupported btrfs opening mode")
        sb, _ = read_super(input_set, input_set.source_ids[0])
        if mode == "normal" and sb.num_devices != len(input_set.source_ids):
            raise ValueError("Incomplete sources: choose degraded or metadata-only mode")
        try:
            session = BtrfsSession(input_set, input_set.source_ids[0], mode == "metadata_only")
            if mode == "metadata_only":
                result = self.probe(input_set, ProbeLimits())
                for candidate in result.candidates:
                    for message in candidate.diagnostics:
                        if "Unsupported" in str(message):
                            session.diagnostics += (Diagnostic("unsupported_profile", str(message)),)
            return session
        except BtrfsError as exc:
            raise ValueError(f"Cannot decode btrfs metadata: {exc}") from exc


class BtrfsSession(FilesystemSession):
    capabilities = BtrfsPlugin.descriptor.capabilities

    def __init__(self, sources, source_id, metadata_only=False):
        self.backend = BtrfsBackend(sources, source_id, metadata_only)
        self.id = uuid4().hex
        self.closed = False
        self.metadata_only = metadata_only
        self.required_sources = tuple(self.backend.required_sources)
        self.diagnostics = tuple(self.backend.diagnostics)
        if metadata_only:
            self.capabilities = frozenset(("contexts", "metadata_validation", "multiple_sources"))
        self.file_views = OrderedDict()
        self.root_items = {}
        self._tree_paths = {}
        self._contexts = [Context("filesystem", "Filesystem overview", "filesystem")]
        try:
            if not metadata_only:
                for root_id, root in self.backend.roots():
                    self.root_items[root_id] = root
                    snapshot = root.parent_uuid != bytes(16)
                    label = self.backend.subvolume_label(root_id)
                    label = f"{label} (root {root_id}{', snapshot' if snapshot else ''})"
                    self._contexts.append(Context(f"root:{root_id}", label, "snapshot" if snapshot else "subvolume", str(root_id),
                                                  f"{root.bytenr}:{root.generation}"))
            self.default_context_id = "filesystem"
        except Exception:
            self.backend.close()
            raise

    def begin(self):
        if self.closed:
            raise ValueError("btrfs session is closed")
        self.backend.begin()

    def contexts(self):
        self.begin()
        return tuple(self._contexts)

    def describe_sources(self):
        return tuple(SourceInfo(source_id, self.backend.sources.info(source_id).label, self.backend.sources.size_of(source_id),
                                f"Device {id}; UUID {bytes(self.backend.supers[id].dev_item.uuid).hex()}; generation {self.backend.supers[id].generation}")
                     for id, source_id in self.backend.device_sources.items())

    def ref(self, context, key):
        return NodeRef(self.id, context, key)

    def check_context(self, context):
        if context not in {c.id for c in self._contexts}:
            raise KeyError("Unknown btrfs context")

    def address(self, ref):
        self.check_context(ref.context_id)
        if ref.session_id != self.id:
            raise KeyError("Foreign btrfs reference")
        parts = ref.key.split(":")
        counts = {"super": 1, "superdev": 2, "tree": 1, "block": 1, "pointer": 2, "item": 2, "inode": 2, "dirent": 4, "extent": 3, "data": 3}
        if parts[0] not in counts or len(parts) != counts[parts[0]] + 1:
            raise KeyError("Invalid btrfs node key")
        values = []
        for value in parts[1:]:
            if not value.isascii() or not value.isdecimal() or len(value) > 20 or str(int(value)) != value or int(value) >= 1 << 64:
                raise KeyError("Invalid btrfs node address")
            values.append(int(value))
        if self.metadata_only and parts[0] not in ("super", "superdev"):
            raise KeyError("Structure is unavailable without all devices")
        return parts[0], values

    def roots(self, context_id):
        self.begin()
        self.check_context(context_id)
        if context_id == "filesystem":
            return (self.ref(context_id, f"super:{SUPER_OFFSET}"),) + tuple(
                self.ref(context_id, f"superdev:{id}:{SUPER_OFFSET}") for id in self.backend.supers if id != self.backend.primary)
        root = int(context_id.split(":")[1])
        return (self.ref(context_id, f"inode:{root}:{self.root_items[root].root_dirid}"),
                self.ref(context_id, f"tree:{root}"))

    def structure_roots(self, context_id):
        self.check_context(context_id)
        return self.roots(context_id) if context_id == "filesystem" else ()

    def namespace_inode(self, root, number, name, entry_ref=None):
        ref = self.ref(f"root:{root}", f"inode:{root}:{number}")
        location, inode = self.inode(root, number)
        path = self.record_path(root, location)
        kind = "directory" if stat.S_ISDIR(inode.mode) else "symlink" if stat.S_ISLNK(inode.mode) else "file" if stat.S_ISREG(inode.mode) else "special"
        scope_kind = self.namespace_scope_kind(root) if kind == "directory" and number == self.root_items[root].root_dirid else None
        return NamespaceEntry(entry_ref or ref, name, kind, Link(name, "metadata", path[-1], False, path), ref if kind == "directory" else None, scope_kind)

    def namespace_scope_kind(self, root):
        return "snapshot" if self.root_items[root].parent_uuid != bytes(16) else "subvolume"

    def namespace_roots(self):
        self.begin()
        if 5 not in self.root_items:
            return ()
        return (self.namespace_inode(5, self.root_items[5].root_dirid, "/"),)

    def namespace_directory(self, ref):
        kind, args = self.address(ref)
        if kind == "inode":
            return args
        if kind != "dirent":
            raise KeyError("Not a namespace directory")
        root, directory, index, record = args
        loc = self.backend.find(root, directory, 96, index)
        entry = list(self.backend.directory_records(loc.data))[record][1]
        if entry.location.type == 132:
            root = entry.location.objectid
            return root, self.root_items[root].root_dirid
        return root, entry.location.objectid

    def list_namespace(self, ref, cursor, limit):
        self.begin()
        root, number = self.namespace_directory(ref)
        if not stat.S_ISDIR(self.inode(root, number)[1].mode):
            raise ValueError("Not a btrfs directory")
        inode_ref = self.ref(f"root:{root}", f"inode:{root}:{number}")
        page = self.list_links(inode_ref, cursor, limit)
        entries = []
        for link in page.links:
            _, args = self.address(link.target)
            parent_root, directory, index, record = args
            loc = self.backend.find(parent_root, directory, 96, index)
            entry = list(self.backend.directory_records(loc.data))[record][1]
            if entry.location.type == 132:
                target_root = entry.location.objectid
                if target_root not in self.root_items:
                    continue
                entries.append(self.namespace_inode(target_root, self.root_items[target_root].root_dirid, link.label, link.target))
            elif entry.location.type == 1:
                entries.append(self.namespace_inode(parent_root, entry.location.objectid, link.label, link.target))
        return NamespacePage(entries, page.next_cursor)

    def namespace_owners(self, ref):
        self.begin()
        kind, args = self.address(ref)
        if kind == "dirent":
            return (ref,)
        if kind in ("inode", "extent", "data"):
            root, number = args[:2]
            return (self.inode_item(root, number),)
        if kind == "item":
            loc = self.record_location(ref, *args)
            if loc.tree_id in self.root_items and loc.item.key.type == 84:
                return tuple(self.inode_item(*target) for _, entry, _ in self.backend.directory_records(loc.data)
                             if (target := self.entry_target(loc.tree_id, entry)))
            if loc.tree_id in self.root_items and loc.item.key.type == 96:
                return tuple(self.ref(ref.context_id, f"dirent:{loc.tree_id}:{loc.item.key.objectid}:{loc.item.key.offset}:{index}")
                             for index, record in enumerate(self.backend.directory_records(loc.data)))
            if loc.tree_id in self.root_items and loc.item.key.type in (1, 12, 13, 24, 84, 96, 108):
                return (self.inode_item(loc.tree_id, loc.item.key.objectid),)
        if kind in ("tree", "block") and ref.context_id.startswith("root:"):
            root = int(ref.context_id.split(":")[1])
            logical = self.backend.tree(args[0]).root_offset if kind == "tree" else args[0]
            raw, header = self.backend.block(logical)
            if not header.level:
                numbers = []
                for index in range(header.nritems):
                    loc = self.backend.item_at(logical, index, root)
                    if loc.item.key.type in (1, 12, 13, 24, 84, 96, 108) and loc.item.key.objectid >= 256 and loc.item.key.objectid not in numbers:
                        numbers.append(loc.item.key.objectid)
                return tuple(self.inode_item(root, number) for number in numbers[:64])
        return ()

    def node(self, ref, title, kind, fields=(), ranges=(), diagnostics=(), views=(), identity=None, actions=(), description=""):
        if identity is not None:
            try:
                actions += self.counterparts(ref, *identity)
            except (KeyError, ValueError, EOFError, BtrfsError) as exc:
                diagnostics += (f"Snapshot counterpart lookup unavailable: {exc}",)
        return Node(ref, title, f"btrfs.{kind}", fields, ranges, diagnostics, views, actions, description)

    def lineage(self, root_id):
        root = self.root_items[root_id]
        result = set()
        visited = set()
        by_uuid = {bytes(item.uuid): item for item in self.root_items.values() if item.uuid != bytes(16)}
        while root is not None and root.uuid != bytes(16) and bytes(root.uuid) not in visited:
            visited.add(bytes(root.uuid))
            result.add(bytes(root.uuid))
            parent = bytes(root.parent_uuid)
            if parent == bytes(16):
                break
            result.add(parent)
            root = by_uuid.get(parent)
        return result

    def related_roots(self, root_id):
        if root_id not in self.root_items:
            return ()
        family = self.lineage(root_id)
        return tuple(other for other in self.root_items if other != root_id and family & self.lineage(other))

    def record_location(self, ref, logical, index):
        root = int(ref.context_id.split(":")[1]) if ref.context_id.startswith("root:") else None
        return self.backend.item_at(logical, index, root)

    def tree_path(self, root):
        if root not in self._tree_paths:
            if root in (1, 3):
                path = [self.ref("filesystem", f"super:{SUPER_OFFSET}"), self.ref("filesystem", f"tree:{root}")]
            else:
                address = self.backend.tree(root).root_offset
                for location in self.backend.items(1, root, 132):
                    if c_btrfs.btrfs_root_item(location.data).bytenr == address:
                        break
                else:
                    raise KeyError("Tree root is not recorded in the root tree")
                path = self.record_path(1, location)
                context = f"root:{root}" if root in self.root_items else "filesystem"
                path.append(self.ref(context, f"tree:{root}"))
            self._tree_paths[root] = tuple(path)
        return list(self._tree_paths[root])

    def record_path(self, root, location, block=None):
        context = f"root:{root}" if root in self.root_items else "filesystem"
        path = self.tree_path(root)
        if location.path and block == location.path[0][0]:
            return path
        for (logical, index), (child, child_index) in zip(location.path, location.path[1:]):
            path.append(self.ref(context, f"pointer:{logical}:{index}"))
            path.append(self.ref(context, f"block:{child}"))
            if block == child:
                return path
        if block is not None:
            return ()
        path.append(self.ref(context, f"item:{location.leaf}:{location.index}"))
        return path

    def block_counterparts(self, ref, logical, pointer=None):
        if not ref.context_id.startswith("root:"):
            return ()
        root = int(ref.context_id.split(":")[1])
        others = self.related_roots(root)
        if not others:
            return ()
        raw, header = self.backend.block(logical)
        if not header.nritems:
            return ()
        key = c_btrfs.btrfs_disk_key(raw[HEADER_SIZE:HEADER_SIZE + 17])
        links = []
        for other in others:
            try:
                location = self.backend.find(other, key.objectid, key.type, key.offset)
            except KeyError:
                continue
            path = list(self.record_path(other, location, block=logical))
            if not path:
                continue
            if pointer is not None:
                path.append(self.ref(f"root:{other}", f"pointer:{logical}:{pointer}"))
            label = f"{self.tree_title(other)} - shared metadata {'pointer' if pointer is not None else 'block'} 0x{logical:X}"
            links.append(Link(label, "snapshot_counterpart", path[-1], True, path))
        return tuple(links)

    def tree_counterparts(self, ref, root):
        links = []
        for other in self.related_roots(root):
            item = self.root_items[other]
            try:
                raw, header = self.backend.block(item.bytenr)
            except (ValueError, EOFError, BtrfsError):
                continue
            if header.level != item.level or header.generation != item.generation:
                continue
            target = self.ref(f"root:{other}", f"tree:{other}")
            links.append(Link(f"{self.tree_title(other)}: root block 0x{item.bytenr:X}", "snapshot_counterpart", target, True, self.tree_path(other)))
        return tuple(links)

    def counterparts(self, ref, root, number, type, offset=0, record=None):
        others = self.related_roots(root)
        if not others or number < 256 or type not in (1, 12, 24, 84, 96, 108):
            return ()
        source, inode = self.inode(root, number)
        location = self.backend.find(root, number, type, offset)
        kind, address = self.address(ref)
        if kind == "item" and (location.leaf, location.index) != tuple(address):
            return ()
        links = []
        for other in others:
            try:
                _, target_inode = self.inode(other, number)
                if (inode.generation, inode.otime.dumps(), stat.S_IFMT(inode.mode)) != (target_inode.generation, target_inode.otime.dumps(), stat.S_IFMT(target_inode.mode)):
                    continue
                try:
                    target = self.backend.find(other, number, type, offset)
                except KeyError:
                    if type != 108:
                        continue
                    target = None
                    for candidate in self.backend.items(other, number, 108):
                        start = candidate.item.key.offset
                        if start > offset:
                            break
                        value = c_btrfs.btrfs_file_extent_item_inline(candidate.data)
                        length = value.ram_bytes if value.type == 0 else c_btrfs.btrfs_file_extent_item_reg(candidate.data).num_bytes
                        if start <= offset < start + length:
                            target = candidate
                            break
                    if target is None:
                        continue
                if record is not None:
                    entries = list(self.backend.directory_records(location.data))
                    candidates = list(self.backend.directory_records(target.data))
                    if record >= len(candidates) or (entries[record][1].name, entries[record][1].location.dumps()) != (candidates[record][1].name, candidates[record][1].location.dumps()):
                        continue
            except KeyError:
                continue
            state = "shared metadata record" if location.logical == target.logical else "separate metadata records"
            if type == 108:
                _, before = self.extent(root, number, offset)
                target_offset = target.item.key.offset
                _, after = self.extent(other, number, target_offset)
                if before.type == after.type == 1 and before.disk_bytenr and after.disk_bytenr:
                    if before.compression or after.compression:
                        same = (before.compression == after.compression and before.disk_bytenr == after.disk_bytenr
                                and before.disk_num_bytes == after.disk_num_bytes and before.offset == after.offset + offset - target_offset)
                    else:
                        same = before.disk_bytenr + before.offset == after.disk_bytenr + after.offset + offset - target_offset
                    state = "shared data range" if same else "different data ranges"
                elif kind == "data" and (before.type == 2 or after.type == 2 or (before.type != 0 and not before.disk_bytenr) or (after.type != 0 and not after.disk_bytenr)):
                    continue
            path = self.record_path(other, target)
            if kind == "data":
                path.append(self.ref(f"root:{other}", f"data:{other}:{number}:{target.item.key.offset}"))
            label = f"{self.tree_title(other)} - {state}"
            if target.item.key.offset != offset:
                label += f"; extent containing file byte 0x{offset:X}"
            links.append(Link(label, "snapshot_counterpart", path[-1], True, path))
        return tuple(links)

    def tree_title(self, tree_id):
        if tree_id in TREE_NAMES:
            return f"{TREE_NAMES[tree_id]} ({tree_id})"
        context = next((c for c in self._contexts if c.id == f"root:{tree_id}"), None)
        return f"File tree: {context.label}" if context else f"Metadata tree {tree_id}"

    def tree_description(self, tree_id):
        return TREE_DESCRIPTIONS.get(tree_id, "File names, inode metadata and file extents of this subvolume")

    def record_title(self, key, data=None, tree_id=None, detailed=False):
        label = key_description if detailed else key_label
        title = label(key.objectid, key.type, key.offset)
        if tree_id == 1 and key.type == 12:
            title = f"Root-tree name reference: object {key.objectid}, parent directory {key.offset}" if detailed else f"Root name ref: {key.objectid}"
        if data is not None and key.type in (84, 96):
            try:
                names = [entry.name.decode("utf-8", "backslashreplace") for at, entry, size in self.backend.directory_records(data)]
                if names:
                    if detailed:
                        title = f"{', '.join(names[:3])}{', ...' if len(names) > 3 else ''}: {title}"
                    else:
                        title = f"{'Name' if key.type == 84 else 'Entry'}: {names[0]}"
                        if len(names) > 1:
                            title += f" (+{len(names) - 1})"
            except (ValueError, EOFError):
                title += " (invalid directory payload)"
        if data is not None and key.type == 228:
            chunk = self.backend.fs._logical_fh.chunk_at(key.offset)
            title = (chunk_description if detailed else chunk_label)(key.offset, int(chunk.type))
        if data is not None and key.type == 132:
            title = f"Root: {self.tree_title(key.objectid)}"
            if detailed:
                title += ". " + self.tree_description(key.objectid)
        if data is not None and key.type in (144, 156):
            entry = c_btrfs.btrfs_root_ref(data)
            name = entry.name.decode("utf-8", "backslashreplace")
            parent, child = (key.offset, key.objectid) if key.type == 144 else (key.objectid, key.offset)
            title = f"Subvolume '{name}': root {child} is in parent root {parent}, directory inode {entry.dirid}" if detailed else f"{'Parent' if key.type == 144 else 'Subvolume'}: {name} ({parent if key.type == 144 else child})"
        if detailed and data is not None and key.type == 108:
            extent = c_btrfs.btrfs_file_extent_item_inline(data)
            storage = {0: "content stored inside this metadata record", 1: "points to separately stored file data", 2: "preallocated space; file reads as zeros"}.get(extent.type, "unknown storage type")
            title += f" - {storage}"
        return title

    def key_fields(self, key, logical, leaf, tree_id=None):
        fields = self.backend.fields(key, logical, leaf)
        meanings = key_meanings(key.type, key.objectid)
        if tree_id == 1 and key.type == 12:
            meanings["objectid"] = "Object named in the root-tree directory; this may refer to a tree root"
        for field in fields:
            field.description = meanings[field.name]
            field.name = "key." + field.name
        return (Field("Record type", ITEM_TYPES.get(key.type, f"Unknown type {key.type}"), self.record_title(key, tree_id=tree_id, detailed=True)),) + fields

    def entry_fields(self, loc, at, entry):
        logical = loc.logical + at
        b = self.backend
        fields = b.fields(entry.location, logical, loc.leaf)
        fields += b.fields(entry, logical, loc.leaf, names=("transid", "data_len", "name_len", "type"))
        fields += (Field("name", entry.name.decode("utf-8", "backslashreplace"), "Name stored in the parent directory. Invalid UTF-8 bytes appear as escape sequences.", ranges=b.ranges(logical + 30, entry.name_len, loc.leaf)),)
        for field in fields[:3]:
            field.name = "location." + field.name
        return fields

    def entry_target(self, root, entry):
        number = entry.location.objectid
        if entry.location.type == 132 and number in self.root_items:
            return number, self.root_items[number].root_dirid
        if entry.location.type == 1 and root in self.root_items:
            return root, number

    def inode_item(self, root, number):
        loc = self.backend.find(root, number, 1)
        return self.ref(f"root:{root}", f"item:{loc.leaf}:{loc.index}")

    def inode_action(self, root, number):
        path = self.record_path(root, self.backend.find(root, number, 1))
        return Link(f"Go to inode {number}", "inode", path[-1], False, path)

    def inode(self, root, number):
        loc = self.backend.find(root, number, 1)
        return loc, c_btrfs.btrfs_inode_item(loc.data)

    def extent(self, root, number, offset):
        loc = self.backend.find(root, number, 108, offset)
        extent = c_btrfs.btrfs_file_extent_item_inline(loc.data)
        if extent.type not in (0, 1, 2):
            raise ValueError("Unknown btrfs file extent type")
        if extent.type != 0:
            if len(loc.data) != 53:
                raise ValueError("Invalid btrfs file extent size")
            extent = c_btrfs.btrfs_file_extent_item_reg(loc.data)
        return loc, extent

    def file_view(self, root, number):
        key = (root, number)
        if key not in self.file_views:
            view_id = f"{self.id}:file:{root}:{number}"
            self.file_views[key] = BtrfsFileView(self.backend, root, number, view_id)
            if len(self.file_views) > 8:
                self.file_views.popitem(last=False)
        self.file_views.move_to_end(key)
        return self.file_views[key]

    def get_node(self, ref):
        self.begin()
        try:
            return self._get_node(ref)
        except BtrfsError as exc:
            raise ValueError(f"Cannot decode btrfs structure: {exc}") from exc

    def _get_node(self, ref):
        kind, args = self.address(ref)
        b = self.backend
        if kind in ("super", "superdev"):
            source_id = b.source_id if kind == "super" else b.device_sources[args[0]]
            offset = args[-1]
            sb, raw = read_super(b.sources, source_id, offset)
            if sb.fsid != b.sb.fsid:
                raise ValueError("Superblock belongs to a different filesystem")
            names = ("fsid", "bytenr", "flags", "magic", "generation", "root", "chunk_root", "log_root", "total_bytes", "bytes_used",
                     "num_devices", "sectorsize", "nodesize", "sys_chunk_array_size", "compat_flags", "compat_ro_flags", "incompat_flags", "csum_type", "label")
            fields = b.fields(sb, offset, physical=True, names=names, source_id=source_id) + (Field("Metadata checksum", "CRC32C verified", checksum),)
            for field in b.fields(sb.dev_item, offset + c_btrfs.btrfs_super_block.fields["dev_item"].offset, physical=True, source_id=source_id):
                field.name = "dev_item." + field.name
                fields += (field,)
            diagnostics = ("Incomplete sources: only superblocks are available",) if self.metadata_only else ()
            diagnostics += tuple(str(diagnostic) for diagnostic in self.diagnostics)
            if sb.log_root:
                diagnostics += ("Tree log is present; no replay is performed",)
            title = f"Superblock at 0x{offset:X}" if len(b.supers) == 1 else f"Device {sb.dev_item.devid}: superblock 0x{offset:X}"
            return self.node(ref, title, kind, fields, (SourceRange(source_id, offset, SUPER_SIZE),), diagnostics)
        if kind == "tree":
            tree_id, = args
            tree = b.tree(tree_id)
            raw, header = b.block(tree.root_offset)
            fields = b.fields(header, tree.root_offset, tree.root_offset) + (Field("Metadata checksum", "CRC32C verified", checksum),)
            return self.node(ref, self.tree_title(tree_id), "block", fields, b.ranges(tree.root_offset, len(raw), tree.root_offset),
                             actions=self.tree_counterparts(ref, tree_id), description=self.tree_description(tree_id))
        if kind == "block":
            logical, = args
            raw, header = b.block(logical)
            fields = b.fields(header, logical, logical) + (Field("Metadata checksum", "CRC32C verified", checksum),)
            purpose = f"stores {header.nritems} metadata records" if not header.level else f"routes key ranges to {header.nritems} child blocks"
            return self.node(ref, f"{'Leaf' if not header.level else 'Branch'} 0x{logical:X}", kind, fields, b.ranges(logical, len(raw), logical),
                             actions=self.block_counterparts(ref, logical), description=purpose)
        if kind == "item":
            loc = self.record_location(ref, *args)
            root = loc.tree_id
            objectid, type, offset = loc.item.key.objectid, loc.item.key.type, loc.item.key.offset
            fields = self.key_fields(loc.item.key, loc.descriptor, loc.leaf, root)
            fields += b.fields(loc.item, loc.descriptor, loc.leaf, names=("offset", "size"))
            for field in fields[-2:]:
                field.name = "item." + field.name
            schema = {1: c_btrfs.btrfs_inode_item, 132: c_btrfs.btrfs_root_item, 108: c_btrfs.btrfs_file_extent_item_inline,
                      144: c_btrfs.btrfs_root_ref, 156: c_btrfs.btrfs_root_ref,
                      216: c_btrfs.btrfs_dev_item, 228: c_btrfs.btrfs_chunk}.get(type)
            if schema:
                value = schema(loc.data)
                if type == 108 and value.type != 0:
                    value = c_btrfs.btrfs_file_extent_item_reg(loc.data)
                fields += b.fields(value, loc.logical, loc.leaf)
                if type == 228:
                    for index, stripe in enumerate(value.stripe):
                        for field in b.fields(stripe, loc.logical + 48 + index * 32, loc.leaf):
                            field.name = f"stripe[{index}].{field.name}"
                            fields += (field,)
            extra = {168: ("refs", "generation", "flags"), 169: ("refs", "generation", "flags"),
                     192: ("used", "chunk_objectid", "flags"), 204: ("chunk_tree", "chunk_objectid", "chunk_offset", "length")}.get(type, ())
            if extra:
                required = 48 if type == 204 else len(extra) * 8
                if len(loc.data) < required:
                    raise ValueError("Truncated allocation or device extent record")
                for index, name in enumerate(extra):
                    at = index * 8
                    fields += (Field(name, int.from_bytes(loc.data[at:at + 8], "little"), records[type][name], ranges=b.ranges(loc.logical + at, 8, loc.leaf)),)
                if type == 204:
                    fields += (Field("chunk_tree_uuid", loc.data[32:48].hex(), records[type]["chunk_tree_uuid"], ranges=b.ranges(loc.logical + 32, 16, loc.leaf)),)
            if type == 128:
                if len(loc.data) % 4:
                    raise ValueError("Invalid CRC32C checksum array size")
                fields += (Field("Checksum count", len(loc.data) // 4, "Number of sectors covered, calculated by dividing payload length by four bytes per CRC32C."),
                           Field("Sector size", b.sb.sectorsize, "Number of data bytes covered by each checksum"),
                           Field("CRC32C array", loc.data[:64].hex() + ("..." if len(loc.data) > 64 else ""),
                                 "Little-endian 4-byte checksums in logical sector order; full bytes are available in HEX", b.ranges(loc.logical, len(loc.data), loc.leaf)))
            actions = []
            views = ()
            diagnostics = ()
            if type in (84, 96):
                entries = list(b.directory_records(loc.data))
                for index, (at, entry, length) in enumerate(entries):
                    decoded = self.entry_fields(loc, at, entry)
                    if len(entries) > 1:
                        for field in decoded:
                            field.name = f"entry[{index}].{field.name}"
                    fields += decoded
            try:
                if type in (84, 96):
                    for at, entry, length in entries:
                        target = self.entry_target(root, entry)
                        if target:
                            action = self.inode_action(*target)
                            if len(entries) > 1 or target[0] != root:
                                action.label += " (" + entry.name.decode("utf-8", "backslashreplace") + ")"
                            actions.append(action)
                elif root in self.root_items and type == 1:
                    fields += (Field("Root ID", root, "Subvolume or snapshot containing this inode. Its number is stored in key.objectid."),)
                    if stat.S_ISREG(value.mode) or stat.S_ISLNK(value.mode):
                        views = (f"{self.id}:file:{root}:{objectid}",)
                        first = next(b.items(root, objectid, 108), None)
                        if first:
                            path = self.record_path(root, first)
                            actions.append(Link("Go to first extent", "extent", path[-1], True, path))
                elif root in self.root_items and type in (12, 13, 24, 108):
                    if type == 108 and value.compression:
                        views = (f"{self.id}:extent:{root}:{objectid}:{offset}",)
                    action = self.inode_action(root, objectid)
                    if type == 108:
                        action.relation = "owner"
                    actions.append(action)
            except (KeyError, ValueError, EOFError, BtrfsError) as exc:
                diagnostics = (f"Related record unavailable: {exc}",)
            title = self.record_title(loc.item.key, loc.data, root)
            description = self.record_title(loc.item.key, loc.data, root, detailed=True)
            ranges = b.ranges(loc.descriptor, len(c_btrfs.btrfs_item), loc.leaf) + b.ranges(loc.logical, len(loc.data), loc.leaf)
            return self.node(ref, title, kind, fields, ranges, diagnostics, views, identity=(root, objectid, type, offset), actions=tuple(actions), description=description)
        if kind == "pointer":
            logical, index = args
            raw, header = b.block(logical)
            if not header.level or index >= header.nritems:
                raise KeyError("Unknown branch pointer")
            width = len(c_btrfs.btrfs_key_ptr)
            pointer = c_btrfs.btrfs_key_ptr(raw[HEADER_SIZE + index * width:HEADER_SIZE + (index + 1) * width])
            position = logical + HEADER_SIZE + index * width
            fields = self.key_fields(pointer.key, position, logical, header.owner) + b.fields(pointer, position, logical, names=("blockptr", "generation"))
            return self.node(ref, f"Pointer 0x{pointer.blockptr:X}", kind, fields, b.ranges(position, width, logical),
                             actions=self.block_counterparts(ref, logical, index),
                             description="Child subtree starting with: " + self.record_title(pointer.key, tree_id=header.owner, detailed=True))
        if kind == "inode":
            root, number = args
            loc, inode = self.inode(root, number)
            fields = (Field("Root ID", root, "ID of the selected subvolume or snapshot tree. Inode numbers are local to this tree."), Field("Inode number", number, "Object ID from the record key. Combine it with the root ID to identify this inode.", b.ranges(loc.descriptor, 8, loc.leaf))) + b.fields(inode, loc.logical, loc.leaf)
            views = (f"{self.id}:file:{root}:{number}",) if stat.S_ISREG(inode.mode) or stat.S_ISLNK(inode.mode) else ()
            return self.node(ref, f"{'Directory' if stat.S_ISDIR(inode.mode) else 'Inode'} {number}", kind, fields,
                             b.ranges(loc.logical, len(loc.data), loc.leaf), views=views, identity=(root, number, 1))
        if kind == "dirent":
            root, directory, index, record = args
            loc = b.find(root, directory, 96, index)
            entries = list(b.directory_records(loc.data))
            if record >= len(entries):
                raise KeyError("Unknown directory record")
            at, entry, length = entries[record]
            logical = loc.logical + at
            fields = self.entry_fields(loc, at, entry)
            return self.node(ref, entry.name.decode("utf-8", "backslashreplace"), kind, fields, b.ranges(logical, length, loc.leaf),
                             identity=(root, directory, 96, index, record))
        if kind in ("extent", "data"):
            root, number, offset = args
            loc, extent = self.extent(root, number, offset)
            fields = (Field("File offset", offset, "Starting byte in the file, taken from the key. This differs from the offset within the extent.", b.ranges(loc.descriptor + 9, 8, loc.leaf)),) + b.fields(extent, loc.logical, loc.leaf)
            diagnostics = ()
            views = (f"{self.id}:extent:{root}:{number}:{offset}",) if extent.compression else ()
            ranges = b.ranges(loc.logical, len(loc.data), loc.leaf)
            if kind == "data":
                _, inode = self.inode(root, number)
                count = min(extent.ram_bytes if extent.type == 0 else extent.num_bytes, max(0, inode.size - offset))
                if extent.type == 2 or (extent.type != 0 and not extent.disk_bytenr):
                    ranges = ()
                    diagnostics = ("Synthetic zero range; no physical file-content bytes",)
                elif extent.compression or extent.encryption or extent.other_encoding:
                    ranges = b.ranges(extent.disk_bytenr, extent.disk_num_bytes) if extent.type != 0 else b.ranges(loc.logical + 21, len(loc.data) - 21, loc.leaf)
                    diagnostics = ("Compressed or encoded physical bytes; choose Decoded extent for supported compression",)
                else:
                    logical = loc.logical + 21 if extent.type == 0 else extent.disk_bytenr + extent.offset
                    ranges = b.ranges(logical, count, loc.leaf if extent.type == 0 else None)
                    diagnostics = ("Data integrity is checked when reading logical file content or inspecting physical locations",)
                fields = (Field("File offset", offset, "Start of this range in bytes from the beginning of the file, taken from the parent extent key."),
                          Field("Content length", count, "Logical bytes available in this range, clipped to the file length stored in the inode."))
            return self.node(ref, f"{'Data' if kind == 'data' else 'Extent'} at file offset {offset}", kind, fields, ranges, diagnostics,
                             identity=(root, number, 108, offset), views=views)
        raise KeyError(ref.key)

    def link(self, ref, key, label, relation="references", expandable=None, context=None, path=(), description=""):
        if not description and key.startswith("tree:"):
            description = self.tree_description(int(key.split(":")[1]))
        return Link(label, relation, self.ref(context or ref.context_id, key), expandable, path, description)

    def fixed_links(self, ref, kind, args):
        b = self.backend
        if kind in ("super", "superdev"):
            links = []
            source_id = b.source_id if kind == "super" else b.device_sources[args[0]]
            selected, raw = read_super(b.sources, source_id, args[-1])
            for offset in (SUPER_OFFSET, 64 * 1024 * 1024, 256 * 1024 * 1024 * 1024):
                if offset != args[-1] and offset + SUPER_SIZE <= b.sources.size_of(source_id):
                    raw = b.sources.read_at(source_id, offset, SUPER_SIZE)
                    if raw[64:72] == b"_BHRfS_M" and raw[32:48] == b.sb.fsid:
                        key = f"super:{offset}" if kind == "super" else f"superdev:{args[0]}:{offset}"
                        links.append(self.link(ref, key, f"Superblock mirror at 0x{offset:X}"))
            if not self.metadata_only:
                root_key = "tree:1" if selected.root == b.sb.root else f"block:{selected.root}"
                chunk_key = "tree:3" if selected.chunk_root == b.sb.chunk_root else f"block:{selected.chunk_root}"
                links = [self.link(ref, root_key, "Root tree"), self.link(ref, chunk_key, "Chunk tree")] + links
            return links
        if kind in ("tree", "block"):
            logical = b.tree(args[0]).root_offset if kind == "tree" else args[0]
            raw, header = b.block(logical)
            width = len(c_btrfs.btrfs_key_ptr if header.level else c_btrfs.btrfs_item)
            links = []
            for index in range(header.nritems):
                item = (c_btrfs.btrfs_key_ptr if header.level else c_btrfs.btrfs_item)(raw[HEADER_SIZE + width * index:HEADER_SIZE + width * (index + 1)])
                key = item.key
                target = f"pointer:{logical}:{index}" if header.level else f"item:{logical}:{index}"
                data = None if header.level else raw[HEADER_SIZE + item.offset:HEADER_SIZE + item.offset + item.size]
                label = self.record_title(key, data, header.owner)
                description = self.record_title(key, data, header.owner, detailed=True)
                if header.level:
                    label = f"Pointer 0x{item.blockptr:X}"
                    description = "Child subtree starting with: " + description
                links.append(self.link(ref, target, label, expandable=bool(header.level) or key.type in (108, 132), description=description))
            return links
        if kind == "pointer":
            logical, index = args
            raw, header = b.block(logical)
            if not header.level or index >= header.nritems:
                raise KeyError("Unknown branch pointer")
            width = len(c_btrfs.btrfs_key_ptr)
            pointer = c_btrfs.btrfs_key_ptr(raw[HEADER_SIZE + index * width:HEADER_SIZE + (index + 1) * width])
            child_raw, child = b.block(pointer.blockptr)
            if child.level != header.level - 1 or child.generation != pointer.generation:
                raise ValueError("btrfs child level or generation mismatch")
            return [self.link(ref, f"block:{pointer.blockptr}", f"Child block 0x{pointer.blockptr:X}")]
        if kind == "dirent":
            root, directory, index, record = args
            loc = b.find(root, directory, 96, index)
            entries = list(b.directory_records(loc.data))
            if record >= len(entries):
                raise KeyError("Unknown directory record")
            entry = entries[record][1]
            if entry.location.type == 132:
                target_root = entry.location.objectid
                if target_root not in self.root_items:
                    return []
                target = self.ref(f"root:{target_root}", f"inode:{target_root}:{self.root_items[target_root].root_dirid}")
                location = b.find(target_root, self.root_items[target_root].root_dirid, 1)
                path = self.record_path(target_root, location) + [target]
                return [Link("Subvolume root", "references", target, True, path)]
            if entry.location.type == 1:
                return [self.link(ref, f"inode:{root}:{entry.location.objectid}", f"Inode {entry.location.objectid}")]
        if kind == "item":
            loc = self.record_location(ref, *args)
            root = loc.tree_id
            objectid, type, offset = loc.item.key.objectid, loc.item.key.type, loc.item.key.offset
            if type == 108:
                try:
                    active = b.find(root, objectid, type, offset)
                except KeyError:
                    return []
                if (active.leaf, active.index) != (loc.leaf, loc.index):
                    return []
                return [self.link(ref, f"data:{root}:{objectid}:{offset}", "Stored data", expandable=False)]
            if type == 132:
                item = c_btrfs.btrfs_root_item(loc.data)
                if not item.bytenr:
                    return []
                context = f"root:{objectid}" if objectid in self.root_items else ref.context_id
                try:
                    active = b.tree(objectid).root_offset
                except KeyError:
                    active = None
                if active != item.bytenr:
                    return [self.link(ref, f"block:{item.bytenr}", f"Stored root block 0x{item.bytenr:X}")]
                target = self.ref(context, f"tree:{objectid}")
                return [Link(self.tree_title(objectid), "references", target, True, self.tree_path(objectid), self.tree_description(objectid))]
        if kind == "extent":
            root, number, offset = args
            return [self.link(ref, f"data:{root}:{number}:{offset}", "Stored data", expandable=False)]
        return []

    def iter_links(self, ref, bookmark):
        kind, args = self.address(ref)
        if kind == "inode":
            root, number = args
            _, inode = self.inode(root, number)
            if stat.S_ISDIR(inode.mode):
                for loc in self.backend.items(root, number, 96, bookmark[0]):
                    for record, (at, entry, size) in enumerate(self.backend.directory_records(loc.data)):
                        if loc.item.key.offset == bookmark[0] and record < bookmark[1]:
                            continue
                        key = f"dirent:{root}:{number}:{loc.item.key.offset}:{record}"
                        yield (loc.item.key.offset, record + 1), self.link(ref, key, entry.name.decode("utf-8", "backslashreplace"))
            elif inode.size and (stat.S_ISREG(inode.mode) or stat.S_ISLNK(inode.mode)):
                for loc in self.backend.items(root, number, 108, bookmark[0]):
                    offset = loc.item.key.offset
                    yield (offset + 1, 0), self.link(ref, f"extent:{root}:{number}:{offset}", f"Extent at {offset}")
            return
        links = self.fixed_links(ref, kind, args)
        for index in range(bookmark[0], len(links)):
            yield (index + 1, 0), links[index]

    def list_links(self, ref, cursor, limit):
        self.begin()
        self.address(ref)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 256:
            raise ValueError("Link limit must be between 1 and 256")
        bookmark = (0, 0)
        if cursor is not None:
            try:
                if not isinstance(cursor, str) or len(cursor) > 1024:
                    raise ValueError()
                state = json.loads(base64.urlsafe_b64decode(cursor))
                if state[:3] != [self.id, ref.context_id, ref.key] or len(state) != 4:
                    raise ValueError()
                bookmark = state[3]
                if len(bookmark) != 2 or any(isinstance(v, bool) or not isinstance(v, int) or not 0 <= v < 1 << 64 for v in bookmark):
                    raise ValueError()
            except Exception as exc:
                raise ValueError("Unknown, invalid or stale btrfs page cursor") from exc
        try:
            links = []
            next_bookmark = bookmark
            iterator = self.iter_links(ref, bookmark)
            for mark, link in iterator:
                if len(links) == limit:
                    token = base64.urlsafe_b64encode(json.dumps([self.id, ref.context_id, ref.key, next_bookmark]).encode()).decode()
                    return LinkPage(tuple(links), token)
                links.append(link)
                next_bookmark = mark
            return LinkPage(tuple(links))
        except BtrfsError as exc:
            raise ValueError(f"Cannot decode btrfs links: {exc}") from exc

    def view(self, view_id):
        if not isinstance(view_id, str):
            raise KeyError("Invalid byte view ID")
        parts = view_id.split(":")
        if len(parts) not in (4, 5) or parts[0] != self.id or parts[1] not in ("file", "extent"):
            raise KeyError("Foreign byte view")
        if parts[1] == "extent":
            if len(parts) != 5:
                raise KeyError("Invalid extent view")
            ref = self.ref("filesystem", f"extent:{parts[2]}:{parts[3]}:{parts[4]}")
            _, args = self.address(ref)
            key = tuple(args)
            if key not in self.file_views:
                self.file_views[key] = BtrfsExtentView(self.backend, *args, view_id)
                if len(self.file_views) > 8:
                    self.file_views.popitem(last=False)
            self.file_views.move_to_end(key)
            return self.file_views[key]
        if len(parts) != 4:
            raise KeyError("Invalid file view")
        ref = self.ref("filesystem", f"inode:{parts[2]}:{parts[3]}")
        _, args = self.address(ref)
        _, inode = self.inode(*args)
        if not (stat.S_ISREG(inode.mode) or stat.S_ISLNK(inode.mode)):
            raise ValueError("Structure is not a file")
        return self.file_view(*args)

    def get_byte_view(self, view_id):
        self.begin()
        try:
            return self.view(view_id).view
        except BtrfsError as exc:
            raise ValueError(f"Cannot decode btrfs view: {exc}") from exc

    def read_view(self, view_id, offset, length):
        self.begin()
        try:
            return self.view(view_id).read(offset, length)
        except BtrfsError as exc:
            raise ValueError(f"Cannot read btrfs view: {exc}") from exc

    def get_locations(self, ref, field_index=None):
        self.begin()
        kind, args = self.address(ref)
        node = self._get_node(ref)
        if field_index is not None and (isinstance(field_index, bool) or not isinstance(field_index, int) or not 0 <= field_index < len(node.fields)):
            raise ValueError("Invalid field index")
        ranges = node.ranges if field_index is None else node.fields[field_index].ranges
        if not ranges:
            return ()
        if kind in ("super", "superdev"):
            return (PhysicalLocation("Selected superblock", ranges, "CRC32C verified"),)
        metadata = None
        verify_data = False
        checksum_enabled = True
        if kind == "tree":
            metadata = self.backend.tree(args[0]).root_offset
        elif kind in ("block", "pointer", "item"):
            metadata = args[0]
        elif kind == "inode":
            metadata = self.inode(*args)[0].leaf
        elif kind == "dirent":
            metadata = self.backend.find(args[0], args[1], 96, args[2]).leaf
        elif kind in ("extent", "data"):
            loc, extent = self.extent(*args)
            if kind == "extent" or extent.type == 0:
                metadata = loc.leaf
            else:
                verify_data = extent.type == 1
                checksum_enabled = not self.inode(*args[:2])[1].flags & 1
        return self.backend.physical_locations(ranges, metadata, verify_data, checksum_enabled)

    def close(self):
        if not self.closed:
            self.closed = True
            self.file_views.clear()
            self.root_items.clear()
            self.backend.close()

    def cancel(self):
        self.backend.stream.cancelled.set()
