import io
from bisect import bisect_right
from functools import lru_cache
from uuid import UUID

from dissect.btrfs import Btrfs
from dissect.btrfs.c_btrfs import c_btrfs
from dissect.btrfs.tree import BTree, Cursor
from dissect.util.hash import crc32c

from fs_inspector.core.models import SourceRange
from fs_inspector.core.source_stream import SourceFile


SUPER_OFFSET = 65536
SUPER_SIZE = 4096
HEADER_SIZE = len(c_btrfs.btrfs_header)


def read_super(sources, source_id, offset=SUPER_OFFSET, raw=None):
    raw = sources.read_at(source_id, offset, SUPER_SIZE) if raw is None else raw
    if len(raw) != SUPER_SIZE:
        raise EOFError("Truncated btrfs superblock")
    sb = c_btrfs.btrfs_super_block(raw)
    if sb.magic != c_btrfs.BTRFS_MAGIC:
        raise ValueError("Not a btrfs superblock")
    if sb.csum_type != 0:
        raise ValueError("B1 supports CRC32C checksums only")
    if crc32c.crc32c(raw[32:]) != int.from_bytes(raw[:4], "little"):
        raise ValueError("btrfs superblock checksum mismatch")
    if sb.bytenr != offset:
        raise ValueError("Superblock physical address mismatch")
    if sb.sectorsize != 4096 or sb.nodesize not in (4096, 16384, 32768, 65536):
        raise ValueError("Unsupported btrfs sector or node size")
    if sb.incompat_flags & ~0x379 or sb.compat_flags or sb.compat_ro_flags & ~3:
        raise ValueError("Unsupported btrfs feature flags")
    if not 0 < sb.sys_chunk_array_size <= len(sb.sys_chunk_array):
        raise ValueError("Invalid system chunk array size")
    if sb.dev_item.total_bytes > sources.size_of(source_id):
        raise ValueError("Truncated btrfs device image")
    if not sb.num_devices or sb.root_level >= 8 or sb.chunk_root_level >= 8:
        raise ValueError("Invalid btrfs root geometry")
    return sb, raw


class CheckedCursor(Cursor):
    def push(self, address, initial_index=0):
        fs = self.btree.btrfs
        fs.stream.check_active()
        fs.steps += 1
        if fs.steps > 32768 or len(self._path) >= 8:
            raise ValueError("btrfs tree traversal limit exceeded")
        headers = [part[1] for part in self._path if part[1] is not None]
        if self._header is not None:
            headers.append(self._header)
        if any(header.bytenr == address for header in headers):
            raise ValueError("Cycle in btrfs metadata tree")
        parent = self._header
        expected = self.item().generation if parent is not None and parent.level and self._index is not None else None
        super().push(address, initial_index)
        root = self.btree.root_item
        if parent is None and root is not None and (self._header.level != root.level or self._header.generation != root.generation):
            raise ValueError("btrfs root level or generation mismatch")
        if parent is not None and (self._header.level != parent.level - 1 or self._header.generation != expected):
            raise ValueError("btrfs child level or generation mismatch")

    def search(self, objectid=None, type=None, offset=None):
        if not self._header.nritems:
            return False
        return super().search(objectid, type, offset)


class CheckedTree(BTree):
    def __init__(self, btrfs, root_item=None, root_offset=None):
        super().__init__(btrfs, root_item, root_offset)
        self._read_node = lru_cache(16)(self._read_node.__wrapped__)

    def cursor(self):
        return CheckedCursor(self)


class CheckedBtrfs(Btrfs):
    def __init__(self, stream, sb):
        self.stream = stream
        self.steps = 0
        self.checked_super = sb
        self.selected_copies = {}
        super().__init__(stream)

    def _initialize_chunks(self):
        self._logical_fh = LogicalStream(self)
        data = io.BytesIO(bytes(self.sb.sys_chunk_array[:self.sb.sys_chunk_array_size]))
        while data.tell() < self.sb.sys_chunk_array_size:
            key = c_btrfs.btrfs_disk_key(data)
            if key.type != c_btrfs.BTRFS_CHUNK_ITEM_KEY:
                raise ValueError("Invalid system chunk item")
            self._logical_fh.add(key.offset, c_btrfs.btrfs_chunk(data))
        if data.tell() != self.sb.sys_chunk_array_size:
            raise ValueError("System chunk array exceeds its bounds")
        tree = CheckedTree(self, root_offset=self.sb.chunk_root)
        for item, payload in tree.cursor().iter(256, c_btrfs.BTRFS_CHUNK_ITEM_KEY, 0, ignore_offset=True):
            self._logical_fh.add(item.key.offset, c_btrfs.btrfs_chunk(payload))

    def _open_default_subvolume(self):
        self._root_tree = CheckedTree(self, root_offset=self.sb.root)
        return super()._open_default_subvolume()

    def _open_tree(self, objectid):
        _, payload = self._root_tree.find(objectid, c_btrfs.BTRFS_ROOT_ITEM_KEY)
        return CheckedTree(self, c_btrfs.btrfs_root_item(payload))

    def _read_node(self, address):
        errors = []
        chunk = self._logical_fh.chunk_at(address)
        for copy in range(len(chunk.stripe)):
            try:
                raw = self._logical_fh.read_range(address, self.node_size, copy)
                if crc32c.crc32c(raw[32:]) != int.from_bytes(raw[:4], "little"):
                    raise ValueError("Metadata checksum mismatch")
                header = c_btrfs.btrfs_header(raw)
                if header.bytenr != address or header.fsid != self.sb.fsid or header.level >= 8:
                    raise ValueError("Invalid metadata block header")
                width = len(c_btrfs.btrfs_key_ptr if header.level else c_btrfs.btrfs_item)
                end = HEADER_SIZE + header.nritems * width
                if end > len(raw):
                    raise ValueError("Metadata item table exceeds block")
                keys = []
                intervals = []
                for index in range(header.nritems):
                    item = (c_btrfs.btrfs_key_ptr if header.level else c_btrfs.btrfs_item)(raw[HEADER_SIZE + index * width:HEADER_SIZE + (index + 1) * width])
                    keys.append((item.key.objectid, item.key.type, item.key.offset))
                    if not header.level:
                        start = HEADER_SIZE + item.offset
                        if start < end or start + item.size > len(raw):
                            raise ValueError("Leaf item exceeds payload bounds")
                        intervals.append((start, start + item.size))
                if keys != sorted(set(keys)):
                    raise ValueError("Metadata keys are not strictly ordered")
                intervals.sort()
                if any(a[1] > b[0] for a, b in zip(intervals, intervals[1:])):
                    raise ValueError("Overlapping leaf items")
                self.selected_copies[address] = copy
                if len(self.selected_copies) > 1024:
                    self.selected_copies.pop(next(iter(self.selected_copies)))
                return raw
            except (ValueError, EOFError) as exc:
                errors.append(str(exc))
        raise ValueError(f"Cannot read metadata block 0x{address:X}: {'; '.join(errors)}")


class LogicalStream(io.RawIOBase):
    def __init__(self, fs):
        self.fs = fs
        self.chunks = []
        self.offsets = []
        self.position = 0

    def add(self, offset, chunk):
        if len(self.chunks) >= 4096:
            raise ValueError("Chunk count limit exceeded")
        profile = int(chunk.type) & ~7
        expected = 2 if profile == 0x20 else 1
        if profile not in (0, 0x20) or chunk.num_stripes != expected:
            raise ValueError("B1 supports SINGLE and DUP chunks only")
        if not chunk.length or offset % 4096 or chunk.length % 4096:
            raise ValueError("Invalid chunk range")
        for stripe in chunk.stripe:
            if stripe.devid != self.fs.checked_super.dev_item.devid or stripe.dev_uuid != self.fs.checked_super.dev_item.uuid:
                raise ValueError("Chunk references an unavailable device")
            if stripe.offset > self.fs.stream.size or chunk.length > self.fs.stream.size - stripe.offset:
                raise ValueError("Chunk exceeds device image")
        at = bisect_right(self.offsets, offset)
        if at and self.offsets[at - 1] == offset:
            if self.chunks[at - 1][1].dumps() != chunk.dumps():
                raise ValueError("Conflicting chunk mappings")
            return
        if at and self.offsets[at - 1] + self.chunks[at - 1][1].length > offset:
            raise ValueError("Overlapping chunks")
        if at < len(self.offsets) and offset + chunk.length > self.offsets[at]:
            raise ValueError("Overlapping chunks")
        self.offsets.insert(at, offset)
        self.chunks.insert(at, (offset, chunk))

    def chunk_at(self, offset):
        at = bisect_right(self.offsets, offset) - 1
        if at < 0 or offset >= self.chunks[at][0] + self.chunks[at][1].length:
            raise ValueError(f"Unmapped btrfs logical address 0x{offset:X}")
        return self.chunks[at][1]

    def locations(self, offset, length, copy=0):
        ranges = []
        while length:
            chunk = self.chunk_at(offset)
            at = bisect_right(self.offsets, offset) - 1
            delta = offset - self.offsets[at]
            count = min(length, chunk.length - delta)
            stripe = chunk.stripe[copy]
            ranges.append(SourceRange(self.fs.stream.source_id, stripe.offset + delta, count))
            length -= count
            offset += count
        return tuple(ranges)

    def read_range(self, offset, length, copy=0):
        data = []
        for span in self.locations(offset, length, copy):
            self.fs.stream.seek(span.offset)
            part = self.fs.stream.read(span.length)
            if len(part) != span.length:
                raise EOFError("Short btrfs logical read")
            data.append(part)
        return b"".join(data)

    def seek(self, offset, whence=0):
        if whence != 0 or offset < 0:
            raise ValueError("Logical stream requires absolute nonnegative positions")
        self.position = offset
        return offset

    def tell(self):
        return self.position

    def read(self, length):
        data = self.read_range(self.position, length)
        self.position += len(data)
        return data


class ItemLocation:
    def __init__(self, tree_id, item, data, leaf, index):
        self.tree_id = tree_id
        self.item = item
        self.data = bytes(data)
        self.leaf = leaf
        self.index = index
        self.path = ()
        self.logical = leaf + HEADER_SIZE + item.offset
        self.descriptor = leaf + HEADER_SIZE + index * len(c_btrfs.btrfs_item)


class BtrfsBackend:
    def __init__(self, sources, source_id, metadata_only=False):
        self.sources = sources
        self.source_id = source_id
        self.sb, self.super_raw = read_super(sources, source_id)
        self.stream = SourceFile(sources, source_id)
        self.fs = None
        try:
            if not metadata_only:
                self.fs = CheckedBtrfs(self.stream, self.sb)
        except Exception:
            self.stream.close()
            raise

    def begin(self):
        self.stream.reset_budget()
        if self.fs is not None:
            self.fs.steps = 0

    def tree(self, tree_id):
        if tree_id == 1:
            return self.fs._root_tree
        if tree_id == 3:
            return CheckedTree(self.fs, root_offset=self.sb.chunk_root)
        return self.fs._open_tree(tree_id)

    def items(self, tree_id, objectid=None, type=None, start=0):
        cursor = self.tree(tree_id).cursor()
        for item, data in cursor.iter(objectid, type, start, ignore_offset=True):
            location = ItemLocation(tree_id, item, data, cursor._header.bytenr, cursor._index)
            location.path = tuple((part[1].bytenr, part[4]) for part in cursor._path if part[1] is not None)
            location.path += ((cursor._header.bytenr, cursor._index),)
            yield location

    def find(self, tree_id, objectid, type, offset=0):
        cursor = self.tree(tree_id).cursor()
        if not cursor.search(objectid, type, offset):
            raise KeyError("btrfs item not found")
        item, data = cursor.get()
        if (item.key.objectid, item.key.type, item.key.offset) != (objectid, type, offset):
            raise KeyError("btrfs item not found")
        location = ItemLocation(tree_id, item, data, cursor._header.bytenr, cursor._index)
        location.path = tuple((part[1].bytenr, part[4]) for part in cursor._path if part[1] is not None)
        location.path += ((cursor._header.bytenr, cursor._index),)
        return location

    def item_at(self, logical, index, tree_id=None):
        raw, header = self.block(logical)
        if header.level or index >= header.nritems:
            raise KeyError("Unknown leaf record")
        width = len(c_btrfs.btrfs_item)
        item = c_btrfs.btrfs_item(raw[HEADER_SIZE + index * width:HEADER_SIZE + (index + 1) * width])
        data = raw[HEADER_SIZE + item.offset:HEADER_SIZE + item.offset + item.size]
        return ItemLocation(header.owner if tree_id is None else tree_id, item, data, logical, index)

    def ranges(self, logical, length, leaf=None):
        if leaf is not None and leaf not in self.fs.selected_copies:
            self.fs._read_node(leaf)
        copy = self.fs.selected_copies.get(leaf, 0)
        return self.fs._logical_fh.locations(logical, length, copy)

    def duplicate_ranges(self, logical, length, copy):
        if not length or copy not in (0, 1):
            raise ValueError("Invalid DUP copy or range")
        chunk = self.fs._logical_fh.chunk_at(logical)
        end_chunk = self.fs._logical_fh.chunk_at(logical + length - 1)
        if not int(chunk.type) & 0x20 or chunk is not end_chunk:
            raise ValueError("Range is not contained in one DUP chunk")
        return self.fs._logical_fh.locations(logical, length, copy)

    def duplicate_check(self, logical, length, copy):
        chunk = self.fs._logical_fh.chunk_at(logical)
        if length != self.sb.nodesize or not int(chunk.type) & 6 or logical % self.sb.sectorsize:
            return "Not checked for this physical range"
        raw = self.fs._logical_fh.read_range(logical, length, copy)
        if crc32c.crc32c(raw[32:]) != int.from_bytes(raw[:4], "little"):
            return "CRC32C mismatch"
        header = c_btrfs.btrfs_header(raw)
        if header.bytenr != logical or header.fsid != self.sb.fsid:
            return "Metadata header does not match the logical block"
        return "CRC32C verified"

    def fields(self, structure, logical, leaf=None, physical=False, names=None):
        from fs_inspector.core.models import Field
        fields = []
        for name, definition in structure.__class__.fields.items():
            if names is not None and name not in names:
                continue
            if definition.offset is None or name.startswith("reserved"):
                continue
            value = getattr(structure, name)
            try:
                length = len(definition.type)
            except TypeError:
                length = len(value) if isinstance(value, bytes) else 0
            if not length:
                continue
            offset = logical + definition.offset
            ranges = (SourceRange(self.source_id, offset, length),) if physical else self.ranges(offset, length, leaf)
            if isinstance(value, bytes):
                if name in ("fsid", "uuid", "parent_uuid", "received_uuid", "metadata_uuid") and len(value) == 16:
                    value = str(UUID(bytes=value))
                elif name in ("label", "name"):
                    value = value.rstrip(b"\0").decode("utf-8", "backslashreplace")
                else:
                    value = value[:64].hex() + ("..." if len(value) > 64 else "")
            elif hasattr(value, "sec") and hasattr(value, "nsec"):
                value = f"{value.sec}.{value.nsec:09d}"
            elif not isinstance(value, (str, int)):
                value = str(value)
                if len(value) > 240:
                    value = value[:240] + "..."
            fields.append(Field(name, value, ranges=ranges))
        return tuple(fields)

    def directory_records(self, data):
        data = bytes(data)
        offset = 0
        while offset < len(data):
            if len(data) - offset < 30:
                raise ValueError("Truncated btrfs directory record")
            entry = c_btrfs.btrfs_dir_item(data[offset:])
            size = 30 + entry.name_len + entry.data_len
            if size > len(data) - offset or not 0 < entry.name_len <= 255:
                raise ValueError("Invalid btrfs directory record length")
            yield offset, entry, size
            offset += size

    def block(self, address):
        raw = self.fs._read_node(address)
        return raw, c_btrfs.btrfs_header(raw)

    def roots(self):
        roots = []
        for loc in self.items(1):
            key = loc.item.key
            if key.type == c_btrfs.BTRFS_ROOT_ITEM_KEY and (key.objectid == 5 or 256 <= key.objectid < (1 << 63)):
                root = c_btrfs.btrfs_root_item(loc.data)
                roots.append((key.objectid, root))
                if len(roots) > 1024:
                    raise ValueError("Subvolume count limit exceeded")
        return roots

    def subvolume_label(self, root_id):
        sub = self.fs.open_subvolume(root_id)
        try:
            return sub.path or "Top-level"
        except (KeyError, ValueError):
            return f"Root {root_id}"

    def close(self):
        if self.fs is not None:
            self.fs._open_tree.cache_clear()
            self.fs.open_subvolume.cache_clear()
            self.fs.selected_copies.clear()
            self.fs = None
        self.stream.close()

    def filesystem_id(self):
        return str(UUID(bytes=self.sb.fsid))
