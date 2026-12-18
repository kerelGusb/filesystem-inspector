from fs_inspector.core.byte_views import ByteView, ByteMapping, DataSpan, ViewRead, check_span
from fs_inspector.core.models import Diagnostic


class BtrfsFileView:
    def __init__(self, backend, root_id, inode, view_id):
        self.backend = backend
        self.root_id = root_id
        self.inode = inode
        self.id = view_id
        self.metadata = backend.find(root_id, inode, 1)
        from dissect.btrfs.c_btrfs import c_btrfs
        self.size = c_btrfs.btrfs_inode_item(self.metadata.data).size
        self.checksum_enabled = not c_btrfs.btrfs_inode_item(self.metadata.data).flags & 1
        self.extents = []
        previous = 0
        for loc in backend.items(root_id, inode, 108):
            if len(self.extents) >= 65536:
                raise ValueError("File extent limit exceeded")
            raw = c_btrfs.btrfs_file_extent_item_inline(loc.data)
            if raw.type not in (0, 1, 2):
                raise ValueError("Unknown btrfs extent type")
            extent = raw if raw.type == 0 else c_btrfs.btrfs_file_extent_item_reg(loc.data)
            if raw.type != 0 and len(loc.data) != 53:
                raise ValueError("Invalid regular extent metadata size")
            start = loc.item.key.offset
            length = raw.ram_bytes if raw.type == 0 else extent.num_bytes
            if start < previous or not length or start > self.size:
                raise ValueError("Invalid or overlapping file extents")
            if raw.type == 0 and not raw.compression and len(loc.data) < 21 + length:
                raise ValueError("Truncated inline file data")
            if raw.type != 0 and not raw.compression and extent.disk_bytenr and extent.offset + length > extent.disk_num_bytes:
                raise ValueError("File extent exceeds its disk range")
            self.extents.append((start, min(length, self.size - start), loc, extent))
            previous = start + length
        self.view = ByteView(view_id, f"File content (root {root_id}, inode {inode})", self.size)

    def read(self, offset, length):
        check_span(offset, length, self.size)
        end = offset + length
        position = offset
        segments = []
        mappings = []
        diagnostics = []
        validation = []
        for start, count, loc, extent in self.extents:
            stop = min(start + count, end)
            if stop <= position or start >= end:
                continue
            if position < start:
                span = DataSpan(self.id, position, start - position)
                segments.append((span, bytes(span.length)))
                mappings.append(ByteMapping(span, "synthetic", transform="Sparse zero range"))
                position = start
            size = stop - position
            span = DataSpan(self.id, position, size)
            if extent.type == 2 or (extent.type != 0 and not extent.disk_bytenr):
                segments.append((span, bytes(size)))
                mappings.append(ByteMapping(span, "synthetic", transform="Preallocated or sparse zero range"))
            else:
                try:
                    if extent.encryption or extent.other_encoding:
                        raise ValueError("Encrypted or encoded content is unavailable")
                    if extent.compression:
                        data, ranges, checked = self.backend.decoded_extent(loc, extent, self.checksum_enabled)
                        at = (0 if extent.type == 0 else extent.offset) + position - start
                        if at + size > len(data):
                            raise ValueError("Decoded file range exceeds its extent")
                        segments.append((span, data[at:at + size]))
                        algorithm = {1: "zlib", 2: "LZO", 3: "Zstandard"}.get(extent.compression, "unknown")
                        mappings.append(ByteMapping(span, "contributing", ranges, f"{algorithm} decompression"))
                    elif extent.type == 0:
                        logical = loc.logical + 21 + position - start
                        ranges = self.backend.ranges(logical, size, loc.leaf)
                        data = b"".join(self.backend.sources.read_at(r.source_id, r.offset, r.length) for r in ranges)
                        segments.append((span, data))
                        mappings.append(ByteMapping(span, "exact", ranges))
                        checked = (Diagnostic("metadata_verified", "Inline content is protected by the verified metadata checksum", "info"),)
                    else:
                        logical = extent.disk_bytenr + extent.offset + position - start
                        data, ranges, checked = self.backend.read_data(logical, size, self.checksum_enabled)
                        segments.append((span, data))
                        mappings.append(ByteMapping(span, "exact", ranges))
                    validation.extend(checked)
                except (ValueError, EOFError, OSError) as exc:
                    self.backend.stream.check_active()
                    mappings.append(ByteMapping(span, "unavailable", transform=str(exc)))
                    diagnostics.append(str(exc))
                    validation.append(Diagnostic("checksum_mismatch" if "checksum mismatch" in str(exc).lower() else "unavailable", str(exc), "error"))
            position = stop
        if position < end:
            span = DataSpan(self.id, position, end - position)
            segments.append((span, bytes(span.length)))
            mappings.append(ByteMapping(span, "synthetic", transform="Sparse zero range"))
        return ViewRead(tuple(segments), tuple(mappings), tuple(dict.fromkeys(diagnostics)), validation)


class BtrfsExtentView:
    def __init__(self, backend, root, inode, offset, view_id):
        self.backend = backend
        self.loc = backend.find(root, inode, 108, offset)
        from dissect.btrfs.c_btrfs import c_btrfs
        header = c_btrfs.btrfs_file_extent_item_inline(self.loc.data)
        self.extent = header if header.type == 0 else c_btrfs.btrfs_file_extent_item_reg(self.loc.data)
        if self.extent.type not in (0, 1) or not self.extent.compression:
            raise ValueError("Structure is not a compressed file extent")
        self.checksum_enabled = not c_btrfs.btrfs_inode_item(backend.find(root, inode, 1).data).flags & 1
        diagnostics = ()
        size = self.extent.ram_bytes
        try:
            size = len(backend.decoded_extent(self.loc, self.extent, self.checksum_enabled)[0])
        except (ValueError, EOFError, OSError) as exc:
            backend.stream.check_active()
            diagnostics = (str(exc),)
        self.view = ByteView(view_id, f"Decoded extent at file byte {offset}", size, "decoded_extent", diagnostics)

    def read(self, offset, length):
        check_span(offset, length, self.view.size)
        span = DataSpan(self.view.id, offset, length)
        try:
            data, ranges, validation = self.backend.decoded_extent(self.loc, self.extent, self.checksum_enabled)
            algorithm = {1: "zlib", 2: "LZO", 3: "Zstandard"}.get(self.extent.compression, "unknown")
            return ViewRead(((span, data[offset:offset + length]),), (ByteMapping(span, "contributing", ranges, f"{algorithm} decompression"),), validation=validation)
        except (ValueError, EOFError, OSError) as exc:
            self.backend.stream.check_active()
            return ViewRead(mappings=(ByteMapping(span, "unavailable", transform=str(exc)),), diagnostics=(str(exc),),
                            validation=(Diagnostic("unavailable", str(exc), "error"),))
