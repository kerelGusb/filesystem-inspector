from fs_inspector.core.byte_views import ByteView, ByteMapping, DataSpan, ViewRead, check_span


class BtrfsFileView:
    def __init__(self, backend, root_id, inode, view_id):
        self.backend = backend
        self.root_id = root_id
        self.inode = inode
        self.id = view_id
        self.metadata = backend.find(root_id, inode, 1)
        from dissect.btrfs.c_btrfs import c_btrfs
        self.size = c_btrfs.btrfs_inode_item(self.metadata.data).size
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
        self.view = ByteView(view_id, f"File content (root {root_id}, inode {inode})", self.size,
                             diagnostics=("File data checksums are not verified in B1",))

    def read(self, offset, length):
        check_span(offset, length, self.size)
        end = offset + length
        position = offset
        segments = []
        mappings = []
        diagnostics = []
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
            if extent.compression or extent.encryption or extent.other_encoding:
                mappings.append(ByteMapping(span, "unavailable", transform="Encoded content is not decoded in B1"))
                diagnostics.append("Compressed or encoded extent: metadata is available; decoded bytes require B2")
            elif extent.type == 2 or (extent.type != 0 and not extent.disk_bytenr):
                segments.append((span, bytes(size)))
                mappings.append(ByteMapping(span, "synthetic", transform="Preallocated or sparse zero range"))
            else:
                if extent.type == 0:
                    logical = loc.logical + 21 + position - start
                    leaf = loc.leaf
                else:
                    logical = extent.disk_bytenr + extent.offset + position - start
                    leaf = None
                ranges = self.backend.ranges(logical, size, leaf)
                data = b"".join(self.backend.sources.read_at(r.source_id, r.offset, r.length) for r in ranges)
                segments.append((span, data))
                mappings.append(ByteMapping(span, "exact", ranges))
            position = stop
        if position < end:
            span = DataSpan(self.id, position, end - position)
            segments.append((span, bytes(span.length)))
            mappings.append(ByteMapping(span, "synthetic", transform="Sparse zero range"))
        return ViewRead(tuple(segments), tuple(mappings), tuple(dict.fromkeys(diagnostics)))
