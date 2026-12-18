import sys
import zlib

from dissect.util.hash import crc32c

from fs_inspector.core.byte_views import PhysicalLocation
from fs_inspector.core.models import Diagnostic, SourceRange


MAX_DECODED_EXTENT = 128 * 1024 * 1024
MAX_DECODED_CACHE = 64 * 1024 * 1024


def decode_data(data, compression, expected, sector_size, exact=True):
    if not 0 < expected <= MAX_DECODED_EXTENT or len(data) > MAX_DECODED_EXTENT:
        raise ValueError("Resource limit: compressed extent exceeds 128 MiB")
    if compression == 1:
        decoder = zlib.decompressobj()
        try:
            result = decoder.decompress(data, expected + 1)
        except zlib.error as exc:
            raise ValueError(f"Invalid zlib extent: {exc}") from exc
        if not decoder.eof:
            raise ValueError("Invalid, truncated or oversized zlib extent")
    elif compression == 2:
        try:
            import lzokay
        except ImportError as exc:
            raise ValueError("LZO decoder unavailable; install the project's btrfs extra") from exc
        end = int.from_bytes(data[:4], "little")
        if end < 4 or end > len(data):
            raise ValueError("Invalid LZO extent container length")
        result = bytearray()
        position = 4
        while position < end:
            if position + 4 > end:
                raise ValueError("Truncated LZO segment header")
            length = int.from_bytes(data[position:position + 4], "little")
            position += 4
            if not 0 < length <= sector_size + sector_size // 16 + 67 or position + length > end:
                raise ValueError("Invalid LZO segment length")
            try:
                part = lzokay.decompress(data[position:position + length], min(sector_size, expected - len(result)))
            except lzokay.LzokayError as exc:
                raise ValueError(f"Invalid or oversized LZO extent: {exc}") from exc
            if not part or len(result) + len(part) > expected:
                raise ValueError("LZO output exceeds the declared extent size")
            result.extend(part)
            position += length
            padding = sector_size - position % sector_size
            if padding < 4 and position < end:
                position += padding
        result = bytes(result)
    elif compression == 3:
        try:
            if sys.version_info >= (3, 14):
                from compression import zstd
            else:
                from backports import zstd
        except ImportError as exc:
            raise ValueError("Zstandard decoder unavailable; install the project's btrfs extra") from exc
        decoder = zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max: 27})
        try:
            result = decoder.decompress(data, max_length=expected + 1)
        except zstd.ZstdError as exc:
            raise ValueError(f"Invalid Zstandard extent: {exc}") from exc
        if not decoder.eof:
            raise ValueError("Invalid, truncated or oversized Zstandard extent")
    else:
        raise ValueError(f"Unsupported compression type {compression}")
    if len(result) > expected or exact and len(result) != expected:
        raise ValueError("Decoded extent size does not match ram_bytes")
    return result


def merge_ranges(ranges):
    result = []
    for span in ranges:
        if result and result[-1].source_id == span.source_id and result[-1].offset + result[-1].length == span.offset:
            previous = result.pop()
            result.append(SourceRange(span.source_id, previous.offset, previous.length + span.length))
        else:
            result.append(span)
    return tuple(result)


class BtrfsDataAccess:
    def checksum(self, logical):
        for start, data in self.checksum_records.items():
            if start <= logical < start + len(data) // 4 * self.sb.sectorsize:
                index = (logical - start) // self.sb.sectorsize * 4
                return int.from_bytes(data[index:index + 4], "little")
        try:
            cursor = self.tree(7).cursor()
        except KeyError:
            return None
        if not cursor._header.nritems:
            return None
        found = cursor.search((1 << 64) - 10, 128, logical)
        if not found:
            cursor = self.tree(7).cursor()
            cursor.last()
        elif cursor.item().key.offset > logical or cursor.item().key.type != 128:
            try:
                cursor.prev()
            except ValueError:
                return None
        item, data = cursor.get()
        if item.key.objectid != (1 << 64) - 10 or item.key.type != 128:
            return None
        start = item.key.offset
        if start % self.sb.sectorsize or len(data) % 4:
            raise ValueError("Malformed checksum record")
        if not start <= logical < start + len(data) // 4 * self.sb.sectorsize:
            return None
        self.checksum_records[start] = bytes(data)
        while len(self.checksum_records) > 64:
            self.checksum_records.popitem(last=False)
        index = (logical - start) // self.sb.sectorsize * 4
        return int.from_bytes(data[index:index + 4], "little")

    def read_data(self, logical, length, verify=True, copy=None):
        if logical < 0 or not 0 <= length <= MAX_DECODED_EXTENT:
            raise ValueError("Resource limit: invalid data read range")
        sector = self.sb.sectorsize
        end = logical + length
        position = logical // sector * sector
        parts = []
        ranges = []
        checked = 0
        unchecked = 0
        fallback = False
        while position < end:
            self.stream.check_active()
            expected = self.checksum(position) if verify else None
            copies = (copy,) if copy is not None else self.fs._logical_fh.available_copies(position)
            errors = []
            for selected in copies:
                try:
                    raw = self.fs._logical_fh.read_range(position, sector, selected)
                    if expected is not None and crc32c.crc32c(raw) != expected:
                        raise ValueError("Data checksum mismatch")
                    if expected is None:
                        unchecked += 1
                    else:
                        checked += 1
                    first = max(logical, position)
                    count = min(end, position + sector) - first
                    parts.append(raw[first - position:first - position + count])
                    ranges.extend(self.fs._logical_fh.locations(first, count, selected))
                    fallback = fallback or bool(errors)
                    break
                except (ValueError, EOFError, OSError) as exc:
                    errors.append(str(exc))
            else:
                raise ValueError(f"Unavailable data at logical address 0x{position:X}: {'; '.join(errors) or 'all device copies are missing'}")
            position += sector
        validation = []
        if checked:
            validation.append(Diagnostic("data_verified", f"CRC32C verified for {checked} data sector(s)", "info"))
        if unchecked:
            message = "Not verified: inode disables data checksums" if not verify else "Not verified: no checksum records for the requested data"
            validation.append(Diagnostic("not_verified", message))
        if fallback:
            validation.append(Diagnostic("mirror_fallback", "A device copy failed validation or reading; a valid alternate copy was used"))
        return b"".join(parts), merge_ranges(ranges), tuple(validation)

    def decoded_extent(self, loc, extent, verify=True):
        if extent.encryption or extent.other_encoding:
            raise ValueError("Encrypted or encoded extents are unsupported")
        key = (loc.leaf, loc.index, extent.generation, extent.compression)
        if key in self.decoded:
            self.decoded.move_to_end(key)
            return self.decoded[key]
        if not 0 < extent.ram_bytes <= MAX_DECODED_EXTENT:
            raise ValueError("Resource limit: decoded extent exceeds 128 MiB")
        if extent.type == 0:
            raw = loc.data[21:]
            ranges = self.ranges(loc.logical + 21, len(raw), loc.leaf)
            validation = (Diagnostic("metadata_verified", "Inline content is protected by the verified metadata checksum", "info"),)
        else:
            if not extent.disk_bytenr or not 0 < extent.disk_num_bytes <= MAX_DECODED_EXTENT:
                raise ValueError("Invalid compressed extent disk range")
            raw, ranges, validation = self.read_data(extent.disk_bytenr, extent.disk_num_bytes, verify)
        self.stream.check_active()
        data = decode_data(raw, extent.compression, extent.ram_bytes, self.sb.sectorsize, extent.type == 0)
        self.stream.check_active()
        result = (data, ranges, validation)
        if len(data) <= MAX_DECODED_CACHE:
            while self.decoded and self.decoded_bytes + len(data) > MAX_DECODED_CACHE:
                _, removed = self.decoded.popitem(last=False)
                self.decoded_bytes -= len(removed[0])
            self.decoded[key] = result
            self.decoded_bytes += len(data)
        return result

    def logical_range(self, span):
        for logical, chunk in self.fs._logical_fh.chunks:
            for stripe in chunk.stripe:
                if self.device_sources.get(stripe.devid) == span.source_id and stripe.offset <= span.offset and span.offset + span.length <= stripe.offset + chunk.length:
                    return logical + span.offset - stripe.offset, span.length
        raise ValueError("Physical range has no supported logical mapping")

    def physical_locations(self, ranges, metadata=None, verify_data=False, checksum_enabled=True):
        if not ranges:
            return ()
        logical = [self.logical_range(span) for span in ranges]
        copies = max(len(self.fs._logical_fh.chunk_at(offset).stripe) for offset, length in logical)
        locations = []
        for copy in range(copies):
            spans = []
            try:
                for offset, length in logical:
                    spans.extend(self.fs._logical_fh.locations(offset, length, copy))
                status = "Not verified for this range"
                if metadata is not None:
                    status = self.duplicate_check(metadata, self.sb.nodesize, copy)
                elif verify_data and sum(length for offset, length in logical) <= 1024 * 1024:
                    results = [diagnostic for offset, length in logical for diagnostic in self.read_data(offset, length, checksum_enabled, copy)[2]]
                    status = "; ".join(dict.fromkeys(str(diagnostic) for diagnostic in results))
                locations.append(PhysicalLocation(f"Copy {copy + 1}", spans, status))
            except (ValueError, EOFError, OSError) as exc:
                locations.append(PhysicalLocation(f"Copy {copy + 1}", spans, str(exc)))
        return tuple(locations)
