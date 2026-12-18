from fs_inspector.core.models import _nonempty


def check_span(offset, length, size):
    for value in (offset, length):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("Byte coordinates must be nonnegative integers")
    if offset > size or length > size - offset:
        raise ValueError("Byte range exceeds view size")
    if length > 1024 * 1024:
        raise ValueError("Byte request exceeds 1 MiB")


class ByteView:
    def __init__(self, id, label, size, kind="logical_file", diagnostics=()):
        _nonempty(id, "view id")
        _nonempty(label, "view label")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError("View size must be a nonnegative integer")
        self.id = id
        self.label = label
        self.size = size
        self.kind = kind
        self.diagnostics = diagnostics


class PhysicalLocation:
    def __init__(self, label, ranges=(), status="Not verified"):
        self.label = label
        self.ranges = tuple(ranges)
        self.status = status


class DataSpan:
    def __init__(self, view_id, offset, length):
        _nonempty(view_id, "view id")
        if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in (offset, length)):
            raise ValueError("Invalid view span")
        self.view_id = view_id
        self.offset = offset
        self.length = length


class ByteMapping:
    def __init__(self, span, kind, source_ranges=(), transform="", copy_id=None):
        if kind not in ("exact", "contributing", "synthetic", "unavailable"):
            raise ValueError("Invalid mapping kind")
        if kind == "exact" and sum(r.length for r in source_ranges) != span.length:
            raise ValueError("Exact mapping lengths do not match")
        self.span = span
        self.kind = kind
        self.source_ranges = source_ranges
        self.transform = transform
        self.copy_id = copy_id


class ViewRead:
    def __init__(self, segments=(), mappings=(), diagnostics=(), validation=()):
        for span, data in segments:
            if len(data) != span.length:
                raise ValueError("View segment length does not match")
        self.segments = segments
        self.mappings = mappings
        self.diagnostics = diagnostics
        self.validation = tuple(validation)
