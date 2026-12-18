class UnknownSourceError(KeyError):
    pass


class SourceInfo:
    def __init__(self, id, label, size, details="", status="Available"):
        if not isinstance(id, str) or not id or not isinstance(label, str) or not label:
            raise ValueError("Source id and label must be nonempty strings")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError("Source size must be a nonnegative integer")
        self.id = id
        self.label = label
        self.size = size
        self.details = details
        self.status = status


class SourceRequirement:
    def __init__(self, id, kind, label, details=""):
        self.id = id
        self.kind = kind
        self.label = label
        self.details = details


class SourceSet:
    def __init__(self, source_id, reader=None):
        entries = source_id
        if reader is not None:
            entries = ((SourceInfo(entries, entries, reader.size), reader),)
        self._entries = {}
        for info, source_reader in entries:
            if not isinstance(info, SourceInfo) or info.id in self._entries or info.size != source_reader.size:
                raise ValueError("Invalid or duplicate image source")
            self._entries[info.id] = (info, source_reader)
        if not self._entries or len(self._entries) > 16:
            raise ValueError("Provide between 1 and 16 image sources")
        self.source_ids = tuple(self._entries)

    def info(self, source_id):
        self._check_id(source_id)
        return self._entries[source_id][0]

    def subset(self, source_ids):
        source_ids = tuple(source_ids)
        if len(set(source_ids)) != len(source_ids):
            raise ValueError("Duplicate source in selection")
        for source_id in source_ids:
            self._check_id(source_id)
        return SourceSet(self._entries[source_id] for source_id in source_ids)

    def size_of(self, source_id):
        self._check_id(source_id)
        return self._entries[source_id][1].size

    def read_at(self, source_id, offset, length):
        self._check_id(source_id)
        return self._entries[source_id][1].read_at(offset, length)

    def _check_id(self, source_id):
        if source_id not in self._entries:
            raise UnknownSourceError(source_id)
