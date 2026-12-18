from collections import deque
from time import monotonic

from fs_inspector.core.models import Link


def ref_key(ref):
    return ref.session_id, ref.context_id, ref.key


class NamespaceEntry:
    def __init__(self, ref, name, kind, structure, directory_ref=None, scope_kind=None):
        if kind not in ("directory", "file", "symlink", "special") or not isinstance(name, str) or not name:
            raise ValueError("Invalid namespace entry name or kind")
        if structure.target.session_id != ref.session_id:
            raise ValueError("Namespace and metadata must belong to the same session")
        if scope_kind is not None and (scope_kind not in ("subvolume", "snapshot") or kind != "directory"):
            raise ValueError("Namespace scope must describe a subvolume or snapshot directory")
        self.ref = ref
        self.name = name
        self.kind = kind
        self.structure = structure
        self.directory_ref = directory_ref
        self.scope_kind = scope_kind


class NamespacePage:
    def __init__(self, entries=(), next_cursor=None):
        self.entries = tuple(entries)
        self.next_cursor = next_cursor


class NamespaceMatches:
    def __init__(self, links=(), complete=True, diagnostics=()):
        self.links = tuple(links)
        self.complete = complete
        self.diagnostics = tuple(diagnostics)


class NamespaceIndex:
    def __init__(self, session):
        self.session = session
        self.pending = deque()
        self.directories = set()
        self.owners = {}
        self.count = 0
        self.diagnostics = []
        for entry in session.namespace_roots():
            self.add(entry, (entry.ref,), entry.name)

    def add(self, entry, path, label):
        self.count += 1
        link = Link(label, "namespace", entry.ref, entry.kind == "directory", path)
        for ref in (entry.ref, entry.structure.target, entry.directory_ref):
            if ref is not None:
                matches = self.owners.setdefault(ref_key(ref), {})
                matches[ref_key(entry.ref)] = link
        if entry.directory_ref is not None and ref_key(entry.directory_ref) not in self.directories:
            self.directories.add(ref_key(entry.directory_ref))
            self.pending.append((entry.ref, path, label, None))

    def find(self, owners):
        deadline = monotonic() + 1.5
        while self.pending and monotonic() < deadline and self.count < 65536:
            ref, path, label, cursor = self.pending.popleft()
            try:
                page = self.session.list_namespace(ref, cursor, 64)
                if page.next_cursor is not None and (page.next_cursor == cursor or not page.entries):
                    raise ValueError("Namespace cursor did not advance")
                for entry in page.entries:
                    self.add(entry, path + (entry.ref,), label.rstrip("/") + "/" + entry.name)
                if page.next_cursor is not None:
                    self.pending.appendleft((ref, path, label, page.next_cursor))
            except (ValueError, KeyError, EOFError, OSError) as exc:
                if len(self.diagnostics) < 4:
                    self.diagnostics.append(f"Cannot index {label}: {exc}")
        if self.count >= 65536 and self.pending:
            self.pending.clear()
            self.diagnostics.append("Namespace index limited to 65536 entries; matches may be incomplete")
        matches = {}
        for owner in owners:
            matches.update(self.owners.get(ref_key(owner), {}))
        return NamespaceMatches(matches.values(), not self.pending, self.diagnostics)
