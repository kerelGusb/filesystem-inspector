from pathlib import Path
from os.path import normcase
from threading import RLock

from fs_inspector.core.discovery import discover_plugins
from fs_inspector.core.image_reader import FileImageReader
from fs_inspector.core.models import Diagnostic
from fs_inspector.core.plugin_api import ProbeLimits
from fs_inspector.core.sources import SourceInfo, SourceSet


class ImageOpenError(ValueError):
    pass


class OpeningChoice:
    def __init__(self, id, label, modes, diagnostics=()):
        self.id = id
        self.label = label
        self.modes = modes
        self.diagnostics = diagnostics


class OpeningSelectionRequired(ImageOpenError):
    def __init__(self, choices):
        super().__init__("Choose a filesystem from the supplied images")
        self.choices = tuple(choices)


class InspectionError(ValueError):
    pass


class OpenedImage:
    def __init__(self, path, plugin_name, source_id, root_nodes, contexts=(), context_id=None, namespace_roots=(),
                 paths=(), sources=(), required_sources=(), diagnostics=(), mode="normal", capabilities=(), unused_sources=()):
        self.path = path
        self.plugin_name = plugin_name
        self.source_id = source_id
        self.root_nodes = root_nodes
        self.contexts = contexts
        self.context_id = context_id
        self.namespace_roots = namespace_roots
        self.paths = tuple(paths) or (path,)
        self.sources = tuple(sources)
        self.required_sources = tuple(required_sources)
        self.diagnostics = tuple(diagnostics)
        self.mode = mode
        self.capabilities = capabilities
        self.unused_sources = tuple(unused_sources)


class InspectionController:
    def __init__(self):
        self._reader = None
        self._readers = []
        self._sources = None
        self._session = None
        self._lock = RLock()
        self._contexts = ()
        self.context_id = None

    def open_image(self, path):
        return self.open_images((path,))

    def open_images(self, paths, choice_id=None, mode=None):
        self.close()
        paths = (paths,) if isinstance(paths, (str, Path)) else tuple(paths)
        if not 1 <= len(paths) <= 16:
            raise ImageOpenError("Choose between 1 and 16 image files")
        paths = tuple(Path(path).resolve() for path in paths)
        if len({normcase(str(path)) for path in paths}) != len(paths):
            raise ImageOpenError("The same image path was supplied more than once")
        readers = []
        session = None
        try:
            entries = []
            path_by_id = {}
            for index, path in enumerate(paths):
                reader = FileImageReader(path)
                readers.append(reader)
                source_id = "image" if len(paths) == 1 else f"image:{index + 1}"
                entries.append((SourceInfo(source_id, path.name, reader.size), reader))
                path_by_id[source_id] = path
            sources = SourceSet(entries)
            discovery = discover_plugins()
            reasons = [diagnostic.message for diagnostic in discovery.diagnostics]
            available = []
            rejected = {}
            for plugin in discovery.plugins:
                groups = (sources,) if "multiple_sources" in plugin.descriptor.capabilities else tuple(sources.subset((id,)) for id in sources.source_ids)
                for group in groups:
                    try:
                        result = plugin.probe(group, ProbeLimits())
                    except Exception as exc:
                        reasons.append(f"{plugin.descriptor.name} probe failed: {exc}")
                        continue
                    reasons.extend(str(diagnostic) for diagnostic in result.diagnostics)
                    for candidate in result.candidates:
                        reasons.extend(str(diagnostic) for diagnostic in candidate.diagnostics)
                        if candidate.status not in ("supported", "partial", "needs_sources") or not candidate.open_modes:
                            for source_id in candidate.source_ids or group.source_ids:
                                rejected.setdefault(source_id, []).extend(str(diagnostic) for diagnostic in candidate.diagnostics)
                            continue
                        ids = candidate.source_ids or group.source_ids
                        selected = sources.subset(ids)
                        id = f"{plugin.descriptor.id}|{','.join(ids)}|{candidate.candidate_id}"
                        label = f"{candidate.label}: {', '.join(source_id + ' ' + path_by_id[source_id].name for source_id in ids)}"
                        choice = OpeningChoice(id, label, candidate.open_modes, candidate.diagnostics)
                        available.append((choice, plugin, candidate, selected))
            if not available:
                detail = "; ".join(reasons) or "no installed plugin recognized the image"
                raise ImageOpenError(f"Cannot inspect supplied images: {detail}")
            if choice_id is None and len(available) != 1:
                raise OpeningSelectionRequired(item[0] for item in available)
            selected = next((item for item in available if choice_id is None or item[0].id == choice_id), None)
            if selected is None:
                raise ImageOpenError("The selected filesystem is no longer available")
            choice, plugin, candidate, sources = selected
            recognized = {id for item in available for id in item[3].source_ids}
            unused = []
            unused_diagnostics = []
            for info, reader in entries:
                if info.id not in sources.source_ids:
                    status = "Not selected" if info.id in recognized else "Rejected"
                    detail = "Belongs to another filesystem candidate" if info.id in recognized else "; ".join(rejected.get(info.id, ())) or "No plugin recognized this input"
                    unused.append(SourceInfo(info.id, info.label, info.size, detail, status))
                    if status == "Rejected":
                        unused_diagnostics.append(Diagnostic("rejected_source", f"{info.label}: {detail}"))
            mode = mode or candidate.open_modes[0]
            if mode not in candidate.open_modes:
                raise ImageOpenError("The selected opening mode is unavailable")
            options = {} if mode == "normal" else {"mode": mode}
            session = plugin.open(sources, candidate.candidate_id, options)
            contexts = session.contexts()
            if not contexts or len({c.id for c in contexts}) != len(contexts):
                raise ImageOpenError("Plugin returned missing or duplicate contexts")
            context_id = session.default_context_id or contexts[0].id
            if context_id not in {c.id for c in contexts}:
                raise ImageOpenError("Plugin returned an unknown default context")
            structure_roots = getattr(session, "structure_roots", session.roots)
            refs = tuple(ref for context in contexts for ref in structure_roots(context.id))
            if not refs:
                raise ImageOpenError("The selected plugin returned no root structures")
            nodes = tuple(session.get_node(ref) for ref in refs)
            namespace = getattr(session, "namespace_roots", lambda: ())()
            selected_readers = [reader for info, reader in entries if info.id in sources.source_ids]
            for reader in readers:
                if reader not in selected_readers:
                    reader.close()
            readers = selected_readers
            self._reader = readers[0]
            self._readers = readers
            self._sources = sources
            self._session = session
            self._contexts = contexts
            self.context_id = context_id
            descriptions = getattr(session, "describe_sources", lambda: ())()
            descriptions = descriptions or tuple(sources.info(id) for id in sources.source_ids)
            selected_paths = tuple(path_by_id[id] for id in sources.source_ids)
            return OpenedImage(selected_paths[0], plugin.descriptor.name, sources.source_ids[0], nodes, contexts, context_id, namespace,
                               selected_paths, descriptions, getattr(session, "required_sources", candidate.required_sources),
                               tuple(getattr(session, "diagnostics", ())) + tuple(unused_diagnostics), mode, getattr(session, "capabilities", ()), unused)
        except Exception as exc:
            self._reader = None
            self._readers = []
            self._sources = None
            self._session = None
            self._contexts = ()
            self.context_id = None
            try:
                if session is not None:
                    session.close()
            finally:
                for reader in readers:
                    reader.close()
            if isinstance(exc, ImageOpenError):
                raise
            raise ImageOpenError(f"Cannot inspect supplied images: {exc}") from exc

    def get_node(self, ref):
        return self._request("get_node", ref)

    def list_links(self, ref, cursor, limit):
        return self._request("list_links", ref, cursor, limit)

    def list_namespace(self, ref, cursor, limit):
        return self._request("list_namespace", ref, cursor, limit)

    def locate_namespace(self, ref):
        return self._request("locate_namespace", ref)

    def get_byte_view(self, view_id):
        return self._request("get_byte_view", view_id)

    def read_view(self, view_id, offset, length):
        return self._request("read_view", view_id, offset, length)

    def get_locations(self, ref, field_index=None):
        return self._request("get_locations", ref, field_index)

    def _request(self, method, *args):
        with self._lock:
            if self._session is None:
                raise InspectionError("No image is open")
            try:
                return getattr(self._session, method)(*args)
            except (OSError, EOFError, ValueError, KeyError, NotImplementedError) as exc:
                if hasattr(args[0], "key"):
                    raise self._inspection_error("structure", args[0], exc) from exc
                key = getattr(args[0], "key", str(args[0]))
                raise InspectionError(f"Cannot inspect {key}: {exc}") from exc

    def set_context(self, context_id):
        with self._lock:
            if self._session is None or context_id not in {c.id for c in self._contexts}:
                raise InspectionError("Unknown context")
            refs = self._session.roots(context_id)
            nodes = tuple(self._session.get_node(ref) for ref in refs)
            self.context_id = context_id
            return nodes

    def cancel(self):
        session = self._session
        if session is not None:
            session.cancel()

    def _inspection_error(self, action, ref, exc):
        if isinstance(exc, EOFError):
            category = "Incomplete image data"
        elif isinstance(exc, OSError):
            category = "Image read failed"
        elif isinstance(exc, KeyError):
            category = "Unknown or stale structure reference"
        else:
            category = "Malformed or unsupported filesystem data"
        return InspectionError(f"{category} while inspecting {action} {ref.key}: {exc}")

    def size_of(self, source_id):
        if self._sources is None:
            raise RuntimeError("No image is open")
        return self._sources.size_of(source_id)

    def read_at(self, source_id, offset, length):
        if self._sources is None:
            raise RuntimeError("No image is open")
        return self._sources.read_at(source_id, offset, length)

    def close(self):
        self.cancel()
        with self._lock:
            session, readers = self._session, self._readers
            self._session = None
            self._reader = None
            self._readers = []
            self._sources = None
            self._contexts = ()
            self.context_id = None
            try:
                if session is not None:
                    session.close()
            finally:
                for reader in readers:
                    reader.close()
