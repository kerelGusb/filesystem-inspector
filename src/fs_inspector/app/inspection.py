from pathlib import Path
from threading import RLock

from fs_inspector.core.discovery import discover_plugins
from fs_inspector.core.image_reader import FileImageReader
from fs_inspector.core.plugin_api import ProbeLimits
from fs_inspector.core.sources import SourceSet


class ImageOpenError(ValueError):
    pass


class InspectionError(ValueError):
    pass


class OpenedImage:
    def __init__(self, path, plugin_name, source_id, root_nodes, contexts=(), context_id=None, namespace_roots=()):
        self.path = path
        self.plugin_name = plugin_name
        self.source_id = source_id
        self.root_nodes = root_nodes
        self.contexts = contexts
        self.context_id = context_id
        self.namespace_roots = namespace_roots


class InspectionController:
    def __init__(self):
        self._reader = None
        self._sources = None
        self._session = None
        self._lock = RLock()
        self._contexts = ()
        self.context_id = None

    def open_image(self, path):
        self.close()
        image_path = Path(path)
        try:
            reader = FileImageReader(image_path)
        except OSError as exc:
            raise ImageOpenError(f"Cannot open image {image_path}: {exc}") from exc

        session = None
        try:
            sources = SourceSet("image", reader)
            discovery = discover_plugins()
            reasons = [diagnostic.message for diagnostic in discovery.diagnostics]
            supported = []
            metadata_only = []
            for plugin in discovery.plugins:
                try:
                    result = plugin.probe(sources, ProbeLimits())
                except Exception as exc:
                    reasons.append(f"{plugin.descriptor.name} probe failed: {exc}")
                    continue
                reasons.extend(result.diagnostics)
                for candidate in result.candidates:
                    if candidate.status == "supported":
                        supported.append((plugin, candidate))
                    else:
                        reasons.extend(candidate.diagnostics)
                        if candidate.status in ("partial", "needs_sources") and "metadata_only" in candidate.open_modes:
                            metadata_only.append((plugin, candidate))

            if not supported:
                supported = metadata_only
            if not supported:
                detail = "; ".join(reasons) or "no installed plugin recognized the image"
                raise ImageOpenError(f"Cannot inspect {image_path.name}: {detail}")
            if len(supported) != 1:
                raise ImageOpenError(
                    f"Several filesystem plugins matched {image_path.name}; "
                    "automatic selection is unavailable in this prototype"
                )

            plugin, candidate = supported[0]
            options = {} if candidate.status == "supported" else {"mode": "metadata_only"}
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
            self._reader = reader
            self._sources = sources
            self._session = session
            self._contexts = contexts
            self.context_id = context_id
            return OpenedImage(image_path, plugin.descriptor.name, sources.source_ids[0], nodes, contexts, context_id, namespace)
        except Exception as exc:
            try:
                if session is not None:
                    session.close()
            finally:
                reader.close()
            if isinstance(exc, ImageOpenError):
                raise
            raise ImageOpenError(f"Cannot inspect image {image_path}: {exc}") from exc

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
            session, reader = self._session, self._reader
            self._session = None
            self._reader = None
            self._sources = None
            self._contexts = ()
            self.context_id = None
            try:
                if session is not None:
                    session.close()
            finally:
                if reader is not None:
                    reader.close()
