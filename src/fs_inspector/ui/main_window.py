from concurrent.futures import ThreadPoolExecutor
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction, QBrush, QColor
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHeaderView,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QSplitter,
    QStyle,
    QTableWidget,
    QTableWidgetItem,
    QTreeWidget,
    QTreeWidgetItem,
    QTreeWidgetItemIterator,
    QVBoxLayout,
    QWidget,
)

from fs_inspector.app.inspection import ImageOpenError, InspectionController, InspectionError
from fs_inspector.core.models import Link, NodeRef
from fs_inspector.core.namespace import NamespaceEntry, ref_key
from fs_inspector.ui.hex_view import HexView


REF_ROLE = Qt.ItemDataRole.UserRole
CURSOR_ROLE = Qt.ItemDataRole.UserRole.value + 1
LOADED_ROLE = Qt.ItemDataRole.UserRole.value + 2
CYCLE_ROLE = Qt.ItemDataRole.UserRole.value + 3
LINK_ROLE = Qt.ItemDataRole.UserRole.value + 4
ENTRY_ROLE = Qt.ItemDataRole.UserRole.value + 5
LINK_PAGE_SIZE = 64
PAGINATION_HINT = "The related file is on a later page. Choose Show more to reveal it."


class _PendingOpen:
    def __init__(self, controller, future):
        self.controller = controller
        self.future = future


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self._controller = InspectionController()
        self._fields = ()
        self._open_executor = None
        self._pending_open = None
        self._request_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="inspection")
        self._requests = {}
        self._epoch = 0
        self._request_poll = QTimer(self)
        self._request_poll.setInterval(20)
        self._request_poll.timeout.connect(self._finish_requests)
        self._current_ranges = ()
        self._node_ranges = ()
        self._node_views = ()
        self._active_view = None
        self._shown_node = None
        self._tree_menu = None
        self._pending_reveal = None
        self._pending_files_reveal = None
        self._related_file_refs = set()
        self._syncing_files = False
        self._expand_structure_target = False
        self._namespace_available = False
        self._open_poll = QTimer(self)
        self._open_poll.setInterval(20)
        self._open_poll.timeout.connect(self._finish_pending_open)
        self.setWindowTitle("Filesystem Inspector")
        self.resize(1440, 900)

        self.open_action = QAction("Open image…", self)
        self.open_action.setShortcut("Ctrl+O")
        self.open_action.triggered.connect(self._choose_image)
        file_menu = self.menuBar().addMenu("File")
        file_menu.addAction(self.open_action)
        toolbar = self.addToolBar("Image")
        toolbar.addAction(self.open_action)
        self.navigation = QTreeWidget(self)
        self.navigation.setHeaderLabel("Filesystem structures")
        self.navigation.headerItem().setToolTip(0, "On-disk structures and their references")
        self.navigation.currentItemChanged.connect(self._navigation_changed)
        self.navigation.itemExpanded.connect(self._item_expanded)
        self.navigation.itemActivated.connect(self._item_activated)
        self.navigation.itemClicked.connect(self._item_activated)
        self.navigation.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.navigation.customContextMenuRequested.connect(self._show_tree_menu)
        self.file_tree = QTreeWidget(self)
        self.file_tree.setHeaderLabel("Files and folders")
        self.file_tree.headerItem().setToolTip(0, "Files and directories reconstructed from filesystem records")
        self.file_tree.currentItemChanged.connect(self._file_selected)
        self.file_tree.itemExpanded.connect(self._file_expanded)
        self.file_tree.itemActivated.connect(self._file_activated)
        self.file_tree.itemClicked.connect(self._file_activated)

        self.field_table = QTableWidget(0, 4, self)
        self.field_table.setHorizontalHeaderLabels(("Field", "Value", "Offset", "Bytes"))
        self.field_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.field_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.field_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.field_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )
        self.field_table.horizontalHeader().setStretchLastSection(True)
        self.field_table.itemSelectionChanged.connect(self._field_selected)
        self.diagnostic_label = QLabel(self)
        self.diagnostic_label.setWordWrap(True)
        self.diagnostic_label.setStyleSheet(
            "QLabel { background: #FFF0C2; color: #402C00; padding: 6px; }"
        )
        self.diagnostic_label.hide()
        details = QWidget(self)
        details_layout = QVBoxLayout(details)
        details_layout.setContentsMargins(0, 0, 0, 0)
        self.relationship_label = QLabel("Select a file or structure to see its relationship to the other view", self)
        self.relationship_label.setWordWrap(True)
        details_layout.addWidget(self.relationship_label)
        details_layout.addWidget(self.diagnostic_label)
        details_layout.addWidget(self.field_table, 1)

        self.bytes_selector = QComboBox(self)
        self.bytes_selector.addItem("Physical bytes", None)
        self.bytes_selector.currentIndexChanged.connect(self._bytes_changed)
        details_layout.addWidget(self.bytes_selector)
        self.bytes_selector.hide()
        self.location_selector = QComboBox(self)
        self.location_selector.setToolTip("Physical segments of the selected structure or field")
        self.location_selector.currentIndexChanged.connect(self._location_changed)
        details_layout.addWidget(self.location_selector)
        self.location_selector.hide()

        self.hex_view = HexView(
            lambda source_id, offset, length: self._controller.read_at(source_id, offset, length),
            lambda source_id: self._controller.size_of(source_id),
            self,
        )
        self.hex_view.read_failed.connect(self._show_error)
        self.hex_view.view_page_requested.connect(self._load_view_page)
        left_panes = QSplitter(Qt.Orientation.Horizontal, self)
        left_panes.addWidget(self.file_tree)
        left_panes.addWidget(self.navigation)
        left_panes.setSizes((360, 420))
        right_panes = QSplitter(Qt.Orientation.Vertical, self)
        right_panes.addWidget(details)
        right_panes.addWidget(self.hex_view)
        right_panes.setSizes((500, 300))
        panes = QSplitter(Qt.Orientation.Horizontal, self)
        panes.addWidget(left_panes)
        panes.addWidget(right_panes)
        panes.setSizes((780, 660))
        panes.setStretchFactor(0, 3)
        panes.setStretchFactor(1, 2)
        self.setCentralWidget(panes)
        self.statusBar().showMessage("Open an image to inspect it")

    def _choose_image(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open filesystem image")
        if path:
            self.open_image_async(path)

    def open_image_async(self, path):
        self.close_image()
        if self._open_executor is None:
            self._open_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="image-open")
        controller = InspectionController()
        future = self._open_executor.submit(controller.open_image, path)
        self._pending_open = _PendingOpen(controller, future)
        self.statusBar().showMessage(f"Opening image: {path}")
        self._open_poll.start()

    def _finish_pending_open(self):
        pending = self._pending_open
        if pending is None or not pending.future.done():
            return
        self._pending_open = None
        self._open_poll.stop()
        try:
            opened = pending.future.result()
        except Exception as exc:
            pending.controller.close()
            message = str(exc) if isinstance(exc, ImageOpenError) else f"Cannot open image: {exc}"
            self.statusBar().showMessage(message)
            QMessageBox.warning(self, "Cannot open image", message)
            return
        self._controller = pending.controller
        self._display_opened(opened)

    def _cancel_pending_open(self):
        pending = self._pending_open
        if pending is None:
            return
        self._pending_open = None
        self._open_poll.stop()
        pending.future.cancel()
        pending.future.add_done_callback(lambda _future: pending.controller.close())

    def open_image(self, path):
        self.close_image()
        try:
            opened = self._controller.open_image(path)
        except ImageOpenError as exc:
            self.setWindowTitle("Filesystem Inspector")
            self.statusBar().showMessage(str(exc))
            QMessageBox.warning(self, "Cannot open image", str(exc))
            return False

        self._display_opened(opened)
        return True

    def _display_opened(self, opened):
        self.setWindowTitle(f"Filesystem Inspector - {opened.path.name}")
        self._namespace_available = bool(opened.namespace_roots)
        labels = {c.id: c.label for c in opened.contexts}
        for entry in opened.namespace_roots:
            self._add_file_item(self.file_tree.invisibleRootItem(), entry)
        if not opened.namespace_roots:
            QTreeWidgetItem(self.file_tree, ("File view is unavailable for this plugin",)).setDisabled(True)
        self._show_roots(opened.root_nodes, labels)
        self.statusBar().showMessage(f"{opened.plugin_name}: {opened.path}")

    def _show_roots(self, nodes, labels=None):
        for node in nodes:
            label = (labels or {}).get(node.ref.context_id, "")
            title = node.title if not label or len(labels or {}) == 1 or label in node.title or node.ref.context_id == "filesystem" else f"{label} - {node.title}"
            self._add_node_item(self.navigation.invisibleRootItem(), title, node.ref, description=node.description)
        self.navigation.setCurrentItem(self.navigation.topLevelItem(0))

    def _submit(self, key, function, args, callback):
        previous = self._requests.pop(key, None)
        if previous is not None:
            previous[0].cancel()
        future = self._request_executor.submit(function, *args)
        self._requests[key] = (future, self._epoch, callback)
        self._request_poll.start()

    def _finish_requests(self):
        for key, entry in tuple(self._requests.items()):
            future, epoch, callback = entry
            if not future.done():
                continue
            if self._requests.get(key) is not entry:
                continue
            self._requests.pop(key)
            if epoch != self._epoch or future.cancelled():
                continue
            try:
                result = future.result()
            except Exception as exc:
                self._pending_reveal = None
                self._pending_files_reveal = None
                self.statusBar().showMessage(str(exc))
                self.diagnostic_label.setText(str(exc))
                self.diagnostic_label.show()
                continue
            callback(result)
        if not self._requests:
            self._request_poll.stop()

    def close_image(self):
        self._epoch += 1
        self._expand_structure_target = False
        self._namespace_available = False
        self._pending_reveal = None
        self._pending_files_reveal = None
        self._related_file_refs.clear()
        self._cancel_pending_open()
        for future, epoch, callback in self._requests.values():
            future.cancel()
        self._requests.clear()
        self._request_poll.stop()
        old = self._controller
        old.cancel()
        self._request_executor.submit(old.close)
        self._controller = InspectionController()
        self._clear_views()
        self.setWindowTitle("Filesystem Inspector")
        self.statusBar().showMessage("Open an image to inspect it")

    def _clear_views(self):
        self.file_tree.blockSignals(True)
        self.file_tree.clear()
        self.file_tree.blockSignals(False)
        self.relationship_label.setText("Select a file or structure to see its relationship to the other view")
        self.navigation.blockSignals(True)
        self.navigation.clear()
        self.navigation.blockSignals(False)
        self._clear_details()

    def _clear_details(self):
        self._close_tree_menu()
        self._shown_node = None
        for key in ("node", "view", "view_page", "related"):
            request = self._requests.pop(key, None)
            if request:
                request[0].cancel()
        self._current_ranges = ()
        self._node_ranges = ()
        self._node_views = ()
        self._active_view = None
        self.bytes_selector.blockSignals(True)
        self.bytes_selector.clear()
        self.bytes_selector.addItem("Physical bytes", None)
        self.bytes_selector.blockSignals(False)
        self.bytes_selector.hide()
        self.location_selector.hide()
        self.field_table.blockSignals(True)
        self.field_table.setRowCount(0)
        self.field_table.blockSignals(False)
        self._fields = ()
        self.diagnostic_label.clear()
        self.diagnostic_label.hide()
        self.hex_view.clear()

    def _add_node_item(
        self, parent, label, ref,
        *, target_has_links = None, before=None, description="",
    ):
        ancestor = parent
        repeats_ancestor = False
        while ancestor is not None:
            if ancestor.data(0, REF_ROLE) == ref:
                repeats_ancestor = True
                break
            ancestor = ancestor.parent()
        item = QTreeWidgetItem((f"{label} [already in path]" if repeats_ancestor else label,))
        parent.insertChild(parent.indexOfChild(before) if before is not None else parent.childCount(), item)
        item.setToolTip(0, description or label)
        item.setData(0, REF_ROLE, ref)
        if repeats_ancestor:
            item.setData(0, CYCLE_ROLE, True)
            item.setToolTip(
                0,
                "This link points to an ancestor already shown above. "
                "Select it to inspect the structure; expand the earlier item to see its links.",
            )
        elif target_has_links is False:
            item.setData(0, LOADED_ROLE, True)
        else:
            item.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
        return item

    def _item_expanded(self, item):
        if self._pending_reveal is None and isinstance(item.data(0, REF_ROLE), NodeRef):
            if self.navigation.currentItem() is item and self._namespace_available:
                self._load_related_files(item.data(0, REF_ROLE))
            else:
                self.navigation.setCurrentItem(item)
        cursor = item.data(0, CURSOR_ROLE)
        if isinstance(cursor, str):
            parent = item.parent()
            if parent is not None:
                self._load_links(parent, cursor, marker=item)
        elif (
            isinstance(item.data(0, REF_ROLE), NodeRef)
            and not item.data(0, LOADED_ROLE)
            and not item.data(0, CYCLE_ROLE)
        ):
            self._load_links(item, None)

    def _item_activated(self, item, column=0):
        if isinstance(item.data(0, CURSOR_ROLE), str):
            self._item_expanded(item)

    def _load_links(
        self, parent, cursor, *, marker = None
    ):
        ref = parent.data(0, REF_ROLE)
        if not isinstance(ref, NodeRef):
            return
        request_key = ("links", id(parent), cursor)
        if request_key in self._requests:
            return
        def display(page):
            if page.next_cursor is not None and (
                page.next_cursor == cursor or not page.links
            ):
                self._show_error("Plugin returned a non-advancing link page")
                return
            blocked = self.navigation.blockSignals(True)
            try:
                if marker is None:
                    parent.setData(0, LOADED_ROLE, True)
                for link in page.links:
                    item = self._add_node_item(parent, link.label, link.target, target_has_links=link.target_has_links, before=marker, description=link.description)
                    item.setData(0, LINK_ROLE, link)
                if page.next_cursor is not None:
                    more = marker if marker is not None else QTreeWidgetItem(parent, ("Show more",))
                    more.setData(0, CURSOR_ROLE, page.next_cursor)
                    more.setToolTip(0, f"Load up to {LINK_PAGE_SIZE} more entries")
                    more.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
                    more.setExpanded(False)
                elif marker is not None:
                    marker.setData(0, CURSOR_ROLE, None)
                    marker.setHidden(True)
                parent.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.DontShowIndicatorWhenChildless)
            finally:
                self.navigation.blockSignals(blocked)
            self._continue_reveal()
        self._submit(request_key, self._controller.list_links, (ref, cursor, LINK_PAGE_SIZE), display)

    def _navigation_changed(self, current):
        if current is None:
            return
        ref = current.data(0, REF_ROLE)
        if not isinstance(ref, NodeRef) and isinstance(current.data(0, CURSOR_ROLE), str):
            self.statusBar().showMessage("Select Show more to fetch the next page")
            return
        self._pending_reveal = None
        self._pending_files_reveal = None
        if not isinstance(ref, NodeRef):
            self._clear_details()
            return
        self._clear_details()
        self._submit("node", self._controller.get_node, (ref,), self._show_node)

    def _show_node(self, node):
        self._shown_node = node
        item = self.navigation.currentItem()
        if item is not None and item.data(0, REF_ROLE) == node.ref and node.description:
            item.setToolTip(0, node.description)
        self._update_tree_menu(node)
        self._node_ranges = node.ranges
        self._node_views = node.views
        self.bytes_selector.blockSignals(True)
        self.bytes_selector.clear()
        self.bytes_selector.addItem("Physical bytes", None)
        for view_id in node.views:
            self.bytes_selector.addItem("Logical file content (derived)", view_id)
        self.bytes_selector.blockSignals(False)
        self.bytes_selector.setVisible(bool(node.views))
        self._fields = node.fields
        self.field_table.blockSignals(True)
        self.field_table.setRowCount(len(node.fields))
        for row, field in enumerate(node.fields):
            cells = (
                field.name,
                repr(field.value) if isinstance(field.value, bytes) else str(field.value),
                self._range_offsets(field.ranges),
                self._range_lengths(field.ranges),
            )
            for column, value in enumerate(cells):
                item = QTableWidgetItem(value)
                if field.description:
                    item.setToolTip(field.description)
                self.field_table.setItem(row, column, item)
        self.field_table.clearSelection()
        self.field_table.blockSignals(False)
        self.diagnostic_label.setText("; ".join(node.diagnostics))
        self.diagnostic_label.setVisible(bool(node.diagnostics))
        self.statusBar().showMessage("; ".join(node.diagnostics) if node.diagnostics else node.title)
        self._show_ranges(node.ranges)
        if self._namespace_available:
            self._load_related_files(node.ref)

    def _show_tree_menu(self, position):
        self._close_tree_menu()
        item = self.navigation.itemAt(position)
        if item is None:
            return
        self.navigation.setCurrentItem(item)
        if self.navigation.currentItem() is not item:
            return
        menu = QMenu(self.navigation)
        action = menu.addAction("Go to snapshot counterpart")
        action.setEnabled(False)
        action.triggered.connect(lambda: self._follow_link(action.data()))
        self._tree_menu = (menu, item.data(0, REF_ROLE), action)
        menu.aboutToHide.connect(self._close_tree_menu)
        if self._shown_node is not None:
            self._update_tree_menu(self._shown_node)
        menu.popup(self.navigation.viewport().mapToGlobal(position))

    def _update_tree_menu(self, node):
        if self._tree_menu is None:
            return
        menu, ref, action = self._tree_menu
        if node.ref != ref:
            return
        links = tuple(link for link in node.actions if link.relation == "snapshot_counterpart")
        action.setEnabled(bool(links))
        if len(links) == 1:
            action.setData(links[0])
            action.setToolTip(links[0].label)
        elif links:
            submenu = QMenu(menu)
            for link in links:
                entry = submenu.addAction(link.label)
                entry.triggered.connect(lambda checked=False, target=link: self._follow_link(target))
            action.setMenu(submenu)

    def _close_tree_menu(self):
        if self._tree_menu is not None:
            menu = self._tree_menu[0]
            self._tree_menu = None
            menu.close()
            menu.deleteLater()

    def _follow_link(self, link):
        if link is None:
            return
        iterator = QTreeWidgetItemIterator(self.navigation)
        target = None
        while iterator.value() is not None:
            item = iterator.value()
            if item.data(0, REF_ROLE) == link.target:
                target = item
                break
            iterator += 1
        if target is None:
            self._pending_reveal = link
            self._continue_reveal()
            return
        parent = target.parent()
        while parent is not None:
            parent.setExpanded(True)
            parent = parent.parent()
        if self.navigation.currentItem() is target:
            self._navigation_changed(target)
        else:
            self.navigation.setCurrentItem(target)
        self.navigation.scrollToItem(target)
        if self._expand_structure_target:
            self._expand_structure_target = False
            target.setExpanded(True)

    def _continue_reveal(self):
        link = self._pending_reveal
        if link is None:
            return
        root = self.navigation.invisibleRootItem()
        parent = root
        for ref in link.path:
            item = next((parent.child(i) for i in range(parent.childCount()) if parent.child(i).data(0, REF_ROLE) == ref), None)
            if item is None:
                if parent is not root:
                    if not parent.data(0, LOADED_ROLE):
                        parent.setExpanded(True)
                        self._load_links(parent, None)
                        return
                    marker = next((parent.child(i) for i in range(parent.childCount())
                                   if isinstance(parent.child(i).data(0, CURSOR_ROLE), str)), None)
                    if marker is not None:
                        self._load_links(parent, marker.data(0, CURSOR_ROLE), marker=marker)
                        return
                self._pending_reveal = None
                self.statusBar().showMessage("Target is not reachable through the filesystem structure")
                return
            parent = item
        self._pending_reveal = None
        if parent.data(0, REF_ROLE) != link.target:
            self.statusBar().showMessage("The plugin did not provide a valid navigation path")
            return
        ancestor = parent.parent()
        while ancestor is not None:
            ancestor.setExpanded(True)
            ancestor = ancestor.parent()
        self.navigation.setCurrentItem(parent)
        self.navigation.scrollToItem(parent)
        if self._expand_structure_target:
            self._expand_structure_target = False
            parent.setExpanded(True)

    def _add_file_item(self, parent, entry, before=None):
        ancestor = parent.data(0, ENTRY_ROLE)
        if ancestor is not None and entry.structure.path and ancestor.structure.path and entry.structure.path[0] == ancestor.structure.target:
            path = ancestor.structure.path + entry.structure.path[1:]
            structure = Link(entry.structure.label, entry.structure.relation, entry.structure.target, entry.structure.target_has_links, path, entry.structure.description)
            entry = NamespaceEntry(entry.ref, entry.name, entry.kind, structure, entry.directory_ref)
        item = QTreeWidgetItem((entry.name,))
        parent.insertChild(parent.indexOfChild(before) if before is not None else parent.childCount(), item)
        item.setData(0, REF_ROLE, entry.ref)
        item.setData(0, ENTRY_ROLE, entry)
        item.setToolTip(0, f"{entry.kind}; select to reveal its metadata in the structure tree")
        icon = QStyle.StandardPixmap.SP_DirIcon if entry.kind == "directory" else QStyle.StandardPixmap.SP_FileIcon
        item.setIcon(0, self.style().standardIcon(icon))
        if entry.kind == "directory":
            ancestor_item = parent
            while ancestor_item is not None:
                previous = ancestor_item.data(0, ENTRY_ROLE)
                if previous is not None and previous.directory_ref == entry.directory_ref:
                    item.setData(0, CYCLE_ROLE, True)
                    return item
                ancestor_item = ancestor_item.parent()
            item.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
        else:
            item.setData(0, LOADED_ROLE, True)
        return item

    def _file_selected(self, item):
        if item is None or self._syncing_files:
            return
        entry = item.data(0, ENTRY_ROLE)
        if entry is not None:
            self._pending_files_reveal = None
            if self._shown_node is None or self._shown_node.ref != entry.structure.target:
                self._clear_details()
            self._follow_link(entry.structure)

    def _file_expanded(self, item):
        cursor = item.data(0, CURSOR_ROLE)
        if isinstance(cursor, str):
            self._load_namespace(item.parent(), cursor, item)
            return
        if item.data(0, ENTRY_ROLE) is not None and not item.data(0, LOADED_ROLE) and not item.data(0, CYCLE_ROLE):
            self._load_namespace(item, None)
        if not self._syncing_files and item.data(0, ENTRY_ROLE) is not None:
            self._expand_structure_target = True
            self._file_selected(item)

    def _file_activated(self, item, column=0):
        if isinstance(item.data(0, CURSOR_ROLE), str):
            self._file_expanded(item)

    def _load_namespace(self, parent, cursor, marker=None):
        entry = parent.data(0, ENTRY_ROLE)
        if entry is None:
            return
        key = ("namespace", id(parent), cursor)
        if key in self._requests:
            return
        def display(page):
            if page.next_cursor is not None and page.next_cursor == cursor:
                self.relationship_label.setText("Cannot continue: the plugin returned the same directory cursor")
                return
            blocked = self.file_tree.blockSignals(True)
            try:
                if marker is None:
                    parent.setData(0, LOADED_ROLE, True)
                for child in page.entries:
                    self._add_file_item(parent, child, before=marker)
                if page.next_cursor is not None:
                    more = marker if marker is not None else QTreeWidgetItem(parent, ("Show more",))
                    more.setData(0, CURSOR_ROLE, page.next_cursor)
                    more.setToolTip(0, f"Load up to {LINK_PAGE_SIZE} more entries")
                    more.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
                    more.setExpanded(False)
                elif marker is not None:
                    marker.setData(0, CURSOR_ROLE, None)
                    marker.setHidden(True)
                parent.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.DontShowIndicatorWhenChildless)
            finally:
                self.file_tree.blockSignals(blocked)
            self._mark_related_files()
            self._continue_files_reveal()
        self._submit(key, self._controller.list_namespace, (entry.ref, cursor, LINK_PAGE_SIZE), display)

    def _load_related_files(self, ref):
        def display(result):
            if self._shown_node is None or self._shown_node.ref != ref:
                return
            self._related_file_refs = {ref_key(link.target) for link in result.links}
            self._mark_related_files()
            count = len(result.links)
            message = f"Related files or folders: {count}. Matching entries are marked in blue." if count else "No file or folder link is available for this structure."
            if not result.complete:
                message += "; indexing directories…"
            if result.diagnostics:
                message += ". " + "; ".join(result.diagnostics)
            self.relationship_label.setText(message)
            current = self.file_tree.currentItem()
            current_ref = current.data(0, REF_ROLE) if current is not None else None
            already_visible = isinstance(current_ref, NodeRef) and ref_key(current_ref) in self._related_file_refs
            if already_visible:
                entry = current.data(0, ENTRY_ROLE)
                structure = self.navigation.currentItem()
                if entry is not None and entry.kind == "directory" and structure is not None and structure.isExpanded():
                    self._syncing_files = True
                    try:
                        current.setExpanded(True)
                    finally:
                        self._syncing_files = False
            if result.links and not already_visible:
                common = list(result.links[0].path)
                for link in result.links[1:]:
                    common = common[:next((i for i, pair in enumerate(zip(common, link.path)) if pair[0] != pair[1]), min(len(common), len(link.path)))]
                if count == 1 and not result.complete:
                    common = common[:-1]
                if common:
                    target = Link("Related namespace entries", "namespace", common[-1], True, common)
                    self._pending_files_reveal = (target, count == 1 and result.complete)
                    self._continue_files_reveal()
            if not result.complete:
                self._submit("related", self._controller.locate_namespace, (ref,), display)
        self._submit("related", self._controller.locate_namespace, (ref,), display)

    def _mark_related_files(self):
        current = self.file_tree.currentItem()
        if current is not None:
            ref = current.data(0, REF_ROLE)
            if isinstance(ref, NodeRef) and ref_key(ref) not in self._related_file_refs:
                self.file_tree.setCurrentItem(None)
        iterator = QTreeWidgetItemIterator(self.file_tree)
        while iterator.value() is not None:
            item = iterator.value()
            ref = item.data(0, REF_ROLE)
            matched = isinstance(ref, NodeRef) and ref_key(ref) in self._related_file_refs
            item.setBackground(0, QBrush(QColor("#D6EAF8")) if matched else QBrush())
            iterator += 1

    def _continue_files_reveal(self):
        if self._pending_files_reveal is None:
            return
        link, select = self._pending_files_reveal
        root = self.file_tree.invisibleRootItem()
        parent = root
        for ref in link.path:
            item = next((parent.child(i) for i in range(parent.childCount()) if parent.child(i).data(0, REF_ROLE) == ref), None)
            if item is None:
                if parent is not root:
                    if not parent.data(0, LOADED_ROLE):
                        self._load_namespace(parent, None)
                        return
                    marker = next((parent.child(i) for i in range(parent.childCount()) if isinstance(parent.child(i).data(0, CURSOR_ROLE), str)), None)
                    if marker is not None:
                        if PAGINATION_HINT not in self.relationship_label.text():
                            self.relationship_label.setText(self.relationship_label.text() + " " + PAGINATION_HINT)
                        self._syncing_files = True
                        try:
                            ancestor = parent
                            while ancestor is not None and ancestor is not root:
                                ancestor.setExpanded(True)
                                ancestor = ancestor.parent()
                            self.file_tree.scrollToItem(marker)
                        finally:
                            self._syncing_files = False
                        return
                self._pending_files_reveal = None
                return
            parent = item
        self._pending_files_reveal = None
        self.relationship_label.setText(self.relationship_label.text().replace(" " + PAGINATION_HINT, ""))
        self._syncing_files = True
        try:
            entry = parent.data(0, ENTRY_ROLE)
            current = self.navigation.currentItem()
            expand_directory = entry is not None and entry.kind == "directory" and current is not None and current.isExpanded()
            ancestor = parent if not select or expand_directory else parent.parent()
            while ancestor is not None and ancestor is not root:
                ancestor.setExpanded(True)
                ancestor = ancestor.parent()
            if select:
                self.file_tree.setCurrentItem(parent)
            self.file_tree.scrollToItem(parent)
        finally:
            self._syncing_files = False

    def _show_ranges(self, ranges):
        self._active_view = None
        self._current_ranges = ranges
        self.location_selector.blockSignals(True)
        self.location_selector.clear()
        for span in ranges:
            self.location_selector.addItem(f"{span.source_id}: 0x{span.offset:X}, {span.length} bytes")
        self.location_selector.blockSignals(False)
        self.location_selector.setVisible(len(ranges) > 1)
        selected = tuple(span for span in ranges if span.source_id == ranges[0].source_id) if ranges else ()
        self.hex_view.show_ranges(selected, highlight=True)

    def _location_changed(self, index):
        if 0 <= index < len(self._current_ranges):
            span = self._current_ranges[index]
            ranges = (span,) + tuple(r for i, r in enumerate(self._current_ranges) if i != index and r.source_id == span.source_id)
            self.hex_view.show_ranges(ranges, highlight=True)

    def _bytes_changed(self, index):
        for key in ("view", "view_page"):
            request = self._requests.pop(key, None)
            if request:
                request[0].cancel()
        view_id = self.bytes_selector.itemData(index)
        self._active_view = view_id
        self.field_table.clearSelection()
        self.location_selector.hide()
        physical = view_id is None
        if physical:
            self._show_ranges(self._node_ranges)
        else:
            self.hex_view.clear()
            self._submit("view", self._controller.get_byte_view, (view_id,), self.hex_view.show_view)

    def _load_view_page(self, offset):
        view = self.hex_view._view
        if view is None:
            return
        count = min(self.hex_view.PAGE_SIZE, view.size - offset)
        self.hex_view.editor.clear()
        self.hex_view.previous_button.setEnabled(False)
        self.hex_view.next_button.setEnabled(False)
        def display(result):
            self.hex_view.render_view(result)
            kinds = ", ".join(dict.fromkeys(m.kind for m in result.mappings))
            message = "; ".join(result.diagnostics or view.diagnostics)
            self.statusBar().showMessage(f"Logical bytes: {kinds}. {message}")
        self._submit("view_page", self._controller.read_view, (view.id, offset, count), display)

    def _show_error(self, message):
        self.statusBar().showMessage(message)
        QMessageBox.warning(self, "Cannot inspect image", message)

    def _field_selected(self):
        selected = self.field_table.selectionModel().selectedRows()
        if not selected:
            return
        field = self._fields[selected[0].row()]
        self.bytes_selector.blockSignals(True)
        self.bytes_selector.setCurrentIndex(0)
        self.bytes_selector.blockSignals(False)
        for key in ("view", "view_page"):
            request = self._requests.pop(key, None)
            if request:
                request[0].cancel()
        if field.ranges:
            self._show_ranges(field.ranges)
            if self._current_ranges:
                self.statusBar().showMessage(
                    f"{field.name}: exact source bytes at {self._range_offsets(field.ranges)}"
                )
        else:
            self._show_ranges(())
            self.statusBar().showMessage(f"{field.name}: no exact source byte range")

    def _range_offsets(self, ranges):
        return ", ".join(f"{span.source_id}: 0x{span.offset:X}" for span in ranges)

    def _range_lengths(self, ranges):
        return ", ".join(str(span.length) for span in ranges)

    def closeEvent(self, event):
        self.close_image()
        if self._open_executor is not None:
            self._open_executor.shutdown(wait=False, cancel_futures=True)
        self._request_executor.shutdown(wait=False)
        super().closeEvent(event)
