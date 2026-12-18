import io
from threading import Event
from time import monotonic


class SourceFile(io.RawIOBase):
    def __init__(self, sources, source_id, budget=None):
        super().__init__()
        self.sources = sources
        self.source_id = source_id
        self.size = sources.size_of(source_id)
        self.position = 0
        self.cancelled = Event()
        self.budget = budget or self
        self.reset_budget(128 * 1024 * 1024)

    def reset_budget(self, amount=32 * 1024 * 1024):
        self.remaining = amount
        self.deadline = monotonic() + 30

    def check_active(self):
        if self.closed or self.budget.closed or self.budget.cancelled.is_set():
            raise ValueError("Image request cancelled or closed")
        if monotonic() > self.budget.deadline:
            raise ValueError("Image request time limit exceeded")

    def readable(self):
        return not self.closed

    def seekable(self):
        return not self.closed

    def tell(self):
        self.check_active()
        return self.position

    def seek(self, offset, whence=0):
        self.check_active()
        if isinstance(offset, bool) or not isinstance(offset, int) or whence not in (0, 1, 2):
            raise ValueError("Invalid seek")
        position = (0, self.position, self.size)[whence] + offset
        if not 0 <= position <= self.size:
            raise ValueError("Seek outside image")
        self.position = position
        return position

    def read(self, size=-1):
        self.check_active()
        if isinstance(size, bool) or not isinstance(size, int) or size < -1:
            raise ValueError("Invalid read size")
        if size == -1:
            size = self.size - self.position
        if size > 1024 * 1024:
            raise ValueError("Read exceeds 1 MiB")
        size = min(size, self.size - self.position)
        if size > self.budget.remaining:
            raise ValueError("Image request read budget exceeded")
        self.budget.remaining -= size
        data = self.sources.read_at(self.source_id, self.position, size)
        self.position += len(data)
        return data

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)
