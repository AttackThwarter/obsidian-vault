import atexit
import contextlib
import ctypes
import ctypes.util
import logging
import sys
import threading
import weakref
from types import TracebackType
from typing import Literal, Optional, Type

logger = logging.getLogger(__name__)

_os_type = sys.platform
_lock_registry_guard = threading.Lock()

if _os_type == "win32":
    _kernel32 = ctypes.windll.kernel32
    _VirtualLock = _kernel32.VirtualLock
    _VirtualLock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _VirtualLock.restype = ctypes.c_int
    _VirtualUnlock = _kernel32.VirtualUnlock
    _VirtualUnlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _VirtualUnlock.restype = ctypes.c_int
    _GetLastError = _kernel32.GetLastError
elif _os_type.startswith("linux") or _os_type == "darwin":
    _libc_name = ctypes.util.find_library("c") or (
        "libc.dylib" if _os_type == "darwin" else "libc.so.6"
    )
    _libc = ctypes.CDLL(_libc_name, use_errno=True)
    _mlock = _libc.mlock
    _mlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _mlock.restype = ctypes.c_int
    _munlock = _libc.munlock
    _munlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _munlock.restype = ctypes.c_int
else:
    raise RuntimeError(f"Unsupported Operating System: {_os_type}")

# -----------------------------------------------------------------------------
# Global Registry for Emergency & Panic Cleanup (WeakSet prevents leaks)
# -----------------------------------------------------------------------------

_active_buffers: "weakref.WeakSet[SecureBuffer]" = weakref.WeakSet()


def wipe_all_buffers() -> int:
    """
    Immediately zero-out and unlock all active SecureBuffers in RAM.
    Used by Panic/Lock button, Auto-Lock timer, crash hooks, and atexit.
    Returns the number of buffers wiped.
    """
    with _lock_registry_guard:
        buffers = list(_active_buffers)
        _active_buffers.clear()

    wiped = 0
    for buf in buffers:
        with contextlib.suppress(Exception):
            buf.zero_out()
            buf._unlock_memory()
            wiped += 1
    return wiped


def active_buffer_count() -> int:
    """Returns the count of currently active SecureBuffers in memory."""
    with _lock_registry_guard:
        return len(_active_buffers)


def _emergency_cleanup() -> None:
    """Cleans up all active SecureBuffers on program exit."""
    wipe_all_buffers()


atexit.register(_emergency_cleanup)


class SecureBuffer:
    """
    Memory-locked buffer for sensitive cryptographic material (passwords, keys).
    Locks RAM pages against swapping and overwrites memory with zeros on cleanup.

    Note on Python runtime limitations:
    CPython manages `bytes` and `str` objects as immutable heap allocations that
    cannot be reliably zeroed in place. Prefer `.view()` (memoryview) when
    passing buffer contents to C-backed crypto APIs to avoid extra heap copies.
    """

    def __init__(self, sensitive_data: bytes | bytearray | memoryview | str) -> None:
        if isinstance(sensitive_data, str):
            raw_bytes = sensitive_data.encode("utf-8")
        elif isinstance(sensitive_data, (bytearray, memoryview)):
            raw_bytes = bytes(sensitive_data)
        else:
            raw_bytes = sensitive_data

        self._size: int = len(raw_bytes)
        self._buffer = ctypes.create_string_buffer(raw_bytes, self._size)
        self._address: int = ctypes.addressof(self._buffer)
        self._locked: bool = False
        self._wiped: bool = False
        self._lock_error: Optional[int] = None

        self._lock_memory()

        with _lock_registry_guard:
            _active_buffers.add(self)

    def _lock_memory(self) -> None:
        if self._size == 0:
            return
        success = False
        try:
            if _os_type == "win32":
                if _VirtualLock(self._address, self._size) != 0:
                    success = True
                else:
                    self._lock_error = int(_GetLastError())
                    logger.warning(
                        "VirtualLock failed for SecureBuffer (size=%d, winerr=%d)",
                        self._size,
                        self._lock_error,
                    )
            else:
                ctypes.set_errno(0)
                if _mlock(self._address, self._size) == 0:
                    success = True
                else:
                    self._lock_error = int(ctypes.get_errno())
                    logger.warning(
                        "mlock failed for SecureBuffer (size=%d, errno=%d)",
                        self._size,
                        self._lock_error,
                    )
        except Exception:
            success = False
        self._locked = success

    def _unlock_memory(self) -> None:
        if not self._locked:
            return
        with contextlib.suppress(Exception):
            if _os_type == "win32":
                _VirtualUnlock(self._address, self._size)
            else:
                _munlock(self._address, self._size)
        self._locked = False

    def zero_out(self) -> None:
        """Overwrites the underlying C buffer memory with zeros."""
        if not self._wiped:
            if self._size > 0:
                ctypes.memset(self._address, 0, self._size)
            self._wiped = True

    def close(self) -> None:
        """Explicitly zeros out, unlocks, and unregisters this buffer."""
        self.zero_out()
        self._unlock_memory()
        with _lock_registry_guard:
            _active_buffers.discard(self)

    def __enter__(self) -> "SecureBuffer":
        return self

    def __exit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[TracebackType],
    ) -> Literal[False]:
        self.close()
        return False

    def __len__(self) -> int:
        return self._size

    @property
    def is_locked(self) -> bool:
        return self._locked

    @property
    def lock_error(self) -> Optional[int]:
        return self._lock_error

    @property
    def is_wiped(self) -> bool:
        return self._wiped

    def view(self) -> memoryview:
        """Returns a zero-copy read-only memoryview over the locked C buffer."""
        if self._wiped:
            raise ValueError("SecureBuffer has already been wiped.")
        return memoryview(self._buffer).cast("B")

    @property
    def value(self) -> bytes:
        if self._wiped:
            raise ValueError("SecureBuffer has already been wiped.")
        return self._buffer.raw

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.close()
