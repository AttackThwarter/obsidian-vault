import ctypes
import ctypes.util
import os
import platform
import secrets
import socket
import sys
from pathlib import Path
from typing import Any, Callable, Optional

from obsidian.core.memory import wipe_all_buffers

# -----------------------------------------------------------------------------
# Anti-Forensics, Air-Gap Network Guard & Secure File Shredding
# -----------------------------------------------------------------------------

_shield_active = False
_airgap_active = False
_original_socket_connect: Optional[Callable[..., Any]] = None
_original_create_connection: Optional[Callable[..., Any]] = None

_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


class AirGapViolationError(RuntimeError):
    """Raised when outbound network access is attempted while Air-Gapped mode is active."""


def _is_loopback_address(address: Any) -> bool:
    if isinstance(address, tuple) and len(address) >= 1:
        host = str(address[0]).lower()
        return host in _LOOPBACK_HOSTS or host.startswith("127.")
    if isinstance(address, str):
        # Unix domain sockets or loopback string
        return address.startswith("/") or address.lower() in _LOOPBACK_HOSTS
    return False


def enable_airgap() -> None:
    """
    Strictly blocks all outbound non-loopback network connections at the Python socket layer.
    Localhost (127.0.0.1 / ::1) remains allowed so the offline Web UI keeps working.
    """
    global _airgap_active, _original_socket_connect, _original_create_connection
    if _airgap_active:
        return

    _original_socket_connect = socket.socket.connect
    _original_create_connection = socket.create_connection

    def _guarded_connect(self: socket.socket, address: Any) -> Any:
        if not _is_loopback_address(address):
            raise AirGapViolationError(
                f"Air-Gapped mode blocked outbound connection to: {address}"
            )
        assert _original_socket_connect is not None
        return _original_socket_connect(self, address)

    def _guarded_create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
        if not _is_loopback_address(address):
            raise AirGapViolationError(
                f"Air-Gapped mode blocked outbound connection to: {address}"
            )
        assert _original_create_connection is not None
        return _original_create_connection(address, *args, **kwargs)

    socket.socket.connect = _guarded_connect  # type: ignore[method-assign]
    socket.create_connection = _guarded_create_connection  # type: ignore[assignment]
    _airgap_active = True


def disable_airgap() -> None:
    """Restores normal socket networking."""
    global _airgap_active, _original_socket_connect, _original_create_connection
    if not _airgap_active:
        return
    if _original_socket_connect is not None:
        socket.socket.connect = _original_socket_connect  # type: ignore[method-assign]
    if _original_create_connection is not None:
        socket.create_connection = _original_create_connection  # type: ignore[assignment]
    _airgap_active = False


def is_airgapped() -> bool:
    return _airgap_active


def is_shield_active() -> bool:
    return _shield_active


def _disable_core_dumps_posix() -> None:
    """Disables core dumps via RLIMIT_CORE and Linux prctl(PR_SET_DUMPABLE, 0)."""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except Exception:
        pass

    if platform.system() == "Linux":
        try:
            libc_name = ctypes.util.find_library("c") or "libc.so.6"
            libc = ctypes.CDLL(libc_name)
            # PR_SET_DUMPABLE = 4, SUID_DUMP_DISABLE = 0
            libc.prctl(4, 0, 0, 0, 0)
        except Exception:
            pass


def _disable_error_reporting_windows() -> None:
    """Disables Windows Error Reporting (WER) dialogs to prevent MiniDump creation."""
    try:
        kernel32 = ctypes.windll.kernel32
        # SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX
        kernel32.SetErrorMode(0x0001 | 0x0002)
    except Exception:
        pass


def _secure_exception_hook(exc_type: Any, exc_value: Any, exc_traceback: Any) -> None:
    """
    Replaces default Python exception handler:
    1. Immediately zeros all active SecureBuffers in RAM.
    2. Suppresses traceback printing to avoid leaking secrets in logs.
    """
    wipe_all_buffers()
    print("\n[CRITICAL SECURITY ALERT] An unhandled exception occurred.")
    print(f"Error Type: {exc_type.__name__}")
    print("Active memory buffers wiped. Full traceback suppressed for security.")
    sys.exit(1)


def activate_shield() -> None:
    """
    Activates all anti-forensics mechanisms based on the OS.
    Should be called at program startup.
    """
    global _shield_active
    sys.excepthook = _secure_exception_hook

    current_os = platform.system()
    if current_os in ("Linux", "Darwin"):
        _disable_core_dumps_posix()
    elif current_os == "Windows":
        _disable_error_reporting_windows()

    _shield_active = True


class SecureShredder:
    """
    Securely overwrites files before deleting them to hinder forensic recovery.
    Performs multi-pass overwrite (CSPRNG bytes + zero pass), fsync, random rename, and unlink.
    """

    CHUNK_SIZE = 1024 * 1024  # 1 MB

    @classmethod
    def shred_file(cls, file_path: str | Path, passes: int = 3) -> None:
        path = Path(file_path)
        if not path.exists() or not path.is_file():
            raise FileNotFoundError(f"Cannot shred missing file: {path}")

        file_size = path.stat().st_size
        if file_size > 0:
            with open(path, "r+b", buffering=0) as f:
                for p in range(max(1, passes)):
                    f.seek(0)
                    remaining = file_size
                    is_final_zero_pass = p == passes - 1
                    while remaining > 0:
                        step = min(cls.CHUNK_SIZE, remaining)
                        if is_final_zero_pass:
                            f.write(b"\x00" * step)
                        else:
                            f.write(os.urandom(step))
                        remaining -= step
                    f.flush()
                    os.fsync(f.fileno())

        # Obfuscate filename in directory entry before unlinking
        obfuscated = path.with_name(f".{secrets.token_hex(12)}.tmp")
        try:
            path.rename(obfuscated)
            target = obfuscated
        except OSError:
            target = path

        target.unlink()

    @classmethod
    def shred_path(cls, target_path: str | Path, passes: int = 3) -> int:
        """
        Securely shreds a single file or all files inside a directory tree,
        then removes empty directories. Returns number of shredded files.
        """
        path = Path(target_path)
        if not path.exists():
            raise FileNotFoundError(f"Path not found: {path}")

        if path.is_file():
            cls.shred_file(path, passes=passes)
            return 1

        shredded = 0
        # Walk bottom-up so directories are emptied before removal
        for root, dirs, files in os.walk(path, topdown=False):
            root_path = Path(root)
            for fname in files:
                cls.shred_file(root_path / fname, passes=passes)
                shredded += 1
            for dname in dirs:
                dpath = root_path / dname
                try:
                    dpath.rmdir()
                except OSError:
                    pass
        try:
            path.rmdir()
        except OSError:
            pass
        return shredded