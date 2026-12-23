import contextlib
import ctypes
import ctypes.util
import ipaddress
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
_original_socket_connect_ex: Optional[Callable[..., Any]] = None
_original_create_connection: Optional[Callable[..., Any]] = None
_original_socket_sendto: Optional[Callable[..., Any]] = None
_original_socket_sendmsg: Optional[Callable[..., Any]] = None
_original_getaddrinfo: Optional[Callable[..., Any]] = None

_LOOPBACK_HOSTNAMES = {"localhost"}


class AirGapViolationError(RuntimeError):
    """Raised when outbound network access is attempted while Air-Gapped mode is active."""


def _is_loopback_host(host: str) -> bool:
    cleaned = host.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if not cleaned:
        return False
    if cleaned in _LOOPBACK_HOSTNAMES:
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _is_loopback_address(address: Any) -> bool:
    if isinstance(address, tuple) and len(address) >= 1:
        return _is_loopback_host(str(address[0]))
    if isinstance(address, str):
        # Unix domain sockets or explicit loopback host string
        return address.startswith("/") or _is_loopback_host(address)
    return False


def enable_airgap() -> None:
    """
    Blocks outbound non-loopback network connections at the Python socket layer
    (connect, connect_ex, create_connection, sendto, sendmsg, and DNS getaddrinfo).
    Localhost (127.0.0.1 / ::1 / localhost) remains allowed so the offline Web UI keeps working.

    Note: Python-level socket guards are defense-in-depth and do not replace
    OS-level firewall rules or physical air-gap isolation.
    """
    global _airgap_active
    global _original_socket_connect
    global _original_socket_connect_ex
    global _original_create_connection
    global _original_socket_sendto
    global _original_socket_sendmsg
    global _original_getaddrinfo

    if _airgap_active:
        return

    _original_socket_connect = socket.socket.connect
    _original_socket_connect_ex = socket.socket.connect_ex
    _original_create_connection = socket.create_connection
    _original_socket_sendto = socket.socket.sendto
    _original_socket_sendmsg = getattr(socket.socket, "sendmsg", None)
    _original_getaddrinfo = socket.getaddrinfo

    def _guarded_connect(self: socket.socket, address: Any) -> Any:
        if not _is_loopback_address(address):
            raise AirGapViolationError(
                f"Air-Gapped mode blocked outbound connection to: {address}"
            )
        if _original_socket_connect is None:
            raise RuntimeError("Original socket.connect reference missing.")
        return _original_socket_connect(self, address)

    def _guarded_connect_ex(self: socket.socket, address: Any) -> Any:
        if not _is_loopback_address(address):
            raise AirGapViolationError(
                f"Air-Gapped mode blocked outbound connect_ex to: {address}"
            )
        if _original_socket_connect_ex is None:
            raise RuntimeError("Original socket.connect_ex reference missing.")
        return _original_socket_connect_ex(self, address)

    def _guarded_create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
        if not _is_loopback_address(address):
            raise AirGapViolationError(
                f"Air-Gapped mode blocked outbound connection to: {address}"
            )
        if _original_create_connection is None:
            raise RuntimeError("Original socket.create_connection reference missing.")
        return _original_create_connection(address, *args, **kwargs)

    def _guarded_sendto(self: socket.socket, data: Any, *args: Any) -> Any:
        address = args[-1] if args else None
        if not _is_loopback_address(address):
            raise AirGapViolationError(
                f"Air-Gapped mode blocked outbound UDP sendto: {address}"
            )
        if _original_socket_sendto is None:
            raise RuntimeError("Original socket.sendto reference missing.")
        return _original_socket_sendto(self, data, *args)

    def _guarded_sendmsg(
        self: socket.socket,
        buffers: Any,
        ancdata: Any = (),
        flags: int = 0,
        address: Any = None,
    ) -> Any:
        if address is not None and not _is_loopback_address(address):
            raise AirGapViolationError(
                f"Air-Gapped mode blocked outbound sendmsg to: {address}"
            )
        if _original_socket_sendmsg is None:
            raise RuntimeError("Original socket.sendmsg reference missing.")
        return _original_socket_sendmsg(self, buffers, ancdata, flags, address)

    def _guarded_getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        if host is not None and not _is_loopback_host(str(host)):
            raise AirGapViolationError(
                f"Air-Gapped mode blocked outbound DNS lookup for: {host}"
            )
        if _original_getaddrinfo is None:
            raise RuntimeError("Original socket.getaddrinfo reference missing.")
        return _original_getaddrinfo(host, port, *args, **kwargs)

    socket_patches: list[tuple[str, Callable[..., Any]]] = [
        ("connect", _guarded_connect),
        ("connect_ex", _guarded_connect_ex),
        ("sendto", _guarded_sendto),
    ]
    if _original_socket_sendmsg is not None:
        socket_patches.append(("sendmsg", _guarded_sendmsg))
    for attr_name, patched_fn in socket_patches:
        setattr(socket.socket, attr_name, patched_fn)

    socket.create_connection = _guarded_create_connection
    socket.getaddrinfo = _guarded_getaddrinfo
    _airgap_active = True


def disable_airgap() -> None:
    """Restores normal socket networking."""
    global _airgap_active
    if not _airgap_active:
        return
    restore_map: list[tuple[str, Optional[Callable[..., Any]]]] = [
        ("connect", _original_socket_connect),
        ("connect_ex", _original_socket_connect_ex),
        ("sendto", _original_socket_sendto),
        ("sendmsg", _original_socket_sendmsg),
    ]
    for attr_name, orig_fn in restore_map:
        if orig_fn is not None and hasattr(socket.socket, attr_name):
            setattr(socket.socket, attr_name, orig_fn)
    if _original_create_connection is not None:
        socket.create_connection = _original_create_connection
    if _original_getaddrinfo is not None:
        socket.getaddrinfo = _original_getaddrinfo
    _airgap_active = False


def is_airgapped() -> bool:
    return _airgap_active


def is_shield_active() -> bool:
    return _shield_active


def _disable_core_dumps_posix() -> None:
    """Disables core dumps via RLIMIT_CORE and Linux prctl(PR_SET_DUMPABLE, 0)."""
    with contextlib.suppress(Exception):
        import resource

        setrlimit = getattr(resource, "setrlimit", None)
        rlimit_core = getattr(resource, "RLIMIT_CORE", None)
        if setrlimit is not None and rlimit_core is not None:
            setrlimit(rlimit_core, (0, 0))

    if platform.system() == "Linux":
        with contextlib.suppress(Exception):
            libc_name = ctypes.util.find_library("c") or "libc.so.6"
            libc = ctypes.CDLL(libc_name)
            # PR_SET_DUMPABLE = 4, SUID_DUMP_DISABLE = 0
            libc.prctl(4, 0, 0, 0, 0)


def _disable_error_reporting_windows() -> None:
    """Disables Windows Error Reporting (WER) dialogs to prevent MiniDump creation."""
    with contextlib.suppress(Exception):
        kernel32 = ctypes.windll.kernel32
        # SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX
        kernel32.SetErrorMode(0x0001 | 0x0002)


_USER_SAFE_ERRORS = (
    ValueError,
    FileNotFoundError,
    FileExistsError,
    PermissionError,
    KeyError,
    AirGapViolationError,
)


def _secure_exception_hook(exc_type: Any, exc_value: Any, exc_traceback: Any) -> None:
    """
    Replaces default Python exception handler:
    1. Immediately zeros all active SecureBuffers in RAM.
    2. Prints a concise message for expected user errors while suppressing full tracebacks
       to avoid leaking secrets in logs.
    """
    wipe_all_buffers()
    if isinstance(exc_value, _USER_SAFE_ERRORS):
        print(f"\n[ERROR] {exc_type.__name__}: {exc_value}")
        print("Active memory buffers wiped.")
    else:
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
    Symlinks are unlinked directly without following or modifying their targets.
    """

    CHUNK_SIZE = 1024 * 1024  # 1 MB

    @classmethod
    def shred_file(cls, file_path: str | Path, passes: int = 3) -> None:
        path = Path(file_path)
        if path.is_symlink():
            path.unlink()
            return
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
        then removes empty directories. Symlinks are unlinked without following.
        Returns number of shredded regular files.
        """
        path = Path(target_path)
        if path.is_symlink():
            path.unlink()
            return 0
        if not path.exists():
            raise FileNotFoundError(f"Path not found: {path}")

        if path.is_file():
            cls.shred_file(path, passes=passes)
            return 1

        shredded = 0
        # Walk bottom-up without following symlinks so directories are emptied before removal
        for root, dirs, files in os.walk(path, topdown=False, followlinks=False):
            root_path = Path(root)
            for fname in files:
                fpath = root_path / fname
                if fpath.is_symlink():
                    fpath.unlink()
                    continue
                cls.shred_file(fpath, passes=passes)
                shredded += 1
            for dname in dirs:
                dpath = root_path / dname
                if dpath.is_symlink():
                    dpath.unlink()
                    continue
                with contextlib.suppress(OSError):
                    dpath.rmdir()
        with contextlib.suppress(OSError):
            path.rmdir()
        return shredded
