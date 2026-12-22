from abc import ABC, abstractmethod
from typing import Any, Dict, List, Type


class IStorageBackend(ABC):
    """
    Plugin interface for all Obsidian Vault storage destinations
    (Local disk, External Drive, Google Drive, S3, SFTP, WebDAV, etc.).
    """

    @property
    @abstractmethod
    def backend_name(self) -> str:
        """Canonical identifier for this storage backend (e.g. 'local', 'gdrive')."""

    @property
    @abstractmethod
    def is_remote(self) -> bool:
        """True if this backend performs network I/O (blocked in Air-Gapped mode)."""

    @abstractmethod
    def put_bytes(self, key: str, data: bytes) -> None:
        """Writes an opaque byte blob under the given logical key."""

    @abstractmethod
    def get_bytes(self, key: str) -> bytes:
        """Reads and returns the byte blob stored under key."""

    @abstractmethod
    def exists(self, key: str) -> bool:
        """Returns True if the given key exists in storage."""

    @abstractmethod
    def delete(self, key: str) -> None:
        """Deletes the object stored under key if present."""

    @abstractmethod
    def list_keys(self, prefix: str = "") -> List[str]:
        """Lists all logical keys matching the optional prefix."""


class StorageRegistry:
    """Registry allowing dynamic addition/removal of storage backend plugins."""

    def __init__(self) -> None:
        self._backends: Dict[str, Type[IStorageBackend]] = {}

    def register(self, name: str, backend_cls: Type[IStorageBackend]) -> None:
        self._backends[name] = backend_cls

    def unregister(self, name: str) -> bool:
        return self._backends.pop(name, None) is not None

    def list_backends(self) -> List[str]:
        return sorted(self._backends.keys())

    def create(self, name: str, **kwargs: Any) -> IStorageBackend:
        if name not in self._backends:
            raise KeyError(
                f"Unknown storage backend '{name}'. Available: {', '.join(self.list_backends())}"
            )
        return self._backends[name](**kwargs)


default_storage_registry = StorageRegistry()
