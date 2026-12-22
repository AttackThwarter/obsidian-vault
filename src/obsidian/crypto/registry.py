from typing import Dict, List, Type

from obsidian.crypto.engines import (
    AesGcmEngine,
    AesGcmSivEngine,
    CamelliaCtrHmacEngine,
    ChaCha20Poly1305Engine,
)
from obsidian.crypto.interfaces import ICryptoEngine


class AlgorithmRegistry:
    """
    Pluggable registry for symmetric encryption algorithms.
    Allows adding, removing, inspecting, and composing arbitrary multi-layer cascades.
    """

    def __init__(self) -> None:
        self._engines: Dict[str, Type[ICryptoEngine]] = {}
        self.register_defaults()

    def register_defaults(self) -> None:
        for engine_cls in (
            ChaCha20Poly1305Engine,
            AesGcmEngine,
            CamelliaCtrHmacEngine,
            AesGcmSivEngine,
        ):
            self.register(engine_cls)

    def register(self, engine_cls: Type[ICryptoEngine]) -> None:
        """Registers an ICryptoEngine subclass under its canonical algorithm_name."""
        instance = engine_cls()
        if not isinstance(instance, ICryptoEngine):
            raise TypeError("Engine class must inherit from ICryptoEngine.")
        self._engines[instance.algorithm_name] = engine_cls

    def unregister(self, algorithm_name: str) -> bool:
        """Removes an algorithm from the registry. Returns True if removed."""
        return self._engines.pop(algorithm_name, None) is not None

    def has(self, algorithm_name: str) -> bool:
        return algorithm_name in self._engines

    def get(self, algorithm_name: str) -> ICryptoEngine:
        if algorithm_name not in self._engines:
            available = ", ".join(sorted(self._engines.keys()))
            raise KeyError(
                f"Unknown encryption algorithm '{algorithm_name}'. Available: {available}"
            )
        return self._engines[algorithm_name]()

    def build_pipeline(self, algorithm_names: List[str]) -> List[ICryptoEngine]:
        if not algorithm_names:
            raise ValueError("Encryption pipeline must contain at least one algorithm.")
        return [self.get(name) for name in algorithm_names]

    def list_algorithms(self) -> List[Dict[str, str | int]]:
        result: List[Dict[str, str | int]] = []
        for name in self._engines:
            eng = self._engines[name]()
            result.append(
                {
                    "name": eng.algorithm_name,
                    "standard": eng.standard,
                    "description": eng.description,
                    "key_size_bits": eng.key_size * 8,
                }
            )
        return result


# Global default registry instance
default_registry = AlgorithmRegistry()
