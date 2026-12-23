import os
import zlib
from pathlib import Path
from typing import Generator, List, Tuple


class FileStreamer:
    """
    Handles reading large files in memory-efficient chunks, plus optional
    compression and size-obfuscating random padding.
    """

    DEFAULT_CHUNK_SIZE = 16 * 1024 * 1024  # 16 MiB
    MAX_DECOMPRESSED_CHUNK_BYTES = 256 * 1024 * 1024  # 256 MiB zip-bomb cap

    @staticmethod
    def file_chunk_generator(
        file_path: str | Path, chunk_size: int = DEFAULT_CHUNK_SIZE
    ) -> Generator[bytes, None, None]:
        """Yields chunks of a file so only one chunk is held in RAM at a time."""
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")

        with open(path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                yield chunk

    @staticmethod
    def compress_chunk(data: bytes, mode: str = "zlib") -> bytes:
        if mode == "zlib":
            return zlib.compress(data, level=6)
        if mode == "none":
            return data
        raise ValueError(f"Unsupported compression mode: {mode}")

    @classmethod
    def decompress_chunk(
        cls,
        data: bytes,
        mode: str = "zlib",
        max_output_bytes: int = MAX_DECOMPRESSED_CHUNK_BYTES,
    ) -> bytes:
        if mode == "zlib":
            decompressor = zlib.decompressobj()
            out = decompressor.decompress(data, max_output_bytes + 1)
            if len(out) > max_output_bytes or decompressor.unconsumed_tail:
                raise ValueError(
                    "SECURITY ALERT: Decompressed chunk exceeds maximum allowed size "
                    "(possible zip-bomb attack)!"
                )
            tail = decompressor.flush()
            if len(out) + len(tail) > max_output_bytes:
                raise ValueError(
                    "SECURITY ALERT: Decompressed chunk exceeds maximum allowed size "
                    "(possible zip-bomb attack)!"
                )
            return out + tail
        if mode == "none":
            return data
        raise ValueError(f"Unsupported compression mode: {mode}")

    @staticmethod
    def pad_chunk(data: bytes, block_size: int = 65536) -> bytes:
        """
        Pads data to a multiple of block_size using random bytes to hide exact file sizes.
        Format: [4-byte big-endian original_len][data][random padding]
        """
        if block_size <= 0:
            raise ValueError("block_size must be positive.")
        length_prefix = len(data).to_bytes(4, "big")
        framed_len = 4 + len(data)
        remainder = framed_len % block_size
        pad_len = (block_size - remainder) if remainder != 0 else 0
        return length_prefix + data + (os.urandom(pad_len) if pad_len > 0 else b"")

    @staticmethod
    def unpad_chunk(padded_data: bytes) -> bytes:
        if len(padded_data) < 4:
            raise ValueError("Padded chunk is corrupted (too short).")
        orig_len = int.from_bytes(padded_data[:4], "big")
        if 4 + orig_len > len(padded_data):
            raise ValueError("Padded chunk length header exceeds buffer size.")
        return padded_data[4 : 4 + orig_len]

    @staticmethod
    def scan_source(source_path: str | Path) -> Tuple[str, str, List[Tuple[str, Path, bool]]]:
        """
        Scans a file or directory and returns:
        (source_type: 'file'|'directory', root_name, list of (rel_posix_path, abs_path, is_dir))
        """
        root = Path(source_path).expanduser().resolve()
        if not root.exists():
            raise FileNotFoundError(f"Source path not found: {root}")

        if root.is_file():
            return "file", root.name, [(root.name, root, False)]

        entries: List[Tuple[str, Path, bool]] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            filenames.sort()
            current = Path(dirpath)
            rel_dir = current.relative_to(root).as_posix()
            if rel_dir != ".":
                entries.append((rel_dir, current, True))
            for fname in filenames:
                fpath = current / fname
                if fpath.is_symlink():
                    continue
                rel_file = fpath.relative_to(root).as_posix()
                entries.append((rel_file, fpath, False))
        return "directory", root.name, entries