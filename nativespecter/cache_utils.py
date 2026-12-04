"""Small shared helpers for content-addressed analysis caches."""

import hashlib
import os
from pathlib import Path


def sha256_file(path, chunk_size=1024 * 1024):
    """Return the SHA-256 digest of *path* without loading it all in memory."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(chunk_size), b""):
            digest.update(block)
    return digest.hexdigest()


def shared_cache_dir(output_dir):
    """Return the cache root shared by sibling analysis outputs.

    ``NATIVESPECTER_CACHE_DIR`` can point at a persistent cache.  Otherwise the
    cache is kept beside the output directory, so ``run-a`` and ``run-b`` do
    not each repeat APK extraction or Ghidra work.
    """
    configured = os.environ.get("NATIVESPECTER_CACHE_DIR")
    if configured:
        return Path(configured).expanduser().resolve()
    output_dir = Path(output_dir).resolve()
    return output_dir.parent / ".cache" / "nativespecter"
