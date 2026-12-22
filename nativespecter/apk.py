
from __future__ import annotations

from pathlib import Path
import json
import zipfile
import zlib
import shutil
import os
import logging

from .cache_utils import sha256_file


logger = logging.getLogger(__name__)


# Errors raised while reading a member from an otherwise valid ZIP archive.
# A corrupt/truncated deflate stream can raise zlib.error rather than
# zipfile.BadZipFile. Only the affected member should be skipped.
_ARCHIVE_READ_ERRORS = (
    zipfile.BadZipFile,
    zlib.error,
    EOFError,
    RuntimeError,
    NotImplementedError,
    OSError,
)


_ABI_PREFERENCE = (
    "arm64-v8a",
    "armeabi-v7a",
    "x86_64",
    "x86",
)

_ABI_RANK = {
    abi: index
    for index, abi in enumerate(_ABI_PREFERENCE)
}


_CONTAINER_SUFFIXES = (
    ".apk",
    ".xapk",
    ".xpk",
    ".apks",
    ".apkm",
)


# ---------------------------------------------------------------------------
# Archive safety
# ---------------------------------------------------------------------------

def _is_safe_archive_member(name):
    """Reject absolute paths and archive traversal members."""

    path = Path(name)

    return (
        not path.is_absolute()
        and ".." not in path.parts
    )


# ---------------------------------------------------------------------------
# APK and nested container preparation
# ---------------------------------------------------------------------------

def prepare_apk_parts(apk_path, output_dir, cache_dir=None):
    """
    Return APK parts, recursively unpacking nested app containers.

    Supports:
      - APK
      - XAPK
      - XPK
      - APKS
      - APKM

    Nested APK-set archives are inspected recursively. A regular APK
    remains part of the result, while supported archives embedded
    inside it are added as additional parts.
    """

    apk_path = Path(apk_path).resolve()

    cache_root = (
        Path(cache_dir).resolve()
        if cache_dir
        else Path(output_dir).resolve()
    )

    visited = set()

    def unpack_member(archive, member, destination):

        destination.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        if not destination.is_file():

            temporary = destination.with_name(
                f".{destination.name}.{os.getpid()}.tmp"
            )

            try:

                with (
                    archive.open(member) as source,
                    temporary.open("wb") as target
                ):
                    shutil.copyfileobj(
                        source,
                        target,
                    )

                os.replace(
                    temporary,
                    destination,
                )

            finally:
                temporary.unlink(missing_ok=True)

        return destination

    def visit(path, *, is_root=False):
        """Inspect an archive and recursively discover nested APK parts."""

        path = Path(path).resolve()

        identity = str(path)

        if identity in visited:
            return []

        visited.add(identity)

        try:

            with zipfile.ZipFile(path) as archive:

                # Opening the archive validates its ZIP directory.
                # Avoid testzip() because it decompresses every entry.
                infos = [
                    info
                    for info in archive.infolist()
                    if (
                        not info.is_dir()
                        and _is_safe_archive_member(info.filename)
                    )
                ]

                names = [
                    info.filename
                    for info in infos
                    if info.filename.lower().endswith(
                        _CONTAINER_SUFFIXES
                    )
                ]

                has_root_manifest = any(
                    info.filename == "AndroidManifest.xml"
                    for info in infos
                )

        except (
            zipfile.BadZipFile,
            zlib.error,
            OSError,
            EOFError,
            RuntimeError,
            NotImplementedError,
        ) as exc:

            if is_root:

                raise ValueError(
                    f"Not a valid APK/container ZIP: {path}"
                ) from exc

            logger.warning(
                "Skipping invalid nested APK/container %s: %s",
                path,
                exc,
            )

            return []

        # A normal APK is itself a usable analysis part.
        parts = (
            [path]
            if has_root_manifest
            else []
        )

        if not names:

            return (
                parts
                or ([path] if is_root else [])
            )

        container_root = (
            cache_root
            / "containers"
            / sha256_file(path)
        )

        try:

            with zipfile.ZipFile(path) as archive:

                ordered = sorted(
                    names,
                    key=lambda value: (
                        Path(value).suffix.lower() != ".apk",
                        Path(value).name != "base.apk",
                        value,
                    ),
                )

                for member in ordered:

                    destination = (
                        container_root
                        / Path(member)
                    )

                    try:

                        extracted = unpack_member(
                            archive,
                            member,
                            destination,
                        )

                    except _ARCHIVE_READ_ERRORS as exc:

                        logger.warning(
                            "Skipping unreadable nested member %s "
                            "in %s: %s",
                            member,
                            path,
                            exc,
                        )

                        continue

                    parts.extend(
                        visit(
                            extracted,
                            is_root=False,
                        )
                    )

        except (
            zipfile.BadZipFile,
            zlib.error,
            OSError,
            EOFError,
            RuntimeError,
            NotImplementedError,
        ) as exc:

            if is_root:

                raise ValueError(
                    f"Could not read APK/container ZIP: {path}"
                ) from exc

            logger.warning(
                "Skipping unreadable nested container %s: %s",
                path,
                exc,
            )

            return []

        return parts

    return visit(
        apk_path,
        is_root=True,
    )


# ---------------------------------------------------------------------------
# ABI selection
# ---------------------------------------------------------------------------

def _abi_sort_key(abi):
    """Return deterministic ABI priority."""

    return (
        _ABI_RANK.get(
            abi,
            len(_ABI_PREFERENCE),
        ),
        abi,
    )


def _select_one_abi_per_library(members):
    """
    Select one deterministic representative ABI per native library.

    This avoids duplicating the same library-level graph evidence
    when an APK contains identical library basenames for several ABIs.

    The preferred ABI is selected first, with fallback to another
    available ABI when extraction of the preferred one fails.
    """

    selected = {}

    for abi, filename in members:

        current = selected.get(filename)

        candidate = (
            abi,
            filename,
        )

        if (
            current is None
            or _abi_sort_key(abi) < _abi_sort_key(current[0])
        ):

            selected[filename] = candidate

    return [
        selected[filename]
        for filename in sorted(selected)
    ]


# ---------------------------------------------------------------------------
# Native library extraction
# ---------------------------------------------------------------------------

def extract_native_libraries(
    apk_path,
    output_dir,
    cache_dir=None,
):
    """
    Extract native .so libraries from an APK.

    Features:
      - ABI preference and fallback
      - Content-addressed extraction cache
      - Atomic extraction
      - Hard-link optimization with copy fallback
      - Corrupt-member recovery
      - One selected ABI per library basename

    The returned paths point to extracted native libraries.
    """

    apk_path = Path(apk_path).resolve()

    output_dir = Path(output_dir)

    cache_root = (
        Path(cache_dir).resolve()
        if cache_dir
        else None
    )

    apk_cache = (
        cache_root
        / "extracted"
        / sha256_file(apk_path)
        if cache_root
        else None
    )

    extracted = []

    cached_members = None

    index_path = (
        apk_cache / "index.json"
        if apk_cache
        else None
    )

    # -----------------------------------------------------------
    # Load extraction cache index
    # -----------------------------------------------------------

    if index_path and index_path.is_file():

        try:

            cached_members = json.loads(
                index_path.read_text(
                    encoding="utf-8"
                )
            )

        except (OSError, ValueError):

            cached_members = None

    # -----------------------------------------------------------
    # Materialize an extracted library
    # -----------------------------------------------------------

    def materialize(
        abi,
        filename,
        cached,
        archive=None,
        member_info=None,
    ):

        target = (
            output_dir
            / "extracted"
            / abi
            / filename
        )

        target.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        # -------------------------------------------------------
        # Materialize from cache
        # -------------------------------------------------------

        if cached:

            if not cached.is_file():
                return None

            target.unlink(
                missing_ok=True
            )

            try:

                os.link(
                    cached,
                    target,
                )

            except OSError:

                shutil.copy2(
                    cached,
                    target,
                )

            return str(target)

        # -------------------------------------------------------
        # Extract directly from archive
        # -------------------------------------------------------

        temporary = target.with_name(
            f".{target.name}.{os.getpid()}.tmp"
        )

        try:

            with (
                archive.open(member_info) as src,
                temporary.open("wb") as dst
            ):

                shutil.copyfileobj(
                    src,
                    dst,
                )

            os.replace(
                temporary,
                target,
            )

        except _ARCHIVE_READ_ERRORS as exc:

            logger.warning(
                "Skipping unreadable native library %s in %s: %s",
                member_info.filename,
                apk_path,
                exc,
            )

            return None

        finally:

            temporary.unlink(
                missing_ok=True
            )

        return str(target)

    # -----------------------------------------------------------
    # Try cached extraction
    # -----------------------------------------------------------

    if cached_members is not None:

        normalized_members = []

        for item in cached_members:

            if (
                not isinstance(item, list)
                or len(item) != 2
                or not all(isinstance(value, str) for value in item)
            ):

                cached_members = None
                break

            normalized_members.append(
                (
                    item[0],
                    item[1],
                )
            )

        if cached_members is not None:

            cached_members = _select_one_abi_per_library(
                normalized_members
            )

        for abi, filename in cached_members or []:

            target = materialize(
                abi,
                filename,
                apk_cache / abi / filename,
            )

            if target is None:

                cached_members = None
                extracted = []
                break

            extracted.append(target)

    # -----------------------------------------------------------
    # Extract from APK when cache is unavailable or incomplete
    # -----------------------------------------------------------

    if cached_members is None:

        extracted = []

        members = {}

        with zipfile.ZipFile(apk_path) as archive:

            for member_info in archive.infolist():

                member = member_info.filename

                if not (
                    member.startswith("lib/")
                    and member.endswith(".so")
                    and not member_info.is_dir()
                ):
                    continue

                if not _is_safe_archive_member(member):
                    continue

                parts = Path(member).parts

                if len(parts) < 3:
                    continue

                abi = parts[-2]
                filename = parts[-1]

                # Keep every ABI candidate for a library basename.
                # If the preferred ABI is corrupt, try the next ABI.
                members.setdefault(
                    filename,
                    [],
                ).append(
                    (
                        abi,
                        member_info,
                    )
                )

            # ---------------------------------------------------
            # Extract a single library candidate
            # ---------------------------------------------------

            def extract_member(
                abi,
                filename,
                member_info,
            ):

                cached = (
                    apk_cache / abi / filename
                    if apk_cache
                    else None
                )

                if cached:

                    cached.parent.mkdir(
                        parents=True,
                        exist_ok=True,
                    )

                    if not cached.is_file():

                        temporary = cached.with_name(
                            f".{cached.name}.{os.getpid()}.tmp"
                        )

                        try:

                            with (
                                archive.open(member_info) as src,
                                temporary.open("wb") as dst
                            ):

                                shutil.copyfileobj(
                                    src,
                                    dst,
                                )

                            os.replace(
                                temporary,
                                cached,
                            )

                        except _ARCHIVE_READ_ERRORS as exc:

                            logger.warning(
                                "Skipping unreadable native library %s "
                                "in %s: %s",
                                member_info.filename,
                                apk_path,
                                exc,
                            )

                            return None

                        finally:

                            temporary.unlink(
                                missing_ok=True
                            )

                return materialize(
                    abi,
                    filename,
                    cached,
                    archive,
                    member_info,
                )

            # ---------------------------------------------------
            # Select ABI and extract libraries
            # ---------------------------------------------------

            selected_index = []

            for filename in sorted(members):

                candidates = sorted(
                    members[filename],
                    key=lambda item: _abi_sort_key(item[0]),
                )

                for abi, member_info in candidates:

                    target = extract_member(
                        abi,
                        filename,
                        member_info,
                    )

                    if target is None:
                        continue

                    selected_index.append(
                        [
                            abi,
                            filename,
                        ]
                    )

                    extracted.append(target)

                    break

        # -------------------------------------------------------
        # Save extraction cache index
        # -------------------------------------------------------

        if index_path:

            index_path.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            temporary = index_path.with_name(
                f".{index_path.name}.{os.getpid()}.tmp"
            )

            try:

                temporary.write_text(
                    json.dumps(selected_index),
                    encoding="utf-8",
                )

                os.replace(
                    temporary,
                    index_path,
                )

            finally:

                temporary.unlink(
                    missing_ok=True
                )

    return extracted
