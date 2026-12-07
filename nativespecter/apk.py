from pathlib import Path
import json
import zipfile
import shutil
import os
import logging

from .cache_utils import sha256_file


logger = logging.getLogger(__name__)


_ABI_PREFERENCE = (
    "arm64-v8a", "armeabi-v7a", "armeabi", "x86_64", "x86", "mips64", "mips",
)
_ABI_RANK = {abi: index for index, abi in enumerate(_ABI_PREFERENCE)}


def _is_safe_archive_member(name):
    path = Path(name)
    return not path.is_absolute() and ".." not in path.parts


_CONTAINER_SUFFIXES = (".apk", ".xapk", ".xpk", ".apks", ".apkm")


def prepare_apk_parts(apk_path, output_dir, cache_dir=None):
    """Return APK parts, recursively unpacking nested app containers.

    Some downloaders wrap an APK set inside another APK (usually under
    ``assets/``), and some APK sets contain another set before the split APKs.
    Every supported archive is therefore inspected recursively.  A regular APK
    remains part of the result, while supported archives embedded in it are
    added as additional parts.
    """
    apk_path = Path(apk_path).resolve()
    cache_root = Path(cache_dir).resolve() if cache_dir else Path(output_dir).resolve()
    visited = set()

    def unpack_member(archive, member, destination):
        destination.parent.mkdir(parents=True, exist_ok=True)
        if not destination.is_file():
            temporary = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
            try:
                with archive.open(member) as source, temporary.open("wb") as target:
                    shutil.copyfileobj(source, target)
                os.replace(temporary, destination)
            finally:
                temporary.unlink(missing_ok=True)
        return destination

    def visit(path, *, is_root=False):
        """Inspect an archive; skip invalid nested resources, but reject an invalid input APK."""
        path = Path(path).resolve()
        identity = str(path)
        if identity in visited:
            return []
        visited.add(identity)

        try:
            with zipfile.ZipFile(path) as archive:
                # Opening the archive validates its ZIP directory. Avoid testzip()
                # here because it would decompress every APK entry on every scan.
                infos = [
                    info for info in archive.infolist()
                    if not info.is_dir() and _is_safe_archive_member(info.filename)
                ]
                names = [
                    info.filename for info in infos
                    if info.filename.lower().endswith(_CONTAINER_SUFFIXES)
                ]
                has_root_manifest = any(
                    info.filename == "AndroidManifest.xml" for info in infos
                )
        except (zipfile.BadZipFile, OSError, EOFError, RuntimeError) as exc:
            if is_root:
                raise ValueError(
                    f"Not a valid APK/container ZIP: {path}"
                ) from exc
            logger.warning(
                "Skipping invalid nested APK/container %s: %s", path, exc
            )
            return []

        # A normal APK is itself a usable part. Nested app-set archives are
        # inspected recursively, including APK-looking files in res/raw/.
        parts = [path] if has_root_manifest else []
        if not names:
            # Preserve the top-level behavior for valid ZIP inputs. A nested
            # ZIP without a manifest is useful only when it contains a set.
            return parts or ([path] if is_root else [])

        container_root = cache_root / "containers" / sha256_file(path)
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
                    destination = container_root / Path(member)
                    try:
                        extracted = unpack_member(archive, member, destination)
                    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError) as exc:
                        logger.warning(
                            "Skipping unreadable nested member %s in %s: %s",
                            member, path, exc,
                        )
                        continue
                    parts.extend(visit(extracted, is_root=False))
        except (zipfile.BadZipFile, OSError, EOFError, RuntimeError) as exc:
            if is_root:
                raise ValueError(
                    f"Could not read APK/container ZIP: {path}"
                ) from exc
            logger.warning("Skipping unreadable nested container %s: %s", path, exc)
            return []

        return parts

    return visit(apk_path, is_root=True)


def _abi_sort_key(abi):
    return (_ABI_RANK.get(abi, len(_ABI_PREFERENCE)), abi)


def _select_one_abi_per_library(members):
    """Keep one deterministic representative for each native basename.

    APKs commonly package the same ``libfoo.so`` name for several ABIs.  The
    graph and path model is library-name based, so analyzing every ABI would
    duplicate the same evidence while multiplying Ghidra work.  Prefer the
    most common 64-bit Android ABI, then fall back deterministically.
    """
    selected = {}
    for abi, filename in members:
        current = selected.get(filename)
        candidate = (abi, filename)
        if current is None or _abi_sort_key(abi) < _abi_sort_key(current[0]):
            selected[filename] = candidate
    return [selected[filename] for filename in sorted(selected)]


def extract_native_libraries(apk_path, output_dir, cache_dir=None):
    """Materialize APK native libraries, using a content-addressed cache.

    The output receives hard links to cached files when the filesystem allows
    it.  This preserves the familiar output paths without storing a second
    copy of each ``.so``.  A copy is used as a safe fallback across filesystems.
    """
    apk_path = Path(apk_path).resolve()
    output_dir = Path(output_dir)
    cache_root = Path(cache_dir).resolve() if cache_dir else None
    apk_cache = cache_root / "extracted" / sha256_file(apk_path) if cache_root else None
    extracted = []
    cached_members = None
    index_path = apk_cache / "index.json" if apk_cache else None
    if index_path and index_path.is_file():
        try:
            cached_members = json.loads(index_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            cached_members = None

    def materialize(abi, filename, cached, archive=None, member_info=None):
        target = output_dir / "extracted" / abi / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        if cached:
            if not cached.is_file():
                return None
            target.unlink(missing_ok=True)
            try:
                os.link(cached, target)
            except OSError:
                shutil.copy2(cached, target)
        else:
            with archive.open(member_info) as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)
        return str(target)

    if cached_members is not None:
        normalized_members = []
        for item in cached_members:
            if not isinstance(item, list) or len(item) != 2:
                cached_members = None
                break
            normalized_members.append((item[0], item[1]))
        if cached_members is not None:
            cached_members = _select_one_abi_per_library(normalized_members)
        for abi, filename in cached_members or []:
            target = materialize(abi, filename, apk_cache / abi / filename)
            if target is None:
                cached_members = None
                extracted = []
                break
            extracted.append(target)

    if cached_members is None:
        extracted = []
        members = {}
        with zipfile.ZipFile(apk_path) as archive:
            for member_info in archive.infolist():
                member = member_info.filename
                if not (member.startswith("lib/") and member.endswith(".so")):
                    continue
                parts = Path(member).parts
                if len(parts) < 3:
                    continue
                abi, filename = parts[-2], parts[-1]
                current = members.get(filename)
                if current is not None and _abi_sort_key(abi) >= _abi_sort_key(current[0]):
                    continue
                members[filename] = (abi, member_info)
            selected_members = [members[filename] for filename in sorted(members)]
            selected_index = []
            for abi, member_info in selected_members:
                filename = Path(member_info.filename).name
                selected_index.append([abi, filename])
                cached = apk_cache / abi / filename if apk_cache else None
                if cached:
                    cached.parent.mkdir(parents=True, exist_ok=True)
                    if not cached.is_file():
                        temporary = cached.with_name(f".{cached.name}.{os.getpid()}.tmp")
                        try:
                            with archive.open(member_info) as src, temporary.open("wb") as dst:
                                shutil.copyfileobj(src, dst)
                            os.replace(temporary, cached)
                        finally:
                            temporary.unlink(missing_ok=True)
                target = materialize(abi, filename, cached, archive, member_info)
                if target is not None:
                    extracted.append(target)
        if index_path:
            index_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = index_path.with_name(f".{index_path.name}.{os.getpid()}.tmp")
            try:
                temporary.write_text(json.dumps(selected_index), encoding="utf-8")
                os.replace(temporary, index_path)
            finally:
                temporary.unlink(missing_ok=True)
    return extracted