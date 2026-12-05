from pathlib import Path
import json
import zipfile
import shutil
import os

from .cache_utils import sha256_file


_ABI_PREFERENCE = (
    "arm64-v8a", "armeabi-v7a", "armeabi", "x86_64", "x86", "mips64", "mips",
)
_ABI_RANK = {abi: index for index, abi in enumerate(_ABI_PREFERENCE)}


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
