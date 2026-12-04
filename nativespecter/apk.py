from pathlib import Path
import json
import zipfile
import shutil
import os

from .cache_utils import sha256_file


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
        for item in cached_members:
            if not isinstance(item, list) or len(item) != 2:
                cached_members = None
                break
            abi, filename = item
            target = materialize(abi, filename, apk_cache / abi / filename)
            if target is None:
                cached_members = None
                extracted = []
                break
            extracted.append(target)

    if cached_members is None:
        extracted = []
        members = []
        with zipfile.ZipFile(apk_path) as archive:
            for member_info in archive.infolist():
                member = member_info.filename
                if not (member.startswith("lib/") and member.endswith(".so")):
                    continue
                parts = Path(member).parts
                if len(parts) < 3:
                    continue
                abi, filename = parts[-2], parts[-1]
                members.append([abi, filename])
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
                temporary.write_text(json.dumps(members), encoding="utf-8")
                os.replace(temporary, index_path)
            finally:
                temporary.unlink(missing_ok=True)
    return extracted
