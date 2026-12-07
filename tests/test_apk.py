import zipfile
from pathlib import Path

from nativespecter.apk import extract_native_libraries, prepare_apk_parts


def test_native_library_basename_is_processed_once_per_apk(tmp_path):
    apk = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("lib/x86_64/libsame.so", b"x86_64")
        archive.writestr("lib/arm64-v8a/libsame.so", b"arm64")
        archive.writestr("lib/x86/libother.so", b"x86")

    output = tmp_path / "output"
    cache = tmp_path / "cache"
    libraries = extract_native_libraries(apk, output, cache_dir=cache)

    assert {Path(path).name for path in libraries} == {"libsame.so", "libother.so"}
    assert str(output / "extracted" / "arm64-v8a" / "libsame.so") in libraries
    assert str(output / "extracted" / "x86" / "libother.so") in libraries
    assert not (output / "extracted" / "x86_64" / "libsame.so").exists()

    # The legacy cache index may contain all ABIs; the reader must apply the
    # same de-duplication rule on resume.
    resumed = extract_native_libraries(apk, tmp_path / "resumed", cache_dir=cache)
    assert {Path(path).name for path in resumed} == {"libsame.so", "libother.so"}
    assert str(tmp_path / "resumed" / "extracted" / "arm64-v8a" / "libsame.so") in resumed


def test_xapk_parts_are_detected_and_cached(tmp_path):
    xapk = tmp_path / "sample.apk"  # XAPK downloads may have an APK suffix.
    base = tmp_path / "base.apk"
    split = tmp_path / "split_config.arm64_v8a.apk"
    for path, member in ((base, "lib/arm64-v8a/libbase.so"), (split, "lib/arm64-v8a/libsplit.so")):
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            archive.writestr(member, b"library")
    with zipfile.ZipFile(xapk, "w") as archive:
        archive.write(base, "base.apk")
        archive.write(split, "split_config.arm64_v8a.apk")

    parts = prepare_apk_parts(xapk, tmp_path / "output", cache_dir=tmp_path / "cache")
    assert [part.name for part in parts] == ["base.apk", "split_config.arm64_v8a.apk"]
    assert all(part.is_file() for part in parts)


def test_nested_app_set_inside_apk_is_unpacked(tmp_path):
    nested_base = tmp_path / "nested-base.apk"
    with zipfile.ZipFile(nested_base, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"manifest")

    nested_set = tmp_path / "bundle.apks"
    with zipfile.ZipFile(nested_set, "w") as archive:
        archive.write(nested_base, "base.apk")

    outer = tmp_path / "wrapper.apk"
    with zipfile.ZipFile(outer, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"manifest")
        archive.write(nested_set, "assets/download/bundle.apks")

    parts = prepare_apk_parts(outer, tmp_path / "output", cache_dir=tmp_path / "cache")

    assert [part.name for part in parts] == ["wrapper.apk", "base.apk"]
    assert all(part.is_file() for part in parts)
