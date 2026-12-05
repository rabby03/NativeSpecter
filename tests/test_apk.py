import zipfile
from pathlib import Path

from nativespecter.apk import extract_native_libraries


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
