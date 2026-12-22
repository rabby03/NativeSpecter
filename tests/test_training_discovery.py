from nativespecter.training import discover_dataset


def test_discover_dataset_accepts_all_android_container_formats(tmp_path):
    for class_name in ("Goodware", "Malware"):
        directory = tmp_path / class_name
        directory.mkdir()
        for suffix in (".apk", ".xapk", ".xpk", ".apks", ".apkm"):
            (directory / f"sample{suffix}").write_bytes(b"container")

    records = discover_dataset(tmp_path)

    assert len(records) == 10
    assert {record["path"].suffix for record in records} == {
        ".apk", ".xapk", ".xpk", ".apks", ".apkm"
    }
