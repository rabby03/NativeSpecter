from nativespecter.static_analysis import (
    analyze_java_features,
    bridge_edges,
    resolve_jni_bridges,
)


def test_conventional_jni_export_is_resolved_with_prefixed_native_name():
    result = resolve_jni_bridges(
        [{"name": "Lcom/acme/Stealer;->read(ILjava/lang/String;)Ljava/lang/String;"}],
        [{"name": "libstealer.so:Java_com_acme_Stealer_read"}],
    )
    assert result["statistics"]["resolved"] == 1
    assert bridge_edges(result)[0]["direction"] == "java_to_native"
    mapping = result["bridges"][0]["parameter_mapping"]
    assert mapping["native_parameter_count"] == 4
    assert mapping["parameters"][2]["java_index"] == 0
    assert mapping["parameters"][3]["descriptor"] == "Ljava/lang/String;"
    assert mapping["return"] == {
        "descriptor": "Ljava/lang/String;",
        "native_type": "jobject",
        "role": "java_return_value",
    }
    assert result["statistics"]["object_identities"] == 2
    assert {item["kind"] for item in result["object_identities"]} == {
        "jni_reference_parameter", "jni_reference_return"
    }


def test_radare2_sym_prefixed_jni_export_is_resolved():
    # Real radare2 (afllj) names defined exports "sym.Java_..." and the APK
    # merge prefixes the library: "libfoo.so:sym.Java_...".  The "sym."
    # namespace is not part of the ELF name and must not block matching.
    result = resolve_jni_bridges(
        [{"name": "Luk/co/lilhermit/android/core/Native;->getprop()Ljava/lang/String;",
          "is_native": True}],
        [{"name": "libcore.so:sym.Java_uk_co_lilhermit_android_core_Native_getprop"}],
    )
    assert result["statistics"]["resolved"] == 1
    assert result["statistics"]["unresolved"] == 0
    assert result["bridges"][0]["native"] == (
        "libcore.so:sym.Java_uk_co_lilhermit_android_core_Native_getprop"
    )
    assert result["bridges"][0]["confidence"] == "high"


def test_import_stub_does_not_shadow_defined_jni_export():
    # An import ("sym.imp.Java_...") in one library must not win over the
    # defined export in another, even when it appears first.
    result = resolve_jni_bridges(
        [{"name": "Lcom/acme/Stealer;->read()V", "is_native": True}],
        [
            {"name": "libother.so:sym.imp.Java_com_acme_Stealer_read", "is_external": True},
            {"name": "libstealer.so:sym.Java_com_acme_Stealer_read"},
        ],
    )
    assert result["statistics"]["resolved"] == 1
    assert result["bridges"][0]["native"] == "libstealer.so:sym.Java_com_acme_Stealer_read"
    assert result["bridges"][0]["confidence"] == "high"


def test_import_only_jni_export_resolves_as_medium_confidence():
    result = resolve_jni_bridges(
        [{"name": "Lcom/acme/Stealer;->read()V", "is_native": True}],
        [{"name": "libother.so:sym.imp.Java_com_acme_Stealer_read", "is_external": True}],
    )
    assert result["statistics"]["resolved"] == 1
    assert result["bridges"][0]["confidence"] == "medium"
    assert "imported" in result["bridges"][0]["evidence"]


def test_pure_java_without_native_libraries_yields_no_bridges():
    # Regression: every method has a synthesizable Java_... spelling, so an
    # APK with 0 native libraries reported one bridge per Java method
    # (e.g. "resolved 249459 bridge(s)" for 249459 functions).
    result = resolve_jni_bridges(
        [
            {"name": "Lcom/acme/Main;->onCreate()V", "is_native": False},
            {"name": "Lcom/acme/Util;->helper(I)I", "is_native": False},
            {"name": "Lcom/acme/Util;->legacy()V"},  # no flag, no target
        ],
        [],
    )
    assert result["bridges"] == []
    assert result["statistics"] == {
        "resolved": 0, "unresolved": 0, "registrations": 0,
        "callbacks": 0, "lookups": 0, "object_identities": 0,
    }
    assert bridge_edges(result) == []


def test_declared_native_method_without_recovered_target_is_unresolved_bridge():
    result = resolve_jni_bridges(
        [{"name": "Lcom/acme/Stealer;->read()V", "is_native": True}],
        [],
    )
    assert result["statistics"]["resolved"] == 0
    assert result["statistics"]["unresolved"] == 1
    assert len(result["bridges"]) == 1
    assert result["bridges"][0]["native"].startswith("<unresolved-native>:Java_")
    assert bridge_edges(result)[0]["confidence"] == "unresolved"


def test_unresolved_declared_native_overloads_do_not_share_a_hub():
    # Both overloads are declared native but their .so was not recovered.
    # The short JNI spelling is shared, so placeholder identities must use
    # the overload-mangled spelling or the placeholders merge into a hub
    # node joining the overloads.
    result = resolve_jni_bridges(
        [
            {"name": "Lcom/acme/Stealer;->read()V", "is_native": True},
            {"name": "Lcom/acme/Stealer;->read(I)V", "is_native": True},
        ],
        [],
    )
    targets = [bridge["native"] for bridge in result["bridges"]]
    assert len(targets) == 2
    assert len(set(targets)) == 2


def test_register_natives_only_bridges_declared_native_methods():
    # Same short name in three classes; only the declared-native one can be
    # a RegisterNatives target.  The flagless entry is dropped too because
    # DEX-derived inputs always carry is_native (present on its siblings).
    result = resolve_jni_bridges(
        [
            {"name": "Lcom/acme/Stealer;->read()V", "is_native": True},
            {"name": "Lcom/other/Util;->read()V", "is_native": False},
            {"name": "Lcom/other/Legacy;->read()V"},
        ],
        [{"name": "native_register", "instructions": [
            'RegisterNatives "read" "()V"',
        ]}],
    )
    registered = [item["java"] for item in result["registrations"]]
    assert registered == ["Lcom/acme/Stealer;->read()V"]


def test_ambiguous_callback_lookup_is_not_high_confidence():
    result = resolve_jni_bridges(
        [
            {"name": "Lcom/acme/A;->read()V", "is_native": False},
            {"name": "Lcom/other/B;->read()V", "is_native": False},
        ],
        [{"name": "native_cb", "instructions": [
            'GetMethodID "read" "()V"',
            'CallVoidMethod "read"',
        ]}],
    )
    assert result["statistics"]["callbacks"] == 1
    assert len(result["callbacks"][0]["java_candidates"]) == 2
    assert result["callbacks"][0]["confidence"] == "medium"


def test_static_features_classify_lifecycle_icc_and_loaders():
    result = analyze_java_features(
        [{"name": "Lcom/acme/Main;->onCreate()V"}],
        {"components": []},
        [{"caller": "x", "callee": "android.content.Intent->putExtra"},
         {"caller": "x", "callee": "java.lang.System->loadLibrary"}],
    )
    assert result["lifecycle"]["callbacks"]
    assert result["icc"]["operations"]
    assert result["dynamic_loading"]["uses"]


def test_jni_register_natives_and_native_callback_are_recovered():
    result = resolve_jni_bridges(
        [{"name": "Lcom/acme/Stealer;->read()V"}],
        [{"name": "native_register", "instructions": [
            'RegisterNatives "read" "()V"',
            'GetMethodID "read" "()V"',
            'CallVoidMethod "read"',
        ]}],
    )
    assert result["statistics"]["registrations"] == 1
    assert result["statistics"]["callbacks"] == 1
    assert any(item.get("direction") == "native_to_java" for item in result["bridges"])
    assert bridge_edges(result)[-1]["direction"] == "native_to_java"
