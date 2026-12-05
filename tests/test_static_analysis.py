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
