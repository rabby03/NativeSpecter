from nativespecter.inventory import match_symbol, load_inventory

def test_read_is_generic_source():
    hits = match_symbol("read", load_inventory("sources"))
    assert hits
    assert hits[0]["category"] == "generic_input"
    assert hits[0]["context_required"] is True

def test_send_is_network_sink():
    hits = match_symbol("send", load_inventory("sinks"))
    assert hits
    assert hits[0]["category"] == "network_output"

def test_versioned_symbol_matches():
    hits = match_symbol("send@@LIBC", load_inventory("sinks"))
    assert hits

def test_java_descriptor_and_jni_mangled_names_match():
    sources = load_inventory("sources")
    assert match_symbol("Landroid/provider/Settings$Secure;->getString", sources)
    assert match_symbol("android.provider.Settings$Secure.getLong", sources)
    assert match_symbol("Java_android_provider_Settings_00024Secure_getString", sources)
