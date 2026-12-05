from nativespecter.inventory import match_symbol, load_inventory


def test_catalog_api_ids_and_aliases_are_unique():
    for kind in ("sources", "sinks"):
        inventory = load_inventory(kind)
        assert len({item["api"] for item in inventory}) == len(inventory)
        aliases = [alias for item in inventory for alias in item.get("aliases", [])]
        assert len(set(aliases)) == len(aliases)

def test_read_is_generic_source():
    hits = match_symbol("read", load_inventory("sources"))
    assert hits
    assert hits[0]["category"] == "generic_input"
    assert hits[0]["context_required"] is True

def test_send_is_network_sink():
    hits = match_symbol("send", load_inventory("sinks"))
    assert hits
    assert hits[0]["category"] == "network_output"


def test_connection_setup_aliases_have_one_sink_owner():
    sinks = load_inventory("sinks")
    for symbol in ("connect", "socket", "getaddrinfo"):
        hits = match_symbol(symbol, sinks)
        assert [(item["api"], item["category"]) for item in hits] == [
            ("connect", "network_connection")
        ]

def test_versioned_symbol_matches():
    hits = match_symbol("send@@LIBC", load_inventory("sinks"))
    assert hits

def test_java_descriptor_and_jni_mangled_names_match():
    sources = load_inventory("sources")
    assert match_symbol("Landroid/provider/Settings$Secure;->getString", sources)
    assert match_symbol("android.provider.Settings$Secure.getLong", sources)
    assert match_symbol("Java_android_provider_Settings_00024Secure_getString", sources)


def test_fully_qualified_java_network_output_matches():
    sinks = load_inventory("sinks")
    assert [(item["api"], item["boundary"]) for item in match_symbol(
        "Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;",
        sinks,
    )] == [("Java_HttpURLConnection_output", "network_output")]
    assert match_symbol("java.net.HttpURLConnection.getOutputStream", sinks)
    assert match_symbol("Ljava/net/HttpURLConnection;->connect()V", sinks)
