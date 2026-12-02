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
