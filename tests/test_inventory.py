"""Inventory variant generation and single-owner resolution.

Only variants that are really used for catalog matching are generated:
the original spelling, the library-prefix-stripped native spelling, and
the narrow Radare2 ``sym.imp.``/``sym.`` import spelling.  The former
generic "unqualified" variant (bare method name) made unrelated catalog
entries collide on names such as ``connect`` and ``getOutputStream``.
When several entries in the same behavior category still match one
symbol, only the best owner is kept.
"""

from nativespecter.inventory import (
    detect_findings,
    load_inventory,
    match_symbol,
    symbol_variants,
)


def test_catalog_api_ids_and_aliases_are_unique():
    for kind in ("sources", "sinks"):
        inventory = load_inventory(kind)
        assert len({item["api"] for item in inventory}) == len(inventory)
        aliases = [alias for item in inventory for alias in item.get("aliases", [])]
        assert len(set(aliases)) == len(aliases)


def test_generic_native_names_match():
    hits = match_symbol("read", load_inventory("sources"))
    assert hits
    assert hits[0]["category"] == "generic_input"
    assert hits[0]["context_required"] is True

    hits = match_symbol("send", load_inventory("sinks"))
    assert hits
    assert hits[0]["category"] == "network_output"


def test_radare2_prefixed_native_symbol_matches():
    hits = match_symbol("libbot.so:sym.imp.sendto", load_inventory("sinks"))
    assert hits
    assert hits[0]["category"] == "network_output"


def test_sym_imp_prefix_variant_is_retained():
    variants = symbol_variants("libbot.so:sym.imp.sendto")
    assert "sendto" in variants
    assert "sym.imp.sendto" in variants


def test_defined_native_function_name_forms_match():
    # Defined/internal (non-import) native functions reach the catalog
    # through the sym./rsym. stripped spelling and through plain names.
    sinks = load_inventory("sinks")
    assert "connect" in symbol_variants("libx.so:sym.connect")
    assert "sendto" in symbol_variants("libx.so:rsym.sendto")
    assert "sendto" in symbol_variants("libx.so:sendto")
    assert match_symbol("libx.so:sym.connect", sinks)
    assert match_symbol("libx.so:rsym.sendto", sinks)
    # Unnamed-address functions carry no API name to match.
    assert not match_symbol("libx.so:fcn.00026d28", sinks)


def test_no_generic_unqualified_variant():
    # Dotted Java names must not sprout a bare method-name variant:
    # that variant made every entry with a ``*.connect`` /
    # ``*.getOutputStream`` alias claim the bare name.
    assert symbol_variants("IWifiStaIface.connect") == {"IWifiStaIface.connect"}
    assert "getOutputStream" not in symbol_variants(
        "java.net.HttpURLConnection.getOutputStream"
    )
    assert "connect" not in symbol_variants("java.net.Socket.connect")


def test_connection_setup_aliases_have_one_sink_owner():
    sinks = load_inventory("sinks")
    for symbol in ("connect", "socket", "getaddrinfo"):
        hits = match_symbol(symbol, sinks)
        assert [(item["api"], item["category"]) for item in hits] == [
            ("connect", "network_connection")
        ]


def test_qualified_alias_keeps_its_specific_owner():
    # Pruning the bare variant must not lose the qualified match.
    hits = match_symbol("IWifiStaIface.connect", load_inventory("sinks"))
    assert [item["api"] for item in hits] == ["Native_HAL_WifiControl"]


def test_versioned_symbol_matches():
    hits = match_symbol("send@@LIBC", load_inventory("sinks"))
    assert hits


def test_java_descriptor_and_jni_mangled_names_match():
    sources = load_inventory("sources")
    assert match_symbol("Landroid/provider/Settings$Secure;->getString", sources)
    assert match_symbol("android.provider.Settings$Secure.getLong", sources)
    assert match_symbol("Java_android_provider_Settings_00024Secure_getString", sources)


def test_java_network_output_has_single_owner():
    sinks = load_inventory("sinks")

    descriptor = (
        "Ljava/net/HttpURLConnection;->getOutputStream()"
        "Ljava/io/OutputStream;"
    )
    assert [(item["api"], item["boundary"]) for item in match_symbol(descriptor, sinks)] == [
        ("Java_HttpURLConnection_output", "network_output")
    ]

    dotted = match_symbol("java.net.HttpURLConnection.getOutputStream", sinks)
    assert [item["api"] for item in dotted] == ["Java_HttpURLConnection_output"]

    # The qualified connect descriptor still resolves to its Java
    # owners, never to the bare native ``connect`` entry.
    connect_hits = match_symbol(
        "Ljava/net/HttpURLConnection;->connect()V", sinks,
    )
    assert connect_hits
    assert "connect" not in {item["api"] for item in connect_hits}


def test_one_finding_per_symbol_kind_and_category():
    functions = [
        {"name": "connect"},
        {"name": "IWifiStaIface.connect"},
        {"name": "libx.so:sym.imp.sendto"},
        {
            "name": (
                "Ljava/net/HttpURLConnection;->getOutputStream()"
                "Ljava/io/OutputStream;"
            )
        },
    ]
    findings = detect_findings(functions, [], [])
    keys = [
        (finding["symbol"], finding["kind"], finding["category"])
        for finding in findings
    ]
    assert len(keys) == len(set(keys))

    by_symbol = {}
    for finding in findings:
        by_symbol.setdefault(finding["symbol"], []).append(finding)
    assert [f["api"] for f in by_symbol["connect"]] == ["connect"]
    assert [f["api"] for f in by_symbol["IWifiStaIface.connect"]] == [
        "Native_HAL_WifiControl"
    ]
    assert [f["api"] for f in by_symbol["libx.so:sym.imp.sendto"]] == ["send"]
