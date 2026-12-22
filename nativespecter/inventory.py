import json
import re
from functools import lru_cache
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"

# Threat-family names are useful for analyst metadata, but they must not be
# used as the behavioral identity of an API.  Otherwise a benign operation
# such as ClipboardManager.setPrimaryClip can inherit a "spyware" label from
# the catalog and contaminate both evidence scoring and model features.
_THREAT_FAMILY_TOKENS = (
    "spyware", "stalkerware", "keylogger", "adware", "bloatware",
    "backdoor", "stealer", "malware", "botnet", "wiper", "rootkit",
    "tollfraud", "toll_fraud", "ransomware", "surveillance",
)


def _neutralize_catalog_record(record):
    """Separate behavioral identity from optional threat-family metadata."""
    item = dict(record)
    fields = " ".join(str(item.get(key, "")) for key in ("api", "category"))
    families = [token for token in _THREAT_FAMILY_TOKENS
                if re.search(rf"(?:^|[_\-.]){re.escape(token)}(?:$|[_\-.])",
                             fields.lower())]
    item["threat_family"] = sorted(set(families))
    category = str(item.get("category") or "")
    for token in _THREAT_FAMILY_TOKENS:
        category = re.sub(rf"(?:^|_){re.escape(token)}(?=_|$)", "", category,
                          flags=re.IGNORECASE)
    item["behavior_category"] = re.sub(r"__+", "_", category).strip("_") or "unknown"
    # Keep the original catalog wording for analyst display, but expose a
    # neutral description to automated evidence code.
    item["threat_description"] = item.get("description")
    description = str(item.get("description") or "")
    for token in _THREAT_FAMILY_TOKENS:
        description = re.sub(rf"\b{re.escape(token)}\b", "component", description,
                             flags=re.IGNORECASE)
    item["description"] = description
    item["category"] = item["behavior_category"]
    return item

# Boundary metadata is deliberately conservative.  Sources describe where
# data enters a route, so they do not get an exit boundary.  Sink records are
# catalogued by malware family as well as API family, therefore a small
# semantic normalization layer prevents every ``*_output`` label from being
# treated as network exfiltration.  The normalized value is copied into the
# finding and report; the JSON catalog remains the source of truth for the
# API match itself.
_SINK_BOUNDARY_BY_CATEGORY = {
    "network_output": "network_output",
    "encrypted_network_output": "network_output",
    "java_network_output": "network_output",
    "ipc_output": "ipc_output",
    "java_ipc_output": "broadcast_output",
    "java_content_provider_output": "ipc_output",
    "java_clipboard_output": "clipboard_output",
    "custom_exfiltration": "network_output",
    "adware_ad_network_output": "network_output",
    "adware_analytics_output": "network_output",
    "adware_external_share": "external_share",
    "adware_notification_output": "notification_output",
    "bloatware_notification_output": "notification_output",
    "spyware_data_exfiltration": "network_output",
    "spyware_sms_output": "telephony_output",
    "spyware_clipboard_output": "clipboard_output",
    "spyware_native_exfiltration": "network_output",
    "native_hardware_data_exfiltration": "network_output",
    "spyware_third_party_network_output": "network_output",
    "spyware_third_party_analytics_output": "network_output",
    "spyware_third_party_telemetry_output": "network_output",
    "spyware_third_party_cloud_exfiltration": "network_output",
    "stalkerware_cloud_exfiltration": "network_output",
    "stalkerware_location_reporting": "network_output",
    "stalkerware_message_forwarding": "telephony_output",
    "sms_surveillance_java_sms_output": "telephony_output",
    "contact_surveillance_java_to_network": "network_output",
    "browser_spyware_native_to_native_exfiltration": "network_output",
    "information_stealer_java_to_network": "network_output",
    "information_stealer_native_binder_output": "ipc_output",
    "toll_fraud_java_to_network": "network_output",
    "cryptocurrency_mining_java_to_network": "network_output",
    "cryptocurrency_mining_native_to_native_pool": "network_output",
    "crypto_transaction_hijacker_java_to_network": "network_output",
    "nfc_payment_abuse_java_to_network": "network_output",
    "email_manipulator_java_to_network": "network_output",
    "wiper_malware_java_network_sink": "network_output",
    "wiper_malware_native_network_sink": "network_output",
    "data_corruption_malware_java_network_sink": "network_output",
    # Local persistence is a data-bearing sink but not an external boundary.
    "file_persistence": "private_file",
    "java_file_persistence": "private_file",
    "spyware_local_staging": "private_file",
    "spyware_native_local_staging": "private_file",
    "adware_tracking_persistence": "private_file",
    "spyware_third_party_local_staging": "private_file",
    "keylogger_java_to_java_persistence": "private_file",
    "keylogger_native_to_native_persistence": "private_file",
    "screenlogger_java_to_java_persistence": "shared_storage",
    "contact_surveillance_native_to_native_persistence": "private_file",
    "information_stealer_java_to_java_persistence": "private_file",
    "information_stealer_native_to_native_persistence": "private_file",
    "credential_stealer_java_to_java_persistence": "private_file",
    "credential_stealer_native_to_native_persistence": "private_file",
    "remote_file_manager_native_to_native_persistence": "private_file",
    "remote_config_native_to_native_persistence": "private_file",
    "remote_payload_executor_native_to_native_persistence": "private_file",
    "rootkit_native_to_native_persistence": "private_file",
    "log_tampering_native_to_native_persistence": "private_file",
    "process_injection_native_to_native_persistence": "private_file",
}


def _infer_sink_boundary(item):
    """Return an explicit boundary for every sink catalog record.

    ``external`` channels are kept narrow because they affect path scoring.
    The remaining values describe where the operation terminates without
    claiming that data left the application.
    """
    if item.get("boundary"):
        return item["boundary"]
    category = str(item.get("category") or "").lower()
    api = str(item.get("api") or "").lower()

    mapped = _SINK_BOUNDARY_BY_CATEGORY.get(category)
    if mapped:
        return mapped
    if category == "network_connection" or api in {"connect", "socket", "socket_connect"}:
        return "network_connection"
    if any(marker in category for marker in (
        "network_output", "network_sink", "_to_network", "_network_",
        "_exfiltration", "cloud_exfiltration", "analytics_output",
        "telemetry_output",
    )):
        return "network_output"
    if any(marker in category for marker in (
        "command_and_control", "remote_command_channel", "operator_commands",
        "cookie_download", "web_content",
    )):
        return "network_input"
    if "network_control" in category or "wifi_control" in category:
        return "network_control"
    if "broadcast" in category and any(marker in category for marker in ("output", "send", "forward")):
        return "broadcast_output"
    if "content_provider_output" in category or "ipc_output" in category or "binder_output" in category:
        return "ipc_output"
    if "binder_control" in category or "android_service_control" in category:
        return "ipc_control"
    if any(marker in category for marker in (
        "sms_output", "message_forwarding", "email_output", "mail_output",
    )):
        return "telephony_output"
    if any(marker in category for marker in (
        "sms_", "telephony", "call_", "radio_control", "modem_control", "ril_", "ims_",
    )):
        return "telephony_control"
    if "clipboard_output" in category:
        return "clipboard_output"
    if "clipboard" in category:
        return "clipboard_control"
    if "external_share" in category or "share_data" in category:
        return "external_share"
    if "notification_output" in category or "statusbar_output" in category:
        return "notification_output"
    if "screenlogger_java_to_java_persistence" in category:
        return "shared_storage"
    if any(marker in category for marker in ("shared_memory", "shared_storage")):
        return "shared_memory"
    if any(marker in category for marker in ("file_deletion", "file_sink", "file_destruction", "unlink", "overwrite")):
        return "file_control"
    if any(marker in category for marker in (
        "file_persistence", "file_output", "local_staging", "_database",
        "_persistence", "tracking_persistence", "java_to_java_persistence",
        "native_to_native_persistence",
    )):
        if any(marker in category for marker in (
            "boot_persistence", "background_persistence", "persistent_service",
            "persistent_collection", "native_persistence", "third_party_persistence",
        )):
            return "process_persistence"
        return "private_file"
    if any(marker in category for marker in (
        "process_execution", "process_control", "daemon_execution",
        "remote_command_execution", "process_archive",
    )):
        return "process_execution"
    if any(marker in category for marker in (
        "dynamic_code_loading", "executable_memory", "module_loading",
        "code_obfuscation",
    )):
        return "code_execution"
    if any(marker in category for marker in (
        "java_to_native_bridge", "native_to_java_bridge", "native_to_java_callback",
        "native_callback", "native_to_java_output", "custom_native_to_java",
        "java_to_java_forwarding", "jni_",
    )):
        return "jni_bridge"
    if any(marker in category for marker in (
        "audio_output", "display_output", "overlay_output", "fullscreen_display",
        "web_content_output", "browser_redirect", "frame_output", "container_output",
        "image_output", "playback_output",
    )):
        return "device_output"
    if any(marker in category for marker in (
        "_control", "control_sink", "system_configuration", "system_control",
        "policy", "permission", "security", "environment_manipulation",
    )):
        return "device_control"
    if any(marker in category for marker in (
        "buffer", "encoding", "obfuscation", "crypto", "compute", "state",
        "memory", "callback", "registration", "forwarding", "output",
    )):
        return "internal"
    return "internal"


def _normalized_inventory(kind, records):
    """Attach an explicit boundary to every sink while loading the catalog."""
    records = [_neutralize_catalog_record(record) for record in records]
    if kind != "sinks":
        return records
    normalized = []
    for record in records:
        item = dict(record)
        item["boundary"] = _infer_sink_boundary(item)
        normalized.append(item)
    return normalized

@lru_cache(maxsize=None)
def load_inventory(kind):
    # Catalogs are static data; detect_findings runs per native library
    # (160+ times for many-library APKs) and previously re-read, parsed,
    # validated and neutralized both files on every call (~0.1s each).
    # Callers treat the returned records as read-only.
    if kind not in ("sources", "sinks"):
        raise ValueError("kind must be 'sources' or 'sinks'")
    with (DATA_DIR / f"{kind}.json").open(encoding="utf-8") as stream:
        records = json.load(stream)
    _validate_alias_regexes(records, kind)
    return _normalized_inventory(kind, records)

def normalize_symbol(name):
    # Strip ELF symbol version suffix (e.g. foo@@LIBC).
    return str(name).split("@", 1)[0]




def _symbol_variants_uncached(name):
    """Return common ELF, Java, JNI and Dalvik spellings of one API name."""
    value = normalize_symbol(name)
    variants = {value}

    # Native functions are prefixed when merged into the APK-wide graph.  For
    # example, Radare2 reports ``sym.imp.sendto`` and the analyzer stores it as
    # ``libbot.so:sym.imp.sendto``.  Inventory aliases describe the underlying
    # API (``sendto``), so retain the original spelling for graph identity but
    # also expose the useful ELF/Radare2 suffixes for source/sink matching.

    native_value = value.rsplit(":", 1)[-1]
    variants.add(native_value)

    # Only strip Radare2-generated prefixes (sym.imp.sendto -> sendto,
    # sym.sqlite3_expired -> sqlite3_expired, rsym.demo -> demo).  These
    # cover external imports (sym.imp.*) and defined/internal functions
    # (sym.*/rsym.*) alike; the prefix is never part of the API name.
    # The former generic unqualified rule also produced the bare method
    # name for dotted Java aliases (HttpURLConnection.getOutputStream ->
    # getOutputStream, IWifiStaIface.connect -> connect), which made
    # unrelated catalog entries collide on one generic variant and gave
    # a single symbol several redundant sink/source owners.
    for prefix in ("sym.imp.", "rsym.", "sym."):
        if native_value.startswith(prefix):
            variants.add(native_value[len(prefix):])
            break

    # Dalvik/JNI descriptors: Lpkg/Class$Inner;->method(args)return
    if value.startswith("L") and ";->" in value:
        value = value[1:].split(";->", 1)[0] + "." + value.split(";->", 1)[1].split("(", 1)[0]
        variants.add(value)
    elif value.startswith("L") and ";" in value:
        variants.add(value[1:].split(";", 1)[0])

    # JNI exported names, including escaped '$' (0x24), '/' (0x2f), and '_'.
    if value.startswith("Java_"):
        decoded = value[5:]
        decoded = decoded.replace("_00024", "$").replace("_0002f", "/").replace("_0005f", "_")
        variants.add(decoded.replace("/", ".").replace("_", "."))

    expanded = set()
    for variant in variants:
        expanded.add(variant)
        expanded.add(variant.replace("/", "."))
        expanded.add(variant.replace("$", "."))
        expanded.add(variant.replace("/", ".").replace("$", "."))
    return expanded


@lru_cache(maxsize=131072)
def _symbol_variants_cached(name):
    return frozenset(_symbol_variants_uncached(name))


def symbol_variants(name):
    # detect_findings looks every symbol up in both inventories, so the
    # same symbol's variants were previously generated twice per symbol.
    return _symbol_variants_cached(str(name))




@lru_cache(maxsize=512)
def _compile_alias_regex(pattern):
    """Compile one catalog regex and reuse it across symbol matches."""
    return re.compile(pattern)


@lru_cache(maxsize=None)
def _regex_required_tail(pattern):
    """Literal run a fullmatch of ``pattern`` must end with, or "".

    Catalog alias regexes are tried against every variant of every
    symbol; most variants cannot match because they lack the literal
    method tail the pattern ends with (e.g. ``getOutputStream``).
    Checking that substring first (C-speed) skips most fullmatches.
    When the pattern ends with a group or quantifier no tail is
    provable and "" disables the prefilter for that pattern.
    """

    tail = []
    i = len(pattern)
    while i > 0:
        if i >= 2 and pattern[i - 2] == "\\":
            escaped = pattern[i - 1]
            if escaped.isalnum():
                break
            tail.append(escaped)
            i -= 2
            continue
        char = pattern[i - 1]
        if char.isalnum() or char in "_.":
            tail.append(char)
            i -= 1
            continue
        break
    return "".join(reversed(tail))


def _validate_alias_regexes(records, kind):
    """Fail early on malformed optional regex aliases in the catalog."""
    for record in records:
        patterns = record.get("alias_regex", [])
        if isinstance(patterns, str):
            patterns = [patterns]
        if not isinstance(patterns, list):
            raise ValueError(
                f"{kind} record {record.get('api', '<unknown>')} has a non-list alias_regex"
            )
        for pattern in patterns:
            try:
                _compile_alias_regex(pattern)
            except (re.error, TypeError) as exc:
                raise ValueError(
                    f"{kind} record {record.get('api', '<unknown>')} has invalid alias_regex "
                    f"{pattern!r}: {exc}"
                ) from exc


def _regex_alias_matches_variants(variants, patterns):
    """Match explicit regex aliases against normalized symbol spellings.

    Patterns are full matches, not substring searches.  Existing ``aliases``
    remain literal for backwards compatibility; regex is opt-in through the
    ``alias_regex`` catalog field.
    """
    for pattern in patterns or ():
        regex = _compile_alias_regex(pattern)
        tail = _regex_required_tail(regex.pattern)
        if any(
            (not tail or variant.endswith(tail)) and regex.fullmatch(variant)
            for variant in variants
        ):
            return True
    return False


def _regex_alias_matches(symbol, patterns):
    """Backward-compatible wrapper for callers with one symbol."""
    return _regex_alias_matches_variants(symbol_variants(symbol), patterns)


@lru_cache(maxsize=4096)
def _generated_java_alias_regexes(alias):
    """Generate safe package-agnostic regexes for Java-style aliases.

    The catalog intentionally contains concise names such as
    ``PackageManager.getInstalledPackages``.  DEX symbols contain the full
    package descriptor, so an exact alias can miss a valid API.  Only aliases
    beginning with an uppercase class/interface name are expanded; fully
    qualified lowercase names and wildcard aliases keep their existing exact
    behavior.
    """
    value = str(alias or "")
    if not value or any(token in value for token in ("/", "\\", "*", "@", "[", "]", "::")):
        return ()
    variants = symbol_variants(value)
    prefix = r"(?:[A-Za-z_$][A-Za-z0-9_$]*\.)*"
    patterns = []
    for variant in variants:
        parts = variant.split(".")
        if not parts or not parts[0] or not parts[0][0].isupper():
            continue
        if len(parts) > 1:
            patterns.append(prefix + re.escape(variant))
    return tuple(dict.fromkeys(patterns))


@lru_cache(maxsize=4096)
def _generated_java_alias_suffixes(alias):
    """Return Java alias suffixes represented by package-agnostic regexes."""
    value = str(alias or "")
    if not value or any(token in value for token in ("/", "\\", "*", "@", "[", "]", "::")):
        return ()
    suffixes = []
    for variant in symbol_variants(value):
        parts = variant.split(".")
        if len(parts) > 1 and parts[0] and parts[0][0].isupper():
            suffixes.append(variant)
    return tuple(dict.fromkeys(suffixes))


@lru_cache(maxsize=8192)
def _literal_alias_variants(alias):
    return frozenset(symbol_variants(alias))


def _alias_matches_variants(variants, alias):
    for variant in variants:
        if alias.endswith(".*"):
            if variant.startswith(alias[:-1]):
                return True
        elif variant == alias or variant in _literal_alias_variants(alias):
            return True
    return False


def _alias_matches(symbol, alias):
    for variant in symbol_variants(symbol):
        if alias.endswith(".*"):
            if variant.startswith(alias[:-1]):
                return True
        elif variant == alias or variant in symbol_variants(alias):
            return True
    return False


_INVENTORY_MATCHERS = {}


def _build_inventory_matcher(inventory):
    """Build an indexed matcher shared by every symbol lookup."""
    exact = {}
    wildcard = []
    java_suffix = {}
    regex = []
    for index, item in enumerate(inventory):
        aliases = set(item.get("aliases", [])) | {item["api"]}
        for alias in aliases:
            # Intent.putExtra is an internal payload container, not a
            # location/network sink. Keep the family entry for documentation,
            # but do not let this broad alias create a false external finding.
            if (item.get("api") == "Java_Stalkerware_LocationSharing"
                    and alias == "Intent.putExtra"):
                continue
            if alias.endswith(".*"):
                wildcard.append((alias[:-1], index))
            else:
                for variant in _literal_alias_variants(alias):
                    exact.setdefault(variant, set()).add(index)
            if item.get("api_type") in {"java_api", "jni"}:
                for suffix in _generated_java_alias_suffixes(alias):
                    java_suffix.setdefault(suffix, set()).add(index)
        patterns = item.get("alias_regex", [])
        if isinstance(patterns, str):
            patterns = [patterns]
        for pattern in patterns:
            compiled = _compile_alias_regex(pattern)
            regex.append((compiled, index, _regex_required_tail(compiled.pattern)))
    return exact, wildcard, java_suffix, regex


def _get_inventory_matcher(inventory):
    key = id(inventory)
    cached = _INVENTORY_MATCHERS.get(key)
    if cached is not None and cached[0] is inventory:
        return cached[1]
    matcher = _build_inventory_matcher(inventory)
    _INVENTORY_MATCHERS[key] = (inventory, matcher)
    return matcher


def api_domain(item):
    """Return a stable, human-readable API family for a catalog entry."""
    api_type = item.get("api_type", "native_or_legacy")
    library = item.get("library", "unknown")
    return item.get("domain") or api_type or library

def _category_owner_indexes(inventory, details):
    """Keep one owning catalog entry per behavior category.

    Several catalog variants can describe the same operation (for
    example a package-agnostic ``HttpURLConnection.getOutputStream``
    alias and a fully qualified ``java.net.HttpURLConnection...``
    alias, both ``java_network_output``).  Emitting both created
    redundant findings for one symbol.  The keeper is the entry whose
    API name itself matched, else the one matched by the least
    qualified (fewest dot components) plain alias, else the earliest
    catalog entry.  Entries in different behavior categories are
    independent classifications and are all kept.
    """

    if len(details) <= 1:
        return set(details)

    by_category = {}
    for index in details:
        item = inventory[index]
        category = item.get("behavior_category") or item.get("category") or ""
        by_category.setdefault(category, []).append(index)

    keep = set()
    for indexes in by_category.values():
        if len(indexes) == 1:
            keep.add(indexes[0])
            continue

        def rank(index):
            item = inventory[index]
            plain_values = [
                value for value in details[index]["values"]
                if "\\" not in value and "(?:" not in value
            ]
            api_exact = 0 if item.get("api") in plain_values else 1
            specificity = min(
                (value.count(".") for value in plain_values), default=99,
            )
            return (api_exact, specificity, index)

        keep.add(min(indexes, key=rank))
    return keep


def match_symbol(name, inventory):
    return [
        {key: value for key, value in item.items() if key != "catalog_match"}
        for item in match_symbol_details(name, inventory)
    ]


def match_symbol_details(name, inventory):
    """Return catalog matches with deterministic match provenance.

    Literal aliases and canonical API names are preferred.  Wildcards,
    package-agnostic Java aliases, and explicit ``alias_regex`` entries are
    reported separately so downstream evidence can distinguish exact API
    identity from a broader catalog rule.
    """
    exact, wildcard, java_suffix, regex = _get_inventory_matcher(inventory)
    variants = symbol_variants(name)
    details = {}

    def add(index, mode, value):
        record = details.setdefault(index, {"modes": set(), "values": set()})
        record["modes"].add(mode)
        record["values"].add(value)

    for variant in variants:
        for index in exact.get(variant, ()):
            add(index, "exact_alias", variant)
        for prefix, index in wildcard:
            if variant.startswith(prefix):
                add(index, "wildcard_alias", prefix + "*")
        for index in java_suffix.get(variant, ()):
            add(index, "java_alias", variant)
        start = variant.find(".")
        while start >= 0:
            suffix = variant[start + 1:]
            for index in java_suffix.get(suffix, ()):
                add(index, "java_alias", suffix)
            start = variant.find(".", start + 1)
        for pattern, index, tail in regex:
            # The pattern ends with this literal run, so a fullmatch must
            # end with it too; endswith is a cheaper necessary condition
            # than a substring scan.
            if tail and not variant.endswith(tail):
                continue
            if pattern.fullmatch(variant):
                add(index, "alias_regex", pattern.pattern)

    keep = _category_owner_indexes(inventory, details)

    result = []
    for index, item in enumerate(inventory):
        detail = details.get(index)
        if not detail or index not in keep:
            continue
        result.append({
            **item,
            "catalog_match": {
                "modes": sorted(detail["modes"]),
                "values": sorted(detail["values"]),
            },
        })
    return result

def detect_findings(functions, imports, exports=None):
    sources = load_inventory("sources")
    sinks = load_inventory("sinks")
    symbols = set(imports or []) | set(exports or [])
    symbols.update(fn.get("name", "") for fn in (functions or []))
    findings = []
    for symbol in sorted(s for s in symbols if s):
        for kind, inventory in (("source", sources), ("sink", sinks)):
            for item in match_symbol_details(symbol, inventory):
                # Intent.putExtra only stages a value in an Intent. It is not
                # an external sink unless a later exported component or
                # concrete transport operation carries the payload out.
                if (
                    kind == "sink"
                    and item.get("api") == "Java_Stalkerware_LocationSharing"
                    and ("putExtra" in symbol or "putExtras" in symbol)
                ):
                    continue
                findings.append({
                    "kind": kind,
                    "symbol": symbol,
                    "api": item["api"],
                    "api_type": item.get("api_type", "native_or_legacy"),
                    "api_domain": api_domain(item),
                    "api_library": item.get("library", "unknown"),
                    "library": item["library"],
                    "category": item["category"],
                    "behavior_category": item.get("behavior_category", item["category"]),
                    "threat_family": item.get("threat_family", []),
                    "boundary": item.get("boundary"),
                    "description": item["description"],
                    "taint_parameter": item.get("taint_parameter"),
                    "confidence": item.get("confidence", "low"),
                    "context_required": item.get("context_required", True),
                    "evidence": "catalog_symbol_match",
                    "catalog_match": item.get("catalog_match", {}),
                })
    return findings
