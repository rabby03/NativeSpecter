"""Static evidence rules used by :mod:`nativespecter.evidence`.

These are deliberately narrow classification rules, not malware scores.
Scores are calculated only from data-flow and boundary evidence.
"""

SOURCE_NON_DATA_APIS = frozenset({
    "memcpy", "memmove", "memset", "memchr", "memcmp", "bcopy", "bzero",
    "strcpy", "strncpy", "strcat", "strncat", "strcmp", "strncmp",
    "strlen", "strnlen", "jni_onload", "registernatives", "register_natives",
    "open_device", "socket", "connect", "close", "dup", "dup2", "fcntl",
    "fork", "vfork", "clone", "wait", "waitpid", "waitid", "kill",
    "raise", "abort", "_exit", "exit", "getpid", "getppid", "gettid",
    "getuid", "geteuid", "getgid", "getegid", "clock_gettime",
    "gettimeofday", "nanosleep", "sleep", "sched_yield", "sysconf",
    "getpagesize", "getrlimit", "prlimit",
})

SOURCE_ENTRY_MARKERS = ("jni_onload", "registernatives")
SOURCE_CONTROL_CATEGORIES = (
    "native_entry_bridge", "native_method_entry", "callback_registration",
    "process_identity", "process_control", "timing_source", "timing_context",
)
SOURCE_DATA_MARKERS = (
    "read", "receiv", "input", "collect", "capture", "obtain", "query",
    "extract", "enumerat", "monitor", "observ", "inspect", "database",
    "filesystem", "file_", "_file", "media", "message", "record", "text",
    "event", "buffer", "memory", "payload", "content", "credential", "token",
    "cookie", "setting", "configuration", "identity", "metadata", "state",
    "sensor", "location", "camera", "audio", "video", "clipboard", "network",
    "telephony", "account", "contact", "notification", "shared_storage",
    "taint_parameter", "data", "value", "result", "signal",
)

COMPONENT_DELIVERY_MARKERS = (
    "sendbroadcast", "sendorderedbroadcast", "startactivity", "startservice",
    "bindservice", "binder.transact", "transact", "binder_transaction",
    "ioctl_binder_write", "binder_write_read",
)
EXTERNAL_SHARE_MARKERS = (
    "intent.action_send", "intent.action_sendto", "action_send", "action_sendto",
)
CALLBACK_MARKERS = (
    "requestlocationupdates", "onlocationresult", "networkresponse",
    "websocketlistener.onmessage", "onmessage", "tasksnapshot",
)
INTERNAL_STAGING_MARKERS = (
    "newcall", "baseurl", "requestbody.create", "newurlrequestbuilder",
    "uploaddataprovider", "stringrequest", "jsonobjectrequest", "createformdata",
    "getreference", "collection", "launchbillingflow", "loadad", "initialize",
    "bitmap.compress", "bitmap.getpixels", "media.externa", "parcel.write",
    "parcel::write", "getoutputstream",
)
NON_EGRESS_OPERATION_MARKERS = (
    "requestlocationupdates", "locationcallback.onlocationresult", "launchbillingflow",
    "loadad", "initialize", "newcall", "baseurl", "requestbody.create",
    "stringrequest", "jsonobjectrequest", "networkresponse", "newurlrequestbuilder",
    "uploaddataproviders.create", "onmessage", "tasksnapshot", "createformdata",
    "getreference", "collection", "parcel.write", "parcel::write", "getoutputstream",
    "media.externa", "bitmap.compress", "bitmap.getpixels",
)

NETWORK_OUTPUT_MARKERS = (
    "network_output", "networkoutput", "network_sink", "network_send",
    "network_exfiltration", "exfiltration", "data_exfiltration", "cloud_exfiltration",
    "c2output", "command_channel", "remote_operator", "upload", "uploads",
    "transmit", "transmits", "sendpayload", "http_output", "socket_output",
    "websocket_output", "external_endpoint",
)
TELEPHONY_OUTPUT_MARKERS = (
    "sms_output", "sms_send", "mms_output", "send_sms", "send_mms", "email_output",
    "mail_output", "email_send", "mail_send", "telephony_output", "call_output",
    "message_forwarding",
)
COMPONENT_OUTPUT_MARKERS = (
    "sendbroadcast", "broadcast_output", "broadcast_send", "ipc_output",
    "binder_transaction", "intent_output", "component_output", "share_data",
    "external_share", "cross_process_output", "interprocess_output",
)
BROADCAST_OUTPUT_MARKERS = ("sendbroadcast", "broadcast_output", "broadcast_send")
CLIPBOARD_OUTPUT_MARKERS = ("clipboard_output", "setprimaryclip", "clipboard_share")
STORAGE_OUTPUT_MARKERS = (
    "shared_storage", "external_storage", "mediastore_output", "public_file",
    "shared_file", "document_share",
)
PERIPHERAL_OUTPUT_MARKERS = (
    "bluetooth_output", "bluetooth_send", "nfc_output", "nfc_send", "usb_output",
    "usb_send", "peripheral_output", "hci_output",
)
NOTIFICATION_OUTPUT_MARKERS = (
    "notification_output", "notification_post", "statusbar_output", "log_output",
    "system_log",
)

CONTROL_MARKERS = (
    "process_control", "permission_change", "permission_control", "crypto_only",
    "lifecycle", "callback", "schedule", "scheduling", "persistence_control",
    "background_persistence", "service_control", "device_control", "hal_control",
    "_control", "control_sink",
)
DATA_MARKERS = (
    "network_output", "networkoutput", "network_sink", "exfiltration", "upload",
    "transmit", "send_data", "sendpayload", "file_output", "fileoutput", "database",
    "sqlite", "staging", "sms", "mms", "email", "mail", "clipboard_output",
    "shared_storage", "external_storage", "intent_output", "external_share",
    "bluetooth_output", "nfc_output", "usb_output", "peripheral_output",
)
STRONG_DATA_MARKERS = DATA_MARKERS + ("command_channel", "c2output")

EXECUTION_CATEGORY_MARKERS = (
    "process_execution", "dynamic_code_loading", "executable_memory",
    "java_process_execution", "java_dynamic_code_loading",
    "remote_command_execution", "native_module_loading", "daemon_execution",
)
EXECUTION_OPERATION_MARKERS = (
    "system", "popen", "execve", "execveat", "execv", "execvp",
    "posix_spawn", "posix_spawnp", "runtime.exec",
    "processbuilder.start", "shellcommand.exec", "dlopen", "android_dlopen_ext",
    "dlsym", "system.load", "system.loadlibrary", "dexclassloader.loadclass",
    "mprotect", "mmap_exec",
)
REMOTE_INPUT_MARKERS = (
    "remote", "network_input", "download", "command", "payload", "web_content",
    "socket_input", "http_input", "received_data",
)
PERSISTENCE_CATEGORY_MARKERS = (
    "process_persistence", "boot_persistence", "background_persistence",
    "scheduled_work", "persistent_service", "native_persistence",
    "persistent_daemon", "stalkerware_persistent",
)
PERSISTENCE_OPERATION_MARKERS = (
    "boot_completed", "locked_boot_completed", "startforegroundservice",
    "startforeground", "workmanager.enqueue", "jobscheduler.schedule",
    "alarmmanager.set", "alarmmanager.setexact", "setsid", "daemon",
)
PERSISTENCE_CONTEXT_MARKERS = (
    "boot", "background", "scheduled", "persistent", "recurring",
    "service", "daemon", "alarm", "workmanager", "jobscheduler",
)
