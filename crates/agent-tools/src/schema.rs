// SPDX-License-Identifier: Apache-2.0
//! JSON Schema definitions (`rustic_rbus::JsonValue`) for all 20 canonical agent tools.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustic_rbus::JsonValue;

fn prop(ty: &str, description: &str) -> JsonValue {
    JsonValue::Object(vec![
        (String::from("type"), JsonValue::Str(String::from(ty))),
        (
            String::from("description"),
            JsonValue::Str(String::from(description)),
        ),
    ])
}

fn enum_prop(values: &[&str], description: &str) -> JsonValue {
    JsonValue::Object(vec![
        (String::from("type"), JsonValue::Str(String::from("string"))),
        (
            String::from("enum"),
            JsonValue::Array(
                values
                    .iter()
                    .map(|v| JsonValue::Str(String::from(*v)))
                    .collect(),
            ),
        ),
        (
            String::from("description"),
            JsonValue::Str(String::from(description)),
        ),
    ])
}

fn string_array_prop(description: &str) -> JsonValue {
    JsonValue::Object(vec![
        (String::from("type"), JsonValue::Str(String::from("array"))),
        (
            String::from("items"),
            JsonValue::Object(vec![(
                String::from("type"),
                JsonValue::Str(String::from("string")),
            )]),
        ),
        (
            String::from("description"),
            JsonValue::Str(String::from(description)),
        ),
    ])
}

fn object_schema(properties: Vec<(&str, JsonValue)>, required: &[&str]) -> JsonValue {
    JsonValue::Object(vec![
        (String::from("type"), JsonValue::Str(String::from("object"))),
        (
            String::from("properties"),
            JsonValue::Object(
                properties
                    .into_iter()
                    .map(|(k, v)| (String::from(k), v))
                    .collect(),
            ),
        ),
        (
            String::from("required"),
            JsonValue::Array(
                required
                    .iter()
                    .map(|k| JsonValue::Str(String::from(*k)))
                    .collect(),
            ),
        ),
    ])
}

pub(crate) fn session_info_schema() -> JsonValue {
    object_schema(
        vec![(
            "session_id",
            prop(
                "integer",
                "Optional session ID to inspect (defaults to caller's active session)",
            ),
        )],
        &[],
    )
}

pub(crate) fn mission_open_schema() -> JsonValue {
    object_schema(
        vec![
            (
                "name",
                prop("string", "Optional human-readable mission name"),
            ),
            (
                "scope",
                prop(
                    "string",
                    "Absolute workspace folder scope for the mission branch (default /work)",
                ),
            ),
            (
                "max_steps",
                prop(
                    "integer",
                    "Optional maximum staged step budget (1..=64, default 16)",
                ),
            ),
            (
                "ttl_ticks",
                prop(
                    "integer",
                    "Optional finite mission lifetime in monotonic ticks",
                ),
            ),
            ("comment", prop("string", "Optional initial mission note")),
        ],
        &[],
    )
}

pub(crate) fn mission_target_schema() -> JsonValue {
    object_schema(
        vec![
            ("mission_id", prop("integer", "Persistent mission ID")),
            (
                "name",
                prop("string", "Mission name (alternative to mission_id)"),
            ),
        ],
        &[],
    )
}

pub(crate) fn mission_submit_schema() -> JsonValue {
    object_schema(
        vec![
            ("mission_id", prop("integer", "Persistent mission ID")),
            (
                "name",
                prop("string", "Mission name (alternative to mission_id)"),
            ),
            (
                "comment",
                prop("string", "Optional summary of changes for human review"),
            ),
        ],
        &[],
    )
}

pub(crate) fn mission_wait_schema() -> JsonValue {
    object_schema(
        vec![
            ("mission_id", prop("integer", "Persistent mission ID")),
            (
                "name",
                prop("string", "Mission name (alternative to mission_id)"),
            ),
            (
                "max_wait_s",
                prop(
                    "integer",
                    "Maximum seconds to wait before returning current pending status (capped at 45)",
                ),
            ),
        ],
        &[],
    )
}

pub(crate) fn fs_list_schema() -> JsonValue {
    object_schema(
        vec![
            ("path", prop("string", "Absolute directory path to list")),
            (
                "mission_id",
                prop(
                    "integer",
                    "Optional mission ID to list inside its isolated branch",
                ),
            ),
        ],
        &["path"],
    )
}

pub(crate) fn fs_read_schema() -> JsonValue {
    object_schema(
        vec![
            ("path", prop("string", "Absolute file path to read")),
            (
                "mission_id",
                prop(
                    "integer",
                    "Optional mission ID to read from its isolated branch",
                ),
            ),
        ],
        &["path"],
    )
}

pub(crate) fn fs_search_schema() -> JsonValue {
    object_schema(
        vec![
            (
                "path",
                prop(
                    "string",
                    "Absolute root directory or file path to search within",
                ),
            ),
            (
                "query",
                prop("string", "Non-empty UTF-8 substring to search for"),
            ),
            (
                "mission_id",
                prop(
                    "integer",
                    "Optional mission ID to search inside its isolated branch",
                ),
            ),
            (
                "max_results",
                prop(
                    "integer",
                    "Maximum matching lines to return (default 50, cap 200)",
                ),
            ),
        ],
        &["path", "query"],
    )
}

pub(crate) fn fs_write_schema() -> JsonValue {
    object_schema(
        vec![
            ("path", prop("string", "Absolute file path to write")),
            ("content", prop("string", "UTF-8 file content to write")),
            (
                "mission_id",
                prop(
                    "integer",
                    "Optional mission ID to write into its isolated branch",
                ),
            ),
            (
                "expected_version",
                prop(
                    "integer",
                    "Optional optimistic concurrency precondition (Stat.generation)",
                ),
            ),
            (
                "idempotency_key",
                prop(
                    "integer",
                    "Optional client-supplied idempotency key for safe retries",
                ),
            ),
            (
                "append",
                prop(
                    "boolean",
                    "When true, append to existing file instead of truncating",
                ),
            ),
            (
                "reason",
                prop(
                    "string",
                    "Optional caller-stated reason shown in approval prompts",
                ),
            ),
        ],
        &["path", "content"],
    )
}

pub(crate) fn fs_edit_schema() -> JsonValue {
    object_schema(
        vec![
            ("path", prop("string", "Absolute file path to edit")),
            (
                "old_text",
                prop(
                    "string",
                    "Exact non-empty substring that must occur uniquely in the file",
                ),
            ),
            (
                "new_text",
                prop("string", "Replacement UTF-8 text substituted for old_text"),
            ),
            (
                "mission_id",
                prop(
                    "integer",
                    "Optional mission ID to edit inside its isolated branch",
                ),
            ),
            (
                "expected_version",
                prop(
                    "integer",
                    "Optional optimistic Stat.generation precondition verified before writing",
                ),
            ),
            (
                "idempotency_key",
                prop(
                    "integer",
                    "Optional client-supplied idempotency key forwarded to vfs.write",
                ),
            ),
            (
                "reason",
                prop(
                    "string",
                    "Optional caller-stated reason shown in approval prompts",
                ),
            ),
        ],
        &["path", "old_text", "new_text"],
    )
}

pub(crate) fn fs_move_schema() -> JsonValue {
    object_schema(
        vec![
            ("path", prop("string", "Absolute source path")),
            ("dest", prop("string", "Absolute destination path")),
            (
                "mission_id",
                prop(
                    "integer",
                    "Optional mission ID to move within its isolated branch",
                ),
            ),
            (
                "reason",
                prop(
                    "string",
                    "Optional caller-stated reason shown in approval prompts",
                ),
            ),
        ],
        &["path", "dest"],
    )
}

pub(crate) fn fs_delete_schema() -> JsonValue {
    object_schema(
        vec![
            (
                "path",
                prop("string", "Absolute file or empty directory path to delete"),
            ),
            (
                "mission_id",
                prop(
                    "integer",
                    "Optional mission ID to delete inside its isolated branch",
                ),
            ),
            (
                "dir",
                prop(
                    "boolean",
                    "When true, remove an empty directory (vfs.rmdir); otherwise unlink a file",
                ),
            ),
            (
                "reason",
                prop(
                    "string",
                    "Optional caller-stated reason shown in approval prompts",
                ),
            ),
        ],
        &["path"],
    )
}

pub(crate) fn run_start_schema() -> JsonValue {
    object_schema(
        vec![
            ("mission_id", prop("integer", "Target open mission ID")),
            (
                "kind",
                enum_prop(
                    &["js", "wasm", "elf"],
                    "Isolated runtime kind: js, wasm, or confirmation-gated elf",
                ),
            ),
            (
                "entry",
                prop(
                    "string",
                    "Entry script, module, or executable path inside the mission scope",
                ),
            ),
            (
                "args",
                string_array_prop("Optional command-line arguments (up to 16 strings)"),
            ),
            (
                "timeout_s",
                prop(
                    "integer",
                    "Execution timeout in seconds (1..=120, default 30)",
                ),
            ),
            (
                "reason",
                prop(
                    "string",
                    "Optional caller-stated reason displayed when native elf execution asks for approval",
                ),
            ),
        ],
        &["mission_id", "kind", "entry"],
    )
}

pub(crate) fn run_wait_schema() -> JsonValue {
    object_schema(
        vec![
            ("run_id", prop("integer", "Isolated run identifier")),
            (
                "max_wait_s",
                prop(
                    "integer",
                    "Maximum seconds to wait before returning current run snapshot (capped at 45)",
                ),
            ),
            (
                "offset",
                prop("integer", "Byte offset into captured output (default 0)"),
            ),
            (
                "max_bytes",
                prop(
                    "integer",
                    "Maximum captured output bytes returned in this snapshot (cap 32768)",
                ),
            ),
        ],
        &["run_id"],
    )
}

pub(crate) fn run_cancel_schema() -> JsonValue {
    object_schema(
        vec![(
            "run_id",
            prop("integer", "Isolated run identifier to cancel"),
        )],
        &["run_id"],
    )
}

pub(crate) fn permission_request_schema() -> JsonValue {
    object_schema(
        vec![
            (
                "kind",
                enum_prop(
                    &["workspace", "service", "egress", "action"],
                    "Permission category requested: workspace, service, egress, or action",
                ),
            ),
            (
                "resource",
                prop(
                    "string",
                    "Target workspace path, destination host[:port], or service resource",
                ),
            ),
            (
                "action",
                prop(
                    "string",
                    "Requested concrete action (e.g. read, write, https_get, read,write)",
                ),
            ),
            (
                "reason",
                prop(
                    "string",
                    "Caller-stated reason displayed to the human reviewer (marked untrusted)",
                ),
            ),
            (
                "mission_id",
                prop("integer", "Optional associated open mission ID"),
            ),
            (
                "ttl_ms",
                prop(
                    "integer",
                    "Optional finite permission lifetime in milliseconds (bounded by session TTL)",
                ),
            ),
            (
                "host",
                prop("string", "Optional destination host for kind=egress"),
            ),
            (
                "port",
                prop(
                    "integer",
                    "Optional destination port for kind=egress (1..=65535)",
                ),
            ),
            (
                "ip",
                prop(
                    "string",
                    "Optional exact destination IPv4/IPv6 address to pin for kind=egress",
                ),
            ),
            (
                "args",
                prop(
                    "object",
                    "Optional structured parameters describing the requested action",
                ),
            ),
        ],
        &["kind", "resource", "action", "reason"],
    )
}

pub(crate) fn permission_wait_schema() -> JsonValue {
    object_schema(
        vec![
            ("id", prop("integer", "Approval ticket ID to wait on")),
            (
                "max_wait_s",
                prop(
                    "integer",
                    "Maximum seconds to wait before returning current pending status (capped at 45)",
                ),
            ),
        ],
        &["id"],
    )
}
