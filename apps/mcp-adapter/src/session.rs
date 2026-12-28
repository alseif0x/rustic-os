// SPDX-License-Identifier: Apache-2.0
//! Stateful `#![no_std]` MCP external-agent session controller:
//! - Classic `initialize` (`2025-11-25`, `2024-11-05`) and modern `2026-07-28` `server/discover`
//! - Grant-filtered 20-tool canonical catalog (`rustic-agent-tools`)
//! - Strict single active external agent session enforcement with clean disconnect reset
//! - Non-blocking Trusted System Prompt pairing flow with mandatory external-egress warning
//! - Non-blocking 45s-capped wait loop (`permission_wait`, `mission_wait`, `run_wait`)
//!   that concurrently services `ping` and `notifications/cancelled`.

use alloc::{format, string::String, vec, vec::Vec};

use rustic_agent_tools::{
    MAX_WAIT_SECONDS, RaiActionDescriptor, ToolExecError, encode_mcp_tools_list,
    encode_progressive_mcp_tools_list, execute_tool, filter_tools_for_grants, find_tool,
    is_wait_resolved, is_wait_tool, query_self_grants, recommended_wait_poll_ms,
    requested_wait_seconds,
};
use rustic_rbus::{
    CallRequest, CallResponse, JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST, JsonValue, MCP_DEFAULT_DISCOVER_CACHE_SCOPE,
    MCP_DEFAULT_DISCOVER_TTL_MS, MCP_DEFAULT_INSTRUCTIONS, McpId, McpRequest, RBusError, Value,
    encode_discover_result, encode_discover_result_with_rai, encode_initialize_result_for_version,
    encode_initialize_result_with_rai, encode_jsonrpc_error, encode_jsonrpc_result,
    encode_ping_result, encode_tool_call_cancelled_result, encode_tool_call_result,
    negotiate_initialize_version, parse_mcp_line, value_to_json,
};

use crate::bridge::{BridgeToolExecutor, RBusBridge, SERVER_NAME, SERVER_VERSION};
use crate::rai_ops::{
    RaiMode, RevisionCheck, build_handshake_rai_meta, enrich_tool_response, handle_rai_meta_tool,
    is_rai_meta_tool, precheck_live_grants_for_call, query_live_snapshot, snapshot_has_live_grants,
    verify_rai_revision_and_strip,
};

/// Kernel monotonic timer frequency (100 Hz = 10 ms per tick).
pub const TICKS_PER_SEC: u64 = 100;
/// Maximum timeout (seconds) for an in-flight pairing Trusted System Prompt.
pub const PAIRING_TIMEOUT_SECONDS: u64 = 60;
/// Mandatory warning displayed when pairing any external agent.
pub const MANDATORY_EXTERNAL_EGRESS_WARNING: &str = "Files read by an external agent are sent to its external provider (Anthropic/OpenAI). RusticOS only controls actions inside RusticOS.";

#[derive(Clone, Debug, PartialEq, Eq)]
struct ActiveClient {
    name: String,
    protocol_version: String,
    session_id: Option<u64>,
    paired: bool,
    rai_mode: RaiMode,
    had_prior_grants: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DiscoveredClient {
    name: String,
    protocol_version: String,
    rai_mode: RaiMode,
    had_prior_grants: bool,
}

#[derive(Clone, Debug)]
struct PendingWait {
    request_id: McpId,
    tool_name: String,
    arguments: JsonValue,
    started_tick: u64,
    deadline_tick: u64,
    next_poll_tick: u64,
    poll_interval_ticks: u64,
    last_response: CallResponse,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PairingReplyMode {
    ExplicitPair,
    Initialize(String),
    ServerDiscover,
}

impl PairingReplyMode {
    const fn is_handshake(&self) -> bool {
        matches!(self, Self::Initialize(_) | Self::ServerDiscover)
    }
}

#[derive(Clone, Debug)]
struct PendingPairing {
    request_id: McpId,
    prompt_id: u64,
    client_name: String,
    pairing_code: String,
    scope: String,
    deadline_tick: u64,
    next_poll_tick: u64,
    poll_interval_ticks: u64,
    reply_mode: PairingReplyMode,
    rai_mode: RaiMode,
}

/// Event-driven MCP adapter session enforcing a single external agent, grant-filtered
/// canonical tools, non-blocking waits, and compositor pairing.
#[derive(Debug)]
pub struct McpSession {
    active_client: Option<ActiveClient>,
    discovered_client: Option<DiscoveredClient>,
    pending_wait: Option<PendingWait>,
    pending_pairing: Option<PendingPairing>,
    pair_nonce: u64,
    rai_catalog_override: Option<&'static [RaiActionDescriptor]>,
}

impl Default for McpSession {
    fn default() -> Self {
        Self::new()
    }
}

impl McpSession {
    /// Creates a fresh idle session ready for one external MCP client.
    pub const fn new() -> Self {
        Self {
            active_client: None,
            discovered_client: None,
            pending_wait: None,
            pending_pairing: None,
            pair_nonce: 1,
            rai_catalog_override: None,
        }
    }

    /// Overrides the static RAI action descriptor catalog (used to verify stale-descriptor
    /// and removed-handler recovery deterministically without altering `CANONICAL_TOOLS`).
    pub fn set_rai_catalog_override(&mut self, catalog: Option<&'static [RaiActionDescriptor]>) {
        self.rai_catalog_override = catalog;
    }

    /// Returns the negotiated [`RaiMode`] of the active (or discovered) client.
    pub fn active_rai_mode(&self) -> RaiMode {
        self.active_client
            .as_ref()
            .map(|c| c.rai_mode)
            .or_else(|| self.discovered_client.as_ref().map(|d| d.rai_mode))
            .unwrap_or(RaiMode::Classic)
    }

    /// Returns `true` when an external MCP client currently holds the single session slot.
    pub const fn has_active_session(&self) -> bool {
        self.active_client.is_some()
    }

    /// Returns `true` when a non-blocking wait or pairing poll is currently in flight.
    pub const fn has_pending_work(&self) -> bool {
        self.pending_wait.is_some() || self.pending_pairing.is_some()
    }

    /// Returns the name of the currently active client, if any.
    pub fn active_client_name(&self) -> Option<&str> {
        self.active_client.as_ref().map(|c| c.name.as_str())
    }

    /// Resets session state cleanly on transport disconnect/EOF so the next external client
    /// can connect immediately.
    ///
    /// Cancels any active pairing prompt and stops any broker `AgentSession` opened by pairing
    /// so paired grants die immediately when the client disconnects.
    pub fn on_disconnect(&mut self, rbus: &mut impl RBusBridge) {
        if let Some(pair) = self.pending_pairing.take() {
            let _ = rbus.call(&CallRequest {
                service: String::from("agent"),
                action: String::from("pair_cancel"),
                resource: String::from("service:agent"),
                args: vec![(String::from("prompt_id"), Value::U64(pair.prompt_id))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            });
        }
        self.pending_wait = None;
        self.discovered_client = None;
        if let Some(client) = self.active_client.take()
            && let Some(sid) = client.session_id
        {
            let _ = rbus.call(&CallRequest {
                service: String::from("agent"),
                action: String::from("session_stop"),
                resource: String::from("service:agent"),
                args: vec![
                    (String::from("session_id"), Value::U64(sid)),
                    (
                        String::from("reason"),
                        Value::Str(String::from("mcp_client_disconnected")),
                    ),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            });
        }
    }

    /// Processes one incoming JSON-RPC line at monotonic `now_tick`, returning zero or more
    /// response lines to send immediately (without trailing `\n`).
    pub fn handle_line(
        &mut self,
        line: &str,
        rbus: &mut impl RBusBridge,
        now_tick: u64,
    ) -> Vec<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }

        let request = match parse_mcp_line(trimmed) {
            Ok(req) => req,
            Err(err) => return vec![err.to_jsonrpc_error()],
        };

        match request {
            // `ping` is ALWAYS serviced immediately, even while a wait or pairing prompt is active.
            McpRequest::Ping { id } => vec![encode_ping_result(&id)],
            McpRequest::NotificationsInitialized => Vec::new(),
            McpRequest::NotificationsExit => {
                self.on_disconnect(rbus);
                Vec::new()
            }
            McpRequest::NotificationsCancelled { request_id, reason } => {
                self.handle_cancellation(&request_id, reason.as_deref(), rbus)
            }
            McpRequest::ServerDiscover {
                id,
                protocol_version,
                client_name,
                requested_scope,
                rai_mode,
                ..
            } => self.handle_server_discover(
                id,
                protocol_version,
                client_name,
                requested_scope,
                rai_mode,
                rbus,
                now_tick,
            ),
            McpRequest::Initialize {
                id,
                protocol_version,
                client_name,
                requested_scope,
                rai_mode,
                ..
            } => self.handle_initialize(
                id,
                protocol_version,
                client_name,
                requested_scope,
                rai_mode,
                rbus,
                now_tick,
            ),
            McpRequest::Pair {
                id,
                client_name,
                scope,
                ttl_ms,
            } => self.handle_pair_request(id, client_name, scope, ttl_ms, rbus, now_tick),
            McpRequest::ToolsList { id } => self.handle_tools_list(id, rbus, now_tick),
            McpRequest::ToolsCall {
                id,
                name,
                arguments,
            } => self.handle_tools_call(id, name, arguments, rbus, now_tick),
            McpRequest::ResourcesList { id } => {
                vec![encode_jsonrpc_result(
                    &id,
                    JsonValue::Object(vec![(
                        String::from("resources"),
                        JsonValue::Array(Vec::new()),
                    )]),
                )]
            }
            McpRequest::ResourcesRead { id, uri } => self.handle_resources_read(id, uri, rbus),
        }
    }

    /// Advances any active non-blocking wait or pairing poll at monotonic `now_tick`,
    /// returning completed JSON-RPC response lines ready for immediate transmission.
    pub fn poll_pending(&mut self, rbus: &mut impl RBusBridge, now_tick: u64) -> Vec<String> {
        let mut responses = Vec::new();
        if let Some(reply) = self.poll_pending_pairing(rbus, now_tick) {
            responses.push(reply);
        }
        if let Some(reply) = self.poll_pending_wait(rbus, now_tick) {
            responses.push(reply);
        }
        responses
    }

    fn handle_cancellation(
        &mut self,
        request_id: &McpId,
        reason: Option<&str>,
        rbus: &mut impl RBusBridge,
    ) -> Vec<String> {
        if self
            .pending_wait
            .as_ref()
            .is_some_and(|w| &w.request_id == request_id)
            && let Some(wait) = self.pending_wait.take()
        {
            return vec![encode_tool_call_cancelled_result(
                &wait.request_id,
                &wait.tool_name,
                reason,
            )];
        }
        if self
            .pending_pairing
            .as_ref()
            .is_some_and(|p| &p.request_id == request_id)
            && let Some(pair) = self.pending_pairing.take()
        {
            let _ = rbus.call(&CallRequest {
                service: String::from("agent"),
                action: String::from("pair_cancel"),
                resource: String::from("service:agent"),
                args: vec![(String::from("prompt_id"), Value::U64(pair.prompt_id))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            });
            if pair.reply_mode.is_handshake() {
                return vec![encode_jsonrpc_error(
                    &pair.request_id,
                    JSONRPC_INTERNAL_ERROR,
                    reason.unwrap_or("pairing cancelled"),
                )];
            }
            return vec![encode_jsonrpc_result(
                &pair.request_id,
                JsonValue::Object(vec![
                    (String::from("paired"), JsonValue::Bool(false)),
                    (String::from("cancelled"), JsonValue::Bool(true)),
                    (
                        String::from("status"),
                        JsonValue::Str(String::from("cancelled")),
                    ),
                    (
                        String::from("pairing_code"),
                        JsonValue::Str(pair.pairing_code),
                    ),
                    (
                        String::from("reason"),
                        reason.map_or(JsonValue::Null, |r| JsonValue::Str(String::from(r))),
                    ),
                ]),
            )];
        }
        Vec::new()
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_server_discover(
        &mut self,
        id: McpId,
        protocol_version: Option<String>,
        client_name: Option<String>,
        requested_scope: Option<String>,
        rai_mode_raw: Option<String>,
        rbus: &mut impl RBusBridge,
        now_tick: u64,
    ) -> Vec<String> {
        if self.pending_pairing.is_some() {
            return vec![encode_jsonrpc_error(
                &id,
                JSONRPC_INVALID_REQUEST,
                "a pairing request is already in progress",
            )];
        }
        if let Some(active) = self.active_client.as_ref()
            && let Some(ref incoming) = client_name
            && incoming != &active.name
        {
            return vec![encode_jsonrpc_error(
                &id,
                JSONRPC_INVALID_REQUEST,
                "only one active external agent session is permitted at a time; disconnect the existing session first",
            )];
        }
        let rai_mode = RaiMode::from_opt(rai_mode_raw.as_deref());
        let resolved_name = client_name.unwrap_or_else(|| String::from("external-mcp"));
        if self.active_client.is_none()
            && let Some(scope) = requested_scope
        {
            let mut exec = BridgeToolExecutor(rbus);
            if let Ok(snap) = query_self_grants(&mut exec)
                && snap.grants.is_empty()
                && snap.compositor_available
            {
                return self.start_pairing(
                    id,
                    resolved_name,
                    scope,
                    None,
                    PairingReplyMode::ServerDiscover,
                    rai_mode,
                    rbus,
                    now_tick,
                );
            }
        }
        let mut had_prior_grants = self
            .active_client
            .as_ref()
            .is_some_and(|c| c.had_prior_grants);
        let rai_meta = build_handshake_rai_meta(rbus, now_tick, &mut had_prior_grants, rai_mode);
        if let Some(active) = self.active_client.as_mut() {
            active.had_prior_grants = had_prior_grants;
            if rai_mode.is_rai() {
                active.rai_mode = rai_mode;
            }
        } else {
            self.discovered_client = Some(DiscoveredClient {
                name: resolved_name,
                protocol_version: protocol_version.unwrap_or_else(|| String::from("2026-07-28")),
                rai_mode,
                had_prior_grants,
            });
        }
        if rai_meta.is_some() {
            vec![encode_discover_result_with_rai(
                &id,
                SERVER_NAME,
                SERVER_VERSION,
                MCP_DEFAULT_INSTRUCTIONS,
                MCP_DEFAULT_DISCOVER_TTL_MS,
                MCP_DEFAULT_DISCOVER_CACHE_SCOPE,
                rai_meta,
            )]
        } else {
            vec![encode_discover_result(
                &id,
                SERVER_NAME,
                SERVER_VERSION,
                MCP_DEFAULT_INSTRUCTIONS,
                MCP_DEFAULT_DISCOVER_TTL_MS,
                MCP_DEFAULT_DISCOVER_CACHE_SCOPE,
            )]
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_initialize(
        &mut self,
        id: McpId,
        protocol_version: Option<String>,
        client_name: Option<String>,
        requested_scope: Option<String>,
        rai_mode_raw: Option<String>,
        rbus: &mut impl RBusBridge,
        now_tick: u64,
    ) -> Vec<String> {
        if self.active_client.is_some() || self.pending_pairing.is_some() {
            return vec![encode_jsonrpc_error(
                &id,
                JSONRPC_INVALID_REQUEST,
                "only one active external agent session is permitted at a time; disconnect the existing session first",
            )];
        }

        let negotiated = negotiate_initialize_version(protocol_version.as_deref());
        let discovered = self.discovered_client.take();
        let rai_mode = match rai_mode_raw.as_deref() {
            Some(raw) => RaiMode::from_opt(Some(raw)),
            None => discovered.as_ref().map_or(RaiMode::Classic, |d| d.rai_mode),
        };
        let mut had_prior_grants = discovered.as_ref().is_some_and(|d| d.had_prior_grants);
        let resolved_name = client_name
            .or_else(|| discovered.map(|d| d.name))
            .unwrap_or_else(|| String::from("external-mcp"));

        // If the client explicitly requested a folder scope on connect AND no admin grants are
        // pre-issued AND the desktop compositor is present, run the hardware-confirmed Trusted
        // System Prompt pairing flow non-blockingly. Headless `mode=rbus` (no compositor) and
        // pre-granted sessions bypass this immediately without blocking.
        if let Some(scope) = requested_scope {
            let mut exec = BridgeToolExecutor(rbus);
            if let Ok(snap) = query_self_grants(&mut exec)
                && snap.grants.is_empty()
                && snap.compositor_available
            {
                return self.start_pairing(
                    id,
                    resolved_name,
                    scope,
                    None,
                    PairingReplyMode::Initialize(String::from(negotiated)),
                    rai_mode,
                    rbus,
                    now_tick,
                );
            }
        }

        let rai_meta = build_handshake_rai_meta(rbus, now_tick, &mut had_prior_grants, rai_mode);
        self.active_client = Some(ActiveClient {
            name: resolved_name,
            protocol_version: String::from(negotiated),
            session_id: None,
            paired: false,
            rai_mode,
            had_prior_grants,
        });
        if rai_meta.is_some() {
            vec![encode_initialize_result_with_rai(
                &id,
                protocol_version.as_deref(),
                SERVER_NAME,
                SERVER_VERSION,
                rai_meta,
            )]
        } else {
            vec![encode_initialize_result_for_version(
                &id,
                protocol_version.as_deref(),
                SERVER_NAME,
                SERVER_VERSION,
            )]
        }
    }

    fn handle_pair_request(
        &mut self,
        id: McpId,
        client_name: Option<String>,
        scope: String,
        ttl_ms: Option<u64>,
        rbus: &mut impl RBusBridge,
        now_tick: u64,
    ) -> Vec<String> {
        if self.pending_pairing.is_some() {
            return vec![encode_jsonrpc_error(
                &id,
                JSONRPC_INVALID_REQUEST,
                "a pairing request is already in progress",
            )];
        }
        if self.active_client.as_ref().is_some_and(|c| c.paired) {
            return vec![encode_jsonrpc_error(
                &id,
                JSONRPC_INVALID_REQUEST,
                "only one active external agent session is permitted at a time",
            )];
        }
        let rai_mode = self.active_rai_mode();
        let resolved_name = client_name
            .or_else(|| self.active_client.as_ref().map(|c| c.name.clone()))
            .or_else(|| self.discovered_client.as_ref().map(|d| d.name.clone()))
            .unwrap_or_else(|| String::from("external-mcp"));
        self.start_pairing(
            id,
            resolved_name,
            scope,
            ttl_ms,
            PairingReplyMode::ExplicitPair,
            rai_mode,
            rbus,
            now_tick,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_pairing(
        &mut self,
        id: McpId,
        client_name: String,
        scope: String,
        ttl_ms: Option<u64>,
        reply_mode: PairingReplyMode,
        rai_mode: RaiMode,
        rbus: &mut impl RBusBridge,
        now_tick: u64,
    ) -> Vec<String> {
        let pairing_code = self.generate_pairing_code(&client_name, &scope, now_tick);
        let mut args = vec![
            (String::from("client_name"), Value::Str(client_name.clone())),
            (String::from("scope"), Value::Str(scope.clone())),
            (
                String::from("pairing_code"),
                Value::Str(pairing_code.clone()),
            ),
        ];
        if let Some(ttl) = ttl_ms {
            args.push((String::from("ttl_ms"), Value::U64(ttl)));
        }
        let req = CallRequest {
            service: String::from("agent"),
            action: String::from("pair_request"),
            resource: String::from("service:agent"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = match rbus.call(&req) {
            Ok(resp) => resp,
            Err(err) => {
                return vec![encode_jsonrpc_error(
                    &id,
                    JSONRPC_INTERNAL_ERROR,
                    &format!("pairing request transport failed: {err}"),
                )];
            }
        };
        if let Err(err) = resp.status {
            let detail = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or(err.as_str());
            return vec![encode_jsonrpc_error(
                &id,
                JSONRPC_INVALID_REQUEST,
                &format!("pairing failed: {detail}"),
            )];
        }
        let prompt_id = resp
            .payload
            .get("prompt_id")
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let confirmed_code = resp
            .payload
            .get("pairing_code")
            .and_then(Value::as_str)
            .map_or(pairing_code, String::from);
        let poll_ms = resp
            .payload
            .get("recommended_poll_ms")
            .and_then(Value::as_u64)
            .unwrap_or(250)
            .clamp(50, 1000);
        let poll_interval_ticks = ms_to_ticks(poll_ms);
        let deadline_tick =
            now_tick.saturating_add(PAIRING_TIMEOUT_SECONDS.saturating_mul(TICKS_PER_SEC));

        self.pending_pairing = Some(PendingPairing {
            request_id: id,
            prompt_id,
            client_name,
            pairing_code: confirmed_code,
            scope,
            deadline_tick,
            next_poll_tick: now_tick.saturating_add(poll_interval_ticks),
            poll_interval_ticks,
            reply_mode,
            rai_mode,
        });

        // Do not block the event loop: future `poll_pending` ticks check `agent.pair_poll`
        // while `ping` and `notifications/cancelled` stay immediately responsive.
        Vec::new()
    }

    fn poll_pending_pairing(
        &mut self,
        rbus: &mut impl RBusBridge,
        now_tick: u64,
    ) -> Option<String> {
        let (prompt_id, due, expired) = {
            let p = self.pending_pairing.as_ref()?;
            (
                p.prompt_id,
                now_tick >= p.next_poll_tick,
                now_tick >= p.deadline_tick,
            )
        };
        if !due && !expired {
            return None;
        }

        let poll_req = CallRequest {
            service: String::from("agent"),
            action: String::from("pair_poll"),
            resource: String::from("service:agent"),
            args: vec![(String::from("prompt_id"), Value::U64(prompt_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = match rbus.call(&poll_req) {
            Ok(resp) => resp,
            Err(err) => {
                let pair = self.pending_pairing.take()?;
                return Some(encode_jsonrpc_error(
                    &pair.request_id,
                    JSONRPC_INTERNAL_ERROR,
                    &format!("pairing poll transport failed: {err}"),
                ));
            }
        };

        if let Err(err) = resp.status {
            let pair = self.pending_pairing.take()?;
            return Some(encode_jsonrpc_error(
                &pair.request_id,
                JSONRPC_INTERNAL_ERROR,
                &format!("pairing poll failed: {err}"),
            ));
        }

        let resolved = resp
            .payload
            .get("resolved")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if resolved {
            let pair = self.pending_pairing.take()?;
            let status = resp
                .payload
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("denied");
            if status == "approved" {
                let session_id = resp.payload.get("session_id").and_then(Value::as_u64);
                let version = match &pair.reply_mode {
                    PairingReplyMode::Initialize(ver) => ver.clone(),
                    PairingReplyMode::ServerDiscover => String::from("2026-07-28"),
                    PairingReplyMode::ExplicitPair => String::from("2025-11-25"),
                };
                let mut had_prior_grants = true;
                let rai_meta =
                    build_handshake_rai_meta(rbus, now_tick, &mut had_prior_grants, pair.rai_mode);
                self.active_client = Some(ActiveClient {
                    name: pair.client_name.clone(),
                    protocol_version: version,
                    session_id,
                    paired: true,
                    rai_mode: pair.rai_mode,
                    had_prior_grants,
                });
                match pair.reply_mode {
                    PairingReplyMode::Initialize(init_ver) => {
                        if rai_meta.is_some() {
                            return Some(encode_initialize_result_with_rai(
                                &pair.request_id,
                                Some(&init_ver),
                                SERVER_NAME,
                                SERVER_VERSION,
                                rai_meta,
                            ));
                        }
                        return Some(encode_initialize_result_for_version(
                            &pair.request_id,
                            Some(&init_ver),
                            SERVER_NAME,
                            SERVER_VERSION,
                        ));
                    }
                    PairingReplyMode::ServerDiscover => {
                        if rai_meta.is_some() {
                            return Some(encode_discover_result_with_rai(
                                &pair.request_id,
                                SERVER_NAME,
                                SERVER_VERSION,
                                MCP_DEFAULT_INSTRUCTIONS,
                                MCP_DEFAULT_DISCOVER_TTL_MS,
                                MCP_DEFAULT_DISCOVER_CACHE_SCOPE,
                                rai_meta,
                            ));
                        }
                        return Some(encode_discover_result(
                            &pair.request_id,
                            SERVER_NAME,
                            SERVER_VERSION,
                            MCP_DEFAULT_INSTRUCTIONS,
                            MCP_DEFAULT_DISCOVER_TTL_MS,
                            MCP_DEFAULT_DISCOVER_CACHE_SCOPE,
                        ));
                    }
                    PairingReplyMode::ExplicitPair => {
                        let mut fields = vec![
                            (String::from("paired"), JsonValue::Bool(true)),
                            (
                                String::from("status"),
                                JsonValue::Str(String::from("approved")),
                            ),
                            (
                                String::from("client_name"),
                                JsonValue::Str(pair.client_name),
                            ),
                            (
                                String::from("pairing_code"),
                                JsonValue::Str(pair.pairing_code),
                            ),
                            (String::from("scope"), JsonValue::Str(pair.scope)),
                            (
                                String::from("session_id"),
                                session_id.map_or(JsonValue::Null, |s| JsonValue::Int(s as i64)),
                            ),
                            (
                                String::from("warning"),
                                JsonValue::Str(String::from(MANDATORY_EXTERNAL_EGRESS_WARNING)),
                            ),
                            (String::from("details"), value_to_json(&resp.payload)),
                        ];
                        if let Some(meta) = rai_meta {
                            fields.push((String::from("rai_session"), meta));
                        }
                        return Some(encode_jsonrpc_result(
                            &pair.request_id,
                            JsonValue::Object(fields),
                        ));
                    }
                }
            }
            if pair.reply_mode.is_handshake() {
                return Some(encode_jsonrpc_error(
                    &pair.request_id,
                    JSONRPC_INVALID_REQUEST,
                    &format!("external agent pairing {status}"),
                ));
            }
            return Some(encode_jsonrpc_result(
                &pair.request_id,
                JsonValue::Object(vec![
                    (String::from("paired"), JsonValue::Bool(false)),
                    (String::from("status"), JsonValue::Str(String::from(status))),
                    (
                        String::from("pairing_code"),
                        JsonValue::Str(pair.pairing_code),
                    ),
                    (String::from("scope"), JsonValue::Str(pair.scope)),
                    (
                        String::from("warning"),
                        JsonValue::Str(String::from(MANDATORY_EXTERNAL_EGRESS_WARNING)),
                    ),
                ]),
            ));
        }

        if expired {
            let pair = self.pending_pairing.take()?;
            let _ = rbus.call(&CallRequest {
                service: String::from("agent"),
                action: String::from("pair_cancel"),
                resource: String::from("service:agent"),
                args: vec![(String::from("prompt_id"), Value::U64(pair.prompt_id))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            });
            if pair.reply_mode.is_handshake() {
                return Some(encode_jsonrpc_error(
                    &pair.request_id,
                    JSONRPC_INTERNAL_ERROR,
                    "pairing prompt timed out waiting for user decision",
                ));
            }
            return Some(encode_jsonrpc_result(
                &pair.request_id,
                JsonValue::Object(vec![
                    (String::from("paired"), JsonValue::Bool(false)),
                    (
                        String::from("status"),
                        JsonValue::Str(String::from("timed_out")),
                    ),
                    (String::from("timed_out"), JsonValue::Bool(true)),
                    (
                        String::from("pairing_code"),
                        JsonValue::Str(pair.pairing_code),
                    ),
                ]),
            ));
        }

        if let Some(pair) = self.pending_pairing.as_mut() {
            pair.next_poll_tick = now_tick.saturating_add(pair.poll_interval_ticks);
        }
        None
    }

    fn promote_discovered_session(&mut self) {
        if self.active_client.is_none()
            && let Some(disc) = self.discovered_client.take()
        {
            self.active_client = Some(ActiveClient {
                name: disc.name,
                protocol_version: disc.protocol_version,
                session_id: None,
                paired: false,
                rai_mode: disc.rai_mode,
                had_prior_grants: disc.had_prior_grants,
            });
        }
    }

    fn handle_tools_list(
        &mut self,
        id: McpId,
        rbus: &mut impl RBusBridge,
        now_tick: u64,
    ) -> Vec<String> {
        self.promote_discovered_session();
        let progressive = self.active_rai_mode().is_progressive();
        match query_live_snapshot(rbus, now_tick) {
            Ok(snap) => {
                if snapshot_has_live_grants(&snap)
                    && let Some(active) = self.active_client.as_mut()
                {
                    active.had_prior_grants = true;
                }
                if progressive {
                    vec![encode_progressive_mcp_tools_list(
                        &id,
                        &snap.grants,
                        snap.now_tick,
                    )]
                } else {
                    let allowed = filter_tools_for_grants(&snap.grants, snap.now_tick);
                    vec![encode_mcp_tools_list(&id, &allowed)]
                }
            }
            Err(RBusError::Revoked | RBusError::Denied) => {
                if progressive {
                    vec![encode_progressive_mcp_tools_list(&id, &[], 0)]
                } else {
                    let minimal = filter_tools_for_grants(&[], 0);
                    vec![encode_mcp_tools_list(&id, &minimal)]
                }
            }
            Err(err) => vec![encode_jsonrpc_error(
                &id,
                JSONRPC_INTERNAL_ERROR,
                &format!("failed to query live grants: {err}"),
            )],
        }
    }

    fn handle_tools_call(
        &mut self,
        id: McpId,
        name: String,
        arguments: JsonValue,
        rbus: &mut impl RBusBridge,
        now_tick: u64,
    ) -> Vec<String> {
        self.promote_discovered_session();
        let rai_mode = self.active_rai_mode();
        let mut had_prior_grants = self
            .active_client
            .as_ref()
            .is_some_and(|c| c.had_prior_grants);

        if is_rai_meta_tool(&name) {
            let reply = handle_rai_meta_tool(
                &id,
                &name,
                &arguments,
                rbus,
                now_tick,
                &mut had_prior_grants,
                rai_mode,
                self.rai_catalog_override,
            );
            if let Some(active) = self.active_client.as_mut() {
                active.had_prior_grants = had_prior_grants;
            }
            return vec![reply];
        }

        let Some(spec) = find_tool(&name) else {
            return vec![encode_jsonrpc_error(
                &id,
                JSONRPC_INVALID_PARAMS,
                &format!("unknown tool '{name}': only the 20 canonical RusticOS tools are exposed"),
            )];
        };

        let arguments = match verify_rai_revision_and_strip(
            &id,
            &name,
            &arguments,
            self.rai_catalog_override,
        ) {
            RevisionCheck::Proceed(clean) => clean,
            RevisionCheck::Rejected(reply) => return vec![reply],
        };

        if let Some(rejected) = precheck_live_grants_for_call(
            &id,
            spec,
            rbus,
            now_tick,
            &mut had_prior_grants,
            rai_mode,
        ) {
            if let Some(active) = self.active_client.as_mut() {
                active.had_prior_grants = had_prior_grants;
            }
            return vec![rejected];
        }
        if let Some(active) = self.active_client.as_mut() {
            active.had_prior_grants = had_prior_grants;
        }

        if is_wait_tool(&name) {
            if self.pending_wait.is_some() {
                return vec![encode_jsonrpc_error(
                    &id,
                    JSONRPC_INVALID_REQUEST,
                    "another wait tool call is already in progress",
                )];
            }
            let wait_s = match requested_wait_seconds(&name, &arguments) {
                Ok(secs) => secs.min(MAX_WAIT_SECONDS),
                Err(err) => {
                    return vec![encode_jsonrpc_error(
                        &id,
                        JSONRPC_INVALID_PARAMS,
                        &format!("{err}"),
                    )];
                }
            };
            let mut exec = BridgeToolExecutor(rbus);
            let mut resp = match execute_tool(&mut exec, &name, &arguments) {
                Ok(resp) => resp,
                Err(ToolExecError::UnknownTool(msg) | ToolExecError::InvalidParams(msg)) => {
                    return vec![encode_jsonrpc_error(&id, JSONRPC_INVALID_PARAMS, &msg)];
                }
                Err(ToolExecError::Transport(err)) => {
                    return vec![encode_jsonrpc_error(
                        &id,
                        JSONRPC_INTERNAL_ERROR,
                        &format!("rbus call failed: {err}"),
                    )];
                }
            };
            enrich_tool_response(
                &name,
                &mut resp,
                rbus,
                now_tick,
                &mut had_prior_grants,
                rai_mode,
            );
            if let Some(active) = self.active_client.as_mut() {
                active.had_prior_grants = had_prior_grants;
            }

            if is_wait_resolved(&name, &resp) || wait_s == 0 {
                return vec![encode_tool_call_result(&id, &resp)];
            }

            let poll_interval_ticks = ms_to_ticks(recommended_wait_poll_ms(&resp));
            let deadline_tick = now_tick.saturating_add(wait_s.saturating_mul(TICKS_PER_SEC));
            self.pending_wait = Some(PendingWait {
                request_id: id,
                tool_name: name,
                arguments,
                started_tick: now_tick,
                deadline_tick,
                next_poll_tick: now_tick.saturating_add(poll_interval_ticks),
                poll_interval_ticks,
                last_response: resp,
            });
            return Vec::new();
        }

        let mut exec = BridgeToolExecutor(rbus);
        match execute_tool(&mut exec, &name, &arguments) {
            Ok(mut resp) => {
                enrich_tool_response(
                    &name,
                    &mut resp,
                    rbus,
                    now_tick,
                    &mut had_prior_grants,
                    rai_mode,
                );
                if let Some(active) = self.active_client.as_mut() {
                    active.had_prior_grants = had_prior_grants;
                }
                vec![encode_tool_call_result(&id, &resp)]
            }
            Err(ToolExecError::UnknownTool(msg) | ToolExecError::InvalidParams(msg)) => {
                vec![encode_jsonrpc_error(&id, JSONRPC_INVALID_PARAMS, &msg)]
            }
            Err(ToolExecError::Transport(err)) => vec![encode_jsonrpc_error(
                &id,
                JSONRPC_INTERNAL_ERROR,
                &format!("rbus call failed: {err}"),
            )],
        }
    }

    fn poll_pending_wait(&mut self, rbus: &mut impl RBusBridge, now_tick: u64) -> Option<String> {
        let (due, expired) = {
            let w = self.pending_wait.as_ref()?;
            (now_tick >= w.next_poll_tick, now_tick >= w.deadline_tick)
        };
        if !due && !expired {
            return None;
        }

        let (tool_name, arguments) = {
            let w = self.pending_wait.as_ref()?;
            (w.tool_name.clone(), w.arguments.clone())
        };
        let mut exec = BridgeToolExecutor(rbus);
        let resp = match execute_tool(&mut exec, &tool_name, &arguments) {
            Ok(resp) => resp,
            Err(ToolExecError::Transport(err)) => {
                let wait = self.pending_wait.take()?;
                return Some(encode_jsonrpc_error(
                    &wait.request_id,
                    JSONRPC_INTERNAL_ERROR,
                    &format!("rbus wait poll failed: {err}"),
                ));
            }
            Err(ToolExecError::UnknownTool(msg) | ToolExecError::InvalidParams(msg)) => {
                let wait = self.pending_wait.take()?;
                return Some(encode_jsonrpc_error(
                    &wait.request_id,
                    JSONRPC_INVALID_PARAMS,
                    &msg,
                ));
            }
        };

        if is_wait_resolved(&tool_name, &resp) {
            let wait = self.pending_wait.take()?;
            return Some(encode_tool_call_result(&wait.request_id, &resp));
        }

        if expired {
            let wait = self.pending_wait.take()?;
            let waited_s = now_tick.saturating_sub(wait.started_tick) / TICKS_PER_SEC;
            let annotated = annotate_wait_timeout(resp, waited_s);
            return Some(encode_tool_call_result(&wait.request_id, &annotated));
        }

        if let Some(wait) = self.pending_wait.as_mut() {
            wait.poll_interval_ticks = ms_to_ticks(recommended_wait_poll_ms(&resp));
            wait.next_poll_tick = now_tick.saturating_add(wait.poll_interval_ticks);
            wait.last_response = resp;
        }
        None
    }

    fn handle_resources_read(
        &mut self,
        id: McpId,
        uri: String,
        rbus: &mut impl RBusBridge,
    ) -> Vec<String> {
        self.promote_discovered_session();
        let path = uri
            .strip_prefix("rustic://")
            .or_else(|| uri.strip_prefix("file://"))
            .unwrap_or(uri.as_str());
        if !path.starts_with('/') {
            return vec![encode_jsonrpc_error(
                &id,
                JSONRPC_INVALID_PARAMS,
                "resources/read uri must resolve to an absolute path",
            )];
        }
        let args = JsonValue::Object(vec![(
            String::from("path"),
            JsonValue::Str(String::from(path)),
        )]);
        let mut exec = BridgeToolExecutor(rbus);
        match execute_tool(&mut exec, "fs_read", &args) {
            Ok(resp) => vec![encode_tool_call_result(&id, &resp)],
            Err(ToolExecError::UnknownTool(msg) | ToolExecError::InvalidParams(msg)) => {
                vec![encode_jsonrpc_error(&id, JSONRPC_INVALID_PARAMS, &msg)]
            }
            Err(ToolExecError::Transport(err)) => vec![encode_jsonrpc_error(
                &id,
                JSONRPC_INTERNAL_ERROR,
                &format!("rbus call failed: {err}"),
            )],
        }
    }

    fn generate_pairing_code(&mut self, client_name: &str, scope: &str, now_tick: u64) -> String {
        let nonce = self.pair_nonce;
        self.pair_nonce = self.pair_nonce.wrapping_add(1).max(1);
        let mut state: u64 = 0xcbf2_9ce4_8422_2325 ^ now_tick ^ nonce.rotate_left(17);
        for byte in client_name
            .as_bytes()
            .iter()
            .chain(core::iter::once(&b':'))
            .chain(scope.as_bytes().iter())
        {
            state ^= u64::from(*byte);
            state = state.wrapping_mul(0x0100_0000_01b3);
        }
        const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
        let mut code = String::with_capacity(6);
        for shift in (0..6).map(|i| i * 5) {
            let idx = ((state >> shift) & 0x1F) as usize;
            code.push(ALPHABET[idx] as char);
        }
        code
    }
}

fn ms_to_ticks(ms: u64) -> u64 {
    ms.div_ceil(10).max(1)
}

fn annotate_wait_timeout(mut resp: CallResponse, waited_s: u64) -> CallResponse {
    if let Value::Map(ref mut entries) = resp.payload {
        entries.push((String::from("timed_out"), Value::Bool(true)));
        entries.push((String::from("waited_s"), Value::U64(waited_s)));
    }
    resp
}
