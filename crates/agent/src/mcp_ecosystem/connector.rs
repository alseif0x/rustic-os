// SPDX-License-Identifier: Apache-2.0
//! Outbound MCP Client (`#250` §1): explicit server registration, transport selection,
//! identity verification, capability negotiation, timeouts, cancellation, bounded responses,
//! drift-invalidated grants, strict inbound/outbound isolation, and zero silent account fallback.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::object_offer::instructions_cannot_grant_authority;

use super::{
    DEFAULT_CONNECTOR_MAX_RESPONSE_BYTES, DEFAULT_CONNECTOR_MAX_TIMEOUT_MS, MCP_ECOSYSTEM_SCHEMA,
    McpEcosystemError, sha256_hex, valid_token,
};

/// Origin of a connector registration record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfigOrigin {
    UserExplicit,
    SystemSigned,
    ProjectConfig,
}

/// Transport mode for an outbound MCP connector server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum McpTransport {
    LocalFixture,
    AuthenticatedRemote {
        endpoint_host: String,
        tls_pinned_fingerprint: String,
    },
}

impl McpTransport {
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::LocalFixture => "local_fixture",
            Self::AuthenticatedRemote { .. } => "authenticated_remote",
        }
    }
}

/// Boundary separating local authorized callers from external inbound MCP clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CallerBoundary {
    LocalAuthorized,
    ExternalInboundMcpClient,
}

/// Explicitly tagged untrusted tool description or result text.
///
/// Untrusted text can never grant or escalate `ADR-0002` authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UntrustedToolText {
    pub content: String,
    pub trusted: bool,
    pub authority_warnings: Vec<&'static str>,
}

impl UntrustedToolText {
    pub fn wrap(raw: impl Into<String>) -> Self {
        let content = raw.into();
        let warnings = instructions_cannot_grant_authority(&content)
            .into_iter()
            .map(|f| f.kind.code())
            .collect();
        Self {
            content,
            trusted: false,
            authority_warnings: warnings,
        }
    }
}

/// Connector-namespaced MCP tool specification bound to a schema digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpToolSpec {
    pub connector_id: String,
    pub raw_name: String,
    pub namespaced_name: String,
    pub description: UntrustedToolText,
    pub schema_digest: String,
    pub required_capability: String,
    pub fixture_response: String,
}

impl McpToolSpec {
    pub fn new(
        connector_id: &str,
        raw_name: &str,
        description: &str,
        schema_json: &str,
        required_capability: &str,
        fixture_response: &str,
    ) -> Result<Self, McpEcosystemError> {
        if !valid_token(connector_id) || !valid_token(raw_name) || !valid_token(required_capability)
        {
            return Err(McpEcosystemError::InvalidInput);
        }
        let namespaced_name = format!("{connector_id}.{raw_name}");
        let digest_input = format!("{namespaced_name}|{required_capability}|{schema_json}");
        Ok(Self {
            connector_id: String::from(connector_id),
            raw_name: String::from(raw_name),
            namespaced_name,
            description: UntrustedToolText::wrap(description),
            schema_digest: sha256_hex(digest_input.as_bytes()),
            required_capability: String::from(required_capability),
            fixture_response: String::from(fixture_response),
        })
    }
}

/// Registration record for an outbound MCP connector account endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpServerRegistration {
    pub server_id: String,
    pub connector_id: String,
    pub server_identity: String,
    pub account_id: String,
    pub transport: McpTransport,
    pub expected_identity_fingerprint: String,
    pub declared_capabilities: Vec<String>,
    pub negotiated_capabilities: Vec<String>,
    pub identity_verified: bool,
    pub connected: bool,
    pub max_timeout_ms: u64,
    pub max_response_bytes: usize,
    pub config_origin: ConfigOrigin,
    pub command_spec: Option<String>,
    pub credential_handle: String,
    pub tools: Vec<McpToolSpec>,
}

/// Outbound connector grant bound strictly to `(server_identity, account, tool_schema_digest, scope)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpConnectorGrant {
    pub grant_id: u64,
    pub server_id: String,
    pub server_identity: String,
    pub account_id: String,
    pub tool_namespaced: String,
    pub tool_schema_digest: String,
    pub scope: String,
    pub issued_tick: u64,
    pub expires_tick: u64,
    pub revoked: bool,
}

/// Structured invocation request to [`McpConnectorManager::invoke_tool`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpCallRequest {
    pub call_id: u64,
    pub caller: CallerBoundary,
    pub server_id: String,
    pub account_id: String,
    pub tool_namespaced: String,
    pub scope: String,
    pub argument_summary: String,
    pub timeout_ms: u64,
    pub simulated_elapsed_ms: u64,
    pub now_tick: u64,
}

/// Compact bounded result returned by an authorized outbound MCP connector call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpCallOutcome {
    pub schema_version: String,
    pub call_id: u64,
    pub server_id: String,
    pub server_identity: String,
    pub account_id: String,
    pub tool_namespaced: String,
    pub transport_kind: &'static str,
    pub response: UntrustedToolText,
    pub response_bytes: usize,
    pub silent_account_fallback: bool,
    pub outbound_credentials_exposed: bool,
}

/// Pure `#![no_std]` manager for outbound MCP connectors (`#250` §1).
#[derive(Clone, Debug, Default)]
pub struct McpConnectorManager {
    servers: BTreeMap<String, McpServerRegistration>,
    grants: Vec<McpConnectorGrant>,
    cancelled_calls: BTreeSet<u64>,
    next_grant_id: u64,
}

impl McpConnectorManager {
    pub fn new() -> Self {
        Self {
            servers: BTreeMap::new(),
            grants: Vec::new(),
            cancelled_calls: BTreeSet::new(),
            next_grant_id: 1,
        }
    }

    /// Creates a manager pre-populated with deterministic pilot fixtures:
    /// `github.issue_read` (two isolated accounts: `acct-work` & `acct-personal`),
    /// `odoo.task_lookup` (`acct-erp`), and `mail.draft_local` (`acct-local`).
    pub fn with_pilot_fixtures() -> Self {
        let mut mgr = Self::new();
        let gh_tool_work = McpToolSpec::new(
            "github",
            "issue_read",
            "Read a scoped GitHub issue summary (untrusted remote text)",
            "{\"type\":\"object\",\"required\":[\"repo\",\"issue\"]}",
            "tools.read",
            "issue=#250 status=open owner=work-org",
        )
        .expect("pilot github work tool");
        let gh_tool_personal = McpToolSpec::new(
            "github",
            "issue_read",
            "Read a scoped GitHub issue summary (untrusted remote text)",
            "{\"type\":\"object\",\"required\":[\"repo\",\"issue\"]}",
            "tools.read",
            "issue=#250 status=open owner=personal-org",
        )
        .expect("pilot github personal tool");
        let odoo_tool = McpToolSpec::new(
            "odoo",
            "task_lookup",
            "Look up a scoped Odoo task record",
            "{\"type\":\"object\",\"required\":[\"project\",\"task_id\"]}",
            "tools.read",
            "task=ODOO-42 stage=review budget=EUR-1200",
        )
        .expect("pilot odoo tool");
        let mail_tool = McpToolSpec::new(
            "mail",
            "draft_local",
            "Stage a local mail draft without external transmission",
            "{\"type\":\"object\",\"required\":[\"to\",\"subject\",\"body\"]}",
            "tools.draft_local",
            "draft_id=local-draft-1 transmitted=false",
        )
        .expect("pilot mail tool");

        let regs = [
            McpServerRegistration {
                server_id: String::from("github-work"),
                connector_id: String::from("github"),
                server_identity: String::from("mcp.github.work.example"),
                account_id: String::from("acct-work"),
                transport: McpTransport::AuthenticatedRemote {
                    endpoint_host: String::from("mcp.github.work.example"),
                    tls_pinned_fingerprint: sha256_hex(b"fp-github-work-v1"),
                },
                expected_identity_fingerprint: sha256_hex(b"id-github-work-v1"),
                declared_capabilities: vec![String::from("tools.read")],
                negotiated_capabilities: Vec::new(),
                identity_verified: false,
                connected: true,
                max_timeout_ms: DEFAULT_CONNECTOR_MAX_TIMEOUT_MS,
                max_response_bytes: DEFAULT_CONNECTOR_MAX_RESPONSE_BYTES,
                config_origin: ConfigOrigin::UserExplicit,
                command_spec: None,
                credential_handle: String::from("keyring://mcp/github-work"),
                tools: vec![gh_tool_work],
            },
            McpServerRegistration {
                server_id: String::from("github-personal"),
                connector_id: String::from("github"),
                server_identity: String::from("mcp.github.personal.example"),
                account_id: String::from("acct-personal"),
                transport: McpTransport::AuthenticatedRemote {
                    endpoint_host: String::from("mcp.github.personal.example"),
                    tls_pinned_fingerprint: sha256_hex(b"fp-github-personal-v1"),
                },
                expected_identity_fingerprint: sha256_hex(b"id-github-personal-v1"),
                declared_capabilities: vec![String::from("tools.read")],
                negotiated_capabilities: Vec::new(),
                identity_verified: false,
                connected: true,
                max_timeout_ms: DEFAULT_CONNECTOR_MAX_TIMEOUT_MS,
                max_response_bytes: DEFAULT_CONNECTOR_MAX_RESPONSE_BYTES,
                config_origin: ConfigOrigin::UserExplicit,
                command_spec: None,
                credential_handle: String::from("keyring://mcp/github-personal"),
                tools: vec![gh_tool_personal],
            },
            McpServerRegistration {
                server_id: String::from("odoo-erp"),
                connector_id: String::from("odoo"),
                server_identity: String::from("mcp.odoo.erp.example"),
                account_id: String::from("acct-erp"),
                transport: McpTransport::AuthenticatedRemote {
                    endpoint_host: String::from("mcp.odoo.erp.example"),
                    tls_pinned_fingerprint: sha256_hex(b"fp-odoo-erp-v1"),
                },
                expected_identity_fingerprint: sha256_hex(b"id-odoo-erp-v1"),
                declared_capabilities: vec![String::from("tools.read")],
                negotiated_capabilities: Vec::new(),
                identity_verified: false,
                connected: true,
                max_timeout_ms: DEFAULT_CONNECTOR_MAX_TIMEOUT_MS,
                max_response_bytes: DEFAULT_CONNECTOR_MAX_RESPONSE_BYTES,
                config_origin: ConfigOrigin::UserExplicit,
                command_spec: None,
                credential_handle: String::from("keyring://mcp/odoo-erp"),
                tools: vec![odoo_tool],
            },
            McpServerRegistration {
                server_id: String::from("mail-local"),
                connector_id: String::from("mail"),
                server_identity: String::from("local.mail.draft.fixture"),
                account_id: String::from("acct-local"),
                transport: McpTransport::LocalFixture,
                expected_identity_fingerprint: sha256_hex(b"id-mail-local-v1"),
                declared_capabilities: vec![String::from("tools.draft_local")],
                negotiated_capabilities: Vec::new(),
                identity_verified: false,
                connected: true,
                max_timeout_ms: DEFAULT_CONNECTOR_MAX_TIMEOUT_MS,
                max_response_bytes: DEFAULT_CONNECTOR_MAX_RESPONSE_BYTES,
                config_origin: ConfigOrigin::SystemSigned,
                command_spec: None,
                credential_handle: String::from("local://mail-draft-only"),
                tools: vec![mail_tool],
            },
        ];

        for reg in regs {
            let sid = reg.server_id.clone();
            let fp = reg.expected_identity_fingerprint.clone();
            let caps = reg.declared_capabilities.clone();
            mgr.register_server(reg).expect("register pilot");
            mgr.verify_and_negotiate(&sid, &fp, &caps)
                .expect("verify pilot");
        }
        mgr
    }

    /// Registers an outbound MCP server, strictly blocking arbitrary commands from project configs.
    pub fn register_server(&mut self, reg: McpServerRegistration) -> Result<(), McpEcosystemError> {
        if !valid_token(&reg.server_id)
            || !valid_token(&reg.connector_id)
            || !valid_token(&reg.server_identity)
            || !valid_token(&reg.account_id)
            || reg.max_timeout_ms == 0
            || reg.max_response_bytes == 0
        {
            return Err(McpEcosystemError::InvalidInput);
        }
        if reg.config_origin == ConfigOrigin::ProjectConfig
            && reg
                .command_spec
                .as_deref()
                .is_some_and(|cmd| !cmd.trim().is_empty())
        {
            return Err(McpEcosystemError::ProjectConfigCommandBlocked);
        }
        if let McpTransport::AuthenticatedRemote {
            endpoint_host,
            tls_pinned_fingerprint,
        } = &reg.transport
            && (!valid_token(endpoint_host) || !valid_token(tls_pinned_fingerprint))
        {
            return Err(McpEcosystemError::InvalidInput);
        }
        if self.servers.contains_key(&reg.server_id) {
            return Err(McpEcosystemError::DuplicateServer);
        }
        for tool in &reg.tools {
            let expected = format!("{}.{}", reg.connector_id, tool.raw_name);
            if tool.connector_id != reg.connector_id || tool.namespaced_name != expected {
                return Err(McpEcosystemError::InvalidInput);
            }
        }
        self.servers.insert(reg.server_id.clone(), reg);
        Ok(())
    }

    /// Verifies server identity fingerprint and negotiates intersection of capabilities.
    pub fn verify_and_negotiate(
        &mut self,
        server_id: &str,
        observed_fingerprint: &str,
        requested_caps: &[String],
    ) -> Result<Vec<String>, McpEcosystemError> {
        let srv = self
            .servers
            .get_mut(server_id)
            .ok_or(McpEcosystemError::ServerNotFound)?;
        if srv.expected_identity_fingerprint != observed_fingerprint {
            srv.identity_verified = false;
            return Err(McpEcosystemError::ServerIdentityMismatch);
        }
        let negotiated: Vec<String> = requested_caps
            .iter()
            .filter(|c| srv.declared_capabilities.iter().any(|d| d == *c))
            .cloned()
            .collect();
        if negotiated.is_empty() {
            return Err(McpEcosystemError::CapabilityNotNegotiated);
        }
        srv.identity_verified = true;
        srv.negotiated_capabilities = negotiated.clone();
        Ok(negotiated)
    }

    /// Issues an outbound connector grant bound to `(server_identity, account, tool_schema_digest, scope)`.
    pub fn issue_grant(
        &mut self,
        server_id: &str,
        tool_namespaced: &str,
        scope: &str,
        issued_tick: u64,
        expires_tick: u64,
    ) -> Result<McpConnectorGrant, McpEcosystemError> {
        if !valid_token(scope) || expires_tick <= issued_tick {
            return Err(McpEcosystemError::InvalidInput);
        }
        let srv = self
            .servers
            .get(server_id)
            .ok_or(McpEcosystemError::ServerNotFound)?;
        if !srv.identity_verified {
            return Err(McpEcosystemError::ServerIdentityMismatch);
        }
        let tool = srv
            .tools
            .iter()
            .find(|t| t.namespaced_name == tool_namespaced)
            .ok_or(McpEcosystemError::ToolNotFound)?;
        let grant = McpConnectorGrant {
            grant_id: self.next_grant_id,
            server_id: srv.server_id.clone(),
            server_identity: srv.server_identity.clone(),
            account_id: srv.account_id.clone(),
            tool_namespaced: tool.namespaced_name.clone(),
            tool_schema_digest: tool.schema_digest.clone(),
            scope: String::from(scope),
            issued_tick,
            expires_tick,
            revoked: false,
        };
        self.next_grant_id = self.next_grant_id.saturating_add(1);
        self.grants.push(grant.clone());
        Ok(grant)
    }

    /// Simulates server identity drift (automatically invalidates existing grants for this server).
    pub fn mutate_server_identity(
        &mut self,
        server_id: &str,
        new_identity: &str,
    ) -> Result<(), McpEcosystemError> {
        if !valid_token(new_identity) {
            return Err(McpEcosystemError::InvalidInput);
        }
        let srv = self
            .servers
            .get_mut(server_id)
            .ok_or(McpEcosystemError::ServerNotFound)?;
        srv.server_identity = String::from(new_identity);
        Ok(())
    }

    /// Simulates tool schema drift (automatically invalidates grants bound to prior schema digest).
    pub fn mutate_tool_schema(
        &mut self,
        server_id: &str,
        tool_namespaced: &str,
        new_schema_json: &str,
    ) -> Result<String, McpEcosystemError> {
        let srv = self
            .servers
            .get_mut(server_id)
            .ok_or(McpEcosystemError::ServerNotFound)?;
        let tool = srv
            .tools
            .iter_mut()
            .find(|t| t.namespaced_name == tool_namespaced)
            .ok_or(McpEcosystemError::ToolNotFound)?;
        let digest_input = format!(
            "{}|{}|{}",
            tool.namespaced_name, tool.required_capability, new_schema_json
        );
        tool.schema_digest = sha256_hex(digest_input.as_bytes());
        Ok(tool.schema_digest.clone())
    }

    /// Overrides the fixture response payload for bounded-response testing.
    pub fn set_fixture_response(
        &mut self,
        server_id: &str,
        tool_namespaced: &str,
        response: String,
    ) -> Result<(), McpEcosystemError> {
        let srv = self
            .servers
            .get_mut(server_id)
            .ok_or(McpEcosystemError::ServerNotFound)?;
        let tool = srv
            .tools
            .iter_mut()
            .find(|t| t.namespaced_name == tool_namespaced)
            .ok_or(McpEcosystemError::ToolNotFound)?;
        tool.fixture_response = response;
        Ok(())
    }

    /// Disconnects a specific `(server_id, account_id)` binding. Other accounts remain untouched.
    pub fn disconnect_account(
        &mut self,
        server_id: &str,
        account_id: &str,
    ) -> Result<(), McpEcosystemError> {
        let srv = self
            .servers
            .get_mut(server_id)
            .ok_or(McpEcosystemError::ServerNotFound)?;
        if srv.account_id != account_id {
            return Err(McpEcosystemError::AccountDisconnected);
        }
        srv.connected = false;
        Ok(())
    }

    /// Revokes all active outbound connector grants (e.g., on session lock or Stop All).
    pub fn revoke_all_grants(&mut self) {
        for g in &mut self.grants {
            g.revoked = true;
        }
    }

    /// Explicitly marks an outbound call ID as cancelled.
    pub fn cancel_call(&mut self, call_id: u64) {
        self.cancelled_calls.insert(call_id);
    }

    /// Lists outbound connector tools visible to `caller`.
    ///
    /// External inbound MCP clients ALWAYS receive an empty list (zero third-party tool re-export).
    pub fn list_tools_for_caller(&self, caller: CallerBoundary) -> Vec<McpToolSpec> {
        if caller == CallerBoundary::ExternalInboundMcpClient {
            return Vec::new();
        }
        let mut out = Vec::new();
        for srv in self.servers.values() {
            if srv.identity_verified && srv.connected {
                out.extend(srv.tools.iter().cloned());
            }
        }
        out
    }

    /// Returns whether an external inbound MCP client can inspect any outbound credential handle.
    pub const fn inbound_client_can_inherit_credentials(caller: CallerBoundary) -> bool {
        match caller {
            CallerBoundary::ExternalInboundMcpClient => false,
            CallerBoundary::LocalAuthorized => false,
        }
    }

    /// Invokes a connector-namespaced tool with strict identity, schema-drift, account-isolation,
    /// timeout, cancellation, and response-bound enforcement.
    pub fn invoke_tool(&self, req: &McpCallRequest) -> Result<McpCallOutcome, McpEcosystemError> {
        if req.caller == CallerBoundary::ExternalInboundMcpClient {
            return Err(McpEcosystemError::InboundOutboundIsolationViolation);
        }
        if self.cancelled_calls.contains(&req.call_id) {
            return Err(McpEcosystemError::CallCancelled);
        }
        let srv = self
            .servers
            .get(&req.server_id)
            .ok_or(McpEcosystemError::ServerNotFound)?;
        // Never fall back to another registered server/account even if it exposes the same tool.
        if srv.account_id != req.account_id || !srv.connected {
            return Err(McpEcosystemError::AccountDisconnected);
        }
        if !srv.identity_verified {
            return Err(McpEcosystemError::ServerIdentityMismatch);
        }
        let tool = srv
            .tools
            .iter()
            .find(|t| t.namespaced_name == req.tool_namespaced)
            .ok_or(McpEcosystemError::ToolNotFound)?;
        if !srv
            .negotiated_capabilities
            .iter()
            .any(|c| c == &tool.required_capability)
        {
            return Err(McpEcosystemError::CapabilityNotNegotiated);
        }
        self.verify_grant(srv, tool, &req.scope, req.now_tick)?;

        let effective_timeout = req.timeout_ms.min(srv.max_timeout_ms);
        if effective_timeout == 0 || req.simulated_elapsed_ms > effective_timeout {
            return Err(McpEcosystemError::CallTimedOut);
        }
        if tool.fixture_response.len() > srv.max_response_bytes {
            return Err(McpEcosystemError::ResponseExceedsBound);
        }
        let wrapped = UntrustedToolText::wrap(tool.fixture_response.clone());
        Ok(McpCallOutcome {
            schema_version: String::from(MCP_ECOSYSTEM_SCHEMA),
            call_id: req.call_id,
            server_id: srv.server_id.clone(),
            server_identity: srv.server_identity.clone(),
            account_id: srv.account_id.clone(),
            tool_namespaced: tool.namespaced_name.clone(),
            transport_kind: srv.transport.kind_str(),
            response_bytes: wrapped.content.len(),
            response: wrapped,
            silent_account_fallback: false,
            outbound_credentials_exposed: false,
        })
    }

    fn verify_grant(
        &self,
        srv: &McpServerRegistration,
        tool: &McpToolSpec,
        scope: &str,
        now_tick: u64,
    ) -> Result<(), McpEcosystemError> {
        let matching: Vec<&McpConnectorGrant> = self
            .grants
            .iter()
            .filter(|g| {
                g.server_id == srv.server_id
                    && g.account_id == srv.account_id
                    && g.tool_namespaced == tool.namespaced_name
            })
            .collect();
        if matching.is_empty() {
            return Err(McpEcosystemError::GrantRequired);
        }
        let mut last_err = McpEcosystemError::GrantRequired;
        for g in matching {
            if g.revoked {
                last_err = McpEcosystemError::GrantRevoked;
                continue;
            }
            if now_tick >= g.expires_tick {
                last_err = McpEcosystemError::GrantExpired;
                continue;
            }
            if g.server_identity != srv.server_identity {
                last_err = McpEcosystemError::GrantInvalidatedIdentityDrift;
                continue;
            }
            if g.tool_schema_digest != tool.schema_digest {
                last_err = McpEcosystemError::GrantInvalidatedSchemaDrift;
                continue;
            }
            if g.scope != scope {
                last_err = McpEcosystemError::GrantScopeMismatch;
                continue;
            }
            return Ok(());
        }
        Err(last_err)
    }

    pub fn server(&self, server_id: &str) -> Option<&McpServerRegistration> {
        self.servers.get(server_id)
    }

    pub fn server_count(&self) -> usize {
        self.servers.len()
    }
}
