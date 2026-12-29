// SPDX-License-Identifier: Apache-2.0
//! Wave 4 / M132 Part 1 acceptance test suite (`#249` WP2, WP3, WP4, WP5, WP7 + `#250` §5)
//! including the opening failing cart-test end-to-end user story.

#[path = "ai_router_and_multi_agent/automation_and_e2e_tests.rs"]
mod automation_and_e2e_tests;
#[path = "ai_router_and_multi_agent/multi_agent_tests.rs"]
mod multi_agent_tests;
#[path = "ai_router_and_multi_agent/router_tests.rs"]
mod router_tests;

use rustic_agent::{
    AI_ROUTER_SCHEMA, AgentRole, IS_EXTERNAL_MCP_CLIENT, LocalModelManifest,
    ModelExecutionLocality, ModelIdentity, ModelLicense, NewChildTaskParams, PricingModel,
    ProviderCapabilities, ProviderDescriptor, ProviderEndpoint, ProviderKind, QuantizationFormat,
};
use rustic_rbus::ActionMask;

pub(crate) const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[allow(clippy::too_many_arguments)]
pub(crate) fn child_params(
    task_id: u64,
    parent_id: u64,
    role: AgentRole,
    actor: &str,
    scope: &str,
    actions: ActionMask,
    grants: Vec<u64>,
    exp: u64,
) -> NewChildTaskParams {
    NewChildTaskParams {
        task_id,
        parent_id,
        role,
        actor_id: String::from(actor),
        title: format!("Task {task_id}"),
        dependencies: Vec::new(),
        input_revision: String::from("rev-1"),
        base_revision: String::from("rev-1"),
        requested_scopes: vec![String::from(scope)],
        requested_actions: actions,
        requested_grant_ids: grants,
        created_tick: 10,
        deadline_tick: 800,
        requested_grant_expires_tick: exp,
        max_retries: 1,
    }
}

pub(crate) fn provider(
    id: &str,
    kind: ProviderKind,
    endpoint: ProviderEndpoint,
    caps: ProviderCapabilities,
    pricing: PricingModel,
) -> ProviderDescriptor {
    ProviderDescriptor {
        schema_version: String::from(AI_ROUTER_SCHEMA),
        provider_id: String::from(id),
        kind,
        model: ModelIdentity {
            model_id: format!("model-{id}"),
            family: String::from("rustic-test"),
            version: String::from("1.0"),
            digest_sha256: String::from(SHA),
        },
        capabilities: caps,
        endpoint,
        pricing,
        allowed_redirect_hosts: Vec::new(),
        healthy: true,
        is_external_mcp_client: IS_EXTERNAL_MCP_CLIENT,
    }
}

pub(crate) fn manifest(
    id: &str,
    mem_mib: u64,
    license: ModelLicense,
    locality: ModelExecutionLocality,
    host: Option<&str>,
    is_cls: bool,
) -> LocalModelManifest {
    LocalModelManifest {
        model_id: String::from(id),
        provenance_uri: String::from("https://models.rusticos.example/manifest.json"),
        publisher: String::from("RusticOS-Verified"),
        sha256_hex: String::from(SHA),
        license,
        quantization: QuantizationFormat::Q4KM,
        locality,
        endpoint_host: host.map(String::from),
        peak_memory_mib: mem_mib,
        context_window: 8192,
        is_classifier_only: is_cls,
    }
}
