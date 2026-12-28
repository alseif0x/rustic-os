// SPDX-License-Identifier: Apache-2.0
//! First-party `service:agent` RBus handlers for `#308` Proof Receipts (`receipt_record`,
//! `receipt_reconcile`, `receipt_export`) backed strictly by RAM-only runtime state (`ADR-0005`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    BuildExitCheck, CompletedEffectRecord, FileChangeCheck, MockDeployTarget,
    NewProofReceiptParams, ProofReceipt, RECEIPT_SCHEMA_VERSION, ReceiptState, TestResultCheck,
    VerificationMethod, export_redacted_receipts, render_contract_vs_receipts,
    render_receipt_summary, verify_build_exit_status, verify_file_change, verify_test_result,
};
use rustic_rbus::{CallRequest, RBusError, Value};

use crate::contract_schema::{
    encode_receipt_redacted, encode_skipped_redacted, kv, map_contract_err, map_receipt_err,
    parse_bool_arg, parse_i32_arg, parse_u64_arg, sv,
};
use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, optional_str_arg,
    require_str_arg,
};

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_agent_receipt_record(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if parse_bool_arg(req, "skipped", false)? {
            let step_id = require_str_arg(req, "step_id")?;
            let reason = optional_str_arg(req, "detail")?.unwrap_or("skipped");
            let rec = self
                .contracts
                .ledger
                .record_skipped_step(step_id, reason, tick)
                .map_err(map_receipt_err)?
                .clone();
            return Ok((
                None,
                Value::Map(vec![
                    kv("skipped", Value::Bool(true)),
                    kv("record", encode_skipped_redacted(&rec)),
                ]),
                format!("receipt:skipped:{step_id}"),
            ));
        }
        if let Some(new_rev) = optional_str_arg(req, "invalidate_target_revision")? {
            let target = require_str_arg(req, "authorized_target")?;
            let count = self.contracts.ledger.mark_stale_for_target(target, new_rev) as u64;
            return Ok((
                None,
                Value::Map(vec![
                    kv("authorized_target", sv(target)),
                    kv("new_revision", sv(new_rev)),
                    kv("marked_stale_count", Value::U64(count)),
                ]),
                format!("receipt:stale:{target}"),
            ));
        }
        if let Some(orig_id) = parse_u64_arg(req, "compensate_receipt_id")? {
            let op_id = require_str_arg(req, "operation_id")?;
            let actor = optional_str_arg(req, "actor")?.unwrap_or("operator");
            let detail = optional_str_arg(req, "detail")?.unwrap_or("compensated");
            let comp_id = self
                .contracts
                .ledger
                .compensate(orig_id, op_id, actor, detail, tick)
                .map_err(map_receipt_err)?;
            let orig = self.contracts.ledger.get(orig_id).expect("exists").clone();
            return Ok((
                None,
                Value::Map(vec![
                    kv("original_receipt", encode_receipt_redacted(&orig)),
                    kv("compensation_receipt_id", Value::U64(comp_id)),
                ]),
                format!("receipt:{orig_id}"),
            ));
        }

        let op_id = require_str_arg(req, "operation_id")?;
        let contract_id = parse_u64_arg(req, "contract_id")?;
        let cost_minor = parse_u64_arg(req, "cost_minor")?.unwrap_or(0);
        if let Some(cid) = contract_id
            && cost_minor > 0
        {
            let c = self.contracts.get_mut(cid).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::NotFound, "contract_not_found")
            })?;
            c.record_spend(cost_minor).map_err(map_contract_err)?;
        }

        let step_id = optional_str_arg(req, "step_id")?.unwrap_or("step-1");
        let target = optional_str_arg(req, "authorized_target")?.unwrap_or("/work");
        let input_rev = optional_str_arg(req, "input_revision")?.unwrap_or("rev-0");
        let verifier = optional_str_arg(req, "verifier")?;
        let method = match verifier {
            None | Some("file_change") => VerificationMethod::FileChange,
            Some("build_exit_status") => VerificationMethod::BuildExitStatus,
            Some("test_result") => VerificationMethod::TestResult,
            Some("mock_deploy") => {
                if parse_bool_arg(req, "has_status_endpoint", true)? {
                    VerificationMethod::DestinationStatusEndpoint
                } else {
                    VerificationMethod::NoStatusEndpoint
                }
            }
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_verifier",
                ));
            }
        };
        let rid = self
            .contracts
            .ledger
            .create_receipt(NewProofReceiptParams {
                operation_id: String::from(op_id),
                mission_id: parse_u64_arg(req, "mission_id")?,
                step_id: String::from(step_id),
                attempt: parse_u64_arg(req, "attempt")?
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(1),
                actor: String::from(optional_str_arg(req, "actor")?.unwrap_or("agent")),
                authorized_target: String::from(target),
                input_revision: String::from(input_rev),
                started_tick: tick,
                expected_effect: String::from(
                    optional_str_arg(req, "expected_effect")?.unwrap_or("effect"),
                ),
                verification_method: method,
            })
            .map_err(map_receipt_err)?
            .receipt_id;

        let mut receipt = self.contracts.ledger.get(rid).expect("exists").clone();
        if let Some(stmt) = optional_str_arg(req, "model_statement")? {
            receipt.set_model_statement(stmt);
        }
        let dispatch_count =
            self.run_receipt_verifier(&mut receipt, req, target, input_rev, tick)?;
        if let Some(slot) = self.contracts.ledger.get_mut(rid) {
            *slot = receipt.clone();
        }
        if let Some(cid) = contract_id
            && matches!(
                receipt.state,
                ReceiptState::Verified
                    | ReceiptState::ExecutedUnverified
                    | ReceiptState::PartiallyCompleted
                    | ReceiptState::Unknown
            )
            && let Some(c) = self.contracts.get_mut(cid)
        {
            c.record_completed_effect(
                Some(step_id),
                CompletedEffectRecord {
                    operation_id: receipt.operation_id.clone(),
                    target: receipt.authorized_target.clone(),
                    effect: receipt.expected_effect.clone(),
                    receipt_id: Some(rid),
                    completed_tick: tick,
                },
            );
        }

        let payload = Value::Map(vec![
            kv("receipt_id", Value::U64(rid)),
            kv("state", sv(receipt.state.as_str())),
            kv(
                "dispatch_count",
                dispatch_count.map_or(Value::Null, Value::U64),
            ),
            kv("receipt", encode_receipt_redacted(&receipt)),
        ]);
        Ok((None, payload, format!("receipt:{rid}")))
    }

    fn run_receipt_verifier(
        &mut self,
        receipt: &mut ProofReceipt,
        req: &CallRequest,
        target: &str,
        input_rev: &str,
        tick: u64,
    ) -> Result<Option<u64>, ExecFailure> {
        let detail = String::from(optional_str_arg(req, "detail")?.unwrap_or(""));
        let req_accepted = parse_bool_arg(req, "request_accepted", false)?;
        match optional_str_arg(req, "verifier")? {
            Some("file_change") => {
                let expected_rev = optional_str_arg(req, "expected_revision")?.unwrap_or(input_rev);
                let obs_rev = optional_str_arg(req, "observed_revision")?.map(String::from);
                verify_file_change(
                    receipt,
                    &FileChangeCheck {
                        service_name: String::from("vfs"),
                        expected_revision: String::from(expected_rev),
                        observed_revision: obs_rev,
                        request_accepted: req_accepted,
                        detail,
                    },
                    tick,
                );
                Ok(None)
            }
            Some("build_exit_status") => {
                verify_build_exit_status(
                    receipt,
                    &BuildExitCheck {
                        service_name: String::from("build"),
                        exit_code: parse_i32_arg(req, "exit_code")?,
                        artifact_observed: parse_bool_arg(req, "artifact_observed", false)?,
                        artifact_revision: optional_str_arg(req, "observed_revision")?
                            .map(String::from),
                        request_accepted: req_accepted,
                        detail,
                    },
                    tick,
                );
                Ok(None)
            }
            Some("test_result") => {
                let tested_rev = optional_str_arg(req, "observed_revision")?.unwrap_or(input_rev);
                verify_test_result(
                    receipt,
                    &TestResultCheck {
                        service_name: String::from("test-runner"),
                        tested_revision: String::from(tested_rev),
                        passed: parse_u64_arg(req, "tests_passed")?.unwrap_or(0) as u32,
                        failed: parse_u64_arg(req, "tests_failed")?.unwrap_or(0) as u32,
                        skipped: parse_u64_arg(req, "tests_skipped")?.unwrap_or(0) as u32,
                        request_accepted: req_accepted,
                        observed_run: parse_bool_arg(req, "observed_run", true)?,
                    },
                    tick,
                );
                Ok(None)
            }
            Some("mock_deploy") => {
                let svc = String::from(optional_str_arg(req, "deploy_service")?.unwrap_or(target));
                let has_ep = parse_bool_arg(req, "has_status_endpoint", true)?;
                let target_rev = optional_str_arg(req, "target_revision")?.unwrap_or(input_rev);
                let deploy = self
                    .contracts
                    .deploy_targets
                    .entry(svc.clone())
                    .or_insert_with(|| MockDeployTarget::new(svc, has_ep));
                deploy.execute_with_dropped_response(receipt, target_rev, tick);
                Ok(Some(deploy.dispatch_count))
            }
            _ => Ok(None),
        }
    }

    pub(crate) fn exec_agent_receipt_reconcile(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let op_id = require_str_arg(req, "operation_id")?;
        let mut receipt = self
            .contracts
            .ledger
            .find_by_operation_id(op_id)
            .cloned()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::NotFound, "receipt_not_found"))?;

        if parse_bool_arg(req, "prepare_retry", false)? {
            let confirmed = parse_bool_arg(req, "human_confirmed_retry", false)?;
            let next_attempt = receipt.prepare_retry(confirmed).map_err(map_receipt_err)?;
            let payload = Value::Map(vec![
                kv("operation_id", sv(&receipt.operation_id)),
                kv("retry_allowed", Value::Bool(true)),
                kv("next_attempt", Value::U64(u64::from(next_attempt))),
                kv("state", sv(receipt.state.as_str())),
            ]);
            return Ok((None, payload, format!("receipt:{}", receipt.receipt_id)));
        }

        let default_svc = receipt
            .destination_observation
            .as_ref()
            .map(|o| o.service_name.clone())
            .unwrap_or_else(|| receipt.authorized_target.clone());
        let svc = optional_str_arg(req, "deploy_service")?
            .map(String::from)
            .unwrap_or(default_svc);
        let has_ep = parse_bool_arg(req, "has_status_endpoint", false)?;
        let target = self
            .contracts
            .deploy_targets
            .entry(svc.clone())
            .or_insert_with(|| MockDeployTarget::new(svc, has_ep));
        target
            .reconcile_by_operation_id(&mut receipt, tick)
            .map_err(map_receipt_err)?;
        let dispatch_count = target.dispatch_count;
        if let Some(slot) = self.contracts.ledger.get_mut(receipt.receipt_id) {
            *slot = receipt.clone();
        }
        let payload = Value::Map(vec![
            kv("receipt_id", Value::U64(receipt.receipt_id)),
            kv("state", sv(receipt.state.as_str())),
            kv("dispatch_count", Value::U64(dispatch_count)),
            kv(
                "dependent_work_paused",
                Value::Bool(receipt.dependent_work_paused),
            ),
            kv(
                "requires_human_confirmation_before_retry",
                Value::Bool(receipt.requires_human_confirmation_before_retry),
            ),
            kv("receipt", encode_receipt_redacted(&receipt)),
        ]);
        Ok((None, payload, format!("receipt:{}", receipt.receipt_id)))
    }

    pub(crate) fn exec_agent_receipt_export(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mission_filter = parse_u64_arg(req, "mission_id")?;
        let contract_id = parse_u64_arg(req, "contract_id")?;
        let filtered: Vec<ProofReceipt> = self
            .contracts
            .ledger
            .receipts()
            .iter()
            .filter(|r| mission_filter.is_none_or(|mid| r.mission_id == Some(mid)))
            .cloned()
            .collect();
        let skipped = self.contracts.ledger.skipped_steps();
        let cmp = match contract_id {
            Some(cid) => {
                let c = self.contracts.get(cid).ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::NotFound, "contract_not_found")
                })?;
                Value::Str(render_contract_vs_receipts(c, &filtered, skipped))
            }
            None => Value::Null,
        };
        let payload = Value::Map(vec![
            kv("schema_version", sv(RECEIPT_SCHEMA_VERSION)),
            kv("receipt_count", Value::U64(filtered.len() as u64)),
            kv("skipped_count", Value::U64(skipped.len() as u64)),
            kv(
                "export",
                Value::Str(export_redacted_receipts(&filtered, skipped)),
            ),
            kv(
                "summary",
                Value::Str(render_receipt_summary(&filtered, skipped)),
            ),
            kv(
                "receipts",
                Value::List(filtered.iter().map(encode_receipt_redacted).collect()),
            ),
            kv(
                "skipped_steps",
                Value::List(skipped.iter().map(encode_skipped_redacted).collect()),
            ),
            kv("contract_vs_receipts", cmp),
        ]);
        Ok((None, payload, String::from("service:agent")))
    }
}
