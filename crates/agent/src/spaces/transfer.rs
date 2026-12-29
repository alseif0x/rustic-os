// SPDX-License-Identifier: Apache-2.0
//! Explicit Cross-Space Transfer with Preview, Bounded Expiry, and Human-Only Approval (`#267`).
//!
//! No bytes cross a [`SpaceId`] boundary implicitly: every transfer carries an explicit
//! source space, destination space, exact byte-length + SHA-256 [`TransferPreview`], finite
//! `expires_tick`, and explicit human approval before delivery.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_crypto::sha256;

use crate::approval::hex_encode_digest;
use crate::continuum_privacy::{contains_sensitive_marker, is_hard_excluded_path};
use crate::receipts::redact_sensitive_text;

use super::cleanup::wipe_bytes;
use super::registry::SpaceRegistry;
use super::state::{DeliveredTransferRecord, SpaceLifecycleState};
use super::{
    MAX_PENDING_TRANSFERS, MAX_TRANSFER_BYTES, MAX_TRANSFER_TTL_TICKS, SpaceError, SpaceId,
    WorkspaceOwner, bounded_text, validate_rel_path,
};

/// Kind of artifact explicitly moved across a space boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransferItemKind {
    FileCopy,
    ClipboardSnippet,
    AppExport,
    DocumentReference,
}

impl TransferItemKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FileCopy => "file_copy",
            Self::ClipboardSnippet => "clipboard_snippet",
            Self::AppExport => "app_export",
            Self::DocumentReference => "document_reference",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "file_copy" | "file" => Some(Self::FileCopy),
            "clipboard_snippet" | "clipboard" => Some(Self::ClipboardSnippet),
            "app_export" | "export" => Some(Self::AppExport),
            "document_reference" | "doc" => Some(Self::DocumentReference),
            _ => None,
        }
    }
}

/// Lifecycle status of an explicit [`CrossSpaceTransfer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransferStatus {
    PendingApproval,
    Approved,
    Delivered,
    Rejected,
    Expired,
    Cancelled,
}

impl TransferStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingApproval => "pending_approval",
            Self::Approved => "approved",
            Self::Delivered => "delivered",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Exact preview surfaced to the human before approving a cross-space transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferPreview {
    pub item_kind: TransferItemKind,
    pub label: String,
    pub source_space: SpaceId,
    pub destination_space: SpaceId,
    pub source_ref: String,
    pub destination_ref: String,
    pub exact_bytes: usize,
    pub payload_sha256_hex: String,
    pub summary: String,
    pub contains_sensitive_markers: bool,
    pub expires_tick: u64,
}

/// Parameters for proposing a new explicit [`CrossSpaceTransfer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewTransferParams {
    pub source_space: SpaceId,
    pub destination_space: SpaceId,
    pub requested_by: WorkspaceOwner,
    pub item_kind: TransferItemKind,
    pub label: String,
    pub source_ref: String,
    pub destination_ref: String,
    pub payload: Vec<u8>,
    pub now_tick: u64,
    pub expires_tick: u64,
}

/// Explicit, previewed, bounded-lifetime transfer record across two distinct spaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossSpaceTransfer {
    pub transfer_id: u64,
    pub source_space: SpaceId,
    pub destination_space: SpaceId,
    pub requested_by: WorkspaceOwner,
    pub preview: TransferPreview,
    pub(crate) payload: Vec<u8>,
    pub created_tick: u64,
    pub expires_tick: u64,
    pub status: TransferStatus,
    pub preview_acknowledged: bool,
    pub approved_by_human: Option<String>,
    pub approved_tick: Option<u64>,
    pub delivered_tick: Option<u64>,
}

impl CrossSpaceTransfer {
    /// Builds and validates a new pending transfer with exact byte count and SHA-256 preview.
    pub fn new(transfer_id: u64, params: NewTransferParams) -> Result<Self, SpaceError> {
        if params.source_space == params.destination_space {
            return Err(SpaceError::TransferSameSpace);
        }
        if params.expires_tick <= params.now_tick
            || params.expires_tick.saturating_sub(params.now_tick) > MAX_TRANSFER_TTL_TICKS
        {
            return Err(SpaceError::TransferInvalidTtl);
        }
        if params.payload.len() > MAX_TRANSFER_BYTES {
            return Err(SpaceError::TransferPayloadTooLarge);
        }
        let label = bounded_text(params.label.trim());
        if label.is_empty() {
            return Err(SpaceError::InvalidIdentifier);
        }
        let src_ref = validate_transfer_ref(&params.source_ref)?;
        let dst_ref = validate_transfer_ref(&params.destination_ref)?;

        let digest = sha256(&params.payload);
        let payload_sha256_hex = hex_encode_digest(&digest);
        let exact_bytes = params.payload.len();
        let utf8_text = core::str::from_utf8(&params.payload).ok();
        let contains_sensitive = utf8_text.is_some_and(|t| contains_sensitive_marker(t, &[]));
        let snippet = match utf8_text {
            Some(text) if !text.is_empty() => {
                let redacted = redact_sensitive_text(text);
                let mut short = String::new();
                for ch in redacted.chars().take(64) {
                    short.push(if ch.is_control() { ' ' } else { ch });
                }
                short
            }
            _ => format!("<binary {exact_bytes} bytes>"),
        };
        let summary = bounded_text(&format!(
            "{} ({exact_bytes} bytes): {src_ref} -> {dst_ref} [{snippet}]",
            params.item_kind.as_str(),
        ));

        let preview = TransferPreview {
            item_kind: params.item_kind,
            label,
            source_space: params.source_space,
            destination_space: params.destination_space,
            source_ref: src_ref,
            destination_ref: dst_ref,
            exact_bytes,
            payload_sha256_hex,
            summary,
            contains_sensitive_markers: contains_sensitive,
            expires_tick: params.expires_tick,
        };

        Ok(Self {
            transfer_id,
            source_space: params.source_space,
            destination_space: params.destination_space,
            requested_by: params.requested_by,
            preview,
            payload: params.payload,
            created_tick: params.now_tick,
            expires_tick: params.expires_tick,
            status: TransferStatus::PendingApproval,
            preview_acknowledged: false,
            approved_by_human: None,
            approved_tick: None,
            delivered_tick: None,
        })
    }

    /// Returns `true` when this transfer has reached or passed `expires_tick`.
    pub const fn is_expired(&self, now_tick: u64) -> bool {
        now_tick >= self.expires_tick
    }

    /// Returns the payload bytes ONLY when not wiped; primarily for verified delivery.
    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload
    }

    /// Zeroizes and clears the transient transfer payload buffer.
    pub(crate) fn wipe_payload(&mut self) {
        wipe_bytes(&mut self.payload);
    }

    /// Marks the transfer expired if `now_tick >= expires_tick` and still non-terminal.
    pub(crate) fn expire_if_needed(&mut self, now_tick: u64) -> bool {
        if matches!(
            self.status,
            TransferStatus::PendingApproval | TransferStatus::Approved
        ) && self.is_expired(now_tick)
        {
            self.status = TransferStatus::Expired;
            self.wipe_payload();
            return true;
        }
        false
    }
}

impl SpaceRegistry {
    /// Proposes an explicit cross-space transfer and returns its mandatory [`TransferPreview`].
    pub fn propose_transfer(
        &mut self,
        params: NewTransferParams,
    ) -> Result<(u64, TransferPreview), SpaceError> {
        self.expire_transfers(params.now_tick);
        if self.transfers.len() >= MAX_PENDING_TRANSFERS {
            return Err(SpaceError::TransferLimitReached);
        }
        if params.requested_by.space_id() != params.source_space {
            return Err(SpaceError::CrossSpaceAccessDenied);
        }
        let src = self
            .spaces
            .get(&params.source_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        let dst = self
            .spaces
            .get(&params.destination_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        if src.state == SpaceLifecycleState::Locked || dst.state == SpaceLifecycleState::Locked {
            return Err(SpaceError::SpaceLocked);
        }
        let id = self.next_transfer_id;
        let tx = CrossSpaceTransfer::new(id, params)?;
        let preview = tx.preview.clone();
        self.next_transfer_id = id.saturating_add(1).max(1);
        self.transfers.insert(id, tx);
        Ok((id, preview))
    }

    /// Inspects and acknowledges a transfer's exact preview (fails closed if expired).
    pub fn preview_transfer(
        &mut self,
        transfer_id: u64,
        now_tick: u64,
    ) -> Result<TransferPreview, SpaceError> {
        let tx = self
            .transfers
            .get_mut(&transfer_id)
            .ok_or(SpaceError::TransferNotFound)?;
        if tx.expire_if_needed(now_tick) || tx.status == TransferStatus::Expired {
            return Err(SpaceError::TransferExpired);
        }
        tx.preview_acknowledged = true;
        Ok(tx.preview.clone())
    }

    /// Explicitly approves a previewed transfer (human-only; fails closed on agent approval,
    /// expiry, missing preview acknowledgment, or SHA-256 preview digest mismatch).
    pub fn approve_transfer(
        &mut self,
        transfer_id: u64,
        approver: WorkspaceOwner,
        human_principal: &str,
        expected_sha256_hex: &str,
        now_tick: u64,
    ) -> Result<&CrossSpaceTransfer, SpaceError> {
        if approver.is_agent() {
            return Err(SpaceError::HumanApprovalRequired);
        }
        let principal = bounded_text(human_principal.trim());
        if principal.is_empty() {
            return Err(SpaceError::HumanApprovalRequired);
        }
        let tx = self
            .transfers
            .get_mut(&transfer_id)
            .ok_or(SpaceError::TransferNotFound)?;
        if tx.expire_if_needed(now_tick) || tx.status == TransferStatus::Expired {
            return Err(SpaceError::TransferExpired);
        }
        if tx.status != TransferStatus::PendingApproval {
            return Err(SpaceError::TransferAlreadyDecided);
        }
        if !tx.preview_acknowledged {
            return Err(SpaceError::TransferPreviewRequired);
        }
        if !expected_sha256_hex
            .trim()
            .eq_ignore_ascii_case(&tx.preview.payload_sha256_hex)
        {
            return Err(SpaceError::TransferDigestMismatch);
        }
        tx.status = TransferStatus::Approved;
        tx.approved_by_human = Some(principal);
        tx.approved_tick = Some(now_tick);
        Ok(tx)
    }

    /// Delivers an explicitly human-approved, non-expired transfer into its destination space.
    pub fn deliver_transfer(
        &mut self,
        transfer_id: u64,
        now_tick: u64,
    ) -> Result<DeliveredTransferRecord, SpaceError> {
        let (dst_id, record) = {
            let tx = self
                .transfers
                .get_mut(&transfer_id)
                .ok_or(SpaceError::TransferNotFound)?;
            if tx.expire_if_needed(now_tick) || tx.status == TransferStatus::Expired {
                return Err(SpaceError::TransferExpired);
            }
            match tx.status {
                TransferStatus::PendingApproval | TransferStatus::Rejected => {
                    return Err(SpaceError::TransferNotApproved);
                }
                TransferStatus::Delivered | TransferStatus::Cancelled => {
                    return Err(SpaceError::TransferAlreadyDecided);
                }
                TransferStatus::Expired => return Err(SpaceError::TransferExpired),
                TransferStatus::Approved => {}
            }
            let src_locked = self
                .spaces
                .get(&tx.source_space)
                .ok_or(SpaceError::SpaceNotFound)?
                .state
                == SpaceLifecycleState::Locked;
            let dst_locked = self
                .spaces
                .get(&tx.destination_space)
                .ok_or(SpaceError::SpaceNotFound)?
                .state
                == SpaceLifecycleState::Locked;
            if src_locked || dst_locked {
                return Err(SpaceError::SpaceLocked);
            }
            let record = DeliveredTransferRecord {
                transfer_id: tx.transfer_id,
                source_space: tx.source_space,
                destination_space: tx.destination_space,
                item_kind: tx.preview.item_kind,
                label: tx.preview.label.clone(),
                destination_ref: tx.preview.destination_ref.clone(),
                exact_bytes: tx.preview.exact_bytes,
                payload_sha256_hex: tx.preview.payload_sha256_hex.clone(),
                approved_by_human: tx.approved_by_human.clone().unwrap_or_default(),
                delivered_tick: now_tick,
                payload: tx.payload_bytes().to_vec(),
            };
            tx.status = TransferStatus::Delivered;
            tx.delivered_tick = Some(now_tick);
            tx.wipe_payload();
            (tx.destination_space, record)
        };
        let dst = self
            .spaces
            .get_mut(&dst_id)
            .ok_or(SpaceError::SpaceNotFound)?;
        let dst_path = format!("{}{}", dst.storage_root, record.destination_ref);
        dst.storage_files.insert(dst_path, record.payload.clone());
        dst.received_transfers.push(record.clone());
        Ok(record)
    }

    /// Rejects a pending transfer and wipes its payload.
    pub fn reject_transfer(&mut self, transfer_id: u64, now_tick: u64) -> Result<(), SpaceError> {
        let tx = self
            .transfers
            .get_mut(&transfer_id)
            .ok_or(SpaceError::TransferNotFound)?;
        if tx.expire_if_needed(now_tick) {
            return Err(SpaceError::TransferExpired);
        }
        if tx.status != TransferStatus::PendingApproval {
            return Err(SpaceError::TransferAlreadyDecided);
        }
        tx.status = TransferStatus::Rejected;
        tx.wipe_payload();
        Ok(())
    }

    /// Expires all transfers whose `expires_tick <= now_tick`.
    pub fn expire_transfers(&mut self, now_tick: u64) -> usize {
        let mut count = 0;
        for tx in self.transfers.values_mut() {
            if tx.expire_if_needed(now_tick) {
                count += 1;
            }
        }
        count
    }

    /// Returns a transfer record by ID.
    pub fn get_transfer(&self, transfer_id: u64) -> Option<&CrossSpaceTransfer> {
        self.transfers.get(&transfer_id)
    }

    /// Lists all transfers currently tracked by the registry.
    pub fn transfers(&self) -> impl Iterator<Item = &CrossSpaceTransfer> {
        self.transfers.values()
    }
}

fn validate_transfer_ref(raw: &str) -> Result<String, SpaceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SpaceError::InvalidPath);
    }
    if trimmed.starts_with('/') && is_hard_excluded_path(trimmed).is_some() {
        return Err(SpaceError::ProtectedPathForbidden);
    }
    let rel = validate_rel_path(trimmed)?;
    Ok(format!("/{rel}"))
}
