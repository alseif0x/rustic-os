// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` scoped revision-based context snapshots, bounded change ring,
//! opaque HMAC-bound resynchronization cursors, and causally convergent coalescing.
//!
//! Strictly in-memory (`ADR-0005`: zero writes into `RusticFS` sectors) and designed for
//! verbatim reuse by Wave 2 `#353` Continuum Causal Journal.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::normalize_workspace_path;

pub use crate::context_cursor::{
    ALL_CONTEXT_KINDS_MASK, CONTEXT_DELTA_SCHEMA_VERSION, ContextEventKind,
    FILE_CONTEXT_KINDS_MASK, MAX_CONTEXT_SUMMARY_CHARS, ParsedCursor, ResyncReason,
    compute_object_ref, fnv1a_64, is_vault_context_path, sanitize_context_summary,
};
use crate::context_cursor::{mint_cursor_raw, verify_cursor_raw};
use crate::mission::path_within_scope;

/// Default bounded in-memory ring capacity for recent context events.
pub const DEFAULT_CONTEXT_RING_CAPACITY: usize = 512;
/// Maximum delta events returned per `context.changes_since` page.
pub const MAX_DELTA_PAGE_LIMIT: usize = 64;
/// Maximum objects returned per `context.snapshot` page.
pub const MAX_SNAPSHOT_ENTRIES: usize = 256;
/// Maximum estimated serialized byte budget per delta response page.
pub const MAX_DELTA_RESPONSE_BYTES: usize = 16_384;

const RESPONSE_ENVELOPE_BYTES: usize = 192;
const EVENT_OVERHEAD_BYTES: usize = 144;

/// Metadata-only change event stored in [`ContextDeltaLog`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextEvent {
    pub seq: u64,
    pub tick: u64,
    pub kind: ContextEventKind,
    pub object_ref: String,
    pub path: String,
    pub old_path: Option<String>,
    pub version: u64,
    pub actor_pid: u64,
    pub mission_id: Option<u64>,
    pub receipt_id: Option<String>,
    pub summary: String,
}

impl ContextEvent {
    /// Conservative serialized byte estimate used to enforce [`MAX_DELTA_RESPONSE_BYTES`].
    pub fn estimated_wire_bytes(&self) -> usize {
        EVENT_OVERHEAD_BYTES
            + self.kind.as_str().len()
            + self.object_ref.len()
            + self.path.len()
            + self.old_path.as_ref().map_or(0, String::len)
            + self.receipt_id.as_ref().map_or(0, String::len)
            + self.summary.len()
    }
}

/// Input descriptor for recording a new metadata-only context event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewContextEvent {
    pub tick: u64,
    pub kind: ContextEventKind,
    pub path: String,
    pub old_path: Option<String>,
    pub version: u64,
    pub actor_pid: u64,
    pub mission_id: Option<u64>,
    pub receipt_id: Option<String>,
    pub summary: String,
}

/// Metadata-only object entry included in a [`ContextSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotObject {
    pub object_ref: String,
    pub kind: String,
    pub path: String,
    pub version: u64,
    pub size: u64,
    pub summary: String,
}

impl SnapshotObject {
    pub fn file(path: &str, version: u64, size: u64, summary: &str) -> Self {
        let norm = normalize_workspace_path(path).unwrap_or_else(|_| String::from(path));
        Self {
            object_ref: compute_object_ref(&format!("file:{norm}")),
            kind: String::from("file"),
            path: norm,
            version,
            size,
            summary: sanitize_context_summary(summary),
        }
    }

    pub fn estimated_wire_bytes(&self) -> usize {
        96 + self.object_ref.len() + self.kind.len() + self.path.len() + self.summary.len()
    }

    fn matches_kinds_mask(&self, mask: u32) -> bool {
        match self.kind.as_str() {
            "file" => (mask & FILE_CONTEXT_KINDS_MASK) != 0,
            "mission" => (mask & ContextEventKind::MissionStatus.bit()) != 0,
            "test_receipt" => (mask & ContextEventKind::TestReceipt.bit()) != 0,
            _ => mask != 0,
        }
    }
}

/// Scoped snapshot page pinned to the exact log revision at capture time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextSnapshot {
    pub schema_version: u16,
    pub scope: String,
    pub kinds_mask: u32,
    pub cursor: String,
    pub items: Vec<SnapshotObject>,
    pub total_in_scope: usize,
    pub truncated: bool,
    pub next_offset: Option<usize>,
}

/// Paginated delta response page returned by [`ContextDeltaLog::changes_since`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaPage {
    pub next_cursor: String,
    pub events: Vec<ContextEvent>,
    pub has_more: bool,
    pub coalesced_count: usize,
}

/// Outcome of [`ContextDeltaLog::changes_since`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangesSinceOutcome {
    Delta(DeltaPage),
    ResyncRequired {
        reason: ResyncReason,
        hint: &'static str,
    },
}

/// Bounded in-memory scoped change ring and opaque cursor engine.
#[derive(Clone, Debug)]
pub struct ContextDeltaLog {
    events: VecDeque<ContextEvent>,
    capacity: usize,
    head_seq: u64,
    evicted_through_seq: u64,
    boot_gen: u64,
    boot_salt: u64,
}

impl ContextDeltaLog {
    pub fn new(boot_gen: u64, boot_salt: u64) -> Self {
        Self::with_capacity(boot_gen, boot_salt, DEFAULT_CONTEXT_RING_CAPACITY)
    }

    pub fn with_capacity(boot_gen: u64, boot_salt: u64, capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            events: VecDeque::with_capacity(cap.min(DEFAULT_CONTEXT_RING_CAPACITY)),
            capacity: cap,
            head_seq: 0,
            evicted_through_seq: 0,
            boot_gen: boot_gen.max(1),
            boot_salt: if boot_salt == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                boot_salt
            },
        }
    }

    pub const fn head_seq(&self) -> u64 {
        self.head_seq
    }

    pub const fn evicted_through_seq(&self) -> u64 {
        self.evicted_through_seq
    }

    pub const fn boot_gen(&self) -> u64 {
        self.boot_gen
    }

    pub fn retained_len(&self) -> usize {
        self.events.len()
    }

    /// Invalidates all prior cursors after a filesystem snapshot rollback (`HistoryEvicted`).
    pub fn invalidate_for_rollback(&mut self) {
        self.events.clear();
        self.head_seq = self.head_seq.saturating_add(1);
        self.evicted_through_seq = self.head_seq;
    }

    /// Records a metadata-only event into the bounded ring and returns `seq > 0`.
    /// Strictly ignores `/vault`, `/vault/*`, and `/var/vault.rfsenc` (returns `0`).
    pub fn record(&mut self, mut input: NewContextEvent) -> u64 {
        let Ok(norm_path) = normalize_workspace_path(&input.path) else {
            return 0;
        };
        let norm_old = input
            .old_path
            .take()
            .and_then(|p| normalize_workspace_path(&p).ok());
        let old_is_vault = norm_old.as_deref().is_some_and(is_vault_context_path);

        if is_vault_context_path(&norm_path) {
            let Some(old_safe) = norm_old.filter(|_| !old_is_vault) else {
                return 0;
            };
            input.kind = ContextEventKind::FileDelete;
            input.path = old_safe;
            input.old_path = None;
            input.summary = String::from("file removed");
        } else {
            input.path = norm_path;
            input.old_path = if old_is_vault {
                if input.kind == ContextEventKind::FileMove {
                    input.kind = ContextEventKind::FileCreate;
                }
                None
            } else {
                norm_old
            };
        }

        let seq = self.head_seq.saturating_add(1);
        self.head_seq = seq;
        if self.events.len() >= self.capacity
            && let Some(evicted) = self.events.pop_front()
        {
            self.evicted_through_seq = self.evicted_through_seq.max(evicted.seq);
        }

        let object_ref = match input.kind {
            ContextEventKind::MissionStatus => match input.mission_id {
                Some(mid) => compute_object_ref(&format!("mission:{mid}")),
                None => compute_object_ref(&format!("mission:{}", input.path)),
            },
            ContextEventKind::TestReceipt => match input.receipt_id.as_deref() {
                Some(rid) => compute_object_ref(&format!("receipt:{rid}")),
                None => compute_object_ref(&format!("receipt:{}", input.path)),
            },
            _ => compute_object_ref(&format!("file:{}", input.path)),
        };
        self.events.push_back(ContextEvent {
            seq,
            tick: input.tick,
            kind: input.kind,
            object_ref,
            path: input.path,
            old_path: input.old_path,
            version: input.version,
            actor_pid: input.actor_pid,
            mission_id: input.mission_id,
            receipt_id: input.receipt_id.map(|r| sanitize_context_summary(&r)),
            summary: sanitize_context_summary(&input.summary),
        });
        seq
    }

    /// Mints an opaque, per-boot HMAC-authenticated cursor `ctxv1.<hex_payload>.<mac16>`.
    pub fn mint_cursor(&self, pid: u64, scope: &str, kinds_mask: u32, seq: u64) -> String {
        mint_cursor_raw(self.boot_gen, self.boot_salt, pid, scope, kinds_mask, seq)
    }

    /// Verifies an opaque cursor without leaking global sequence numbers or hidden paths.
    pub fn verify_cursor(
        &self,
        raw: &str,
        pid: u64,
        expected_scope: &str,
        expected_kinds: u32,
    ) -> Result<ParsedCursor, ResyncReason> {
        verify_cursor_raw(
            self.boot_gen,
            self.boot_salt,
            self.head_seq,
            raw,
            pid,
            expected_scope,
            expected_kinds,
        )
    }

    /// Captures a deterministic scoped snapshot pinned to `head_seq` (zero gap to `changes_since`).
    pub fn snapshot_scope(
        &self,
        pid: u64,
        scope: &str,
        kinds_mask: u32,
        items: &[SnapshotObject],
        limit: usize,
    ) -> ContextSnapshot {
        self.snapshot_scope_page(pid, scope, kinds_mask, items, 0, limit)
    }

    /// Paginated variant of [`Self::snapshot_scope`] starting at `offset`.
    pub fn snapshot_scope_page(
        &self,
        pid: u64,
        scope: &str,
        kinds_mask: u32,
        items: &[SnapshotObject],
        offset: usize,
        limit: usize,
    ) -> ContextSnapshot {
        let norm_scope = normalize_workspace_path(scope).unwrap_or_else(|_| String::from(scope));
        let eff_limit = if limit == 0 {
            MAX_SNAPSHOT_ENTRIES
        } else {
            limit.min(MAX_SNAPSHOT_ENTRIES)
        };
        let cursor = self.mint_cursor(pid, &norm_scope, kinds_mask, self.head_seq);
        let mut filtered: Vec<SnapshotObject> = if is_vault_context_path(&norm_scope) {
            Vec::new()
        } else {
            items
                .iter()
                .filter(|o| {
                    !is_vault_context_path(&o.path)
                        && path_within_scope(&o.path, &norm_scope)
                        && o.matches_kinds_mask(kinds_mask)
                })
                .cloned()
                .collect()
        };
        filtered.sort_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.object_ref.cmp(&b.object_ref))
        });

        let total_in_scope = filtered.len();
        let start = offset.min(total_in_scope);
        let end = start.saturating_add(eff_limit).min(total_in_scope);
        let page = filtered.into_iter().skip(start).take(end - start).collect();
        let truncated = end < total_in_scope;
        ContextSnapshot {
            schema_version: CONTEXT_DELTA_SCHEMA_VERSION,
            scope: norm_scope,
            kinds_mask,
            cursor,
            items: page,
            total_in_scope,
            truncated,
            next_offset: truncated.then_some(end),
        }
    }

    /// Returns bounded, scope-filtered incremental changes strictly after `cursor_raw`.
    pub fn changes_since(
        &self,
        pid: u64,
        cursor_raw: &str,
        scope: &str,
        kinds_mask: u32,
        limit: usize,
        coalesce: bool,
    ) -> ChangesSinceOutcome {
        let norm_scope = normalize_workspace_path(scope).unwrap_or_else(|_| String::from(scope));
        if is_vault_context_path(&norm_scope) {
            return resync(ResyncReason::ScopeChanged);
        }
        let parsed = match self.verify_cursor(cursor_raw, pid, &norm_scope, kinds_mask) {
            Ok(p) => p,
            Err(r) => return resync(r),
        };
        if parsed.seq < self.evicted_through_seq {
            return resync(ResyncReason::HistoryEvicted);
        }

        let eff_limit = if limit == 0 {
            MAX_DELTA_PAGE_LIMIT
        } else {
            limit.min(MAX_DELTA_PAGE_LIMIT)
        };
        let (mut out, mut used_bytes) = (Vec::<ContextEvent>::new(), RESPONSE_ENVELOPE_BYTES);
        let (mut last_seq, mut has_more, mut coalesced_count) = (parsed.seq, false, 0usize);

        for raw_ev in self.events.iter().filter(|e| e.seq > parsed.seq) {
            let Some(ev) = project_event_for_scope(raw_ev, &norm_scope, kinds_mask) else {
                continue;
            };
            let ev_bytes = ev.estimated_wire_bytes();
            if coalesce
                && ev.kind == ContextEventKind::FileEdit
                && let Some(idx) = find_coalesceable_edit_idx(&out, &ev.path)
            {
                let next_used = used_bytes
                    .saturating_sub(out[idx].estimated_wire_bytes())
                    .saturating_add(ev_bytes);
                if next_used > MAX_DELTA_RESPONSE_BYTES {
                    has_more = true;
                    break;
                }
                out.remove(idx);
                out.push(ev);
                used_bytes = next_used;
                last_seq = raw_ev.seq;
                coalesced_count += 1;
                continue;
            }
            if out.len() >= eff_limit
                || (!out.is_empty()
                    && used_bytes.saturating_add(ev_bytes) > MAX_DELTA_RESPONSE_BYTES)
            {
                has_more = true;
                break;
            }
            used_bytes = used_bytes.saturating_add(ev_bytes);
            last_seq = raw_ev.seq;
            out.push(ev);
        }

        let cursor_seq = if has_more { last_seq } else { self.head_seq };
        ChangesSinceOutcome::Delta(DeltaPage {
            next_cursor: self.mint_cursor(pid, &norm_scope, kinds_mask, cursor_seq),
            events: out,
            has_more,
            coalesced_count,
        })
    }
}

const fn resync(reason: ResyncReason) -> ChangesSinceOutcome {
    ChangesSinceOutcome::ResyncRequired {
        reason,
        hint: reason.recovery_hint(),
    }
}

fn project_event_for_scope(ev: &ContextEvent, scope: &str, mask: u32) -> Option<ContextEvent> {
    if is_vault_context_path(&ev.path) {
        return None;
    }
    let path_in = path_within_scope(&ev.path, scope);
    if ev.kind == ContextEventKind::FileMove {
        let old_in = ev
            .old_path
            .as_deref()
            .is_some_and(|old| !is_vault_context_path(old) && path_within_scope(old, scope));
        let mv = ContextEventKind::FileMove.bit();
        return match (old_in, path_in) {
            (true, true) if (mask & mv) != 0 => Some(ev.clone()),
            (true, false) if (mask & (ContextEventKind::FileDelete.bit() | mv)) != 0 => {
                let old_path = ev.old_path.clone()?;
                Some(ContextEvent {
                    kind: ContextEventKind::FileDelete,
                    object_ref: compute_object_ref(&format!("file:{old_path}")),
                    path: old_path,
                    old_path: None,
                    summary: String::from("moved out of scope"),
                    ..ev.clone()
                })
            }
            (false, true) if (mask & (ContextEventKind::FileCreate.bit() | mv)) != 0 => {
                Some(ContextEvent {
                    kind: ContextEventKind::FileCreate,
                    object_ref: compute_object_ref(&format!("file:{}", ev.path)),
                    old_path: None,
                    summary: String::from("moved into scope"),
                    ..ev.clone()
                })
            }
            _ => None,
        };
    }
    (path_in && (mask & ev.kind.bit()) != 0).then(|| ev.clone())
}

fn find_coalesceable_edit_idx(out: &[ContextEvent], path: &str) -> Option<usize> {
    for (idx, ev) in out.iter().enumerate().rev() {
        if ev.path == path || ev.old_path.as_deref() == Some(path) {
            return (ev.kind == ContextEventKind::FileEdit && ev.path == path).then_some(idx);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use alloc::collections::BTreeMap;

    fn rec(
        log: &mut ContextDeltaLog,
        tick: u64,
        kind: ContextEventKind,
        path: &str,
        old: Option<&str>,
        ver: u64,
    ) -> u64 {
        log.record(NewContextEvent {
            tick,
            kind,
            path: String::from(path),
            old_path: old.map(String::from),
            version: ver,
            actor_pid: 2,
            mission_id: None,
            receipt_id: None,
            summary: format!("{} v{ver}", kind.as_str()),
        })
    }

    fn apply(state: &mut BTreeMap<String, u64>, ev: &ContextEvent) {
        match ev.kind {
            ContextEventKind::FileCreate | ContextEventKind::FileEdit => {
                state.insert(ev.path.clone(), ev.version);
            }
            ContextEventKind::FileMove => {
                if let Some(old) = &ev.old_path {
                    state.remove(old);
                }
                state.insert(ev.path.clone(), ev.version);
            }
            ContextEventKind::FileDelete => {
                state.remove(&ev.path);
            }
            ContextEventKind::MissionStatus | ContextEventKind::TestReceipt => {}
        }
    }

    #[test]
    fn benchmark_1482_files_incremental_delta_vs_full_snapshot() {
        let mut log = ContextDeltaLog::new(1, 0x1160_cafe_beef_0364);
        let (scope, pid, mask) = ("/work/project", 42u64, ALL_CONTEXT_KINDS_MASK);
        let mut live = BTreeMap::new();
        let mut objs = Vec::with_capacity(1482);
        for i in 0..1482usize {
            let p = format!("{scope}/src/mod_{i:04}.rs");
            live.insert(p.clone(), 1u64);
            objs.push(SnapshotObject::file(&p, 1, 2048, "file bytes=2048"));
        }
        let full_snap: usize = objs
            .iter()
            .map(SnapshotObject::estimated_wire_bytes)
            .sum::<usize>()
            + RESPONSE_ENVELOPE_BYTES;
        let full_read = 1482 * 2048usize;

        let snap = log.snapshot_scope(pid, scope, mask, &objs, MAX_SNAPSHOT_ENTRIES);
        assert_eq!(
            (snap.total_in_scope, snap.items.len(), snap.truncated),
            (1482, 256, true)
        );

        let mut mirror = live.clone();
        let edited = format!("{scope}/src/mod_0042.rs");
        let k_ed = ContextEventKind::FileEdit;
        assert_eq!(rec(&mut log, 100, k_ed, "/vault/k", None, 1), 0);
        assert!(rec(&mut log, 101, k_ed, "/work/other/x.rs", None, 2) > 0);
        live.insert(edited.clone(), 2);
        rec(&mut log, 102, k_ed, &edited, None, 2);
        for run_id in 1..=4u64 {
            log.record(NewContextEvent {
                tick: 102 + run_id,
                kind: ContextEventKind::TestReceipt,
                path: String::from(scope),
                old_path: None,
                version: run_id,
                actor_pid: pid,
                mission_id: Some(7),
                receipt_id: Some(format!("run:{run_id}")),
                summary: format!("run:{run_id} completed exit=0"),
            });
        }

        let ChangesSinceOutcome::Delta(page) =
            log.changes_since(pid, &snap.cursor, scope, mask, MAX_DELTA_PAGE_LIMIT, true)
        else {
            panic!("expected Delta");
        };
        assert!(!page.has_more && page.events.len() == 5);
        assert_eq!(
            (page.events[0].path.as_str(), page.events[0].version),
            (edited.as_str(), 2)
        );
        for (i, ev) in page.events[1..].iter().enumerate() {
            assert_eq!(ev.kind, ContextEventKind::TestReceipt);
            assert_eq!(
                ev.receipt_id.as_deref(),
                Some(format!("run:{}", i + 1).as_str())
            );
        }
        page.events.iter().for_each(|ev| apply(&mut mirror, ev));
        assert_eq!(mirror, live);

        let delta = page
            .events
            .iter()
            .map(ContextEvent::estimated_wire_bytes)
            .sum::<usize>()
            + RESPONSE_ENVELOPE_BYTES;
        assert!(delta <= MAX_DELTA_RESPONSE_BYTES && delta < full_snap / 50);
        let pct_snap = 100.0 * (1.0 - delta as f64 / full_snap as f64);
        let pct_read = 100.0 * (1.0 - delta as f64 / full_read as f64);
        std::println!(
            "M116_BENCH_1482: delta={delta}B full_snap={full_snap}B full_reread={full_read}B red_snap={pct_snap:.2}% red_reread={pct_read:.2}%"
        );
    }

    #[test]
    fn rename_delete_between_pages_coalescing_and_cross_scope() {
        let mut log = ContextDeltaLog::new(1, 0xfeed_face_1234_5678);
        let (scope, pid, mask) = ("/work/app", 19u64, ALL_CONTEXT_KINDS_MASK);
        let (ed, mv, rm) = (
            ContextEventKind::FileEdit,
            ContextEventKind::FileMove,
            ContextEventKind::FileDelete,
        );
        let mut live = BTreeMap::from([
            (String::from("/work/app/a.rs"), 1u64),
            (String::from("/work/app/s.rs"), 1u64),
        ]);
        let seed: Vec<_> = live
            .iter()
            .map(|(p, v)| SnapshotObject::file(p, *v, 64, "init"))
            .collect();
        let snap = log.snapshot_scope(pid, scope, mask, &seed, 64);
        let mut client = live.clone();

        rec(&mut log, 10, ed, "/work/app/s.rs", None, 2);
        rec(&mut log, 11, ed, "/work/app/s.rs", None, 3);
        rec(
            &mut log,
            12,
            mv,
            "/work/app/b.rs",
            Some("/work/app/a.rs"),
            2,
        );
        rec(&mut log, 13, rm, "/work/app/b.rs", None, 2);
        rec(&mut log, 14, ed, "/work/app/s.rs", None, 4);
        live.remove("/work/app/a.rs");
        live.insert(String::from("/work/app/s.rs"), 4);

        let (mut cur, mut pages, mut saw_mv, mut saw_rm) = (snap.cursor, 0usize, false, false);
        loop {
            pages += 1;
            let ChangesSinceOutcome::Delta(p) = log.changes_since(pid, &cur, scope, mask, 2, true)
            else {
                panic!("expected Delta");
            };
            for ev in &p.events {
                saw_mv |= ev.kind == mv;
                saw_rm |= ev.kind == rm && ev.path == "/work/app/b.rs";
                apply(&mut client, ev);
            }
            cur = p.next_cursor;
            if !p.has_more {
                break;
            }
        }
        assert!(pages >= 2 && saw_mv && saw_rm && client == live);
        assert_eq!(client.get("/work/app/s.rs"), Some(&4));

        rec(
            &mut log,
            20,
            mv,
            "/work/other/x.rs",
            Some("/work/app/s.rs"),
            5,
        );
        rec(
            &mut log,
            21,
            mv,
            "/work/app/in.rs",
            Some("/work/priv/y.rs"),
            1,
        );
        let ChangesSinceOutcome::Delta(x) = log.changes_since(pid, &cur, scope, mask, 16, true)
        else {
            panic!("expected Delta");
        };
        assert_eq!(x.events.len(), 2);
        assert_eq!(
            (x.events[0].kind, x.events[0].path.as_str()),
            (rm, "/work/app/s.rs")
        );
        assert_eq!(
            (x.events[1].kind, x.events[1].path.as_str()),
            (ContextEventKind::FileCreate, "/work/app/in.rs")
        );
        assert!(!x.events[0].summary.contains("/work/other"));
        assert!(!x.events[1].summary.contains("/work/priv"));
    }

    #[test]
    fn cursor_security_tamper_principal_scope_filter_eviction_and_reboot() {
        let mut log = ContextDeltaLog::with_capacity(1, 0xabcd_ef01_2345_6789, 3);
        let (scope, mask) = ("/work/app", ALL_CONTEXT_KINDS_MASK);
        let cur = log.mint_cursor(10, scope, mask, 0);
        assert!(cur.starts_with("ctxv1.") && !cur.contains("work"));
        let expected_f = ContextEventKind::FileEdit.bit() | ContextEventKind::TestReceipt.bit();
        assert_eq!(
            ContextEventKind::parse_filter_mask("file_edit,test_receipt"),
            Some(expected_f)
        );
        assert_eq!(ContextEventKind::parse_filter_mask("bogus"), None);

        let v2 = cur.replacen("ctxv1.", "ctxv2.", 1);
        let mut bad = cur.clone();
        let ch = bad.pop().unwrap();
        bad.push(if ch == '0' { '1' } else { '0' });
        let f_only = ContextEventKind::FileEdit.bit();
        for (raw, pid, sc, mk, want) in [
            ("bad", 10, scope, mask, ResyncReason::CursorMalformed),
            (v2.as_str(), 10, scope, mask, ResyncReason::SchemaMismatch),
            (bad.as_str(), 10, scope, mask, ResyncReason::CursorTampered),
            (
                cur.as_str(),
                99,
                scope,
                mask,
                ResyncReason::PrincipalMismatch,
            ),
            (
                cur.as_str(),
                10,
                "/work/other",
                mask,
                ResyncReason::ScopeChanged,
            ),
            (cur.as_str(), 10, scope, f_only, ResyncReason::FilterChanged),
        ] {
            assert_eq!(log.verify_cursor(raw, pid, sc, mk), Err(want));
        }

        let rebooted = ContextDeltaLog::with_capacity(2, 0x9999_8888_7777_6666, 3);
        assert_eq!(
            rebooted.changes_since(10, &cur, scope, mask, 16, true),
            resync(ResyncReason::RebootResync)
        );
        for i in 1..=4u64 {
            rec(
                &mut log,
                i,
                ContextEventKind::FileEdit,
                "/work/other/hidden.txt",
                None,
                i,
            );
        }
        let ev = log.changes_since(10, &cur, scope, mask, 16, true);
        assert_eq!(ev, resync(ResyncReason::HistoryEvicted));
        if let ChangesSinceOutcome::ResyncRequired { hint, .. } = ev {
            assert!(!hint.contains("hidden") && !hint.contains("other") && !hint.contains('4'));
        }
    }
}
