// SPDX-License-Identifier: Apache-2.0
//! Scene entrypoint, preview/status/overlay panels, compatibility badge metrics,
//! and `ui.set_scene` transport for RusticOS Files v6.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{RBusError, Value};
use rustic_sdk::ui_kit::{
    BUTTON_H, BadgeTone, ButtonStyle, ContextMenu, ContextMenuItem, FAMILY_MONO, FAMILY_SANS,
    INPUT_FIELD_H, ModalDialog, RADIUS_XL, SHADOW_FLOATING, SPACE_MD, SPACE_SM, SceneBuilder,
    TEXT_ALIGN_LEFT, TEXT_ALIGN_RIGHT, TYPE_CAPTION, TYPE_SMALL, TYPE_TITLE2, ThemePalette, UiRect,
    WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y, icon, text_width,
};

use super::crud::{
    ActiveModal, NODE_CTX_COPY, NODE_CTX_CUT, NODE_CTX_PASTE, NODE_CTX_RENAME, NODE_MODAL_CANCEL,
    NODE_MODAL_CONFIRM, NODE_MODAL_INPUT, format_file_size,
};
use super::paths::{compat_file_badge, compat_launch_hint, is_tar_gz_path};
use super::*;

pub(super) const COL_HEADER_H: u64 = 26;
const NODE_COMPAT_BADGE: u64 = 250;
const NODE_COMPAT_HINT: u64 = 251;
const STATUS_BAR_H: u64 = 28;
const SNAP_STRIP_H: u64 = 32;

pub(super) fn compat_badge_tone(badge: &str) -> BadgeTone {
    match badge {
        "[Win]" | "[DMG]" | "[XAPK]" => BadgeTone::Info,
        "[MSI]" | "[PKG]" | "[AAB]" => BadgeTone::Warning,
        "[Linux]" | "[APK]" => BadgeTone::Success,
        "[macOS]" | "[IPA]" => BadgeTone::Accent,
        _ => BadgeTone::Neutral,
    }
}

pub(super) fn compat_badge_width(badge: &str) -> u64 {
    match badge {
        "[macOS]" => 54,
        "[Linux]" => 52,
        "[XAPK]" => 48,
        _ => 44,
    }
}

impl FilesState {
    /// Encodes the Desktop v6 calm tonal file manager semantic tree and draw commands.
    pub fn encode_scene(&self) -> (Vec<Value>, Vec<Value>) {
        scene_v6::encode_v6_scene(self)
    }
}

pub(super) fn set_last_node_href(sb: &mut SceneBuilder, href: String) {
    if let Some(Value::Map(fields)) = sb.nodes.last_mut() {
        for (k, v) in fields.iter_mut() {
            if k == "href" {
                *v = Value::Str(href);
                return;
            }
        }
    }
}

pub(super) fn set_last_node_text(sb: &mut SceneBuilder, text: String) {
    if let Some(Value::Map(fields)) = sb.nodes.last_mut() {
        for (k, v) in fields.iter_mut() {
            if k == "text" {
                *v = Value::Str(text);
                return;
            }
        }
    }
}

pub(super) fn render_v6_preview_pane(
    state: &FilesState,
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    rect: UiRect,
) {
    // 1px subtle vertical separator between File List and Preview Pane.
    sb.fill_rect(rect.x, rect.y, 1, rect.h, pal.border_subtle);
    let inner = UiRect::new(rect.x + 1, rect.y, rect.w.saturating_sub(1), rect.h);
    sb.fill_rect(inner.x, inner.y, inner.w, inner.h, pal.bg_surface);
    sb.divider(pal, inner.x, inner.y + COL_HEADER_H - 1, inner.w);

    let compat = state.preview_path.as_deref().and_then(compat_file_badge);
    let compat_hint = state.preview_path.as_deref().and_then(compat_launch_hint);
    let preview_heading = match (&state.preview_path, compat) {
        (Some(path), Some((badge, _))) => format!("Preview: {badge} {path}"),
        (Some(path), None) => format!("Preview: {path}"),
        (None, _) => String::from("Preview: (select a file)"),
    };

    let open_reserve = if state.preview_path.is_some() {
        68u64
    } else {
        0
    };
    let heading_w = inner.w.saturating_sub(20 + open_reserve).max(32);

    sb.text_v6(
        inner.x + 12,
        center_text_y(inner.y, COL_HEADER_H, TYPE_SMALL),
        heading_w.min(u64::from(u16::MAX)) as u16,
        TYPE_SMALL,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        if state.preview_path.is_some() {
            pal.text_primary
        } else {
            pal.text_muted
        },
        &preview_heading,
    );
    sb.push_node(
        NODE_PREVIEW_TITLE,
        "heading",
        "preview_title",
        &preview_heading,
        "",
        false,
        (inner.x + 12, inner.y + 4, heading_w, u64::from(LINE_HEIGHT)),
        &[],
    );

    if state.preview_path.is_some() {
        let open_x = inner.right().saturating_sub(62);
        sb.button(
            NODE_OPEN_FILE,
            "open_file",
            "Open",
            ButtonStyle::Primary,
            open_x,
            inner.y + 3,
            54,
            20,
            pal,
        );
    }

    let body = UiRect::new(
        inner.x + 12,
        inner.y + COL_HEADER_H + 8,
        inner.w.saturating_sub(24),
        inner.h.saturating_sub(COL_HEADER_H + 14),
    );
    if body.is_empty() {
        return;
    }

    sb.push_clip(body.x, body.y, body.w, body.h, 0);
    let mut cy = body.y;
    let max_w16 = body.w.min(u64::from(u16::MAX)) as u16;

    if let Some((badge, kind_label)) = compat {
        let badge_line = format!("{badge} {kind_label}");
        sb.push_node(
            NODE_COMPAT_BADGE,
            "label",
            "compat_badge",
            &badge_line,
            "",
            false,
            (
                body.x,
                cy,
                body.w,
                u64::from(LINE_HEIGHT).min(body.bottom().saturating_sub(cy)),
            ),
            &[],
        );
        if cy + u64::from(LINE_HEIGHT) <= body.bottom() {
            sb.text_v6(
                body.x,
                cy,
                max_w16,
                TYPE_SMALL,
                WEIGHT_MEDIUM,
                FAMILY_SANS,
                TEXT_ALIGN_LEFT,
                true,
                pal.accent,
                &badge_line,
            );
        }
        cy += u64::from(LINE_HEIGHT) + 2;
        if let Some(hint) = compat_hint {
            sb.push_node(
                NODE_COMPAT_HINT,
                "label",
                "compat_hint",
                hint,
                "",
                false,
                (
                    body.x,
                    cy,
                    body.w,
                    u64::from(LINE_HEIGHT).min(body.bottom().saturating_sub(cy)),
                ),
                &[],
            );
            if cy + u64::from(LINE_HEIGHT) <= body.bottom() {
                sb.text_v6(
                    body.x,
                    cy,
                    max_w16,
                    TYPE_SMALL,
                    WEIGHT_REGULAR,
                    FAMILY_SANS,
                    TEXT_ALIGN_LEFT,
                    true,
                    pal.text_secondary,
                    hint,
                );
            }
            cy += u64::from(LINE_HEIGHT) + 4;
        }
    }

    if state.preview_lines.is_empty() && compat.is_none() {
        sb.text_v6(
            body.x,
            cy + 4,
            max_w16,
            TYPE_SMALL,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_muted,
            "Select a file to inspect",
        );
    } else {
        let visible_preview = state.preview_lines.len().min(MAX_PREVIEW_LINES);
        for (idx, line) in state.preview_lines.iter().take(visible_preview).enumerate() {
            let line_y = cy + (idx as u64) * u64::from(LINE_HEIGHT);
            let name = format!("preview_{idx}");
            let nh = u64::from(LINE_HEIGHT)
                .min(body.bottom().saturating_sub(line_y))
                .max(1);
            let ny = line_y.min(body.bottom().saturating_sub(1));
            sb.push_node(
                NODE_PREVIEW_BASE + idx as u64,
                "paragraph",
                &name,
                line,
                "",
                false,
                (body.x, ny, body.w, nh),
                &[],
            );
            if line_y + u64::from(LINE_HEIGHT) <= body.bottom() && !line.is_empty() {
                sb.text_v6(
                    body.x,
                    line_y,
                    max_w16,
                    TYPE_SMALL,
                    WEIGHT_REGULAR,
                    FAMILY_MONO,
                    TEXT_ALIGN_LEFT,
                    true,
                    pal.text_primary,
                    line,
                );
            }
        }
    }

    sb.pop_clip();
}

pub(super) fn emit_collapsed_preview_nodes(state: &FilesState, sb: &mut SceneBuilder) {
    let Some(path) = state.preview_path.as_deref() else {
        return;
    };
    let compat = compat_file_badge(path);
    let compat_hint = compat_launch_hint(path);
    let preview_heading = match compat {
        Some((badge, _)) => format!("Preview: {badge} {path}"),
        None => format!("Preview: {path}"),
    };
    sb.push_node(
        NODE_PREVIEW_TITLE,
        "heading",
        "preview_title",
        &preview_heading,
        "",
        false,
        (0, 0, 1, 1),
        &[],
    );
    if let Some((badge, kind_label)) = compat {
        let badge_line = format!("{badge} {kind_label}");
        sb.push_node(
            NODE_COMPAT_BADGE,
            "label",
            "compat_badge",
            &badge_line,
            "",
            false,
            (0, 0, 1, 1),
            &[],
        );
        if let Some(hint) = compat_hint {
            sb.push_node(
                NODE_COMPAT_HINT,
                "label",
                "compat_hint",
                hint,
                "",
                false,
                (0, 0, 1, 1),
                &[],
            );
        }
    }
    let visible_preview = state.preview_lines.len().min(MAX_PREVIEW_LINES);
    for (idx, line) in state.preview_lines.iter().take(visible_preview).enumerate() {
        let name = format!("preview_{idx}");
        sb.push_node(
            NODE_PREVIEW_BASE + idx as u64,
            "paragraph",
            &name,
            line,
            "",
            false,
            (0, 0, 1, 1),
            &[],
        );
    }
}

pub(super) fn render_v6_bottom_bar(
    state: &FilesState,
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    rect: UiRect,
) {
    let snaps = state.visible_snapshots();
    let show_snap_strip = rect.h >= STATUS_BAR_H + SNAP_STRIP_H;
    let status_rect = if show_snap_strip {
        let (strip_r, status_r) = rect.split_top(SNAP_STRIP_H);
        render_cow_snap_strip(sb, pal, strip_r, snaps);
        status_r
    } else {
        rect
    };

    // Unobtrusive 28dp bottom status bar (`NODE_STATUS` + item summary + `+ Snap` pill).
    sb.fill_rect(
        status_rect.x,
        status_rect.y,
        status_rect.w,
        status_rect.h,
        pal.bg_sidebar,
    );
    sb.divider(pal, status_rect.x, status_rect.y, status_rect.w);

    let snap_btn_w = 60u64;
    let snap_btn_x = status_rect.right().saturating_sub(snap_btn_w + 8);
    sb.button(
        NODE_SNAP_CREATE,
        "snap_create",
        "+ Snap",
        ButtonStyle::ActivePill,
        snap_btn_x,
        status_rect.y + 4,
        snap_btn_w,
        20,
        pal,
    );

    let toggle_w = if status_rect.w >= 280 { 52u64 } else { 24u64 };
    let toggle_x = snap_btn_x.saturating_sub(toggle_w + 6);
    let toggle_lbl = if toggle_w >= 50 { "Snaps" } else { "S" };
    sb.button(
        super::crud::NODE_SNAP_TOGGLE,
        "snap_toggle",
        toggle_lbl,
        if state.snaps_expanded {
            ButtonStyle::Primary
        } else {
            ButtonStyle::Secondary
        },
        toggle_x,
        status_rect.y + 4,
        toggle_w,
        20,
        pal,
    );

    let total_bytes: u64 = state.entries.iter().map(|e| e.size).sum();
    let count = state.filtered_entry_indices().len();
    let summary = format!("{count} items · {}", format_file_size(total_bytes));
    let summary_w = if status_rect.w >= 390 {
        let sw = text_width(&summary, TYPE_CAPTION, WEIGHT_REGULAR)
            .saturating_add(12)
            .min(130);
        let sx = toggle_x.saturating_sub(sw + 6);
        sb.text_v6(
            sx,
            center_text_y(status_rect.y, status_rect.h, TYPE_CAPTION),
            sw.min(u64::from(u16::MAX)) as u16,
            TYPE_CAPTION,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            TEXT_ALIGN_RIGHT,
            true,
            pal.text_muted,
            &summary,
        );
        sw + 12
    } else {
        0
    };

    let status_x = status_rect.x + 12;
    let status_w = toggle_x.saturating_sub(status_x + summary_w + 8).max(40);
    let status_color = if state.status.contains("error") || state.status.contains("Cannot") {
        pal.danger
    } else {
        pal.text_secondary
    };
    sb.text_v6(
        status_x,
        center_text_y(status_rect.y, status_rect.h, TYPE_CAPTION),
        status_w.min(u64::from(u16::MAX)) as u16,
        TYPE_CAPTION,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        status_color,
        &state.status,
    );
    sb.push_node(
        NODE_STATUS,
        "label",
        "status",
        &state.status,
        "",
        false,
        (status_x, status_rect.y + 4, status_w, 20),
        &[],
    );
}

fn render_cow_snap_strip(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    rect: UiRect,
    snaps: &[SnapRow],
) {
    sb.fill_rect(rect.x, rect.y, rect.w, rect.h, pal.bg_surface);
    sb.divider(pal, rect.x, rect.y, rect.w);
    sb.icon(rect.x + 10, rect.y + 9, 14, icon::SNAPSHOT, pal.accent);

    if snaps.is_empty() {
        sb.text_v6(
            rect.x + 30,
            center_text_y(rect.y, rect.h, TYPE_CAPTION),
            rect.w.saturating_sub(40).min(u64::from(u16::MAX)) as u16,
            TYPE_CAPTION,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_muted,
            "No CoW snapshots yet — click + Snap to create one",
        );
        return;
    }

    let start_x = rect.x + 30;
    let avail_w = rect.right().saturating_sub(start_x + 8);
    let count = snaps.len() as u64;
    let gap = 6u64;
    let pill_w = avail_w
        .saturating_sub(gap * count.saturating_sub(1))
        .checked_div(count)
        .unwrap_or(80)
        .clamp(64, 152);
    for (idx, snap) in snaps.iter().enumerate() {
        let bx = start_x + (idx as u64) * (pill_w + gap);
        if bx + pill_w > rect.right().saturating_sub(2) {
            break;
        }
        let name = format!("rollback:{}", snap.name);
        let full_label = format!("Rollback: {}", snap.name);
        sb.button(
            NODE_SNAP_BASE + idx as u64,
            &name,
            &snap.name,
            ButtonStyle::Secondary,
            bx,
            rect.y + 5,
            pill_w,
            22,
            pal,
        );
        set_last_node_text(sb, full_label);
    }
}

pub(super) fn render_v6_context_menu(
    state: &FilesState,
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    menu: FilesContextMenu,
    viewport: UiRect,
) {
    let is_archive = state
        .entries
        .get(menu.entry_idx)
        .is_some_and(|e| !e.is_dir && is_tar_gz_path(&e.name));
    let (arch_name, arch_label) = if is_archive {
        ("ctx_extract", "Extract here")
    } else {
        ("ctx_compress", "Compress (.tar.gz)")
    };
    let has_clip = state.file_clipboard.is_some();

    let items = [
        ContextMenuItem::Action {
            id: NODE_CTX_OPEN,
            name: "ctx_open",
            icon_id: Some(icon::FOLDER),
            label: "Open",
            shortcut: Some("Enter"),
            destructive: false,
            disabled: false,
        },
        ContextMenuItem::Action {
            id: NODE_CTX_RENAME,
            name: "ctx_rename",
            icon_id: Some(icon::EDIT),
            label: "Rename",
            shortcut: Some("F2"),
            destructive: false,
            disabled: false,
        },
        ContextMenuItem::Separator,
        ContextMenuItem::Action {
            id: NODE_CTX_COPY,
            name: "ctx_copy",
            icon_id: Some(icon::COPY),
            label: "Copy",
            shortcut: Some("Ctrl+C"),
            destructive: false,
            disabled: false,
        },
        ContextMenuItem::Action {
            id: NODE_CTX_CUT,
            name: "ctx_cut",
            icon_id: Some(icon::CLIPBOARD),
            label: "Cut",
            shortcut: Some("Ctrl+X"),
            destructive: false,
            disabled: false,
        },
        ContextMenuItem::Action {
            id: NODE_CTX_PASTE,
            name: "ctx_paste",
            icon_id: Some(icon::CLIPBOARD),
            label: "Paste",
            shortcut: Some("Ctrl+V"),
            destructive: false,
            disabled: !has_clip,
        },
        ContextMenuItem::Action {
            id: NODE_CTX_COPY_PATH,
            name: "ctx_copy_path",
            icon_id: Some(icon::CLIPBOARD),
            label: "Copy Path",
            shortcut: None,
            destructive: false,
            disabled: false,
        },
        ContextMenuItem::Action {
            id: NODE_CTX_DUPLICATE,
            name: "ctx_duplicate",
            icon_id: Some(icon::COPY),
            label: "Duplicate",
            shortcut: None,
            destructive: false,
            disabled: false,
        },
        ContextMenuItem::Action {
            id: NODE_CTX_ARCHIVE,
            name: arch_name,
            icon_id: Some(icon::PACKAGE),
            label: arch_label,
            shortcut: None,
            destructive: false,
            disabled: false,
        },
        ContextMenuItem::Separator,
        ContextMenuItem::Action {
            id: NODE_CTX_DELETE,
            name: "ctx_delete",
            icon_id: Some(icon::TRASH),
            label: "Delete",
            shortcut: Some("Del"),
            destructive: true,
            disabled: false,
        },
    ];
    ContextMenu::new(&items).render(sb, menu.x, menu.y, viewport, pal);
}

pub(super) fn append_focus_request_to_last_node(sb: &mut SceneBuilder) {
    if let Some(Value::Map(entries)) = sb.nodes.last_mut() {
        for (k, v) in entries.iter_mut() {
            if k == "actions"
                && let Value::List(list) = v
                && !list.iter().any(|a| a.as_str() == Some("focus_request"))
            {
                list.push(Value::Str(String::from("focus_request")));
                break;
            }
        }
    }
}

pub(super) fn render_v6_modal(
    modal: &ActiveModal,
    request_focus: bool,
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    viewport: UiRect,
) {
    match modal {
        ActiveModal::ConfirmDelete { name, is_dir, .. } => {
            let kind = if *is_dir { "folder" } else { "file" };
            let title = format!("Delete {kind}?");
            let body = format!(
                "Permanently delete \"{name}\"?\nUse RusticFS CoW Snapshots to restore earlier states."
            );
            ModalDialog {
                destructive: true,
                confirm_label: "Delete",
                ..ModalDialog::new(&title, &body, NODE_MODAL_CANCEL, NODE_MODAL_CONFIRM)
            }
            .render(sb, viewport, pal);
        }
        ActiveModal::NewFolder(field) => {
            render_input_modal(
                "New Folder",
                "Create",
                field,
                request_focus,
                sb,
                pal,
                viewport,
            );
        }
        ActiveModal::NewFile(field) => {
            render_input_modal(
                "New File",
                "Create",
                field,
                request_focus,
                sb,
                pal,
                viewport,
            );
        }
        ActiveModal::Rename { field, .. } => {
            render_input_modal("Rename", "Rename", field, request_focus, sb, pal, viewport);
        }
    }
}

fn render_input_modal(
    title: &str,
    confirm_label: &str,
    field: &rustic_sdk::ui_kit::TextFieldState,
    request_focus: bool,
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    viewport: UiRect,
) {
    sb.fill_rect(viewport.x, viewport.y, viewport.w, viewport.h, 0x7800_0000);
    let card_w = 380u64.min(viewport.w.saturating_sub(32).max(240));
    let card_h = 164u64.min(viewport.h.saturating_sub(32).max(132));
    let card = UiRect::new(
        viewport.x + viewport.w.saturating_sub(card_w) / 2,
        viewport.y + viewport.h.saturating_sub(card_h) / 2,
        card_w,
        card_h,
    );

    sb.shadow(card.x, card.y, card.w, card.h, RADIUS_XL, SHADOW_FLOATING);
    sb.rounded_rect(card.x, card.y, card.w, card.h, RADIUS_XL, pal.bg_elevated);
    sb.rounded_border(
        card.x,
        card.y,
        card.w,
        card.h,
        RADIUS_XL,
        1,
        pal.border_strong,
    );

    let pad = 20u64;
    let inner_w = card.w.saturating_sub(pad * 2);
    sb.text_v6(
        card.x + pad,
        card.y + 18,
        inner_w.min(u64::from(u16::MAX)) as u16,
        TYPE_TITLE2,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        title,
    );

    let mut cloned = field.clone();
    let input_rect = UiRect::new(card.x + pad, card.y + 52, inner_w, INPUT_FIELD_H);
    cloned.render(sb, NODE_MODAL_INPUT, "modal_input", input_rect, pal, false);
    if request_focus {
        append_focus_request_to_last_node(sb);
    }

    let btn_y = card.bottom().saturating_sub(BUTTON_H + SPACE_MD + 4);
    let btn_w = 96u64.min(inner_w.saturating_sub(SPACE_SM) / 2);
    let confirm_x = card.right().saturating_sub(pad + btn_w);
    let cancel_x = confirm_x.saturating_sub(btn_w + SPACE_SM);
    sb.button(
        NODE_MODAL_CANCEL,
        "dialog_cancel",
        "Cancel",
        ButtonStyle::Secondary,
        cancel_x,
        btn_y,
        btn_w,
        BUTTON_H,
        pal,
    );
    sb.button(
        NODE_MODAL_CONFIRM,
        "dialog_confirm",
        confirm_label,
        ButtonStyle::Primary,
        confirm_x,
        btn_y,
        btn_w,
        BUTTON_H,
        pal,
    );
}

pub(super) fn push_files_scene(
    window_id: u64,
    state: &FilesState,
    bus: &mut impl FilesBus,
) -> Result<ScenePushOutcome, FilesFailure> {
    let (nodes, cmds) = state.encode_scene();
    let req = ui_request(
        "set_scene",
        vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("nodes"), Value::List(nodes)),
            (String::from("cmds"), Value::List(cmds)),
        ],
    );
    let resp = bus.call(&req).map_err(|err| FilesFailure {
        stage: "ui_scene",
        reason: String::from(err.as_str()),
        exit_code: 3,
    })?;
    if let Err(err) = resp.status {
        if err == RBusError::NotFound {
            return Ok(ScenePushOutcome::WindowClosed);
        }
        return Err(FilesFailure {
            stage: "ui_scene",
            reason: String::from(call_error_detail(&resp, err)),
            exit_code: 3,
        });
    }
    Ok(ScenePushOutcome::Ok)
}
