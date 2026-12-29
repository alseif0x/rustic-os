// SPDX-License-Identifier: Apache-2.0
//! Integration tests for `#269` Typed Universal Clipboard:
//! - Deterministic Unicode HTML/Markdown/JSON/CSV/PlainText table conversions with empty cells
//!   and embedded delimiters (`\|`, commas, quotes, `&amp;`, JSON escapes);
//! - Visible failures on ambiguous, ragged, merged-cell, malformed, and oversized inputs;
//! - Strict secret & protected-input exclusion from history, logs, transforms, and peer fixtures,
//!   plus immediate lock and expiry buffer wiping;
//! - Keyboard-accessible transformation picker, registered handlers (OCR/remote/DB-write auth),
//!   and post-preview target-change revalidation;
//! - Per-space boundary enforcement and explicit single-item cross-device peer transfer;
//! - Compositor `Desktop` integration preserving normal `Super+V` history while strictly
//!   excluding marked secrets and wiping ephemeral state on lock.

use rustic_ui::universal_clipboard::{
    ClipboardError, ClipboardRepresentation, ClipboardTransformPicker, CrossSpaceApproval,
    MAX_CLIPBOARD_HISTORY_ITEMS, MAX_CLIPBOARD_ITEM_BYTES, MAX_TABLE_COLS, MAX_TABLE_ROWS,
    PasteTarget, PeerGrant, Sensitivity, SeparateTransformAuth, SpaceId, TableData,
    TableJsonFormat, TransformDestination, TransformHandlerDesc, TypedRepresentation,
    UNIVERSAL_CLIPBOARD_SCHEMA, UniversalClipboard, classify_sensitivity, convert_representation,
    is_excluded_secret_text, parse_csv_table, parse_html_table, parse_json_table,
    parse_markdown_table, parse_plaintext_table, render_json_table, single_representation,
};
use rustic_ui::{Desktop, MAX_CLIPBOARD_HISTORY, ShellOverlayKind};

fn space(name: &str) -> SpaceId {
    SpaceId::new(name).expect("valid space id")
}

#[test]
fn unicode_html_markdown_json_csv_roundtrip_with_empty_cells_and_delimiters() {
    let expected = TableData::new(
        vec![
            String::from("Nombre (ñ)"),
            String::from("Precio (€)"),
            String::from("Notas & Flags"),
            String::from("Extra"),
        ],
        vec![
            vec![
                String::from("Café Español"),
                String::from("12,50 €"),
                String::from("a | b & <ok> \"quoted\""),
                String::new(), // empty cell
            ],
            vec![
                String::from("日本語データ 🚀"),
                String::from("0"),
                String::new(), // empty cell in middle
                String::from("path\\dir|v2"),
            ],
        ],
    )
    .expect("valid rectangular table");

    // 1. Start from HTML table carrying entities (&amp;, &lt;, &gt;, &quot;, &#x20AC;), empty <td></td>, and Unicode.
    let html = r#"
        <table class="report">
            <thead>
                <tr>
                    <th>Nombre (ñ)</th>
                    <th>Precio (&#x20AC;)</th>
                    <th>Notas &amp; Flags</th>
                    <th>Extra</th>
                </tr>
            </thead>
            <tbody>
                <tr>
                    <td>Café Español</td>
                    <td>12,50 €</td>
                    <td>a | b &amp; &lt;ok&gt; &quot;quoted&quot;</td>
                    <td></td>
                </tr>
                <tr>
                    <td>日本語データ 🚀</td>
                    <td>0</td>
                    <td></td>
                    <td>path\dir|v2</td>
                </tr>
            </tbody>
        </table>
    "#;

    let parsed_html = parse_html_table(html).expect("parse HTML table");
    assert_eq!(parsed_html, expected);
    assert_eq!(parsed_html.col_count(), 4);
    assert_eq!(parsed_html.total_row_count(), 3);

    // 2. HTML -> Markdown pipe table (verifies escaped \|, escaped \\, empty cells, Unicode).
    let md = convert_representation(
        html,
        ClipboardRepresentation::HtmlTable,
        ClipboardRepresentation::Markdown,
    )
    .expect("HTML -> Markdown");
    assert!(md.contains(r"a \| b & <ok>"));
    assert!(md.contains(r"path\\dir\|v2"));
    assert_eq!(parse_markdown_table(&md).expect("parse Markdown"), expected);

    // 3. Markdown -> JSON array-of-objects -> verify shape & exact cells.
    let json_objs = convert_representation(
        &md,
        ClipboardRepresentation::Markdown,
        ClipboardRepresentation::Json,
    )
    .expect("Markdown -> JSON");
    assert!(json_objs.starts_with("[{"));
    assert_eq!(
        parse_json_table(&json_objs).expect("parse JSON array-of-objects"),
        expected
    );

    // 4. JSON 2D matrix with UTF-16 surrogate pair escape for 🚀 (\uD83D\uDE80) & null empty cell.
    let json_matrix = render_json_table(&expected, TableJsonFormat::Matrix2D).expect("2D JSON");
    assert!(json_matrix.starts_with("[["));
    assert_eq!(
        parse_json_table(&json_matrix).expect("parse JSON 2D matrix"),
        expected
    );
    let escaped_json = r#"[
        {"Nombre (ñ)":"Café Español","Precio (€)":"12,50 €","Notas & Flags":"a | b & <ok> \"quoted\"","Extra":null},
        {"Nombre (ñ)":"日本語データ \uD83D\uDE80","Precio (€)":0,"Notas & Flags":"","Extra":"path\\dir|v2"}
    ]"#;
    assert_eq!(
        parse_json_table(escaped_json).expect("parse escaped JSON"),
        expected
    );

    // 5. JSON -> CSV (preserves quoted commas `12,50 €` and doubled quotes `""quoted""`) -> HTML.
    let csv = convert_representation(
        &json_objs,
        ClipboardRepresentation::Json,
        ClipboardRepresentation::TabularCsv,
    )
    .expect("JSON -> CSV");
    assert!(csv.contains("\"12,50 €\""));
    assert!(csv.contains("\"\"quoted\"\""));
    assert_eq!(parse_csv_table(&csv).expect("parse CSV"), expected);

    let html_again = convert_representation(
        &csv,
        ClipboardRepresentation::TabularCsv,
        ClipboardRepresentation::HtmlTable,
    )
    .expect("CSV -> HTML");
    assert_eq!(
        parse_html_table(&html_again).expect("re-parse HTML"),
        expected
    );

    // 6. HTML -> PlainText (TSV) -> Markdown roundtrip.
    let tsv = convert_representation(
        &html_again,
        ClipboardRepresentation::HtmlTable,
        ClipboardRepresentation::PlainText,
    )
    .expect("HTML -> PlainText TSV");
    assert_eq!(
        parse_plaintext_table(&tsv).expect("parse TSV plaintext"),
        expected
    );

    // 7. Header-only table converts cleanly to 2D JSON without losing headers.
    let header_only_md = "| ColA | ColB |\n| --- | --- |";
    let header_only_json = convert_representation(
        header_only_md,
        ClipboardRepresentation::Markdown,
        ClipboardRepresentation::Json,
    )
    .expect("header-only Markdown -> JSON");
    assert_eq!(header_only_json, r#"[["ColA","ColB"]]"#);
    let reparsed = parse_json_table(&header_only_json).expect("reparse header-only JSON");
    assert_eq!(reparsed.headers, vec!["ColA", "ColB"]);
    assert!(reparsed.rows.is_empty());
}

#[test]
fn ambiguous_ragged_malformed_and_oversized_tables_fail_visibly() {
    // Ragged HTML table.
    let ragged_html = "<table><tr><th>A</th><th>B</th></tr><tr><td>1</td></tr></table>";
    assert_eq!(
        convert_representation(
            ragged_html,
            ClipboardRepresentation::HtmlTable,
            ClipboardRepresentation::Markdown
        ),
        Err(ClipboardError::AmbiguousTable)
    );

    // Merged HTML cells (colspan / rowspan > 1).
    let merged_html =
        "<table><tr><th colspan=\"2\">Merged</th></tr><tr><td>1</td><td>2</td></tr></table>";
    assert_eq!(
        parse_html_table(merged_html),
        Err(ClipboardError::AmbiguousTable)
    );

    // Nested HTML table.
    let nested_html = "<table><tr><td><table><tr><td>x</td></tr></table></td></tr></table>";
    assert_eq!(
        parse_html_table(nested_html),
        Err(ClipboardError::AmbiguousTable)
    );

    // Malformed unclosed HTML tag.
    assert_eq!(
        parse_html_table("<table><tr><td>unclosed</tr></table>"),
        Err(ClipboardError::MalformedInput)
    );

    // Ragged Markdown rows and missing separator row.
    let ragged_md = "| A | B |\n| --- | --- |\n| 1 | 2 | 3 |";
    assert_eq!(
        parse_markdown_table(ragged_md),
        Err(ClipboardError::AmbiguousTable)
    );
    let missing_sep_md = "| A | B |\n| 1 | 2 |";
    assert_eq!(
        parse_markdown_table(missing_sep_md),
        Err(ClipboardError::AmbiguousTable)
    );

    // Ragged JSON objects (missing key) & nested object cell.
    let ragged_json = r#"[{"a":"1","b":"2"},{"a":"3"}]"#;
    assert_eq!(
        parse_json_table(ragged_json),
        Err(ClipboardError::AmbiguousTable)
    );
    let nested_json = r#"[{"a":{"nested":1}}]"#;
    assert_eq!(
        parse_json_table(nested_json),
        Err(ClipboardError::AmbiguousTable)
    );
    let dup_key_json = r#"[{"a":"1","a":"2"}]"#;
    assert_eq!(
        parse_json_table(dup_key_json),
        Err(ClipboardError::MalformedInput)
    );

    // Ragged CSV and unclosed CSV quote.
    assert_eq!(
        parse_csv_table("a,b\n1,2,3"),
        Err(ClipboardError::AmbiguousTable)
    );
    assert_eq!(
        parse_csv_table("a,b\n\"unclosed,2"),
        Err(ClipboardError::MalformedInput)
    );

    // Ambiguous plain prose (not a grid).
    assert_eq!(
        convert_representation(
            "Just a paragraph of ordinary prose.\nSecond line without tabs.",
            ClipboardRepresentation::PlainText,
            ClipboardRepresentation::Markdown,
        ),
        Err(ClipboardError::AmbiguousTable)
    );

    // Oversized payload (> 65,536 bytes).
    let oversized_payload = "x".repeat(MAX_CLIPBOARD_ITEM_BYTES + 1);
    assert_eq!(
        convert_representation(
            &oversized_payload,
            ClipboardRepresentation::PlainText,
            ClipboardRepresentation::Markdown
        ),
        Err(ClipboardError::OversizedInput)
    );

    // Oversized rows (> MAX_TABLE_ROWS = 256).
    let mut too_many_rows = String::from("h1,h2\n");
    for i in 0..MAX_TABLE_ROWS {
        too_many_rows.push_str(&format!("r{i},v{i}\n"));
    }
    assert_eq!(
        parse_csv_table(&too_many_rows),
        Err(ClipboardError::OversizedInput)
    );

    // Oversized columns (> MAX_TABLE_COLS = 64).
    let wide_header = (0..=MAX_TABLE_COLS)
        .map(|i| format!("c{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let wide_csv = format!("{wide_header}\n{wide_header}");
    assert_eq!(
        parse_csv_table(&wide_csv),
        Err(ClipboardError::OversizedInput)
    );

    // ImageRef without a registered OCR handler fails visibly.
    assert_eq!(
        convert_representation(
            "image://sha256:deadbeef",
            ClipboardRepresentation::ImageRef,
            ClipboardRepresentation::PlainText
        ),
        Err(ClipboardError::UnsupportedConversion)
    );
}

#[test]
fn marked_secrets_and_protected_inputs_excluded_from_history_logs_transforms_and_peers_and_wiped() {
    let mut clip = UniversalClipboard::new();
    assert_eq!(clip.schema(), UNIVERSAL_CLIPBOARD_SCHEMA);
    let work = space("work");

    // Verify normal desktop strings do NOT trigger false positives.
    for normal in ["hello", "RusticOS", "desk-lamp", "task-1", "entry-5"] {
        assert!(
            !is_excluded_secret_text(normal),
            "false positive on {normal}"
        );
    }

    // Seed normal history item first.
    let normal_id = clip
        .copy(
            "editor",
            work.clone(),
            single_representation(ClipboardRepresentation::PlainText, "Normal meeting note")
                .unwrap(),
            None,
            100,
            None,
        )
        .expect("copy normal");
    assert_eq!(clip.history().len(), 1);
    assert_eq!(clip.history()[0].entry_id, normal_id);
    assert!(clip.history()[0].content_as_data_only);

    // Test both explicit Sensitivity::Secret / ProtectedInput AND heuristic secret markers.
    let secret_cases: [(&str, &str, Option<Sensitivity>); 8] = [
        (
            "notes",
            "unmarked-explicit-secret-xyz",
            Some(Sensitivity::Secret),
        ),
        ("password_field", "my-pin-9921", None),
        ("terminal", "SECRET:prod-master-key-001", None),
        ("browser", "sk-live-9876543210abcdef", None),
        ("terminal", "ghp_0123456789abcdefABCDEF", None),
        (
            "browser",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload",
            None,
        ),
        (
            "editor",
            "db_url=postgres://u&password=ultra-secret-val",
            None,
        ),
        ("files", "/vault/keys/signing.pem", None),
    ];

    let target = PasteTarget {
        app_id: String::from("editor"),
        space_id: work.clone(),
        remote_peer_id: None,
    };
    let peer_grant = PeerGrant {
        grant_id: String::from("grant-peer-1"),
        peer_id: String::from("laptop-peer"),
        allowed_space_id: work.clone(),
        single_item_only: true,
        expires_tick: 100_000,
        revoked: false,
    };

    for (idx, (app, payload, explicit)) in secret_cases.into_iter().enumerate() {
        let now = 200 + (idx as u64) * 10;
        let id = clip
            .copy(
                app,
                work.clone(),
                single_representation(ClipboardRepresentation::PlainText, payload).unwrap(),
                explicit,
                now,
                Some(50),
            )
            .expect("copy secret ephemerally");

        let active = clip.active_entry(now).expect("ephemeral active exists");
        assert_eq!(active.entry_id, id);
        assert!(active.sensitivity.is_excluded_secret());
        assert!(active.excluded_from_history);
        assert!(active.active_ephemeral_only);
        assert!(active.content_as_data_only);

        // 1. NEVER enters history!
        assert_eq!(clip.history().len(), 1);
        assert!(clip.history().iter().all(|e| {
            e.representations
                .iter()
                .all(|r| !r.payload.contains(payload))
        }));

        // 2. NEVER leaks into audit/debug logs!
        for ev in clip.audit_log() {
            assert!(
                !ev.redacted_summary.contains(payload),
                "secret leaked into audit log: {:?}",
                ev
            );
        }
        assert_eq!(
            clip.audit_log().last().unwrap().redacted_summary,
            "[REDACTED:SECRET]"
        );

        // 3. NEVER gets transformation suggestions!
        assert_eq!(
            ClipboardTransformPicker::open_for_active(&clip, &target, None, now).unwrap_err(),
            ClipboardError::SecretExcludedFromTransform
        );

        // 4. NEVER enters remote peer transfer fixtures!
        assert_eq!(
            clip.prepare_peer_transfer(
                "laptop-peer",
                ClipboardRepresentation::PlainText,
                &peer_grant,
                now
            ),
            Err(ClipboardError::SecretExcludedFromPeerTransfer)
        );
    }

    // 5. Immediate wipe on session lock!
    assert!(clip.active_entry(275).is_some());
    clip.on_session_lock(280);
    assert!(clip.active_entry(280).is_none());
    assert_eq!(
        clip.paste_active(&work, ClipboardRepresentation::PlainText, None, 280),
        Err(ClipboardError::EmptyClipboard)
    );

    // 6. Immediate wipe on expiry (`purge_expired`).
    let _exp_id = clip
        .copy(
            "password_field",
            work.clone(),
            single_representation(ClipboardRepresentation::PlainText, "otp-448811").unwrap(),
            Some(Sensitivity::ProtectedInput),
            300,
            Some(25),
        )
        .expect("copy expiring secret");
    assert!(clip.active_entry(324).is_some());
    assert!(clip.active_entry(325).is_none());
    let wiped = clip.purge_expired(325);
    assert_eq!(wiped, 1);
    assert!(clip.active_entry(300).is_none());

    // Heuristic classification metadata check.
    let heur = classify_sensitivity("token=sk-proj-999999", "editor", None);
    assert_eq!(heur.sensitivity, Sensitivity::Secret);
    assert!(heur.detected_by_heuristic);
    assert!(heur.matched_rule.is_some());

    // History cap enforcement (<= MAX_CLIPBOARD_HISTORY_ITEMS = 16).
    for i in 0..(MAX_CLIPBOARD_HISTORY_ITEMS + 5) {
        clip.copy(
            "editor",
            work.clone(),
            single_representation(ClipboardRepresentation::PlainText, &format!("item-{i}"))
                .unwrap(),
            None,
            400 + i as u64,
            None,
        )
        .expect("copy normal item");
    }
    assert_eq!(clip.history().len(), MAX_CLIPBOARD_HISTORY_ITEMS);
}

fn mock_local_ocr(image_ref: &str) -> Result<String, ClipboardError> {
    Ok(format!("OCR_EXTRACTED({image_ref}): Invoice #1042"))
}

fn mock_remote_translate(text: &str) -> Result<String, ClipboardError> {
    Ok(format!("[es] {text}"))
}

#[test]
fn transform_picker_target_change_revalidation_and_separate_auth_preserve_original() {
    let mut clip = UniversalClipboard::new();
    let work = space("work");
    let personal = space("personal");

    // Fail-closed: remote or database-writing handler MUST declare requires_separate_auth = true.
    assert_eq!(
        clip.register_handler(TransformHandlerDesc {
            handler_id: String::from("bad.remote.noauth"),
            label: String::from("Unsafe Remote"),
            provider_id: String::from("cloud.example"),
            input_kind: ClipboardRepresentation::PlainText,
            output_kind: ClipboardRepresentation::PlainText,
            destination: TransformDestination::Remote {
                endpoint_id: String::from("translate.remote"),
            },
            confidence_pct: 90,
            requires_separate_auth: false,
            writes_database: false,
            transform_fn: mock_remote_translate,
        }),
        Err(ClipboardError::SeparateAuthorizationRequired)
    );

    // Register valid local OCR handler and valid remote translation handler (with separate auth).
    clip.register_handler(TransformHandlerDesc {
        handler_id: String::from("local.ocr.v1"),
        label: String::from("Extract Text (Local OCR)"),
        provider_id: String::from("rusticos.ocr.local"),
        input_kind: ClipboardRepresentation::ImageRef,
        output_kind: ClipboardRepresentation::PlainText,
        destination: TransformDestination::Local,
        confidence_pct: 94,
        requires_separate_auth: false,
        writes_database: false,
        transform_fn: mock_local_ocr,
    })
    .expect("register local OCR");

    clip.register_handler(TransformHandlerDesc {
        handler_id: String::from("remote.translate.es"),
        label: String::from("Translate to Spanish (Remote)"),
        provider_id: String::from("external.translate.v1"),
        input_kind: ClipboardRepresentation::Markdown,
        output_kind: ClipboardRepresentation::PlainText,
        destination: TransformDestination::Remote {
            endpoint_id: String::from("translate.example.invalid"),
        },
        confidence_pct: 88,
        requires_separate_auth: true,
        writes_database: true,
        transform_fn: mock_remote_translate,
    })
    .expect("register remote translate");

    let original_md = "| Item | Qty |\n| --- | --- |\n| Widget | 3 |";
    let entry_id = clip
        .copy(
            "notes",
            work.clone(),
            single_representation(ClipboardRepresentation::Markdown, original_md).unwrap(),
            None,
            1000,
            None,
        )
        .expect("copy markdown table");

    let target_editor = PasteTarget {
        app_id: String::from("editor"),
        space_id: work.clone(),
        remote_peer_id: None,
    };

    let mut picker = ClipboardTransformPicker::open_for_active(&clip, &target_editor, None, 1001)
        .expect("open transform picker");
    assert!(picker.options().len() >= 5);

    // Keyboard navigation selects HTML Table and previews diff.
    picker.select_next();
    picker.select_prev();
    assert!(picker.select_target_kind(ClipboardRepresentation::HtmlTable));
    let preview = picker
        .preview(&clip, &target_editor, None, None, 1002)
        .expect("preview HTML conversion");
    assert_eq!(preview.target_app, "editor");
    assert_eq!(preview.target_space_id, work);
    assert_eq!(preview.preview_generation, 1);
    assert!(preview.transformed_output.contains("<table>"));
    assert!(preview.diff_summary.contains("markdown -> html_table"));

    // Target app changes after preview -> commit MUST fail & preserve original intact!
    let changed_app_target = PasteTarget {
        app_id: String::from("browser"),
        space_id: work.clone(),
        remote_peer_id: None,
    };
    assert_eq!(
        picker.commit_paste(&clip, &changed_app_target, None, None, None, 1003),
        Err(ClipboardError::TargetChangedRevalidationRequired)
    );
    assert!(picker.active_preview().is_none());
    assert_eq!(
        clip.active_entry(1003).unwrap().primary().unwrap().payload,
        original_md
    );

    // Preview again, then change Space after preview -> MUST fail & preserve original!
    let _ = picker
        .preview(&clip, &target_editor, None, None, 1004)
        .expect("re-preview");
    let changed_space_target = PasteTarget {
        app_id: String::from("editor"),
        space_id: personal.clone(),
        remote_peer_id: None,
    };
    assert_eq!(
        picker.commit_paste(&clip, &changed_space_target, None, None, None, 1005),
        Err(ClipboardError::TargetChangedRevalidationRequired)
    );
    assert_eq!(
        clip.active_entry(1005).unwrap().primary().unwrap().payload,
        original_md
    );

    // Remote + DB-writing handler requires explicit separate authorization.
    assert!(picker.select_handler("remote.translate.es"));
    assert_eq!(
        picker.preview(&clip, &target_editor, None, None, 1006),
        Err(ClipboardError::SeparateAuthorizationRequired)
    );
    let mut sep_auth = SeparateTransformAuth {
        auth_id: String::from("auth-1"),
        handler_id: String::from("remote.translate.es"),
        entry_id,
        destination: TransformDestination::Remote {
            endpoint_id: String::from("translate.example.invalid"),
        },
        allow_database_write: true,
        expires_tick: 2000,
        revoked: false,
    };
    let rem_preview = picker
        .preview(&clip, &target_editor, Some(&sep_auth), None, 1007)
        .expect("preview with separate auth");
    assert!(rem_preview.requires_separate_auth);
    assert_eq!(rem_preview.confidence_pct, 88);

    // Revoking separate auth before commit rejects cleanly!
    sep_auth.revoked = true;
    assert_eq!(
        picker.commit_paste(&clip, &target_editor, Some(&sep_auth), None, None, 1008),
        Err(ClipboardError::StaleRemoteGrant)
    );
    assert_eq!(
        clip.active_entry(1008).unwrap().primary().unwrap().payload,
        original_md
    );

    // Re-preview & cancel preserves original byte-for-byte.
    assert!(picker.select_target_kind(ClipboardRepresentation::Json));
    let _ = picker
        .preview(&clip, &target_editor, None, None, 1009)
        .expect("preview JSON");
    picker.cancel();
    assert!(picker.active_preview().is_none());
    assert_eq!(
        clip.active_entry(1009).unwrap().primary().unwrap().payload,
        original_md
    );

    // Valid preview + unchanged target commits cleanly and still preserves original item.
    let _ = picker
        .preview(&clip, &target_editor, None, None, 1010)
        .expect("preview JSON for commit");
    let committed = picker
        .commit_paste(&clip, &target_editor, None, None, None, 1011)
        .expect("commit unchanged target");
    assert_eq!(committed.representation, ClipboardRepresentation::Json);
    assert_eq!(committed.payload, r#"[{"Item":"Widget","Qty":"3"}]"#);
    assert!(committed.content_as_data_only);
    assert_eq!(
        clip.active_entry(1011).unwrap().primary().unwrap().payload,
        original_md
    );

    // Local OCR handler works on ImageRef without remote egress.
    let _img_id = clip
        .copy(
            "viewer",
            work.clone(),
            vec![
                TypedRepresentation::new(
                    ClipboardRepresentation::ImageRef,
                    String::from("vmo://scan/01"),
                )
                .unwrap(),
            ],
            None,
            1020,
            None,
        )
        .expect("copy image ref");
    let mut img_picker =
        ClipboardTransformPicker::open_for_active(&clip, &target_editor, None, 1021)
            .expect("open image picker");
    assert_eq!(img_picker.options().len(), 1);
    assert_eq!(img_picker.options()[0].handler_id, "local.ocr.v1");
    let ocr_prev = img_picker
        .preview(&clip, &target_editor, None, None, 1022)
        .expect("local OCR preview");
    assert!(ocr_prev.transformed_output.contains("Invoice #1042"));
    assert_eq!(ocr_prev.destination, TransformDestination::Local);
}

#[test]
fn per_space_isolation_and_explicit_single_item_peer_transfer() {
    let mut clip = UniversalClipboard::new();
    let space_a = space("space-a:finance");
    let space_b = space("space-b:personal");

    // Seed multiple history entries in Space A.
    for i in 1..=4 {
        clip.copy(
            "sheet",
            space_a.clone(),
            single_representation(
                ClipboardRepresentation::PlainText,
                &format!("finance-entry-{i}"),
            )
            .unwrap(),
            None,
            100 + i,
            None,
        )
        .expect("copy finance entry");
    }
    let active_id = clip.active_entry_id(110).unwrap();
    let active_payload = "finance-entry-4";

    // Space B cannot see Space A history or paste without explicit cross-space approval.
    assert!(clip.history_for_space(&space_b).is_empty());
    assert_eq!(clip.history_for_space(&space_a).len(), 4);
    assert_eq!(
        clip.paste_active(&space_b, ClipboardRepresentation::PlainText, None, 110),
        Err(ClipboardError::SpaceBoundaryDenied)
    );

    // Explicit cross-space approval allows that exact entry; revoking blocks it again.
    let mut cross_approval = CrossSpaceApproval {
        approval_id: String::from("xsp-1"),
        entry_id: active_id,
        from_space_id: space_a.clone(),
        to_space_id: space_b.clone(),
        expires_tick: 500,
        revoked: false,
    };
    let pasted = clip
        .paste_active(
            &space_b,
            ClipboardRepresentation::PlainText,
            Some(&cross_approval),
            110,
        )
        .expect("approved cross-space paste");
    assert_eq!(pasted.payload, active_payload);

    cross_approval.revoked = true;
    assert_eq!(
        clip.paste_active(
            &space_b,
            ClipboardRepresentation::PlainText,
            Some(&cross_approval),
            111,
        ),
        Err(ClipboardError::SpaceBoundaryDenied)
    );

    // Bulk history sync grant is structurally forbidden!
    let bulk_grant = PeerGrant {
        grant_id: String::from("bulk-denied"),
        peer_id: String::from("tablet-peer"),
        allowed_space_id: space_a.clone(),
        single_item_only: false,
        expires_tick: 1000,
        revoked: false,
    };
    assert_eq!(
        clip.prepare_peer_transfer(
            "tablet-peer",
            ClipboardRepresentation::PlainText,
            &bulk_grant,
            120
        ),
        Err(ClipboardError::BulkHistorySyncForbidden)
    );

    // Single-item peer transfer: stale/revoked grant rejected on commit, original preserved!
    let mut live_grant = PeerGrant {
        grant_id: String::from("peer-grant-1"),
        peer_id: String::from("tablet-peer"),
        allowed_space_id: space_a.clone(),
        single_item_only: true,
        expires_tick: 500,
        revoked: false,
    };
    let offer = clip
        .prepare_peer_transfer(
            "tablet-peer",
            ClipboardRepresentation::PlainText,
            &live_grant,
            125,
        )
        .expect("stage single-item peer offer");
    assert!(offer.single_item_only);
    assert!(!offer.history_synced);
    assert_eq!(offer.entry_id, active_id);

    // Revoke before commit -> rejected cleanly.
    live_grant.revoked = true;
    assert_eq!(
        clip.commit_peer_transfer(offer.offer_id, &live_grant, 126),
        Err(ClipboardError::StaleRemoteGrant)
    );
    assert_eq!(
        clip.active_entry(126).unwrap().primary().unwrap().payload,
        active_payload
    );

    // Cancel preserves original byte-for-byte.
    assert!(clip.cancel_peer_transfer(offer.offer_id));
    assert!(clip.pending_peer_offers().is_empty());
    assert_eq!(
        clip.active_entry(127).unwrap().primary().unwrap().payload,
        active_payload
    );

    // Fresh live grant -> commits ONLY the single active item (`history_items_sent == 0`).
    live_grant.revoked = false;
    let offer2 = clip
        .prepare_peer_transfer(
            "tablet-peer",
            ClipboardRepresentation::PlainText,
            &live_grant,
            130,
        )
        .expect("stage second peer offer");
    let receipt = clip
        .commit_peer_transfer(offer2.offer_id, &live_grant, 131)
        .expect("commit single-item transfer");
    assert_eq!(receipt.payload, active_payload);
    assert_eq!(receipt.history_items_sent, 0);
    assert!(receipt.content_as_data_only);
    assert_eq!(
        clip.active_entry(131).unwrap().primary().unwrap().payload,
        active_payload
    );
}

#[test]
fn compositor_desktop_keeps_normal_history_excludes_secrets_and_wipes_on_lock() {
    let mut desktop = Desktop::new(1280, 800);

    // Normal entries behave identically to existing Super+V clipboard history.
    desktop.set_clipboard("hello");
    desktop.set_clipboard("RusticOS");
    assert_eq!(desktop.clipboard(), "RusticOS");
    assert_eq!(desktop.clipboard_history(), &["RusticOS", "hello"]);

    // Marked secrets passed through set_clipboard MUST NEVER enter clipboard_history.
    for secret in [
        "SECRET:root-token-99",
        "sk-live-secret-abcdef123",
        "ghp_0123456789abcdef1234",
        "Bearer eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9",
        "password=super-secret-pass",
        "/vault/private/id_ed25519",
    ] {
        desktop.set_clipboard(secret);
        assert_eq!(desktop.clipboard(), secret);
        assert_eq!(
            desktop.clipboard_history(),
            &["RusticOS", "hello"],
            "secret leaked into compositor clipboard_history: {secret}"
        );
    }

    // Explicit protected input sensitivity also stays out of clipboard_history.
    assert!(!desktop.record_clipboard_with_sensitivity(
        "ephemeral-unmarked-pin-5520",
        Sensitivity::ProtectedInput
    ));
    assert_eq!(desktop.clipboard(), "ephemeral-unmarked-pin-5520");
    assert_eq!(desktop.clipboard_history(), &["RusticOS", "hello"]);

    // Open ClipboardHistory overlay and lock session -> ephemeral clipboard wiped & overlay closed!
    desktop.set_shell_overlay(ShellOverlayKind::ClipboardHistory);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::ClipboardHistory);
    desktop.clear_clipboard_on_lock();
    assert_eq!(desktop.clipboard(), "");
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    // Normal non-secret history remains intact and bounded.
    assert_eq!(desktop.clipboard_history(), &["RusticOS", "hello"]);
    assert!(desktop.clipboard_history().len() <= MAX_CLIPBOARD_HISTORY);
}
