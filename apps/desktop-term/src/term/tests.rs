// SPDX-License-Identifier: Apache-2.0
//! Host unit tests for `/bin/desktop-term.elf` commands, ANSI/256-color rendering,
//! resize reflow, clipboard shortcuts, and Ring-3 PTY master/slave interaction.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use super::*;

struct MockTermBus {
    events: VecDeque<(&'static str, String)>,
    node_events: VecDeque<(u64, &'static str, String)>,
    scenes: Vec<(Vec<Value>, Vec<Value>)>,
    closed_windows: Vec<u64>,
    clipboard: String,
    poll_not_found_after_empty: bool,
    batch_mode: bool,
    yielded_frame: bool,
    tick: u64,
    pty_written: Vec<Vec<u8>>,
    pty_reads: VecDeque<(Vec<u8>, bool, u64)>,
    pty_resizes: Vec<(u64, u64)>,
    written_files: Vec<(String, String)>,
    created_dirs: Vec<String>,
    removed_files: Vec<String>,
    ping_targets: Vec<String>,
}

impl MockTermBus {
    fn new() -> Self {
        Self {
            events: VecDeque::new(),
            node_events: VecDeque::new(),
            scenes: Vec::new(),
            closed_windows: Vec::new(),
            clipboard: String::new(),
            poll_not_found_after_empty: false,
            batch_mode: false,
            yielded_frame: false,
            tick: 100,
            pty_written: Vec::new(),
            pty_reads: VecDeque::new(),
            pty_resizes: Vec::new(),
            written_files: Vec::new(),
            created_dirs: Vec::new(),
            removed_files: Vec::new(),
            ping_targets: Vec::new(),
        }
    }

    fn push_text(&mut self, text: &str) {
        for ch in text.chars() {
            self.events.push_back(("key", ch.to_string()));
        }
    }

    fn push_key(&mut self, key: &str) {
        self.events.push_back(("key", String::from(key)));
    }

    fn push_close(&mut self) {
        self.events.push_back(("close", String::new()));
    }

    fn last_node_texts(&self) -> Vec<String> {
        let Some((nodes, _)) = self.scenes.last() else {
            return Vec::new();
        };
        nodes
            .iter()
            .filter_map(|n| n.get("text").and_then(Value::as_str).map(String::from))
            .collect()
    }
}

impl TermBus for MockTermBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        match (req.service.as_str(), req.action.as_str()) {
            ("ui", "open") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(String::from("window_id"), Value::U64(7))]),
                audit_seq: 1,
            }),
            ("ui", "set_scene") => {
                let nodes = match req.arg("nodes") {
                    Some(Value::List(items)) => items.clone(),
                    _ => Vec::new(),
                };
                let cmds = match (req.arg("cmds"), req.arg("scene_bin")) {
                    (Some(Value::List(items)), _) => items.clone(),
                    (_, Some(Value::Bytes(bin))) if !bin.is_empty() => {
                        vec![Value::Bytes(bin.clone())]
                    }
                    _ => Vec::new(),
                };
                self.scenes.push((nodes, cmds));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (String::from("replaced_chars"), Value::U64(0)),
                        (String::from("blits"), Value::U64(self.scenes.len() as u64)),
                    ]),
                    audit_seq: 2,
                })
            }
            ("ui", "poll_event") => {
                if !self.batch_mode && self.yielded_frame {
                    self.yielded_frame = false;
                    return Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("has_event"), Value::Bool(false))]),
                        audit_seq: 3,
                    });
                }
                if let Some((node_id, action, arg)) = self.node_events.pop_front() {
                    if !self.batch_mode {
                        self.yielded_frame = true;
                    }
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(node_id)),
                            (String::from("action"), Value::Str(String::from(action))),
                            (String::from("arg"), Value::Str(arg)),
                        ]),
                        audit_seq: 3,
                    })
                } else if let Some((action, arg)) = self.events.pop_front() {
                    if !self.batch_mode {
                        self.yielded_frame = true;
                    }
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(0)),
                            (String::from("action"), Value::Str(String::from(action))),
                            (String::from("arg"), Value::Str(arg)),
                        ]),
                        audit_seq: 3,
                    })
                } else if self.poll_not_found_after_empty {
                    Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Str(String::from("window_not_found")),
                        audit_seq: 3,
                    })
                } else {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("has_event"), Value::Bool(false))]),
                        audit_seq: 3,
                    })
                }
            }
            ("ui", "close") => {
                if let Some(id) = req.arg("window_id").and_then(Value::as_u64) {
                    self.closed_windows.push(id);
                }
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("closed"), Value::Bool(true))]),
                    audit_seq: 4,
                })
            }
            ("ui", "clipboard_set") => {
                self.clipboard =
                    String::from(req.arg("text").and_then(Value::as_str).unwrap_or(""));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                    audit_seq: 4,
                })
            }
            ("ui", "clipboard_get") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("text"),
                    Value::Str(self.clipboard.clone()),
                )]),
                audit_seq: 4,
            }),
            ("ui", "info") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("width"), Value::U64(1280)),
                    (String::from("height"), Value::U64(800)),
                    (String::from("bpp"), Value::U64(32)),
                    (String::from("gop"), Value::Bool(true)),
                    (String::from("windows"), Value::U64(1)),
                    (String::from("blits"), Value::U64(9)),
                ]),
                audit_seq: 5,
            }),
            ("ui", "windows") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("windows"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("id"), Value::U64(7)),
                        (String::from("owner_pid"), Value::U64(15)),
                        (
                            String::from("title"),
                            Value::Str(String::from(DEFAULT_TITLE)),
                        ),
                        (String::from("x"), Value::U64(40)),
                        (String::from("y"), Value::U64(36)),
                        (String::from("w"), Value::U64(640)),
                        (String::from("h"), Value::U64(420)),
                        (String::from("active"), Value::Bool(true)),
                    ])]),
                )]),
                audit_seq: 6,
            }),
            ("ui", "cursor") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("x"), Value::U64(640)),
                    (String::from("y"), Value::U64(400)),
                    (String::from("left_down"), Value::Bool(false)),
                    (String::from("visible"), Value::Bool(true)),
                    (String::from("input_devices"), Value::U64(2)),
                    (String::from("events_received"), Value::U64(12)),
                ]),
                audit_seq: 7,
            }),
            ("vfs", "list") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("path"), Value::Str(String::from("/"))),
                    (
                        String::from("entries"),
                        Value::List(vec![
                            Value::Map(vec![
                                (String::from("name"), Value::Str(String::from("bin"))),
                                (String::from("kind"), Value::Str(String::from("dir"))),
                                (String::from("size"), Value::U64(0)),
                            ]),
                            Value::Map(vec![
                                (
                                    String::from("name"),
                                    Value::Str(String::from("welcome.txt")),
                                ),
                                (String::from("kind"), Value::Str(String::from("file"))),
                                (String::from("size"), Value::U64(42)),
                            ]),
                        ]),
                    ),
                ]),
                audit_seq: 8,
            }),
            ("vfs", "read") => {
                let req_path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                let content = self
                    .written_files
                    .iter()
                    .rev()
                    .find(|(p, _)| p == req_path)
                    .map(|(_, c)| c.clone())
                    .unwrap_or_else(|| String::from("Welcome to RusticOS!\nLine two.\n"));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(1),
                    payload: Value::Map(vec![
                        (String::from("path"), Value::Str(String::from(req_path))),
                        (String::from("content"), Value::Str(content)),
                    ]),
                    audit_seq: 9,
                })
            }
            ("vfs", "write") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                let content = req.arg("content").and_then(Value::as_str).unwrap_or("");
                self.written_files
                    .push((String::from(path), String::from(content)));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(2),
                    payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                    audit_seq: 9,
                })
            }
            ("vfs", "mkdir") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                self.created_dirs.push(String::from(path));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(1),
                    payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                    audit_seq: 9,
                })
            }
            ("vfs", "unlink") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                self.removed_files.push(String::from(path));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                    audit_seq: 9,
                })
            }
            ("vfs", "stat") => Ok(CallResponse {
                status: Ok(()),
                new_version: Some(1),
                payload: Value::Map(vec![
                    (String::from("kind"), Value::Str(String::from("file"))),
                    (String::from("size"), Value::U64(42)),
                    (String::from("generation"), Value::U64(1)),
                ]),
                audit_seq: 9,
            }),
            ("net", "ping") => {
                let target = req.arg("target").and_then(Value::as_str).unwrap_or("");
                self.ping_targets.push(String::from(target));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("target"), Value::Str(String::from(target))),
                        (String::from("ip"), Value::Str(String::from("1.1.1.1"))),
                        (String::from("rtt_ticks"), Value::U64(2)),
                        (String::from("bytes"), Value::U64(32)),
                        (String::from("ttl"), Value::U64(57)),
                    ]),
                    audit_seq: 16,
                })
            }
            ("net", "info") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("ip"), Value::Str(String::from("192.168.1.42"))),
                    (
                        String::from("netmask"),
                        Value::Str(String::from("255.255.255.0")),
                    ),
                    (
                        String::from("gateway"),
                        Value::Str(String::from("192.168.1.1")),
                    ),
                    (String::from("dns"), Value::Str(String::from("1.1.1.1"))),
                    (
                        String::from("mac"),
                        Value::Str(String::from("52:54:00:12:34:56")),
                    ),
                    (String::from("dhcp"), Value::Bool(true)),
                    (String::from("ipv6"), Value::Str(String::from("fe80::1"))),
                ]),
                audit_seq: 16,
            }),
            ("net", "dns") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (
                        String::from("host"),
                        Value::Str(String::from("example.com")),
                    ),
                    (
                        String::from("ip"),
                        Value::Str(String::from("93.184.216.34")),
                    ),
                ]),
                audit_seq: 16,
            }),
            ("net", "https_get") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("status"), Value::U64(200)),
                    (
                        String::from("body"),
                        Value::Str(String::from("hello-https")),
                    ),
                ]),
                audit_seq: 16,
            }),
            ("net", "wifi_status") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("vm_running"), Value::Bool(true)),
                    (String::from("dd_agent_ready"), Value::Bool(true)),
                    (
                        String::from("dd_kernel_ver"),
                        Value::Str(String::from("7.0.0-48-generic")),
                    ),
                    (
                        String::from("pci_device"),
                        Value::Str(String::from("Intel AX211 (8086:51f0)")),
                    ),
                    (
                        String::from("guest_log"),
                        Value::Str(String::from(
                            "RUSTIC-DD:READY mods=12 virtio=eth0 nic=wlan0 wifi=1\nRUSTIC-DD:LINK-UP if=wlan0",
                        )),
                    ),
                    (String::from("connected"), Value::Bool(false)),
                ]),
                audit_seq: 16,
            }),
            ("net", "wifi_scan") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("networks"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("ssid"), Value::Str(String::from("Home-5G"))),
                        (String::from("channel"), Value::U64(36)),
                        (String::from("rssi_dbm"), Value::Str(String::from("-48"))),
                        (String::from("security"), Value::Str(String::from("WPA3"))),
                    ])]),
                )]),
                audit_seq: 16,
            }),
            ("sys", "telemetry") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("cpu_usage_pct"), Value::U64(12)),
                    (String::from("cpu_cores"), Value::U64(4)),
                    (String::from("total_frames"), Value::U64(262_144)),
                    (String::from("free_frames"), Value::U64(200_000)),
                    (String::from("heap_pages"), Value::U64(64)),
                    (
                        String::from("procs"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("pid"), Value::U64(15)),
                            (String::from("cpu_pct"), Value::U64(2)),
                            (String::from("role"), Value::Str(String::from("app"))),
                            (
                                String::from("name"),
                                Value::Str(String::from("desktop-term")),
                            ),
                        ])]),
                    ),
                ]),
                audit_seq: 17,
            }),
            ("sys", "driver_domains") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("mode"), Value::Str(String::from("hybrid"))),
                    (String::from("vm_running"), Value::Bool(true)),
                    (String::from("dd_agent_ready"), Value::Bool(true)),
                    (
                        String::from("dd_kernel_ver"),
                        Value::Str(String::from("7.0.0-48-generic")),
                    ),
                ]),
                audit_seq: 17,
            }),
            ("sys", "dmesg") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("text"),
                    Value::Str(String::from("[0.10] rustic-kernel booted")),
                )]),
                audit_seq: 17,
            }),
            ("sys", "lspci") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("text"),
                    Value::Str(String::from("00:14.3 Network controller: Intel AX211")),
                )]),
                audit_seq: 17,
            }),
            ("pty", "open") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("pty_id"), Value::U64(4)),
                    (String::from("cols"), Value::U64(78)),
                    (String::from("rows"), Value::U64(22)),
                ]),
                audit_seq: 10,
            }),
            ("pty", "spawn") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("pty_id"), Value::U64(4)),
                    (String::from("queued"), Value::Bool(true)),
                ]),
                audit_seq: 11,
            }),
            ("pty", "write") => {
                if let Some(Value::Bytes(b)) = req.arg("data") {
                    if b.as_slice() == [0x11] {
                        self.pty_reads
                            .push_back((b"\x1b[0m\x1b[?1049l".to_vec(), true, 0));
                    }
                    self.pty_written.push(b.clone());
                }
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("written"), Value::U64(1))]),
                    audit_seq: 12,
                })
            }
            ("pty", "read") => {
                let (data, closed, code) = self
                    .pty_reads
                    .pop_front()
                    .unwrap_or_else(|| (Vec::new(), false, 0));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("data"), Value::Bytes(data)),
                        (String::from("closed"), Value::Bool(closed)),
                        (String::from("exit_code"), Value::U64(code)),
                    ]),
                    audit_seq: 13,
                })
            }
            ("pty", "resize") => {
                let c = req.arg("cols").and_then(Value::as_u64).unwrap_or(0);
                let r = req.arg("rows").and_then(Value::as_u64).unwrap_or(0);
                self.pty_resizes.push((c, r));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("resize_seq"), Value::U64(2))]),
                    audit_seq: 14,
                })
            }
            ("pty", "close") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(String::from("closed"), Value::Bool(true))]),
                audit_seq: 15,
            }),
            ("ssh", "status") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("enabled"), Value::Bool(true)),
                    (String::from("running"), Value::Bool(true)),
                    (String::from("port"), Value::U64(22)),
                    (String::from("authorized_keys_count"), Value::U64(1)),
                    (String::from("active_sessions"), Value::U64(0)),
                    (
                        String::from("host_fingerprint"),
                        Value::Str(String::from("SHA256:testfp")),
                    ),
                ]),
                audit_seq: 18,
            }),
            ("ssh", "enable") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("port"),
                    Value::U64(req.arg("port").and_then(Value::as_u64).unwrap_or(22)),
                )]),
                audit_seq: 19,
            }),
            ("ssh", "disable") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![]),
                audit_seq: 20,
            }),
            ("ssh", "add_key") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(String::from("count"), Value::U64(1))]),
                audit_seq: 21,
            }),
            ("ssh", "list_keys") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("keys"),
                    Value::List(vec![Value::Str(String::from("ssh-ed25519 AAAA test@pc"))]),
                )]),
                audit_seq: 22,
            }),
            ("ssh", "remove_key") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(String::from("count"), Value::U64(0))]),
                audit_seq: 23,
            }),
            _ => Err(RBusError::NotFound),
        }
    }

    fn clock_ticks(&self) -> u64 {
        self.tick
    }

    fn sleep_briefly(&mut self) {
        self.tick += 3;
    }
}

#[test]
fn parses_default_and_custom_term_configs() {
    let def = TermConfig::parse("").unwrap();
    assert_eq!(def, TermConfig::default());
    assert_eq!(def.max_events, 0);

    let custom = TermConfig::parse(
        "title=\"My Rustic Term\" win_x=10 win_y=20 win_w=500 win_h=300 max_events=5",
    )
    .unwrap();
    assert_eq!(custom.title, "My Rustic Term");
    assert_eq!(custom.win_x, 10);
    assert_eq!(custom.win_y, 20);
    assert_eq!(custom.win_w, 500);
    assert_eq!(custom.win_h, 300);
    assert_eq!(custom.max_events, 5);

    assert!(TermConfig::parse("win_w=10").is_err());
    assert!(TermConfig::parse("bogus=1").is_err());
    assert!(TermConfig::parse("title=\"unterminated").is_err());
}

#[test]
fn executes_help_echo_backspace_ls_cat_ui_cursor_and_clean_close() {
    let mut bus = MockTermBus::new();
    bus.push_text("help");
    bus.push_key("Enter");
    bus.push_text("echoo");
    bus.push_key("Backspace");
    bus.push_text(" hola");
    bus.push_key("Enter");
    bus.push_text("ls /");
    bus.push_key("Enter");
    bus.push_text("cat /work/welcome.txt");
    bus.push_key("Enter");
    bus.push_text("ui");
    bus.push_key("Enter");
    bus.push_text("cursor");
    bus.push_key("Enter");
    bus.push_close();

    let report = execute(&TermConfig::default(), &mut bus).unwrap();
    assert_eq!(report.window_id, 7);
    assert_eq!(report.commands_run, 6);
    assert_eq!(bus.closed_windows, vec![7]);

    let texts = bus.last_node_texts();
    assert!(texts.iter().any(|t| t.contains("help, echo, ls, cat")));
    assert!(texts.iter().any(|t| t == "hola"));
    assert!(texts.iter().any(|t| t == "bin/"));
    assert!(texts.iter().any(|t| t == "welcome.txt (42B)"));
    assert!(texts.iter().any(|t| t == "Welcome to RusticOS!"));
    assert!(
        texts
            .iter()
            .any(|t| t.contains("fb=1280x800@32 gop=1 windows=1 blits=9"))
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains("cursor x=640 y=400 down=0 visible=1 devices=2 events=12"))
    );

    let (nodes, cmds) = bus.scenes.last().unwrap();
    assert_eq!(nodes[0].get("id").and_then(Value::as_u64), Some(0));
    assert_eq!(
        nodes[0].get("role").and_then(Value::as_str),
        Some("document")
    );
    assert_eq!(nodes[1].get("id").and_then(Value::as_u64), Some(1));
    assert_eq!(nodes[1].get("name").and_then(Value::as_str), Some("banner"));
    assert_eq!(
        nodes.last().unwrap().get("id").and_then(Value::as_u64),
        Some(PROMPT_NODE_ID)
    );
    assert_eq!(
        nodes.last().unwrap().get("text").and_then(Value::as_str),
        Some(PROMPT_PREFIX)
    );
    assert!(!cmds.is_empty());
}

#[test]
fn exits_cleanly_on_exit_command_and_on_window_not_found() {
    let mut bus = MockTermBus::new();
    bus.push_text("windows");
    bus.push_key("Enter");
    bus.push_text("clear");
    bus.push_key("Enter");
    bus.push_text("exit");
    bus.push_key("Enter");
    let report = execute(&TermConfig::default(), &mut bus).unwrap();
    assert_eq!(report.commands_run, 3);
    assert_eq!(bus.closed_windows, vec![7]);
    assert!(bus.scenes.iter().any(|(nodes, _)| {
        nodes.iter().any(|n| {
            n.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("win=7 pid=15 active=1"))
        })
    }));

    let mut closed_bus = MockTermBus::new();
    closed_bus.poll_not_found_after_empty = true;
    let report2 = execute(&TermConfig::default(), &mut closed_bus).unwrap();
    assert_eq!(report2.events_handled, 0);
    assert_eq!(closed_bus.closed_windows, vec![7]);
}

#[test]
fn handles_live_resize_event_and_recomputes_visible_lines() {
    let mut state = TermState::new(String::from(DEFAULT_TITLE), 640, 400);
    for idx in 0..50 {
        state.push_line(&format!("row-{idx}"));
    }
    state.resize(800, 900);
    assert_eq!(state.visible_lines().len(), 40);
    state.resize(400, 100);
    assert_eq!(state.visible_lines().len(), 4);
    state.resize(700, 600);
    assert_eq!(state.visible_lines().len(), 34);

    let mut bus = MockTermBus::new();
    bus.events.push_back(("resize", String::from("780x540")));
    bus.push_close();
    let report = execute(&TermConfig::default(), &mut bus).unwrap();
    assert_eq!(report.events_handled, 2);
    assert_eq!(bus.scenes.len(), 2);
    let (nodes, _) = bus.scenes.last().unwrap();
    assert_eq!(nodes[0].get("w").and_then(Value::as_u64), Some(780));
    assert_eq!(nodes[0].get("h").and_then(Value::as_u64), Some(540));
}

#[test]
fn handles_clipboard_copy_cut_paste_and_ctrl_w() {
    let mut bus = MockTermBus::new();
    bus.push_text("echo cut-test");
    bus.events.push_back(("clipboard_cut", String::new()));
    bus.events
        .push_back(("clipboard_paste", String::from("echo pasted")));
    bus.push_key("Enter");
    bus.events.push_back(("clipboard_copy", String::new()));
    bus.events.push_back(("shortcut", String::from("ctrl+w")));

    let report = execute(&TermConfig::default(), &mut bus).unwrap();
    assert_eq!(report.commands_run, 1);
    assert_eq!(bus.clipboard, "pasted");
    assert_eq!(bus.closed_windows, vec![7]);
}

#[test]
fn ansi_demo_and_ring3_pty_edit_lifecycle_render_and_restore_cleanly() {
    let mut bus = MockTermBus::new();
    bus.push_text("ansi");
    bus.push_key("Enter");
    bus.push_text("edit /work/demo.txt");
    bus.push_key("Enter");
    // Slave emits full-screen alternate buffer frame, then accepts keys/resize/Ctrl+S/Ctrl+Q and exits.
    bus.pty_reads.push_back((
        b"\x1b[?1049h\x1b[2J\x1b[H\x1b[7mRusticEdit | /work/demo.txt\x1b[0m\r\nHello PTY\x1b[2;10H"
            .to_vec(),
        false,
        0,
    ));
    bus.push_text("!");
    bus.events.push_back(("resize", String::from("720x460")));
    bus.events.push_back(("shortcut", String::from("ctrl+s")));
    bus.events.push_back(("shortcut", String::from("ctrl+q")));
    bus.push_close();

    let report = execute(&TermConfig::default(), &mut bus).unwrap();
    assert_eq!(report.commands_run, 2);
    assert!(bus.pty_written.iter().any(|b| b == b"!"));
    assert!(bus.pty_written.iter().any(|b| b == &[0x13])); // Ctrl+S
    assert!(bus.pty_written.iter().any(|b| b == &[0x11])); // Ctrl+Q
    assert!(!bus.pty_resizes.is_empty());
    // Alternate screen rendered RusticEdit banner in one scene and restored shell prompt after exit.
    assert!(bus.scenes.iter().any(|(nodes, _)| {
        nodes.iter().any(|n| {
            n.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("RusticEdit | /work/demo.txt"))
        })
    }));
    let final_texts = bus.last_node_texts();
    assert!(
        final_texts
            .iter()
            .any(|t| t.contains("[pty #4 exited code=0]"))
    );
}

#[test]
fn shell_mode_omits_bulky_header_banner_and_syncs_dark_and_light_canvas() {
    use rustic_sdk::ui_kit::{AccentKind, ShellThemeSnapshot, ThemePack};

    let mut dark_state = TermState::new(String::from(DEFAULT_TITLE), 640, 400);
    let (dark_nodes, dark_cmds) = dark_state.encode_scene();
    assert_eq!(dark_nodes[1].get("id").and_then(Value::as_u64), Some(1));
    assert_eq!(
        dark_nodes[1].get("name").and_then(Value::as_str),
        Some("banner")
    );
    // Canvas matches Desktop v6 `ThemePack::Obsidian.terminal_palette().bg` with zero legacy banner text.
    assert_eq!(
        dark_cmds[0].get("color").and_then(Value::as_u64),
        Some(u64::from(ThemePack::Obsidian.terminal_palette().bg))
    );
    assert!(
        !dark_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("VT100/256 PTY Terminal"))
        }),
        "normal shell mode should not draw bulky internal HEADER_BANNER"
    );
    // First output line starts cleanly below the 30dp tab strip + 12dp inner padding (y=42).
    assert_eq!(dark_nodes[2].get("y").and_then(Value::as_u64), Some(42));

    // Light mode switches canvas to `ThemePack::Alabaster.terminal_palette().bg` with live accent prompt.
    dark_state.set_shell_theme(ShellThemeSnapshot {
        dark: false,
        accent: AccentKind::Copper,
        ..ShellThemeSnapshot::default()
    });
    let (_, light_cmds) = dark_state.encode_scene();
    assert_eq!(
        light_cmds[0].get("color").and_then(Value::as_u64),
        Some(u64::from(ThemePack::Alabaster.terminal_palette().bg))
    );
    let copper_light_accent =
        u64::from(rustic_sdk::ui_kit::ThemePalette::for_theme(false, AccentKind::Copper).accent);
    assert!(light_cmds.iter().any(|c| {
        c.get("text").and_then(Value::as_str) == Some(PROMPT_PREFIX)
            && c.get("color").and_then(Value::as_u64) == Some(copper_light_accent)
    }));
}

#[test]
fn mouse_drag_selection_and_right_click_copy_paste_context_menu_work() {
    use selection::{CTX_MENU_COPY, CTX_MENU_PASTE, CTX_MENU_SELECT_ALL};

    let mut bus = MockTermBus::new();
    // Row 0 is "Ready. Type 'help', 'ansi' (256/RGB), or 'edit <path>' (PTY)." at y = 42..61, x = 12..
    // Drag across cols 0..5 ("Ready") -> Right-click -> Click "Copy" -> Right-click -> Click "Paste".
    bus.node_events
        .push_back((0, "click", String::from("12,48")));
    bus.node_events
        .push_back((0, "drag", String::from("52,48")));
    bus.node_events
        .push_back((0, "context_menu", String::from("60,18")));
    bus.node_events
        .push_back((CTX_MENU_COPY, "click", String::new()));
    bus.node_events
        .push_back((0, "context_menu", String::from("70,22")));
    bus.node_events
        .push_back((CTX_MENU_PASTE, "click", String::new()));
    bus.node_events
        .push_back((0, "context_menu", String::from("70,22")));
    bus.node_events
        .push_back((CTX_MENU_SELECT_ALL, "click", String::new()));
    bus.node_events.push_back((0, "close", String::new()));

    execute(&TermConfig::default(), &mut bus).unwrap();

    // Copied exact drag-selected substring "Ready" into system clipboard and pasted into prompt!
    assert_eq!(bus.clipboard, "Ready");
    assert!(
        bus.scenes.iter().any(|(nodes, _)| {
            nodes.iter().any(|n| {
                n.get("id").and_then(Value::as_u64) == Some(CTX_MENU_COPY)
                    && n.get("role").and_then(Value::as_str) == Some("button")
            })
        }),
        "right-click must emit clickable Copy/Paste context menu buttons"
    );
    assert!(
        bus.scenes.iter().any(|(nodes, _)| {
            nodes.iter().any(|n| {
                n.get("id").and_then(Value::as_u64) == Some(PROMPT_NODE_ID)
                    && n.get("text")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.ends_with("Ready"))
            })
        }),
        "clicking Paste in right-click menu must paste clipboard into prompt"
    );
    // Root document node advertises "drag" so compositor activates CanvasSelect.
    let (first_nodes, _) = &bus.scenes[0];
    let actions = first_nodes[0]
        .get("actions")
        .and_then(Value::as_list)
        .expect("document node actions");
    assert!(actions.iter().any(|a| a.as_str() == Some("drag")));
}

#[test]
fn full_terminal_commands_ping_net_fs_sys_pipes_redirection_and_tab_complete_work() {
    let mut bus = MockTermBus::new();
    // Network commands: ping, ip, nslookup, curl, wifi
    bus.push_text("ping -c 2 1.1.1.1");
    bus.push_key("Enter");
    bus.push_text("ip");
    bus.push_key("Enter");
    bus.push_text("nslookup example.com");
    bus.push_key("Enter");
    bus.push_text("curl https://example.com/");
    bus.push_key("Enter");
    bus.push_text("wifi status");
    bus.push_key("Enter");
    // Filesystem + pipeline + redirection + chaining
    bus.push_text("mkdir /work/sub ; echo hello world > /work/out.txt");
    bus.push_key("Enter");
    bus.push_text("cat /work/welcome.txt | grep RusticOS | wc");
    bus.push_key("Enter");
    // System diagnostics
    bus.push_text("uname -a");
    bus.push_key("Enter");
    bus.push_text("ps");
    bus.push_key("Enter");
    bus.push_text("free");
    bus.push_key("Enter");
    bus.push_text("drivers");
    bus.push_key("Enter");
    bus.push_text("lspci");
    bus.push_key("Enter");
    bus.push_text("dmesg 5");
    bus.push_key("Enter");
    // Tab completion ("hostn" -> "hostname ") + cursor Left/Insert editing
    bus.push_text("hostn");
    bus.push_key("Tab");
    bus.push_key("Enter");
    bus.push_close();

    let report = execute(&TermConfig::default(), &mut bus).unwrap();
    assert_eq!(report.commands_run, 14);
    assert_eq!(
        bus.ping_targets,
        vec![String::from("1.1.1.1"), String::from("1.1.1.1")]
    );
    assert_eq!(bus.created_dirs, vec![String::from("/work/sub")]);
    assert!(
        bus.written_files
            .iter()
            .any(|(p, c)| p == "/work/out.txt" && c.trim() == "hello world")
    );

    let all_texts: Vec<String> = bus
        .scenes
        .iter()
        .flat_map(|(nodes, _)| {
            nodes
                .iter()
                .filter_map(|n| n.get("text").and_then(Value::as_str).map(String::from))
        })
        .collect();
    assert!(
        all_texts
            .iter()
            .any(|t| t.contains("32 bytes from 1.1.1.1: icmp_seq=2 ttl=57 time=20 ms"))
    );
    assert!(all_texts.iter().any(|t| t.contains("inet  192.168.1.42")));
    assert!(
        all_texts
            .iter()
            .any(|t| t.contains("Address: 93.184.216.34"))
    );
    assert!(all_texts.iter().any(|t| t.contains("hello-https")));
    assert!(all_texts.iter().any(|t| t.contains("7.0.0-48-generic")));
    assert!(
        all_texts
            .iter()
            .any(|t| t.contains("RusticOS rustic-os 6.0.0"))
    );
    assert!(all_texts.iter().any(|t| t.contains("desktop-term")));
    assert!(all_texts.iter().any(|t| t.contains("Mem (MiB):")));
    assert!(all_texts.iter().any(|t| t.contains("Intel AX211")));
    assert!(all_texts.iter().any(|t| t == "rustic-os"));
}

#[test]
fn sshd_subcommands_control_daemon_and_keys_in_desktop_terminal() {
    let mut bus = MockTermBus::new();
    for line in [
        "sshd start",
        "sshd status",
        "sshd add-key ssh-ed25519 AAAA test@pc",
        "sshd keys",
        "sshd rm-key 0",
        "sshd stop",
    ] {
        bus.push_text(line);
        bus.push_key("Enter");
    }
    bus.push_close();
    let report = execute(&TermConfig::default(), &mut bus).unwrap();
    assert_eq!(report.commands_run, 6);
    let all_texts: Vec<String> = bus
        .scenes
        .iter()
        .flat_map(|(nodes, _)| {
            nodes
                .iter()
                .filter_map(|n| n.get("text").and_then(Value::as_str).map(String::from))
        })
        .collect();
    assert!(
        all_texts
            .iter()
            .any(|t| t.contains("sshd: enabled (port 22)"))
    );
    assert!(
        all_texts
            .iter()
            .any(|t| t.contains("sshd: enabled=true running=true port=22 keys=1"))
    );
    assert!(
        all_texts
            .iter()
            .any(|t| t.contains("sshd: key added (count=1)"))
    );
    assert!(
        all_texts
            .iter()
            .any(|t| t.contains("0: ssh-ed25519 AAAA test@pc"))
    );
    assert!(
        all_texts
            .iter()
            .any(|t| t.contains("sshd: key removed (count=0)"))
    );
    assert!(all_texts.iter().any(|t| t.contains("sshd: disabled")));
}

#[test]
fn wifi_log_and_scan_display_guest_log_and_rssi_dbm() {
    let mut bus = MockTermBus::new();
    for line in ["wifi status", "wifi log", "wifi scan"] {
        bus.push_text(line);
        bus.push_key("Enter");
    }
    bus.push_close();
    let report = execute(&TermConfig::default(), &mut bus).unwrap();
    assert_eq!(report.commands_run, 3);
    let all_texts: Vec<String> = bus
        .scenes
        .iter()
        .flat_map(|(nodes, _)| {
            nodes
                .iter()
                .filter_map(|n| n.get("text").and_then(Value::as_str).map(String::from))
        })
        .collect();
    assert!(all_texts.iter().any(|t| t.contains("RUSTIC-DD:LINK-UP")));
    assert!(
        all_texts
            .iter()
            .any(|t| t.contains("Home-5G") && t.contains("-48 dBm"))
    );
}

#[test]
fn resize_reflows_long_lines_clamps_context_menu_and_preserves_selection_copy_paste() {
    use selection::{CTX_MENU_CLEAR, CTX_MENU_COPY, CTX_MENU_PASTE, CTX_MENU_SELECT_ALL};

    // 1. Long line wraps when resized narrower and unwraps back cleanly when widened.
    let mut state = TermState::new(String::from(DEFAULT_TITLE), 720, 420);
    let long_line = "0123456789".repeat(8); // 80 chars
    state.push_line(&long_line);
    assert!(
        state.visible_lines().iter().any(|l| l == &long_line),
        "80-char line fits on 1 row at 720px width"
    );
    state.resize(360, 260);
    let max_cols_narrow = state.max_cols();
    assert!(
        state
            .visible_lines()
            .iter()
            .all(|l| l.chars().count() <= max_cols_narrow),
        "all lines must wrap cleanly <= {max_cols_narrow} cols after narrow resize"
    );
    state.resize(720, 420);
    assert!(
        state.visible_lines().iter().any(|l| l == &long_line),
        "widening back to 720px must reflow line back onto 1 full row"
    );

    // 2. Live resize clears stale context menu, clamps new menu strictly in bounds,
    //    and drag selection + Copiar/Pegar/Seleccionar todo/Limpiar consola work after resize.
    let mut bus = MockTermBus::new();
    bus.node_events
        .push_back((0, "context_menu", String::from("500,320")));
    bus.node_events
        .push_back((0, "resize", String::from("360x260")));
    bus.node_events
        .push_back((0, "click", String::from("12,48")));
    bus.node_events
        .push_back((0, "drag", String::from("52,48")));
    bus.node_events
        .push_back((0, "context_menu", String::from("355,255")));
    bus.node_events
        .push_back((CTX_MENU_COPY, "click", String::new()));
    bus.node_events
        .push_back((0, "context_menu", String::from("355,255")));
    bus.node_events
        .push_back((CTX_MENU_PASTE, "click", String::new()));
    bus.node_events
        .push_back((0, "context_menu", String::from("20,20")));
    bus.node_events
        .push_back((CTX_MENU_SELECT_ALL, "click", String::new()));
    bus.node_events
        .push_back((0, "context_menu", String::from("20,20")));
    bus.node_events
        .push_back((CTX_MENU_CLEAR, "click", String::new()));
    bus.node_events.push_back((0, "close", String::new()));

    execute(&TermConfig::default(), &mut bus).unwrap();
    assert_eq!(bus.clipboard, "Ready");

    // Scene right after resize (index 2): stale context menu must be dismissed.
    let (resized_nodes, _) = &bus.scenes[2];
    assert_eq!(resized_nodes[0].get("w").and_then(Value::as_u64), Some(360));
    assert_eq!(resized_nodes[0].get("h").and_then(Value::as_u64), Some(260));
    assert!(
        !resized_nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(CTX_MENU_COPY)),
        "resize must dismiss any previously open context menu"
    );

    // Every scene showing the right-click context menu after resize keeps all 4 menu buttons in bounds.
    let mut saw_clamped_menu = false;
    for (nodes, _) in bus.scenes.iter().skip(3) {
        let doc_w = nodes[0].get("w").and_then(Value::as_u64).unwrap();
        let doc_h = nodes[0].get("h").and_then(Value::as_u64).unwrap();
        for nid in [
            CTX_MENU_COPY,
            CTX_MENU_PASTE,
            CTX_MENU_SELECT_ALL,
            CTX_MENU_CLEAR,
        ] {
            if let Some(btn) = nodes
                .iter()
                .find(|n| n.get("id").and_then(Value::as_u64) == Some(nid))
            {
                saw_clamped_menu = true;
                let bx = btn.get("x").and_then(Value::as_u64).unwrap();
                let by = btn.get("y").and_then(Value::as_u64).unwrap();
                let bw = btn.get("w").and_then(Value::as_u64).unwrap();
                let bh = btn.get("h").and_then(Value::as_u64).unwrap();
                assert!(
                    bx + bw <= doc_w && by + bh <= doc_h,
                    "context menu button {nid} ({bx},{by},{bw},{bh}) overflows ({doc_w}x{doc_h})"
                );
            }
        }
    }
    assert!(
        saw_clamped_menu,
        "expected clamped context menu after resize"
    );

    // Final scene after Limpiar consola has only banner + prompt (scrollback cleared cleanly).
    let (final_nodes, _) = bus.scenes.last().unwrap();
    assert!(
        !final_nodes
            .iter()
            .any(|n| n.get("name").and_then(Value::as_str) == Some("line_0")),
        "Limpiar consola must clear scrollback lines"
    );
}

#[test]
fn terminal_batch_drains_burst_keystrokes_into_single_redraw() {
    let mut bus = MockTermBus::new();
    bus.batch_mode = true;
    bus.push_text("echo hi");
    bus.push_key("Enter");
    let cfg = TermConfig::parse("max_events=8").unwrap();
    let rep = execute(&cfg, &mut bus).unwrap();
    assert_eq!(rep.events_handled, 8);
    assert_eq!(rep.commands_run, 1);
    // Initial scene + ONE coalesced scene for all 8 queued keystrokes!
    assert_eq!(bus.scenes.len(), 2);
    assert!(bus.last_node_texts().iter().any(|t| t == "hi"));
}
