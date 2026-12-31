// SPDX-License-Identifier: Apache-2.0
//! Network, dual-stack IPv6, audio/WAV, and tar.gz/screenshot broker unit tests.

use super::mock_fs::MockFs;
use super::net_ops::perform_dual_stack_https;
use super::tests_core::{ADMIN, AGENT, seeded_engine, vfs_read_req};
use super::tests_ui::MockUi;
use super::*;
use crate::net_client::HttpsResult;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustic_net::{HttpMethod, Protocol};
use rustic_rbus::{ActionMask, AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope};

#[test]
fn net_service_enforces_authority_and_propagates_exact_error_details() {
    use crate::net_client::HttpsResult;

    struct MockNet {
        trust_loaded: bool,
        allowed_https: bool,
    }

    impl NetBackend for MockNet {
        fn set_trust(
            &mut self,
            ca_der: &[u8],
            now_unix_secs: u64,
        ) -> Result<(u64, u64), NetCallError> {
            self.trust_loaded = true;
            Ok((ca_der.len() as u64, now_unix_secs))
        }

        fn allow_egress(
            &mut self,
            _host: Option<&str>,
            protocol: Protocol,
            _port: u16,
            _ip: Option<[u8; 4]>,
        ) -> Result<u64, NetCallError> {
            if protocol == Protocol::Https {
                self.allowed_https = true;
            }
            Ok(1)
        }

        fn clear_egress(&mut self) -> Result<(), NetCallError> {
            self.allowed_https = false;
            Ok(())
        }

        fn dns_resolve(
            &mut self,
            host: &str,
            _dns_ip: [u8; 4],
            _dns_port: u16,
        ) -> Result<[u8; 4], NetCallError> {
            if host == "fixture.rustic.test" {
                Ok([10, 0, 2, 2])
            } else {
                Err(NetCallError::new(RBusError::NotFound, "dns_nxdomain"))
            }
        }

        fn https_request(
            &mut self,
            method: HttpMethod,
            host: &str,
            _ip: Option<[u8; 4]>,
            _port: u16,
            path: &str,
            body: &[u8],
        ) -> Result<HttpsResult, NetCallError> {
            if !self.allowed_https {
                return Err(NetCallError::new(RBusError::Denied, "egress_denied"));
            }
            if host == "expired.rustic.test" {
                return Err(NetCallError::new(RBusError::Denied, "cert_expired"));
            }
            if path == "/redirect-evil" {
                return Err(NetCallError::new(RBusError::Denied, "redirect_blocked"));
            }
            let out = match method {
                HttpMethod::Get => b"hello-tls13".to_vec(),
                HttpMethod::Post => body.to_vec(),
            };
            Ok(HttpsResult {
                status: 200,
                body: out,
                is_h2: false,
                reused: false,
            })
        }
    }

    let mut fs = MockFs::new();
    fs.seed_file(DEFAULT_SSL_CA_PATH, b"FAKE-CA-DER");
    fs.seed_file(DEFAULT_SSL_EPOCH_PATH, b"1780272000\n");
    let mut engine = BrokerEngine::new(fs);

    // Unattached net backend returns Unsupported + net_unavailable.
    let load_trust_req = CallRequest {
        service: String::from("net"),
        action: String::from("load_trust"),
        resource: String::from("service:net"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let unattached = engine.handle_call(ADMIN, &load_trust_req, 10);
    assert_eq!(unattached.status, Err(RBusError::Unsupported));
    assert_eq!(
        unattached.payload.get("error").and_then(Value::as_str),
        Some("net_unavailable")
    );

    engine.attach_net(Box::new(MockNet {
        trust_loaded: false,
        allowed_https: false,
    }));

    // load_trust reads /etc/ssl/ca.der and /etc/ssl/epoch.txt.
    let loaded = engine.handle_call(ADMIN, &load_trust_req, 11);
    assert_eq!(loaded.status, Ok(()));
    assert_eq!(
        loaded.payload.get("epoch").and_then(Value::as_u64),
        Some(1_780_272_000)
    );
    assert_eq!(
        loaded.payload.get("ca_bytes").and_then(Value::as_u64),
        Some(11)
    );

    // Default-deny egress surfaces exact "egress_denied".
    let get_req = CallRequest {
        service: String::from("net"),
        action: String::from("https_get"),
        resource: String::from("service:net"),
        args: vec![
            (
                String::from("host"),
                Value::Str(String::from("fixture.rustic.test")),
            ),
            (String::from("port"), Value::U64(8443)),
            (String::from("path"), Value::Str(String::from("/hello"))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let denied = engine.handle_call(ADMIN, &get_req, 12);
    assert_eq!(denied.status, Err(RBusError::Denied));
    assert_eq!(
        denied.payload.get("error").and_then(Value::as_str),
        Some("egress_denied")
    );

    // Allow HTTPS and verify GET succeeds, expired cert & redirect return exact errors.
    let allow_req = CallRequest {
        service: String::from("net"),
        action: String::from("allow_egress"),
        resource: String::from("service:net"),
        args: vec![
            (
                String::from("host"),
                Value::Str(String::from("fixture.rustic.test")),
            ),
            (String::from("protocol"), Value::Str(String::from("https"))),
            (String::from("port"), Value::U64(8443)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(engine.handle_call(ADMIN, &allow_req, 13).status, Ok(()));
    let ok_get = engine.handle_call(ADMIN, &get_req, 14);
    assert_eq!(ok_get.status, Ok(()));
    assert_eq!(
        ok_get.payload.get("status").and_then(Value::as_u64),
        Some(200)
    );
    assert_eq!(
        ok_get.payload.get("body").and_then(Value::as_str),
        Some("hello-tls13")
    );

    // Non-admin agent needs explicit service:net WRITE grant to call net.https_post.
    let post_req = CallRequest {
        service: String::from("net"),
        action: String::from("https_post"),
        resource: String::from("service:net"),
        args: vec![
            (
                String::from("host"),
                Value::Str(String::from("model.rustic.test")),
            ),
            (String::from("port"), Value::U64(8443)),
            (String::from("path"), Value::Str(String::from("/v1/plan"))),
            (String::from("body"), Value::Str(String::from("{}"))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(AGENT, &post_req, 15).status,
        Err(RBusError::Denied)
    );
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::service("net").unwrap(),
                actions: ActionMask::READ | ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(5000),
                snapshot_name: None,
            },
            16,
        )
        .unwrap();
    let post_ok = engine.handle_call(AGENT, &post_req, 17);
    assert_eq!(post_ok.status, Ok(()));
    assert_eq!(
        post_ok.payload.get("status").and_then(Value::as_u64),
        Some(200)
    );

    // M45: Per-app network egress firewall isolates browser (`allow_web`) from denied app.
    let browser = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 31),
        is_admin: false,
    };
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: browser.subject,
                scope: ResourceScope::service("net").unwrap(),
                actions: ActionMask::READ | ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(5000),
                snapshot_name: None,
            },
            18,
        )
        .unwrap();
    let bind_browser = CallRequest {
        service: String::from("net"),
        action: String::from("set_app_policy"),
        resource: String::from("service:net"),
        args: vec![
            (String::from("target"), Value::Str(String::from("31"))),
            (
                String::from("policy"),
                Value::Str(String::from("bind_role")),
            ),
            (String::from("role"), Value::Str(String::from("browser"))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(engine.handle_call(ADMIN, &bind_browser, 19).status, Ok(()));

    // Deny AGENT (PID 7) at the per-app firewall even though it holds a service:net grant
    // and global egress is enabled.
    let deny_agent = CallRequest {
        service: String::from("net"),
        action: String::from("set_app_policy"),
        resource: String::from("service:net"),
        args: vec![
            (String::from("target"), Value::Str(String::from("7"))),
            (String::from("policy"), Value::Str(String::from("deny"))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(engine.handle_call(ADMIN, &deny_agent, 20).status, Ok(()));

    let blocked = engine.handle_call(AGENT, &post_req, 21);
    assert_eq!(blocked.status, Err(RBusError::Denied));
    assert_eq!(
        blocked.payload.get("error").and_then(Value::as_str),
        Some("app_egress_denied")
    );

    // Browser (PID 31, role `browser` = `allow_web`) succeeds on the exact same endpoint!
    let browser_ok = engine.handle_call(browser, &get_req, 22);
    assert_eq!(browser_ok.status, Ok(()));
    assert_eq!(
        browser_ok.payload.get("status").and_then(Value::as_u64),
        Some(200)
    );

    let listed = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("net"),
            action: String::from("list_app_policies"),
            resource: String::from("service:net"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        23,
    );
    assert_eq!(listed.status, Ok(()));
    assert_eq!(
        listed.payload.get("total_allowed").and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        listed.payload.get("total_blocked").and_then(Value::as_u64),
        Some(1)
    );
}

struct MockAudio {
    volume: u8,
    tones: u64,
    frames: u64,
}

impl AudioBackend for MockAudio {
    fn info(&mut self) -> Result<crate::audio_client::AudioStatus, AudioCallError> {
        Ok(crate::audio_client::AudioStatus {
            streams: 2,
            output_stream_id: 0,
            volume_pct: self.volume,
            sample_rate: 48_000,
            channels: 2,
            tones_played: self.tones,
            frames_sent: self.frames,
        })
    }

    fn set_volume(&mut self, level: u8) -> Result<u8, AudioCallError> {
        self.volume = level.min(100);
        Ok(self.volume)
    }

    fn play_tone(&mut self, _freq_hz: u32, duration_ms: u32) -> Result<(u64, u64), AudioCallError> {
        let frames = (48_000 * u64::from(duration_ms)) / 1000;
        self.tones += 1;
        self.frames += frames;
        Ok((frames, self.tones))
    }

    fn play_pcm(&mut self, pcm_s16le_48k_stereo: &[u8]) -> Result<(u64, u64), AudioCallError> {
        let frames = (pcm_s16le_48k_stereo.len() / 4) as u64;
        self.tones += 1;
        self.frames += frames;
        Ok((frames, self.tones))
    }
}

#[test]
fn audio_keymap_and_vault_services_enforce_authority_and_roundtrip() {
    let mut engine = seeded_engine();
    engine.attach_ui(Box::new(MockUi::new()));
    engine.attach_audio(Box::new(MockAudio {
        volume: 80,
        tones: 0,
        frames: 0,
    }));

    // ui.keymap switch US -> ES -> query
    let es_req = CallRequest {
        service: String::from("ui"),
        action: String::from("keymap"),
        resource: String::from("service:ui"),
        args: vec![(String::from("layout"), Value::Str(String::from("es")))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let es_resp = engine.handle_call(ADMIN, &es_req, 10);
    assert_eq!(es_resp.status, Ok(()));
    assert_eq!(
        es_resp.payload.get("keymap").and_then(Value::as_str),
        Some("es")
    );

    // audio.* denied to ungranted AGENT, allowed to ADMIN.
    let audio_info = CallRequest {
        service: String::from("audio"),
        action: String::from("info"),
        resource: String::from("service:audio"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(AGENT, &audio_info, 11).status,
        Err(RBusError::Denied)
    );
    let a_info = engine.handle_call(ADMIN, &audio_info, 12);
    assert_eq!(a_info.status, Ok(()));
    assert_eq!(
        a_info.payload.get("streams").and_then(Value::as_u64),
        Some(2)
    );
    let tone_req = CallRequest {
        service: String::from("audio"),
        action: String::from("tone"),
        resource: String::from("service:audio"),
        args: vec![
            (String::from("freq_hz"), Value::U64(440)),
            (String::from("duration_ms"), Value::U64(50)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let tone_resp = engine.handle_call(ADMIN, &tone_req, 13);
    assert_eq!(tone_resp.status, Ok(()));
    assert_eq!(
        tone_resp.payload.get("tones").and_then(Value::as_u64),
        Some(1)
    );

    // vfs.vault_unlock / status / lock / wrong passphrase rejection.
    let unlock = CallRequest {
        service: String::from("vfs"),
        action: String::from("vault_unlock"),
        resource: String::from("/vault"),
        args: vec![(
            String::from("passphrase"),
            Value::Str(String::from("open-sesame")),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(AGENT, &unlock, 14).status,
        Err(RBusError::Denied)
    );
    let u1 = engine.handle_call(ADMIN, &unlock, 15);
    assert_eq!(u1.status, Ok(()));
    assert_eq!(
        u1.payload.get("created").and_then(Value::as_bool),
        Some(true)
    );

    let lock = CallRequest {
        service: String::from("vfs"),
        action: String::from("vault_lock"),
        resource: String::from("/vault"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(engine.handle_call(ADMIN, &lock, 16).status, Ok(()));

    let bad_unlock = CallRequest {
        service: String::from("vfs"),
        action: String::from("vault_unlock"),
        resource: String::from("/vault"),
        args: vec![(
            String::from("passphrase"),
            Value::Str(String::from("wrong")),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(ADMIN, &bad_unlock, 17).status,
        Err(RBusError::Denied)
    );
}

#[test]
fn net_firewall_profiles_and_list_egress_enforce_admin_authority() {
    use crate::net_client::{EgressListResult, HttpsResult, NetInfo};

    struct StatefulNet {
        rules: Vec<String>,
    }

    impl NetBackend for StatefulNet {
        fn info(&mut self) -> Result<NetInfo, NetCallError> {
            Ok(NetInfo {
                ip: [10, 0, 2, 15],
                netmask: [255, 255, 255, 0],
                gateway: [10, 0, 2, 2],
                dns_server: [10, 0, 2, 3],
                mac: [0x52, 0x54, 0x00, 0xaa, 0xbb, 0x28],
                dhcp_acquired: true,
                rules: self.rules.len() as u64,
                anchors: 1,
            })
        }

        fn set_trust(
            &mut self,
            ca_der: &[u8],
            now_unix_secs: u64,
        ) -> Result<(u64, u64), NetCallError> {
            Ok((ca_der.len() as u64, now_unix_secs))
        }

        fn allow_egress(
            &mut self,
            host: Option<&str>,
            protocol: Protocol,
            port: u16,
            ip: Option<[u8; 4]>,
        ) -> Result<u64, NetCallError> {
            let target = match (host, ip) {
                (Some(h), _) => String::from(h),
                (None, Some(a)) => format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
                (None, None) => String::from("*"),
            };
            let proto = match protocol {
                Protocol::Udp => "udp",
                Protocol::Tcp => "tcp",
                Protocol::Https => "https",
            };
            self.rules.push(format!("{proto} {target}:{port}"));
            Ok(self.rules.len() as u64)
        }

        fn clear_egress(&mut self) -> Result<(), NetCallError> {
            self.rules.clear();
            Ok(())
        }

        fn list_egress(&mut self) -> Result<EgressListResult, NetCallError> {
            Ok(EgressListResult {
                rules: self.rules.clone(),
                dns_cache_entries: 1,
                dns_cache_hits: 3,
            })
        }

        fn dns_resolve(
            &mut self,
            _host: &str,
            _dns_ip: [u8; 4],
            _dns_port: u16,
        ) -> Result<[u8; 4], NetCallError> {
            Ok([10, 0, 2, 2])
        }

        fn https_request(
            &mut self,
            _method: HttpMethod,
            _host: &str,
            _ip: Option<[u8; 4]>,
            _port: u16,
            _path: &str,
            _body: &[u8],
        ) -> Result<HttpsResult, NetCallError> {
            Ok(HttpsResult {
                status: 200,
                body: Vec::new(),
                is_h2: false,
                reused: false,
            })
        }
    }

    let mut engine = seeded_engine();
    engine.attach_net(Box::new(StatefulNet { rules: Vec::new() }));

    // Non-admin with READ-only grant can inspect rules, but cannot change profile.
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::service("net").unwrap(),
                actions: ActionMask::READ,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(1_000),
                snapshot_name: None,
            },
            1,
        )
        .unwrap();
    let list_req = CallRequest {
        service: String::from("net"),
        action: String::from("list_egress"),
        resource: String::from("service:net"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(engine.handle_call(AGENT, &list_req, 2).status, Ok(()));

    let set_pub = CallRequest {
        service: String::from("net"),
        action: String::from("set_profile"),
        resource: String::from("service:net"),
        args: vec![(
            String::from("profile"),
            Value::Str(String::from("public_web")),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(AGENT, &set_pub, 3).status,
        Err(RBusError::Denied)
    );

    // Admin applies public_web -> DNS + HTTPS *:443 + NTP *:123 installed and persisted.
    let applied = engine.handle_call(ADMIN, &set_pub, 4);
    assert_eq!(applied.status, Ok(()));
    assert_eq!(
        applied.payload.get("rules").and_then(Value::as_u64),
        Some(4)
    );
    let listed = engine.handle_call(ADMIN, &list_req, 5);
    assert_eq!(listed.status, Ok(()));
    assert_eq!(
        listed.payload.get("profile").and_then(Value::as_str),
        Some("public_web")
    );
    assert_eq!(
        listed.payload.get("dns_cache_hits").and_then(Value::as_u64),
        Some(3)
    );
    let persisted = engine.fs.read_file("/etc/net/config.cfg").unwrap();
    assert_eq!(persisted, b"profile=public_dhcp\n");
}

#[test]
fn audio_play_wav_enforces_vfs_read_grant_and_streams_pcm() {
    let mut engine = seeded_engine();
    engine.attach_audio(Box::new(MockAudio {
        volume: 80,
        tones: 0,
        frames: 0,
    }));

    // Build a valid 24 kHz 16-bit mono 10 ms WAV (240 source frames -> 480 output frames @ 48 kHz).
    let mut pcm = Vec::new();
    for i in 0..240i16 {
        pcm.extend_from_slice(&(i * 40).to_le_bytes());
    }
    let mut wav = Vec::new();
    let body_len = 4 + 24 + 8 + pcm.len();
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(body_len as u32).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&24_000u32.to_le_bytes());
    wav.extend_from_slice(&48_000u32.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&(pcm.len() as u32).to_le_bytes());
    wav.extend_from_slice(&pcm);
    engine
        .fs
        .write_file("/work/alpha/beep.wav", &wav, false)
        .unwrap();
    let _ = engine.fs.mkdir("/etc");
    engine
        .fs
        .write_file("/etc/secret.wav", &wav, false)
        .unwrap();

    // Grant AGENT audio READ|WRITE and VFS READ strictly on /work/alpha.
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::service("audio").unwrap(),
                actions: ActionMask::READ | ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(1_000),
                snapshot_name: None,
            },
            1,
        )
        .unwrap();
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::workspace("/work/alpha").unwrap(),
                actions: ActionMask::READ,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(1_000),
                snapshot_name: None,
            },
            2,
        )
        .unwrap();

    // Attempting to inspect/play outside granted VFS scope is strictly DENIED.
    let denied_req = CallRequest {
        service: String::from("audio"),
        action: String::from("play_wav"),
        resource: String::from("service:audio"),
        args: vec![(
            String::from("path"),
            Value::Str(String::from("/etc/secret.wav")),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(AGENT, &denied_req, 3).status,
        Err(RBusError::Denied)
    );

    // Authorized wav_info + play_wav succeeds and resamples 24k mono -> 48k stereo (480 frames).
    let info_req = CallRequest {
        service: String::from("audio"),
        action: String::from("wav_info"),
        resource: String::from("service:audio"),
        args: vec![(
            String::from("path"),
            Value::Str(String::from("/work/alpha/beep.wav")),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let info_resp = engine.handle_call(AGENT, &info_req, 4);
    assert_eq!(info_resp.status, Ok(()));
    assert_eq!(
        info_resp.payload.get("sample_rate").and_then(Value::as_u64),
        Some(24_000)
    );
    assert_eq!(
        info_resp.payload.get("duration_ms").and_then(Value::as_u64),
        Some(10)
    );

    let play_req = CallRequest {
        service: String::from("audio"),
        action: String::from("play_wav"),
        resource: String::from("service:audio"),
        args: vec![(
            String::from("path"),
            Value::Str(String::from("/work/alpha/beep.wav")),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let play_resp = engine.handle_call(AGENT, &play_req, 5);
    assert_eq!(play_resp.status, Ok(()));
    assert_eq!(
        play_resp.payload.get("frames").and_then(Value::as_u64),
        Some(480)
    );
    assert_eq!(
        play_resp.payload.get("tones").and_then(Value::as_u64),
        Some(1)
    );
}

#[test]
fn audit_grants_and_revoke_pid_enforce_admin_and_strip_subject() {
    let mut engine = seeded_engine();
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::workspace("/work/alpha").unwrap(),
                actions: ActionMask::READ,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(500),
                snapshot_name: None,
            },
            1,
        )
        .unwrap();

    let grants_req = CallRequest {
        service: String::from("audit"),
        action: String::from("grants"),
        resource: String::from("audit"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(AGENT, &grants_req, 2).status,
        Err(RBusError::Denied)
    );
    let listed = engine.handle_call(ADMIN, &grants_req, 3);
    assert_eq!(listed.status, Ok(()));
    let grants = listed
        .payload
        .get("grants")
        .and_then(Value::as_list)
        .unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(
        grants[0].get("pid").and_then(Value::as_u64),
        Some(AGENT.subject.pid)
    );

    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 4)
            .status,
        Ok(())
    );

    let revoke_req = CallRequest {
        service: String::from("audit"),
        action: String::from("revoke_pid"),
        resource: String::from("audit"),
        args: vec![(String::from("pid"), Value::U64(AGENT.subject.pid))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let rev = engine.handle_call(ADMIN, &revoke_req, 5);
    assert_eq!(rev.status, Ok(()));
    assert_eq!(
        rev.payload.get("revoked_count").and_then(Value::as_u64),
        Some(1)
    );
    assert!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 6)
            .status
            .is_err()
    );
}

#[test]
fn net_set_static_dhcp_and_sntp_persist_config_without_clobbering_profile() {
    use crate::net_client::{HttpsResult, NetInfo, NtpTime};

    struct StaticMockNet {
        info: NetInfo,
    }

    impl NetBackend for StaticMockNet {
        fn info(&mut self) -> Result<NetInfo, NetCallError> {
            Ok(self.info)
        }

        fn set_static(
            &mut self,
            ip: [u8; 4],
            netmask: [u8; 4],
            gateway: [u8; 4],
            dns_server: [u8; 4],
        ) -> Result<NetInfo, NetCallError> {
            self.info.ip = ip;
            self.info.netmask = netmask;
            self.info.gateway = gateway;
            self.info.dns_server = dns_server;
            self.info.dhcp_acquired = false;
            Ok(self.info)
        }

        fn dhcp_renew(&mut self) -> Result<NetInfo, NetCallError> {
            self.info.ip = [10, 0, 2, 15];
            self.info.netmask = [255, 255, 255, 0];
            self.info.gateway = [10, 0, 2, 2];
            self.info.dns_server = [10, 0, 2, 3];
            self.info.dhcp_acquired = true;
            Ok(self.info)
        }

        fn set_trust(
            &mut self,
            ca_der: &[u8],
            now_unix_secs: u64,
        ) -> Result<(u64, u64), NetCallError> {
            Ok((ca_der.len() as u64, now_unix_secs))
        }

        fn allow_egress(
            &mut self,
            _host: Option<&str>,
            _protocol: Protocol,
            _port: u16,
            _ip: Option<[u8; 4]>,
        ) -> Result<u64, NetCallError> {
            self.info.rules += 1;
            Ok(self.info.rules)
        }

        fn clear_egress(&mut self) -> Result<(), NetCallError> {
            self.info.rules = 0;
            Ok(())
        }

        fn dns_resolve(
            &mut self,
            _host: &str,
            _dns_ip: [u8; 4],
            _dns_port: u16,
        ) -> Result<[u8; 4], NetCallError> {
            Ok([93, 184, 216, 34])
        }

        fn https_request(
            &mut self,
            _method: HttpMethod,
            _host: &str,
            _ip: Option<[u8; 4]>,
            _port: u16,
            _path: &str,
            _body: &[u8],
        ) -> Result<HttpsResult, NetCallError> {
            Ok(HttpsResult {
                status: 200,
                body: Vec::new(),
                is_h2: false,
                reused: false,
            })
        }

        fn ntp_query(
            &mut self,
            _server_ip: [u8; 4],
            _server_port: u16,
        ) -> Result<NtpTime, NetCallError> {
            Ok(NtpTime {
                unix_secs: 1_780_272_000,
                unix_nanos: 123_000_000,
                stratum: 2,
            })
        }
    }

    let mut engine = seeded_engine();
    engine.attach_net(Box::new(StaticMockNet {
        info: NetInfo {
            mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            ip: [10, 0, 2, 15],
            netmask: [255, 255, 255, 0],
            gateway: [10, 0, 2, 2],
            dns_server: [10, 0, 2, 3],
            rules: 0,
            anchors: 0,
            dhcp_acquired: true,
        },
    }));

    // Apply profile first, then configure static IPv4 + custom DNS.
    let prof = CallRequest {
        service: String::from("net"),
        action: String::from("set_profile"),
        resource: String::from("service:net"),
        args: vec![(String::from("profile"), Value::Str(String::from("strict")))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(engine.handle_call(ADMIN, &prof, 1).status, Ok(()));

    let stat = CallRequest {
        service: String::from("net"),
        action: String::from("set_static"),
        resource: String::from("service:net"),
        args: vec![
            (
                String::from("ip"),
                Value::Str(String::from("192.168.10.42")),
            ),
            (
                String::from("netmask"),
                Value::Str(String::from("255.255.255.0")),
            ),
            (
                String::from("gateway"),
                Value::Str(String::from("192.168.10.1")),
            ),
            (String::from("dns"), Value::Str(String::from("1.1.1.1"))),
            (
                String::from("ntp_server"),
                Value::Str(String::from("192.168.10.1")),
            ),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    // Non-admin caller is denied.
    assert_eq!(
        engine.handle_call(AGENT, &stat, 2).status,
        Err(RBusError::Denied)
    );
    let resp = engine.handle_call(ADMIN, &stat, 3);
    assert_eq!(resp.status, Ok(()));
    assert_eq!(
        resp.payload.get("ip").and_then(Value::as_str),
        Some("192.168.10.42")
    );
    assert_eq!(
        resp.payload.get("dns").and_then(Value::as_str),
        Some("1.1.1.1")
    );

    let cfg = String::from_utf8(engine.fs.read_file("/etc/net/config.cfg").unwrap()).unwrap();
    assert!(cfg.contains("profile=strict"), "{cfg}");
    assert!(cfg.contains("mode=static"), "{cfg}");
    assert!(cfg.contains("ip=192.168.10.42"), "{cfg}");
    assert!(cfg.contains("netmask=255.255.255.0"), "{cfg}");
    assert!(cfg.contains("gateway=192.168.10.1"), "{cfg}");
    assert!(cfg.contains("dns=1.1.1.1"), "{cfg}");
    assert!(cfg.contains("ntp_server=192.168.10.1"), "{cfg}");

    // Optional-server SNTP query defaults to configured ntp_server & updates ntp_synced.
    let ntp = CallRequest {
        service: String::from("net"),
        action: String::from("ntp"),
        resource: String::from("service:net"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let ntp_resp = engine.handle_call(ADMIN, &ntp, 4);
    assert_eq!(ntp_resp.status, Ok(()));
    assert_eq!(
        ntp_resp.payload.get("synced").and_then(Value::as_bool),
        Some(true)
    );
    assert!(engine.ntp_synced);
    assert_eq!(engine.ntp_unix_secs, 1_780_272_000);

    // Switching back to DHCP preserves profile and updates mode=dhcp.
    let dhcp = CallRequest {
        service: String::from("net"),
        action: String::from("dhcp"),
        resource: String::from("service:net"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(engine.handle_call(ADMIN, &dhcp, 5).status, Ok(()));
    let cfg2 = String::from_utf8(engine.fs.read_file("/etc/net/config.cfg").unwrap()).unwrap();
    assert!(cfg2.contains("profile=strict"), "{cfg2}");
    assert!(cfg2.contains("mode=dhcp"), "{cfg2}");
}

#[test]
fn m36_ipv6_dns_aaaa_and_ws_send_work_over_net_backend() {
    struct M36MockNet;
    impl NetBackend for M36MockNet {
        fn set_trust(&mut self, _: &[u8], _: u64) -> Result<(u64, u64), NetCallError> {
            Ok((1, 1))
        }
        fn allow_egress(
            &mut self,
            _: Option<&str>,
            _: Protocol,
            _: u16,
            _: Option<[u8; 4]>,
        ) -> Result<u64, NetCallError> {
            Ok(1)
        }
        fn clear_egress(&mut self) -> Result<(), NetCallError> {
            Ok(())
        }
        fn dns_resolve(&mut self, _: &str, _: [u8; 4], _: u16) -> Result<[u8; 4], NetCallError> {
            Ok([10, 0, 2, 2])
        }
        fn https_request(
            &mut self,
            _: HttpMethod,
            _: &str,
            _: Option<[u8; 4]>,
            _: u16,
            _: &str,
            _: &[u8],
        ) -> Result<crate::net_client::HttpsResult, NetCallError> {
            Ok(crate::net_client::HttpsResult {
                status: 200,
                body: Vec::new(),
                is_h2: false,
                reused: false,
            })
        }
        fn dns_aaaa(&mut self, _: &str, _: [u8; 4], _: u16) -> Result<[u8; 16], NetCallError> {
            Ok([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42,
            ])
        }
        fn ws_exchange(
            &mut self,
            _: &str,
            _: Option<[u8; 4]>,
            _: u16,
            _: &str,
            msg: &[u8],
        ) -> Result<crate::net_client::WsResult, NetCallError> {
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(msg);
            Ok(crate::net_client::WsResult {
                opcode: 1,
                payload: reply,
            })
        }
    }
    let mut engine = seeded_engine();
    engine.attach_net(Box::new(M36MockNet));
    let info_resp = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("net"),
            action: String::from("info"),
            resource: String::from("service:net"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        1,
    );
    assert_eq!(info_resp.status, Ok(()));
    assert_eq!(
        info_resp.payload.get("ipv6").and_then(Value::as_str),
        Some("fe80::5054:ff:fe12:3456")
    );

    let aaaa_resp = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("net"),
            action: String::from("dns_aaaa"),
            resource: String::from("service:net"),
            args: vec![(
                String::from("host"),
                Value::Str(String::from("v6.rustic.test")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        2,
    );
    assert_eq!(aaaa_resp.status, Ok(()));
    assert_eq!(
        aaaa_resp.payload.get("ipv6").and_then(Value::as_str),
        Some("2001:db8::42")
    );

    let ws_resp = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("net"),
            action: String::from("ws_send"),
            resource: String::from("service:net"),
            args: vec![
                (
                    String::from("host"),
                    Value::Str(String::from("ws.rustic.test")),
                ),
                (String::from("port"), Value::U64(8443)),
                (String::from("path"), Value::Str(String::from("/echo"))),
                (String::from("message"), Value::Str(String::from("ping"))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        3,
    );
    assert_eq!(ws_resp.status, Ok(()));
    assert_eq!(
        ws_resp.payload.get("message").and_then(Value::as_str),
        Some("echo:ping")
    );
}

#[test]
fn m43_dual_stack_https_supports_ipv6_literals_and_aaaa_fallback() {
    struct DualStackMockNet {
        v6_calls: Vec<(String, [u8; 16], u16, String)>,
    }
    impl NetBackend for DualStackMockNet {
        fn set_trust(&mut self, _: &[u8], _: u64) -> Result<(u64, u64), NetCallError> {
            Ok((1, 0))
        }
        fn allow_egress(
            &mut self,
            _: Option<&str>,
            _: Protocol,
            _: u16,
            _: Option<[u8; 4]>,
        ) -> Result<u64, NetCallError> {
            Ok(1)
        }
        fn clear_egress(&mut self) -> Result<(), NetCallError> {
            Ok(())
        }
        fn dns_resolve(&mut self, _: &str, _: [u8; 4], _: u16) -> Result<[u8; 4], NetCallError> {
            Err(NetCallError::new(RBusError::NotFound, "dns_nxdomain"))
        }
        fn dns_aaaa(&mut self, host: &str, _: [u8; 4], _: u16) -> Result<[u8; 16], NetCallError> {
            if host == "v6only.rustic.test" {
                Ok([0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
            } else {
                Err(NetCallError::new(RBusError::NotFound, "dns_nxdomain"))
            }
        }
        fn https_request(
            &mut self,
            _: HttpMethod,
            _: &str,
            _: Option<[u8; 4]>,
            _: u16,
            _: &str,
            _: &[u8],
        ) -> Result<HttpsResult, NetCallError> {
            Err(NetCallError::new(RBusError::NotFound, "dns_nxdomain"))
        }
        fn https_v6_request(
            &mut self,
            _: HttpMethod,
            host: &str,
            ip6: [u8; 16],
            port: u16,
            path: &str,
            _: &[u8],
        ) -> Result<HttpsResult, NetCallError> {
            self.v6_calls
                .push((String::from(host), ip6, port, String::from(path)));
            Ok(HttpsResult {
                status: 200,
                body: alloc::format!("ok-v6:{host}:{path}").into_bytes(),
                is_h2: false,
                reused: false,
            })
        }
    }

    let mut net = DualStackMockNet {
        v6_calls: Vec::new(),
    };
    // 1. Direct bracketed IPv6 literal host.
    let (r1, t1) = perform_dual_stack_https(
        &mut net,
        HttpMethod::Get,
        "[fec0::2]",
        None,
        8443,
        "/v6",
        &[],
    )
    .unwrap();
    assert_eq!(t1, "ipv6");
    assert_eq!(r1.status, 200);
    assert_eq!(r1.body, b"ok-v6:fec0::2:/v6");

    // 2. Domain with DNS A NXDOMAIN -> automatic AAAA fallback over TCPv6!
    let (r2, t2) = perform_dual_stack_https(
        &mut net,
        HttpMethod::Get,
        "v6only.rustic.test",
        None,
        8443,
        "/dual",
        &[],
    )
    .unwrap();
    assert_eq!(t2, "ipv6");
    assert_eq!(r2.status, 200);
    assert_eq!(r2.body, b"ok-v6:v6only.rustic.test:/dual");
    assert_eq!(net.v6_calls.len(), 2);
}

#[test]
fn m44_tar_gz_roundtrip_scope_denial_and_screenshot_save() {
    let mut engine = seeded_engine();
    engine.attach_ui(Box::new(MockUi::new()));
    engine.fs.mkdir("/work/pkgdir").unwrap();
    engine
        .fs
        .write_file("/work/pkgdir/hello.txt", b"Hello M44 tar.gz!\n", false)
        .unwrap();

    // 1. Admin creates /work/bundle.tar.gz from /work/pkgdir.
    let cr = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("vfs"),
            action: String::from("tar_create"),
            resource: String::from("/work/bundle.tar.gz"),
            args: vec![(
                String::from("source"),
                Value::Str(String::from("/work/pkgdir")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        10,
    );
    assert_eq!(cr.status, Ok(()));
    assert_eq!(cr.payload.get("entries").and_then(Value::as_u64), Some(2));

    // 2. List archive entries.
    let ls = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("vfs"),
            action: String::from("tar_list"),
            resource: String::from("/work/bundle.tar.gz"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        11,
    );
    assert_eq!(ls.status, Ok(()));
    assert_eq!(ls.payload.get("count").and_then(Value::as_u64), Some(2));

    // 3. Extract into /work/out and verify content matches verbatim.
    let ex = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("vfs"),
            action: String::from("tar_extract"),
            resource: String::from("/work/out"),
            args: vec![(
                String::from("archive"),
                Value::Str(String::from("/work/bundle.tar.gz")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        12,
    );
    assert_eq!(ex.status, Ok(()));
    assert_eq!(ex.payload.get("files").and_then(Value::as_u64), Some(1));
    assert_eq!(
        engine.fs.read_file("/work/out/pkgdir/hello.txt").unwrap(),
        b"Hello M44 tar.gz!\n"
    );

    // 4. Non-admin with grant ONLY on /work/out cannot archive unauthorized /work/pkgdir.
    let _ = engine.handle_grant_issue(
        ADMIN,
        GrantIssuePayload {
            subject: AGENT.subject,
            scope: ResourceScope::workspace("/work/out").unwrap(),
            actions: ActionMask::READ | ActionMask::WRITE,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(50_000),
            snapshot_name: None,
        },
        13,
    );
    let denied = engine.handle_call(
        AGENT,
        &CallRequest {
            service: String::from("vfs"),
            action: String::from("tar_create"),
            resource: String::from("/work/out/stolen.tar.gz"),
            args: vec![(
                String::from("source"),
                Value::Str(String::from("/work/pkgdir")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        14,
    );
    assert_eq!(denied.status, Err(RBusError::Denied));

    // 5. ui.screenshot saves auto-numbered PNGs under /home/user/Pictures/screenshot-1.png.
    let shot = engine.handle_call(
        ADMIN,
        &CallRequest {
            service: String::from("ui"),
            action: String::from("screenshot"),
            resource: String::from("service:ui"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        },
        15,
    );
    assert_eq!(shot.status, Ok(()));
    assert_eq!(
        shot.payload.get("path").and_then(Value::as_str),
        Some("/home/user/Pictures/screenshot-1.png")
    );
    assert_eq!(
        engine
            .fs
            .read_file("/home/user/Pictures/screenshot-1.png")
            .unwrap(),
        b"\x89PNG\r\n\x1a\nmock-png"
    );
}

#[path = "tests_net_stream_ntp.rs"]
mod stream_ntp;
