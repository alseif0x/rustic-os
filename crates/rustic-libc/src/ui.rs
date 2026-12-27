// SPDX-License-Identifier: Apache-2.0
//! Narrow Ring-3 `RBus` UI and scoped VFS client helpers for freestanding C11 GUI apps.
//!
//! All window creation, RGBA8888 surface presentation, input event polling, and scoped
//! VFS writes route strictly through the process's kernel-authenticated `RBus` bootstrap
//! endpoint under least-privilege `ADR-0002` grants (zero `CAP_DEVICE`, zero raw framebuffer).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{CallRequest, CallResponse, RBusError, Value};

use crate::{EACCES, EINVAL, ENOENT, EPERM, c_int, set_errno};

/// Event code returned by [`poll_event`] when no event is queued.
pub const UI_EVENT_NONE: c_int = 0;
/// Event code returned by [`poll_event`] on a mouse click or canvas activation.
pub const UI_EVENT_CLICK: c_int = 1;
/// Event code returned by [`poll_event`] when the window is closed or destroyed.
pub const UI_EVENT_CLOSE: c_int = 2;
/// Event code returned by [`poll_event`] on a keyboard or shortcut event.
pub const UI_EVENT_KEY: c_int = 3;

/// Maximum clickable semantic buttons registered via [`set_buttons`].
pub const MAX_UI_BUTTONS: usize = 16;

/// Descriptor for an interactive semantic button overlaid on a C11 canvas window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiButton {
    pub id: u32,
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub name: String,
    pub text: String,
}

/// Maximum raw RGBA8888 payload accepted per `ui.present_surface` request (fits 32 KiB VMO).
pub const MAX_SURFACE_RGBA_BYTES: usize = 31_744;
/// Maximum raw bytes sent per `run.append_output` fallback chunk (`16 KiB`).
pub const MAX_RUN_OUTPUT_CHUNK: usize = 16_384;

/// Abstract `RBus` transport used by the C11 UI/VFS helpers (real `RBusClient` in Ring 3,
/// deterministic mock in host unit tests).
pub trait UiRBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn sleep_ticks(&mut self, ticks: u64);
}

fn map_rbus_errno(err: RBusError) -> c_int {
    match err {
        RBusError::Denied
        | RBusError::Revoked
        | RBusError::Expired
        | RBusError::ConfirmationRequired => EACCES,
        RBusError::NotFound => ENOENT,
        RBusError::Invalid => EINVAL,
        _ => EPERM,
    }
}

/// Opens a graphical desktop window sized for a `w x h` pixel canvas scaled by `scale` (`1..=8`)
/// and registers a clickable `C11Canvas` semantic button covering the client surface.
pub fn open_window(
    bus: &mut impl UiRBus,
    title: &str,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    scale: u32,
) -> Result<u64, c_int> {
    if w == 0 || h == 0 || scale == 0 || scale > 8 {
        return Err(EINVAL);
    }
    let title = if title.is_empty() {
        "RusticOS C11 App"
    } else {
        title
    };
    let client_w = w.saturating_mul(scale).max(64);
    let client_h = h.saturating_mul(scale).max(48);
    let win_w = u64::from(client_w).saturating_add(4);
    let win_h = u64::from(client_h).saturating_add(28);

    let open_req = CallRequest {
        service: String::from("ui"),
        action: String::from("open"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("title"), Value::Str(String::from(title))),
            (String::from("x"), Value::U64(u64::from(x))),
            (String::from("y"), Value::U64(u64::from(y))),
            (String::from("w"), Value::U64(win_w)),
            (String::from("h"), Value::U64(win_h)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&open_req).map_err(map_rbus_errno)?;
    if let Err(err) = resp.status {
        return Err(map_rbus_errno(err));
    }
    let wid = resp
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
        .ok_or(EPERM)?;

    let nodes = vec![
        Value::Map(vec![
            (String::from("id"), Value::U64(0)),
            (String::from("role"), Value::Str(String::from("window"))),
            (String::from("name"), Value::Str(String::from(title))),
            (String::from("text"), Value::Str(String::new())),
            (String::from("value"), Value::Str(String::new())),
            (String::from("href"), Value::Str(String::new())),
            (String::from("focused"), Value::Bool(false)),
            (String::from("x"), Value::U64(0)),
            (String::from("y"), Value::U64(0)),
            (String::from("w"), Value::U64(u64::from(client_w))),
            (String::from("h"), Value::U64(u64::from(client_h))),
            (String::from("actions"), Value::List(Vec::new())),
            (String::from("children"), Value::List(vec![Value::U64(1)])),
        ]),
        Value::Map(vec![
            (String::from("id"), Value::U64(1)),
            (String::from("role"), Value::Str(String::from("button"))),
            (String::from("name"), Value::Str(String::from("C11Canvas"))),
            (
                String::from("text"),
                Value::Str(String::from("Click canvas to interact")),
            ),
            (String::from("value"), Value::Str(String::new())),
            (String::from("href"), Value::Str(String::new())),
            (String::from("focused"), Value::Bool(true)),
            (String::from("x"), Value::U64(0)),
            (String::from("y"), Value::U64(0)),
            (String::from("w"), Value::U64(u64::from(client_w))),
            (String::from("h"), Value::U64(u64::from(client_h))),
            (
                String::from("actions"),
                Value::List(vec![
                    Value::Str(String::from("focus")),
                    Value::Str(String::from("click")),
                ]),
            ),
            (String::from("children"), Value::List(Vec::new())),
        ]),
    ];
    let _ = bus.call(&CallRequest {
        service: String::from("ui"),
        action: String::from("set_scene"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(wid)),
            (String::from("nodes"), Value::List(nodes)),
            (String::from("cmds"), Value::List(Vec::new())),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
    Ok(wid)
}

/// Presents an RGBA8888 (`[R, G, B, A]`) pixel buffer to `win_id` via `ui.present_surface`.
pub fn present_rgba(
    bus: &mut impl UiRBus,
    win_id: u64,
    w: u32,
    h: u32,
    scale: u32,
    rgba: &[u8],
) -> Result<(), c_int> {
    if win_id == 0 || w == 0 || h == 0 || scale == 0 || scale > 8 {
        return Err(EINVAL);
    }
    let expected = (w as usize)
        .checked_mul(h as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or(EINVAL)?;
    if expected == 0 || expected > MAX_SURFACE_RGBA_BYTES || rgba.len() != expected {
        return Err(EINVAL);
    }
    let mut argb = Vec::with_capacity(expected);
    for px in rgba.as_chunks::<4>().0 {
        argb.push(px[2]);
        argb.push(px[1]);
        argb.push(px[0]);
        argb.push(px[3]);
    }
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from("present_surface"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(win_id)),
            (String::from("width"), Value::U64(u64::from(w))),
            (String::from("height"), Value::U64(u64::from(h))),
            (String::from("scale"), Value::U64(u64::from(scale))),
            (String::from("argb"), Value::Bytes(argb)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(map_rbus_errno)?;
    if let Err(err) = resp.status {
        return Err(map_rbus_errno(err));
    }
    Ok(())
}

/// Registers clickable semantic buttons on `win_id` (plus the background `C11Canvas` node `1`)
/// without altering the rendered RGBA pixel surface (`cmds` empty).
pub fn set_buttons(
    bus: &mut impl UiRBus,
    win_id: u64,
    title: &str,
    client_w: u32,
    client_h: u32,
    buttons: &[UiButton],
) -> Result<(), c_int> {
    if win_id == 0 || buttons.len() > MAX_UI_BUTTONS {
        return Err(EINVAL);
    }
    let mut child_ids = Vec::with_capacity(buttons.len() + 1);
    child_ids.push(Value::U64(1));
    for btn in buttons {
        if btn.id <= 1 || btn.w == 0 || btn.h == 0 {
            return Err(EINVAL);
        }
        child_ids.push(Value::U64(u64::from(btn.id)));
    }
    let mut nodes = Vec::with_capacity(buttons.len() + 2);
    nodes.push(Value::Map(vec![
        (String::from("id"), Value::U64(0)),
        (String::from("role"), Value::Str(String::from("window"))),
        (String::from("name"), Value::Str(String::from(title))),
        (String::from("text"), Value::Str(String::new())),
        (String::from("value"), Value::Str(String::new())),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(false)),
        (String::from("x"), Value::U64(0)),
        (String::from("y"), Value::U64(0)),
        (String::from("w"), Value::U64(u64::from(client_w.max(64)))),
        (String::from("h"), Value::U64(u64::from(client_h.max(48)))),
        (String::from("actions"), Value::List(Vec::new())),
        (String::from("children"), Value::List(child_ids)),
    ]));
    nodes.push(Value::Map(vec![
        (String::from("id"), Value::U64(1)),
        (String::from("role"), Value::Str(String::from("button"))),
        (String::from("name"), Value::Str(String::from("C11Canvas"))),
        (
            String::from("text"),
            Value::Str(String::from("Interactive C11 Canvas")),
        ),
        (String::from("value"), Value::Str(String::new())),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(true)),
        (String::from("x"), Value::U64(0)),
        (String::from("y"), Value::U64(0)),
        (String::from("w"), Value::U64(u64::from(client_w.max(64)))),
        (String::from("h"), Value::U64(u64::from(client_h.max(48)))),
        (
            String::from("actions"),
            Value::List(vec![
                Value::Str(String::from("focus")),
                Value::Str(String::from("click")),
            ]),
        ),
        (String::from("children"), Value::List(Vec::new())),
    ]));
    for btn in buttons {
        nodes.push(Value::Map(vec![
            (String::from("id"), Value::U64(u64::from(btn.id))),
            (String::from("role"), Value::Str(String::from("button"))),
            (String::from("name"), Value::Str(btn.name.clone())),
            (String::from("text"), Value::Str(btn.text.clone())),
            (String::from("value"), Value::Str(String::new())),
            (String::from("href"), Value::Str(String::new())),
            (String::from("focused"), Value::Bool(false)),
            (String::from("x"), Value::U64(u64::from(btn.x))),
            (String::from("y"), Value::U64(u64::from(btn.y))),
            (String::from("w"), Value::U64(u64::from(btn.w))),
            (String::from("h"), Value::U64(u64::from(btn.h))),
            (
                String::from("actions"),
                Value::List(vec![
                    Value::Str(String::from("focus")),
                    Value::Str(String::from("click")),
                ]),
            ),
            (String::from("children"), Value::List(Vec::new())),
        ]));
    }
    let resp = bus
        .call(&CallRequest {
            service: String::from("ui"),
            action: String::from("set_scene"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("window_id"), Value::U64(win_id)),
                (String::from("nodes"), Value::List(nodes)),
                (String::from("cmds"), Value::List(Vec::new())),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        })
        .map_err(map_rbus_errno)?;
    if let Err(err) = resp.status {
        return Err(map_rbus_errno(err));
    }
    Ok(())
}

/// Polls the next queued input event for `win_id`, returning `(event_code, node_id, arg_string)`.
pub fn poll_event_ex(bus: &mut impl UiRBus, win_id: u64) -> Result<(c_int, u32, String), c_int> {
    if win_id == 0 {
        return Err(EINVAL);
    }
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from("poll_event"),
        resource: String::from("service:ui"),
        args: vec![(String::from("window_id"), Value::U64(win_id))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(map_rbus_errno)?;
    if let Err(err) = resp.status {
        if err == RBusError::NotFound {
            return Ok((UI_EVENT_CLOSE, 0, String::new()));
        }
        return Err(map_rbus_errno(err));
    }
    let has_event = resp
        .payload
        .get("has_event")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !has_event {
        return Ok((UI_EVENT_NONE, 0, String::new()));
    }
    let node_id = resp
        .payload
        .get("node_id")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let action = resp
        .payload
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("");
    let arg = resp
        .payload
        .get("arg")
        .and_then(Value::as_str)
        .unwrap_or("");
    let code = match action {
        "close" => UI_EVENT_CLOSE,
        "click" | "submit" => UI_EVENT_CLICK,
        "key" | "shortcut" => UI_EVENT_KEY,
        _ => UI_EVENT_NONE,
    };
    Ok((code, node_id, String::from(arg)))
}

/// Polls the next queued input event for `win_id`.
///
/// Returns `(event_code, arg_string)` where `event_code` is one of `UI_EVENT_*`.
pub fn poll_event(bus: &mut impl UiRBus, win_id: u64) -> Result<(c_int, String), c_int> {
    let (code, _node_id, arg) = poll_event_ex(bus, win_id)?;
    Ok((code, arg))
}

/// Closes `win_id` cleanly via `ui.close`.
pub fn close_window(bus: &mut impl UiRBus, win_id: u64) -> Result<(), c_int> {
    if win_id == 0 {
        return Err(EINVAL);
    }
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from("close"),
        resource: String::from("service:ui"),
        args: vec![(String::from("window_id"), Value::U64(win_id))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(map_rbus_errno)?;
    if let Err(err) = resp.status {
        return Err(map_rbus_errno(err));
    }
    Ok(())
}

/// Writes `data` to `path` via scoped `vfs.write` over `RBus`.
pub fn vfs_write(bus: &mut impl UiRBus, path: &str, data: &[u8]) -> Result<usize, c_int> {
    if !path.starts_with('/') {
        return Err(EINVAL);
    }
    let content = match core::str::from_utf8(data) {
        Ok(s) => Value::Str(String::from(s)),
        Err(_) => Value::Bytes(data.to_vec()),
    };
    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: String::from(path),
        args: vec![
            (String::from("path"), Value::Str(String::from(path))),
            (String::from("content"), content),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(map_rbus_errno)?;
    if let Err(err) = resp.status {
        return Err(map_rbus_errno(err));
    }
    Ok(data.len())
}

/// Claims a pending browser DOM script execution job (`js.claim_job`) and returns its JSON payload.
pub fn js_claim_job(bus: &mut impl UiRBus, job_id: u64) -> Result<String, c_int> {
    if job_id == 0 {
        return Err(EINVAL);
    }
    let req = CallRequest {
        service: String::from("js"),
        action: String::from("claim_job"),
        resource: String::from("service:js"),
        args: vec![(String::from("job_id"), Value::U64(job_id))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(map_rbus_errno)?;
    if let Err(err) = resp.status {
        return Err(map_rbus_errno(err));
    }
    resp.payload
        .get("payload")
        .and_then(Value::as_str)
        .map(String::from)
        .ok_or(EPERM)
}

/// Submits a completed QuickJS DOM execution JSON result (`js.complete_job`).
pub fn js_complete_job(bus: &mut impl UiRBus, job_id: u64, result_json: &str) -> Result<(), c_int> {
    if job_id == 0 || result_json.len() > 49_152 {
        return Err(EINVAL);
    }
    let req = CallRequest {
        service: String::from("js"),
        action: String::from("complete_job"),
        resource: String::from("service:js"),
        args: vec![
            (String::from("job_id"), Value::U64(job_id)),
            (
                String::from("result"),
                Value::Str(String::from(result_json)),
            ),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(map_rbus_errno)?;
    if let Err(err) = resp.status {
        return Err(map_rbus_errno(err));
    }
    Ok(())
}

/// Forwards stdout/stderr bytes to the broker's `run.append_output` capture sink in chunks
/// `<= 16 KiB` when the process lacks a kernel console capability.
///
/// Latches `closed` on `Full`, `Denied`, `NotFound`, `Revoked`, or `Expired` so an infinite
/// output loop stops issuing `RBus` calls immediately after the 256 KiB cap.
pub fn run_append_output(
    bus: &mut impl UiRBus,
    data: &[u8],
    closed: &core::sync::atomic::AtomicBool,
) -> Result<(), c_int> {
    use core::sync::atomic::Ordering;
    if data.is_empty() {
        return Ok(());
    }
    if closed.load(Ordering::Acquire) {
        return Err(EACCES);
    }
    let mut offset = 0usize;
    while offset < data.len() {
        let end = (offset + MAX_RUN_OUTPUT_CHUNK).min(data.len());
        let chunk = &data[offset..end];
        let req = CallRequest {
            service: String::from("run"),
            action: String::from("append_output"),
            resource: String::from("service:run"),
            args: vec![(String::from("data"), Value::Bytes(chunk.to_vec()))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let status = match bus.call(&req) {
            Ok(resp) => resp.status,
            Err(err) => Err(err),
        };
        if let Err(err) = status {
            if matches!(
                err,
                RBusError::Full
                    | RBusError::Denied
                    | RBusError::NotFound
                    | RBusError::Revoked
                    | RBusError::Expired
            ) {
                closed.store(true, Ordering::Release);
            }
            return Err(map_rbus_errno(err));
        }
        offset = end;
    }
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest_rt {
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use rustic_rbus::{CallRequest, CallResponse, RBusError};
    use rustic_sdk::rbus::RBusClient;

    use super::{UiRBus, c_int};
    use crate::{EAGAIN, ENOSYS, EPERM, set_errno};

    static BOOTSTRAP_RBUS_EP: AtomicU64 = AtomicU64::new(0);
    static BUS_LOCK: AtomicBool = AtomicBool::new(false);
    static RUN_OUTPUT_CLOSED: AtomicBool = AtomicBool::new(false);

    struct SyncBusCell(UnsafeCell<Option<RBusClient>>);
    // SAFETY: Access to the inner `Option<RBusClient>` is serialized exclusively by `BUS_LOCK`.
    unsafe impl Sync for SyncBusCell {}

    static BUS_CLIENT: SyncBusCell = SyncBusCell(UnsafeCell::new(None));

    struct SyncPosixCell(UnsafeCell<crate::posix::PosixState>);
    // SAFETY: Access to the inner `PosixState` is serialized exclusively by `BUS_LOCK`.
    unsafe impl Sync for SyncPosixCell {}

    static POSIX_STATE: SyncPosixCell =
        SyncPosixCell(UnsafeCell::new(crate::posix::PosixState::new()));

    struct SyncDirentCell(UnsafeCell<[crate::posix::RusticDirent; crate::posix::MAX_POSIX_DIRS]>);
    // SAFETY: Each slot is written only under `BUS_LOCK` during `readdir` on that `DIR*` slot.
    unsafe impl Sync for SyncDirentCell {}

    static DIRENT_SLOTS: SyncDirentCell = SyncDirentCell(UnsafeCell::new(
        [crate::posix::RusticDirent {
            d_ino: 0,
            d_type: 0,
            d_name: [0u8; crate::posix::DIRENT_NAME_MAX + 1],
        }; crate::posix::MAX_POSIX_DIRS],
    ));

    /// Runs `f` with both the lazily initialized `RBusClient` and process-local `PosixState`.
    pub fn with_guest_posix<T, F>(f: F) -> Result<T, c_int>
    where
        F: FnOnce(&mut LiveGuestBus<'_>, &mut crate::posix::PosixState) -> Result<T, c_int>,
    {
        let ep = BOOTSTRAP_RBUS_EP.load(Ordering::Acquire);
        if ep == 0 {
            set_errno(ENOSYS);
            return Err(ENOSYS);
        }
        if BUS_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            set_errno(EAGAIN);
            return Err(EAGAIN);
        }
        // SAFETY: `BUS_LOCK` guarantees exclusive mutable access to `BUS_CLIENT` and `POSIX_STATE`.
        let slot = unsafe { &mut *BUS_CLIENT.0.get() };
        if slot.is_none() {
            match RBusClient::connect(ep) {
                Ok(client) => *slot = Some(client),
                Err(_) => {
                    BUS_LOCK.store(false, Ordering::Release);
                    set_errno(EPERM);
                    return Err(EPERM);
                }
            }
        }
        // SAFETY: `BUS_LOCK` guarantees exclusive mutable access to `POSIX_STATE`.
        let posix = unsafe { &mut *POSIX_STATE.0.get() };
        let res = match slot.as_mut() {
            Some(client) => {
                let mut bus = LiveGuestBus(client);
                f(&mut bus, posix)
            }
            None => Err(EPERM),
        };
        BUS_LOCK.store(false, Ordering::Release);
        if let Err(err) = res {
            set_errno(err);
        }
        res
    }

    /// Stores `ent` into per-DIR static storage and returns a stable C pointer for `readdir`.
    pub fn store_dirent_slot(
        slot: usize,
        ent: crate::posix::RusticDirent,
    ) -> *const crate::posix::RusticDirent {
        if slot >= crate::posix::MAX_POSIX_DIRS {
            return core::ptr::null();
        }
        // SAFETY: Called exclusively while holding `BUS_LOCK`; `slot < MAX_POSIX_DIRS`.
        unsafe {
            let slots = &mut *DIRENT_SLOTS.0.get();
            slots[slot] = ent;
            (&raw const slots[slot])
        }
    }

    /// Records the process's bootstrap `RBus` IPC endpoint provided to `_start`.
    pub fn init_bootstrap_rbus_ep(ep: u64) {
        BOOTSTRAP_RBUS_EP.store(ep, Ordering::Release);
    }

    pub struct LiveGuestBus<'a>(&'a mut RBusClient);

    impl UiRBus for LiveGuestBus<'_> {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.0.call(req)
        }

        fn sleep_ticks(&mut self, ticks: u64) {
            sleep_ticks_now(ticks);
        }
    }

    /// Flushes all open writable POSIX file descriptors on clean process exit.
    pub fn flush_all_guest_posix() {
        let _ = with_guest_posix(|bus, st| {
            st.flush_all(bus);
            Ok(())
        });
    }

    /// Yields/sleeps for `ticks` kernel scheduler ticks.
    pub fn guest_sleep_ticks(ticks: u64) {
        sleep_ticks_now(ticks);
    }

    /// Blocks/yields for `ticks` kernel scheduler ticks (~10 ms each) without busy-spinning.
    pub fn sleep_ticks_now(ticks: u64) {
        let ep = BOOTSTRAP_RBUS_EP.load(Ordering::Acquire);
        let delay = ticks.max(1);
        if ep != 0 {
            let _ = rustic_sdk::runtime::wait_set(&[ep], delay);
        } else {
            let target = rustic_sdk::runtime::clock().saturating_add(delay);
            while rustic_sdk::runtime::clock() < target {
                rustic_sdk::thread::yield_now();
            }
        }
    }

    /// Writes `bytes` to the kernel console capability, falling back to `RBus` `run.append_output`
    /// (chunked `<= 16 KiB` with `RUN_OUTPUT_CLOSED` latch) when running headless inside an
    /// isolated mission run without console authority.
    pub fn guest_console_write(bytes: &[u8]) -> Result<(), c_int> {
        if bytes.is_empty() {
            return Ok(());
        }
        if rustic_sdk::runtime::console_write(bytes).is_ok() {
            return Ok(());
        }
        if RUN_OUTPUT_CLOSED.load(Ordering::Acquire) {
            set_errno(crate::EACCES);
            return Err(crate::EACCES);
        }
        if BOOTSTRAP_RBUS_EP.load(Ordering::Acquire) == 0 {
            set_errno(crate::EACCES);
            return Err(crate::EACCES);
        }
        with_guest_bus(|bus| super::run_append_output(bus, bytes, &RUN_OUTPUT_CLOSED))
    }

    /// Runs `f` with the lazily initialized process-global `RBusClient`.
    pub fn with_guest_bus<T, F>(f: F) -> Result<T, c_int>
    where
        F: FnOnce(&mut LiveGuestBus<'_>) -> Result<T, c_int>,
    {
        let ep = BOOTSTRAP_RBUS_EP.load(Ordering::Acquire);
        if ep == 0 {
            set_errno(ENOSYS);
            return Err(ENOSYS);
        }
        if BUS_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            set_errno(EAGAIN);
            return Err(EAGAIN);
        }
        // SAFETY: `BUS_LOCK` guarantees exclusive mutable access to `BUS_CLIENT`.
        let slot = unsafe { &mut *BUS_CLIENT.0.get() };
        if slot.is_none() {
            match RBusClient::connect(ep) {
                Ok(client) => *slot = Some(client),
                Err(_) => {
                    BUS_LOCK.store(false, Ordering::Release);
                    set_errno(EPERM);
                    return Err(EPERM);
                }
            }
        }
        let res = match slot.as_mut() {
            Some(client) => {
                let mut bus = LiveGuestBus(client);
                f(&mut bus)
            }
            None => Err(EPERM),
        };
        BUS_LOCK.store(false, Ordering::Release);
        if let Err(err) = res {
            set_errno(err);
        }
        res
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest_rt::{
    flush_all_guest_posix, guest_console_write, guest_sleep_ticks, init_bootstrap_rbus_ep,
    sleep_ticks_now, store_dirent_slot, with_guest_bus, with_guest_posix,
};

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn init_bootstrap_rbus_ep(_ep: u64) {}

/// Helper that copies `src` into a caller-supplied C buffer with NUL termination.
///
/// # Safety
/// If `dst` is non-null and `cap > 0`, `dst` must be valid for writes of `cap` bytes.
pub unsafe fn write_c_string_buf(dst: *mut crate::c_char, cap: usize, src: &str) {
    if dst.is_null() || cap == 0 {
        return;
    }
    let copy_len = src.len().min(cap - 1);
    let bytes = src.as_bytes();
    for (idx, &b) in bytes.iter().take(copy_len).enumerate() {
        // SAFETY: `idx < copy_len < cap`, within caller's writable buffer.
        unsafe {
            *dst.add(idx) = b as crate::c_char;
        }
    }
    // SAFETY: `copy_len < cap`, writing the trailing NUL terminator inside bounds.
    unsafe {
        *dst.add(copy_len) = 0;
    }
}

/// Validates and sets `errno` on failure for C ABI helpers.
pub fn record_err(err: c_int) -> c_int {
    set_errno(err);
    -1
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;

    struct MockUiBus {
        calls: Vec<CallRequest>,
        events: VecDeque<(bool, &'static str, &'static str)>,
        deny_vfs: bool,
        window_open: bool,
    }

    impl MockUiBus {
        fn new() -> Self {
            Self {
                calls: Vec::new(),
                events: VecDeque::new(),
                deny_vfs: false,
                window_open: false,
            }
        }
    }

    fn resp_ok(payload: Value) -> CallResponse {
        CallResponse {
            status: Ok(()),
            new_version: None,
            payload,
            audit_seq: 0,
        }
    }

    fn resp_err(err: RBusError, detail: &str) -> CallResponse {
        CallResponse {
            status: Err(err),
            new_version: None,
            payload: Value::Str(String::from(detail)),
            audit_seq: 0,
        }
    }

    impl UiRBus for MockUiBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.calls.push(req.clone());
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => {
                    self.window_open = true;
                    Ok(resp_ok(Value::Map(vec![(
                        String::from("window_id"),
                        Value::U64(7),
                    )])))
                }
                ("ui", "set_scene" | "present_surface") => Ok(resp_ok(Value::Null)),
                ("ui", "poll_event") => {
                    if !self.window_open {
                        return Ok(resp_err(RBusError::NotFound, "closed"));
                    }
                    if let Some((has, act, arg)) = self.events.pop_front() {
                        Ok(resp_ok(Value::Map(vec![
                            (String::from("has_event"), Value::Bool(has)),
                            (String::from("action"), Value::Str(String::from(act))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ])))
                    } else {
                        Ok(resp_ok(Value::Map(vec![(
                            String::from("has_event"),
                            Value::Bool(false),
                        )])))
                    }
                }
                ("ui", "close") => {
                    self.window_open = false;
                    Ok(resp_ok(Value::Null))
                }
                ("vfs", "write") => {
                    if self.deny_vfs {
                        Ok(resp_err(RBusError::Denied, "denied"))
                    } else {
                        Ok(resp_ok(Value::Null))
                    }
                }
                ("js", "claim_job") => Ok(resp_ok(Value::Map(vec![(
                    String::from("payload"),
                    Value::Str(String::from("{\"scripts\":[\"1+1\"]}")),
                )]))),
                ("js", "complete_job") => Ok(resp_ok(Value::Map(vec![(
                    String::from("ok"),
                    Value::Bool(true),
                )]))),
                _ => Ok(resp_err(RBusError::NotFound, "unknown")),
            }
        }

        fn sleep_ticks(&mut self, _ticks: u64) {}
    }

    #[test]
    fn ui_open_present_rgba_poll_close_and_vfs_write_contract() {
        let mut bus = MockUiBus::new();
        let wid = open_window(&mut bus, "C11 Studio", 100, 50, 96, 64, 4).unwrap();
        assert_eq!(wid, 7);
        assert_eq!(bus.calls[0].action, "open");
        assert_eq!(bus.calls[1].action, "set_scene");
        // Verify RGBA `[R=0x11, G=0x22, B=0x33, A=0xFF]` converts to LE ARGB `[0x33, 0x22, 0x11, 0xFF]`.
        let rgba = [0x11u8, 0x22, 0x33, 0xFF, 0xAA, 0xBB, 0xCC, 0xFF];
        present_rgba(&mut bus, wid, 2, 1, 4, &rgba).unwrap();
        let present_call = bus.calls.last().unwrap();
        assert_eq!(present_call.action, "present_surface");
        let argb = present_call
            .args
            .iter()
            .find(|(k, _)| k == "argb")
            .and_then(|(_, v)| match v {
                Value::Bytes(b) => Some(b.as_slice()),
                _ => None,
            })
            .unwrap();
        assert_eq!(argb, &[0x33, 0x22, 0x11, 0xFF, 0xCC, 0xBB, 0xAA, 0xFF]);

        // Reject mismatched buffer lengths cleanly.
        assert_eq!(present_rgba(&mut bus, wid, 2, 2, 4, &rgba), Err(EINVAL));

        bus.events.push_back((false, "", ""));
        bus.events.push_back((true, "click", ""));
        bus.events.push_back((true, "key", "Space"));
        bus.events.push_back((true, "close", ""));
        assert_eq!(
            poll_event(&mut bus, wid).unwrap(),
            (UI_EVENT_NONE, String::new())
        );
        assert_eq!(
            poll_event_ex(&mut bus, wid).unwrap(),
            (UI_EVENT_CLICK, 0, String::new())
        );
        assert_eq!(
            poll_event(&mut bus, wid).unwrap(),
            (UI_EVENT_KEY, String::from("Space"))
        );
        assert_eq!(
            poll_event(&mut bus, wid).unwrap(),
            (UI_EVENT_CLOSE, String::new())
        );

        let btns = [
            UiButton {
                id: 2,
                x: 16,
                y: 188,
                w: 80,
                h: 52,
                name: String::from("btn_left"),
                text: String::from("LEFT"),
            },
            UiButton {
                id: 5,
                x: 292,
                y: 188,
                w: 80,
                h: 52,
                name: String::from("btn_save"),
                text: String::from("SAVE"),
            },
        ];
        set_buttons(&mut bus, wid, "CHIP-8", 384, 256, &btns).unwrap();
        assert_eq!(bus.calls.last().unwrap().action, "set_scene");

        close_window(&mut bus, wid).unwrap();
        // Polling a closed window maps NotFound cleanly to UI_EVENT_CLOSE.
        assert_eq!(
            poll_event(&mut bus, wid).unwrap(),
            (UI_EVENT_CLOSE, String::new())
        );

        // Scoped VFS write succeeds when allowed and maps Denied -> EACCES.
        assert_eq!(
            vfs_write(&mut bus, "/home/user/out.txt", b"hello").unwrap(),
            5
        );
        bus.deny_vfs = true;
        assert_eq!(vfs_write(&mut bus, "/etc/secret", b"no"), Err(EACCES));
        assert_eq!(vfs_write(&mut bus, "relative.txt", b"no"), Err(EINVAL));

        // Scoped QuickJS worker RPC contract (`js.claim_job` + `js.complete_job`).
        let payload = js_claim_job(&mut bus, 42).unwrap();
        assert!(payload.contains("scripts"));
        js_complete_job(&mut bus, 42, "{\"ok\":true}").unwrap();
        assert_eq!(js_claim_job(&mut bus, 0), Err(EINVAL));
        assert_eq!(js_complete_job(&mut bus, 0, "{}"), Err(EINVAL));
    }

    #[test]
    fn run_append_output_chunks_writes_and_latches_on_cap_or_denial() {
        use core::sync::atomic::{AtomicBool, Ordering};

        struct OutputBus {
            chunks: Vec<usize>,
            fail_on_call: Option<(usize, RBusError)>,
        }
        impl UiRBus for OutputBus {
            fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
                assert_eq!(req.service, "run");
                assert_eq!(req.action, "append_output");
                let len = match req.arg("data") {
                    Some(Value::Bytes(b)) => b.len(),
                    _ => 0,
                };
                self.chunks.push(len);
                if let Some((n, err)) = self.fail_on_call
                    && self.chunks.len() >= n
                {
                    return Ok(resp_err(err, err.as_str()));
                }
                Ok(resp_ok(Value::Null))
            }
            fn sleep_ticks(&mut self, _ticks: u64) {}
        }

        let closed = AtomicBool::new(false);
        let mut bus = OutputBus {
            chunks: Vec::new(),
            fail_on_call: None,
        };
        let payload = vec![b'x'; 40_000];
        run_append_output(&mut bus, &payload, &closed).unwrap();
        assert_eq!(bus.chunks, vec![16_384, 16_384, 7_232]);
        assert!(!closed.load(Ordering::Acquire));

        // Hitting Full latches closed so subsequent writes make ZERO RBus calls.
        bus.chunks.clear();
        bus.fail_on_call = Some((2, RBusError::Full));
        assert!(run_append_output(&mut bus, &payload, &closed).is_err());
        assert_eq!(bus.chunks, vec![16_384, 16_384]);
        assert!(closed.load(Ordering::Acquire));

        assert!(run_append_output(&mut bus, b"flood-ignored", &closed).is_err());
        assert_eq!(bus.chunks.len(), 2, "must not make RBus calls after latch");

        // Denied and NotFound also latch closed.
        for err in [RBusError::Denied, RBusError::NotFound] {
            let latch = AtomicBool::new(false);
            let mut b = OutputBus {
                chunks: Vec::new(),
                fail_on_call: Some((1, err)),
            };
            assert!(run_append_output(&mut b, b"hi", &latch).is_err());
            assert!(latch.load(Ordering::Acquire));
            assert!(run_append_output(&mut b, b"again", &latch).is_err());
            assert_eq!(b.chunks.len(), 1);
        }
    }
}
