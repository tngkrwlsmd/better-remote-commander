//! brc-gui-helper: native Windows GUI helper for BRC.
//!
//! Speaks a length-prefixed JSON + binary stdio protocol to the agent's WindowsNativeDriver:
//!   request  `[u32 LE len][JSON]`
//!   response `[u32 LE len][JSON header][u8 hasPayload][payload]`
//! Commands: `status`, `probe`, `capture`, `action`, `release_all`, `options`,
//! `interrupt_arm`, `interrupt_disarm`, `interrupt_status`, `find_color`, `uia_find`, `uia_list`.
//! `--version` prints the helper/protocol version; `--bench [n]` measures capture/encode/probe/input.
mod capture;
mod cursor_fx;
mod cursor_raster;
mod layered;
mod encode;
mod hash;
mod input;
mod interrupt;
mod keys;
mod overlay;
mod protocol;
mod rect;
mod reflex;
mod session;
mod uia;

use protocol::{error_header, read_frame, write_response, HelperError, PROTOCOL_VERSION};
use serde_json::{json, Map, Value};
use std::io::{self, BufReader, BufWriter};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct HelperState {
    capture: capture::Capture,
    uia: uia::UiaProbe,
    /// Visible persistent AI cursor + floating control bar + glide (on by default so a human
    /// watching the screen always sees what the AI is doing; `BRC_GUI_SHOW_CURSOR=0` or
    /// `showCursor:false` turns everything visual off for benchmark mode).
    show_cursor: bool,
    glide_ms: u32,
    click_ripple: bool,
}

impl Default for HelperState {
    fn default() -> Self {
        let show_cursor = env_flag_default_on("BRC_GUI_SHOW_CURSOR");
        let glide_ms = std::env::var("BRC_GUI_CURSOR_GLIDE_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(cursor_fx::DEFAULT_GLIDE_MS)
            .min(cursor_fx::MAX_GLIDE_MS);
        Self {
            capture: capture::Capture::default(),
            uia: uia::UiaProbe::default(),
            show_cursor,
            glide_ms,
            click_ripple: show_cursor,
        }
    }
}

/// Boolean env switch that defaults to ON unless the variable is explicitly 0/false/off/no.
fn env_flag_default_on(name: &str) -> bool {
    match std::env::var(name) {
        Ok(value) => !matches!(value.trim().to_ascii_lowercase().as_str(), "0" | "false" | "off" | "no"),
        Err(_) => true,
    }
}


// ---------------------------------------------------------------------------
// Lightweight control-session lease (P0-2)
//
// gui_act / gui_observe refresh a 45 s idle lease while a control session is armed so the
// visible `AI 제어 중` bar, AI cursor and Esc×2 / mouse-move guard stay on between calls.
// [중단] / Esc×2 / mouse-move, an explicit disarm or an idle expiry end the session and hide
// the overlay. A paused bar stays up for [재개] / [중단] without expiring.
// ---------------------------------------------------------------------------
const DEFAULT_SESSION_LEASE_MS: u64 = 45_000;
const MIN_SESSION_LEASE_MS: u64 = 1_000;
const MAX_SESSION_LEASE_MS: u64 = 300_000;
static SESSION_LEASE_DEADLINE_MS: AtomicU64 = AtomicU64::new(0);
static SESSION_LEASE_MS: AtomicU64 = AtomicU64::new(DEFAULT_SESSION_LEASE_MS);

fn now_epoch_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn lease_active() -> bool {
    SESSION_LEASE_DEADLINE_MS.load(Ordering::SeqCst) != 0
}

fn lease_set(ms: u64) {
    let ms = ms.clamp(MIN_SESSION_LEASE_MS, MAX_SESSION_LEASE_MS);
    SESSION_LEASE_MS.store(ms, Ordering::SeqCst);
    SESSION_LEASE_DEADLINE_MS.store(now_epoch_ms().saturating_add(ms), Ordering::SeqCst);
}

fn lease_clear() {
    SESSION_LEASE_DEADLINE_MS.store(0, Ordering::SeqCst);
}

fn lease_remaining_ms() -> u64 {
    let deadline = SESSION_LEASE_DEADLINE_MS.load(Ordering::SeqCst);
    if deadline == 0 {
        return 0;
    }
    deadline.saturating_sub(now_epoch_ms())
}

/// Extend a held lease (only while the guard is actually armed).
fn lease_refresh_if_active() {
    if lease_active() && interrupt::is_armed() {
        let ms = SESSION_LEASE_MS.load(Ordering::SeqCst);
        SESSION_LEASE_DEADLINE_MS.store(now_epoch_ms().saturating_add(ms.clamp(MIN_SESSION_LEASE_MS, MAX_SESSION_LEASE_MS)), Ordering::SeqCst);
    } else if lease_active() && !interrupt::is_armed() {
        lease_clear();
    }
}

/// Expire the lease when due: disarm and hide the overlay (unless the local user paused).
fn lease_expire_if_due() {
    if !lease_active() || lease_remaining_ms() > 0 {
        return;
    }
    if interrupt::is_paused() {
        lease_refresh_if_active();
        return;
    }
    lease_clear();
    let _ = interrupt::disarm();
    overlay::hide();
}

fn lease_json() -> Value {
    json!({ "active": lease_active(), "remainingMs": lease_remaining_ms() })
}

fn start_lease_watchdog() {
    std::thread::spawn(|| loop {
        std::thread::sleep(Duration::from_millis(250));
        if !lease_active() {
            continue;
        }
        if lease_remaining_ms() > 0 {
            continue;
        }
        if interrupt::is_paused() {
            lease_refresh_if_active();
            continue;
        }
        lease_clear();
        let _ = interrupt::disarm();
        overlay::hide();
    });
}

fn options_json(state: &HelperState) -> Value {
    json!({
        "showCursor": state.show_cursor,
        "glideMs": state.glide_ms,
        "clickRipple": state.click_ripple,
    })
}

/// Guard status plus the overlay state (same shape for every interrupt_* response).
fn guard_value(status: interrupt::GuardStatus) -> Value {
    let mut value = status.to_json();
    if let Some(obj) = value.as_object_mut() {
        obj.insert("overlay".into(), overlay::status_json());
        obj.insert("lease".into(), lease_json());
    }
    value
}

fn overlay_show_at_cursor() {
    let (_, _, _, cursor) = uia::screen_info();
    overlay::show(cursor.0, cursor.1);
}

fn paused_response(session: &session::SessionInfo) -> (Value, Option<Vec<u8>>) {
    let extra = json!({
        "paused": true,
        "resumeSeq": interrupt::resume_seq(),
        "interrupted": false,
        "outcomes": [],
        "overlay": overlay::status_json(),
        "lease": lease_json(),
        "session": session.to_json(),
    });
    error_response(
        HelperError::new("GUI_PAUSED", "The local user paused GUI control from the floating bar; wait for [재개] (resume) and re-observe the screen."),
        extra,
    )
}

fn with_ok(mut value: Value, started: Instant) -> Value {
    if let Some(obj) = value.as_object_mut() {
        obj.insert("ok".into(), Value::Bool(true));
        obj.insert("ms".into(), json!(ms(started)));
    }
    value
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("brc-gui-helper {} (protocol {})", env!("CARGO_PKG_VERSION"), PROTOCOL_VERSION);
        return;
    }
    uia::set_dpi_awareness();
    uia::ensure_com();
    if args.first().map(|a| a == "--bench").unwrap_or(false) {
        let iterations = args.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(20).clamp(1, 200);
        let outcome = run_bench(iterations);
        let ok = outcome.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        println!("{}", serde_json::to_string_pretty(&outcome).unwrap_or_default());
        std::process::exit(if ok { 0 } else { 1 });
    }
    serve();
}

fn ms(started: Instant) -> f64 {
    (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0
}

fn serve() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());
    let mut state = HelperState::default();
    start_lease_watchdog();
    loop {
        let frame = match read_frame(&mut reader) {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(e) => {
                let header = error_header("INVALID_REQUEST", &format!("could not read request frame: {}", e), json!({}));
                let _ = write_response(&mut writer, &header, None);
                break;
            }
        };
        let (header, payload) = match serde_json::from_slice::<Value>(&frame) {
            Ok(request) => match std::panic::catch_unwind(AssertUnwindSafe(|| handle_request(&request, &mut state))) {
                Ok(response) => response,
                Err(_) => (error_header("INTERNAL_ERROR", "the helper panicked while handling the request", json!({})), None),
            },
            Err(e) => (error_header("INVALID_REQUEST", &format!("request is not valid JSON: {}", e), json!({})), None),
        };
        if write_response(&mut writer, &header, payload.as_deref()).is_err() {
            break;
        }
    }
    // Helper exit: never leave the AI cursor or control bar on the desktop.
    lease_clear();
    overlay::shutdown();
}

fn error_response(err: HelperError, extra: Value) -> (Value, Option<Vec<u8>>) {
    (error_header(err.code, &err.message, extra), None)
}

fn session_guard() -> Result<session::SessionInfo, (Value, Option<Vec<u8>>)> {
    let info = session::check();
    if let Err(err) = info.ensure_interactive() {
        return Err(error_response(err, json!({ "session": info.to_json() })));
    }
    Ok(info)
}

fn handle_request(request: &Value, state: &mut HelperState) -> (Value, Option<Vec<u8>>) {
    let started = Instant::now();
    lease_expire_if_due();
    let cmd = request.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
    match cmd {
        "status" => {
            let info = session::check();
            let (w, h, scale, cursor) = uia::screen_info();
            (
                json!({
                    "ok": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "protocol": PROTOCOL_VERSION,
                    "session": info.to_json(),
                    "screen": { "width": w, "height": h, "scale": scale },
                    "cursor": { "x": cursor.0, "y": cursor.1 },
                    "options": options_json(state),
                    "interrupt": guard_value(interrupt::status()),
                    "overlay": overlay::status_json(),
                    "lease": lease_json(),
                    "ms": ms(started),
                }),
                None,
            )
        }
        "options" => {
            if let Some(flag) = request.get("showCursor").and_then(|v| v.as_bool()) {
                state.show_cursor = flag;
                state.click_ripple = flag;
                if !flag {
                    overlay::hide();
                } else if interrupt::is_armed() && !overlay::is_active() {
                    overlay_show_at_cursor();
                    if interrupt::is_paused() {
                        overlay::set_paused(true);
                    }
                }
            }
            if let Some(flag) = request.get("clickRipple").and_then(|v| v.as_bool()) {
                state.click_ripple = flag;
            }
            if let Some(glide) = request.get("glideMs").and_then(|v| v.as_u64()) {
                state.glide_ms = glide.min(cursor_fx::MAX_GLIDE_MS as u64) as u32;
            }
            (
                with_ok(json!({ "options": options_json(state), "interrupt": guard_value(interrupt::status()) }), started),
                None,
            )
        }
        "interrupt_arm" => {
            let status = interrupt::arm_explicit();
            if status.armed {
                if let Some(ms) = request.get("leaseMs").and_then(|v| v.as_u64()) {
                    lease_set(ms);
                }
            } else {
                lease_clear();
            }
            if state.show_cursor && status.armed {
                overlay_show_at_cursor();
            }
            (with_ok(guard_value(status), started), None)
        }
        "interrupt_disarm" => {
            lease_clear();
            let status = interrupt::disarm();
            overlay::hide();
            (with_ok(guard_value(status), started), None)
        }
        "interrupt_status" => (with_ok(guard_value(interrupt::status()), started), None),
        "probe" => handle_probe(state, started),
        "capture" => handle_capture(request, state, started),
        "action" => handle_action(request, state),
        "find_color" => handle_find_color(request, state, started),
        "uia_find" => handle_uia_find(request, state, started),
        "uia_list" => handle_uia_list(request, state, started),
        "list_windows" => {
            let info = match session_guard() {
                Ok(info) => info,
                Err(resp) => return resp,
            };
            let windows = uia::list_windows();
            let items: Vec<Value> = windows
                .iter()
                .map(|w| {
                    json!({
                        "windowId": w.window_id,
                        "title": w.title,
                        "rect": w.rect.to_json(),
                        "isForeground": w.is_foreground,
                        "minimized": w.minimized,
                    })
                })
                .collect();
            let foreground = windows.iter().find(|w| w.is_foreground).map(|w| w.window_id.clone()).unwrap_or_else(|| "0".into());
            (
                json!({
                    "ok": true,
                    "windows": items,
                    "count": windows.len(),
                    "foregroundWindowId": foreground,
                    "session": info.to_json(),
                    "ms": ms(started),
                }),
                None,
            )
        }
        "focus_window" => {
            let info = match session_guard() {
                Ok(info) => info,
                Err(resp) => return resp,
            };
            let Some(window_id) = request.get("windowId").and_then(|v| v.as_str()) else {
                return error_response(HelperError::new("INVALID_ARGUMENT", "focus_window requires a 'windowId' string"), json!({ "session": info.to_json() }));
            };
            let result = uia::focus_window(window_id);
            (
                json!({
                    "ok": true,
                    "windowId": result.window_id,
                    "windowTitle": result.title,
                    "focused": result.focused,
                    "foregroundWindowId": result.foreground_window_id,
                    "minimized": result.minimized,
                    "reason": result.reason,
                    "session": info.to_json(),
                    "ms": ms(started),
                }),
                None,
            )
        }
        "close_window" => {
            let info = match session_guard() {
                Ok(info) => info,
                Err(resp) => return resp,
            };
            let Some(window_id) = request.get("windowId").and_then(|v| v.as_str()) else {
                return error_response(HelperError::new("INVALID_ARGUMENT", "close_window requires a 'windowId' string"), json!({ "session": info.to_json() }));
            };
            let result = uia::close_window(window_id);
            (
                json!({
                    "ok": true,
                    "windowId": result.window_id,
                    "windowTitle": result.title,
                    "posted": result.posted,
                    "reason": result.reason,
                    "session": info.to_json(),
                    "ms": ms(started),
                }),
                None,
            )
        }
        "release_all" => {
            // Releasing inputs ends a one-shot visual session; a held session lease (or paused
            // bar) keeps the overlay up so the owner can still see and stop the control session.
            if !interrupt::is_paused() && !interrupt::is_armed() && !lease_active() {
                overlay::hide();
            }
            match input::release_all() {
                Ok(released) => (json!({ "ok": true, "released": released, "overlay": overlay::status_json(), "ms": ms(started) }), None),
                Err(err) => error_response(err, json!({})),
            }
        }
        "" => error_response(HelperError::new("INVALID_REQUEST", "missing 'cmd'"), json!({})),
        other => error_response(
            HelperError::new("INVALID_REQUEST", format!("unknown command '{}'", other.chars().take(32).collect::<String>())),
            json!({}),
        ),
    }
}

fn handle_probe(state: &mut HelperState, started: Instant) -> (Value, Option<Vec<u8>>) {
    let info = match session_guard() {
        Ok(info) => info,
        Err(resp) => return resp,
    };
    lease_refresh_if_active();
    let fg = state.uia.probe();
    let (w, h, scale, cursor) = uia::screen_info();
    let changed = state.capture.pending_change();
    let last = state.capture.last_frame();
    let mut obj = Map::new();
    obj.insert("ok".into(), Value::Bool(true));
    fg.write_into(&mut obj);
    obj.insert("screen".into(), json!({ "width": w, "height": h, "scale": scale }));
    obj.insert("cursor".into(), json!({ "x": cursor.0, "y": cursor.1 }));
    obj.insert("session".into(), info.to_json());
    obj.insert("frameId".into(), match &last { Some((id, _)) => Value::String(id.clone()), None => Value::Null });
    obj.insert("screenHash".into(), match &last { Some((_, hash)) => Value::String(hash.clone()), None => Value::Null });
    obj.insert("changed".into(), match changed { Some(flag) => Value::Bool(flag), None => Value::Null });
    obj.insert("ms".into(), json!(ms(started)));
    (Value::Object(obj), None)
}

fn handle_capture(request: &Value, state: &mut HelperState, started: Instant) -> (Value, Option<Vec<u8>>) {
    let info = match session_guard() {
        Ok(info) => info,
        Err(resp) => return resp,
    };
    lease_refresh_if_active();
    let format = request.get("format").and_then(|v| v.as_str()).unwrap_or("jpeg");
    let quality = request.get("quality").and_then(|v| v.as_u64()).unwrap_or(75).clamp(1, 100) as u8;
    let include_image = request.get("includeImage").and_then(|v| v.as_bool()).unwrap_or(true);
    let (w, h, scale, cursor) = uia::screen_info();

    // Privacy-protected capture: `redactRects: [{x,y,w,h}]` are opaque boxes painted into the
    // framebuffer before hashing/JPEG encoding; `redactPasswords: true` additionally boxes every
    // foreground `IsPassword` control (bounds only; the helper never reads a password value).
    let mut redaction_requested = false;
    let mut redact_raw: Vec<(i32, i32, i32, i32)> = Vec::new();
    if let Some(value) = request.get("redactRects") {
        if !value.is_array() {
            return error_response(HelperError::new("INVALID_ARGUMENT", "'redactRects' must be an array of {x,y,w,h} rectangles"), json!({ "session": info.to_json() }));
        }
        redaction_requested = true;
        redact_raw = rect::parse_redact_rects(value);
    }
    let redact_passwords = request.get("redactPasswords").and_then(|v| v.as_bool()) == Some(true);
    if redact_passwords {
        redaction_requested = true;
    }
    let mut password_scan: Option<bool> = None;
    let mut password_rects_count = 0usize;
    if redact_passwords {
        let (password_rects, scanned) = state.uia.password_rects();
        password_scan = Some(scanned);
        password_rects_count = password_rects.len();
        for r in password_rects {
            redact_raw.push((r.x, r.y, r.x.saturating_add(r.width), r.y.saturating_add(r.height)));
        }
    }
    let redaction = if redaction_requested { Some(redact_raw.as_slice()) } else { None };
    match state.capture.capture(format, quality, include_image, redaction) {
        Ok(result) => {
            let fg = state.uia.probe();
            let mut header = Map::new();
            header.insert("ok".into(), Value::Bool(true));
            fg.write_into(&mut header);
            header.insert("redacted".into(), Value::Bool(result.redaction_applied));
            header.insert("redaction".into(), json!({
                "requested": redaction_requested,
                "applied": result.redaction_applied,
                "rects": rect::rects_json(&result.redaction_rects),
                "fingerprint": result.redaction_fingerprint,
                "passwordScan": password_scan,
                "passwordRects": password_rects_count,
            }));
            header.insert("width".into(), json!(result.width));
            header.insert("height".into(), json!(result.height));
            header.insert("format".into(), json!(result.format));
            header.insert("mimeType".into(), json!(result.mime));
            header.insert("quality".into(), json!(result.quality));
            header.insert("encodedBytes".into(), json!(result.payload_bytes));
            header.insert("screenHash".into(), json!(result.screen_hash));
            header.insert("frameId".into(), json!(result.frame_id));
            header.insert("changed".into(), json!(result.changed));
            header.insert("dirtyRects".into(), rect::rects_json(&result.dirty));
            header.insert("screen".into(), json!({ "width": w, "height": h, "scale": scale }));
            header.insert("cursor".into(), json!({ "x": cursor.0, "y": cursor.1 }));
            header.insert("source".into(), json!(result.source));
            header.insert("cached".into(), json!(result.cached));
            header.insert("includeImage".into(), json!(result.include_image));
            header.insert("hasPayload".into(), json!(result.has_payload));
            header.insert("payloadBytes".into(), json!(result.payload_bytes));
            header.insert("captureMs".into(), json!(result.capture_ms));
            header.insert("encodeMs".into(), json!(result.encode_ms));
            header.insert("totalMs".into(), json!(result.total_ms));
            header.insert("session".into(), info.to_json());
            header.insert("ms".into(), json!(ms(started)));
            (Value::Object(header), result.payload)
        }
        Err(err) => error_response(err, json!({ "session": info.to_json() })),
    }
}

/// Local colour reflex: scan the freshest desktop frame (no JPEG encoding) for a target colour
/// in Rust and return the matching cluster centroids. The agent's reflex loop calls this and
/// clicks locally without a VLM round trip.
fn handle_find_color(request: &Value, state: &mut HelperState, started: Instant) -> (Value, Option<Vec<u8>>) {
    let info = match session_guard() {
        Ok(info) => info,
        Err(resp) => return resp,
    };
    let query = match reflex::ColorQuery::from_json(request) {
        Ok(query) => query,
        Err(err) => return error_response(err, json!({ "session": info.to_json() })),
    };
    // Reuse the capture path with includeImage=false: DXGI/GDI grab + frame hash/cache update,
    // no WIC encoding. A probe-consumed frame is preserved and a cached frame reused when the
    // desktop did not change, so repeated reflex scans pay only the pixel grab + scan.
    let captured = match state.capture.capture("jpeg", 75, false, None) {
        Ok(result) => result,
        Err(err) => return error_response(err, json!({ "session": info.to_json() })),
    };
    let (scan, scan_ms) = {
        let Some((pixels, width, height)) = state.capture.scan_pixels() else {
            return error_response(
                HelperError::new("GUI_CAPTURE_FAILED", "no frame is available for a colour scan"),
                json!({ "session": info.to_json() }),
            );
        };
        let scan_started = Instant::now();
        match reflex::find_color_in_bgra(pixels, width, height, &query) {
            Ok(scan) => (scan, ms(scan_started)),
            Err(err) => return error_response(err, json!({ "session": info.to_json() })),
        }
    };
    let fg = state.uia.probe();
    let matches: Vec<Value> = scan
        .matches
        .iter()
        .map(|m| {
            json!({
                "x": m.x,
                "y": m.y,
                "pixels": m.pixels,
                "bbox": { "x": m.bbox.x, "y": m.bbox.y, "width": m.bbox.width, "height": m.bbox.height },
            })
        })
        .collect();
    let mut obj = Map::new();
    obj.insert("ok".into(), Value::Bool(true));
    obj.insert("found".into(), Value::Bool(!scan.matches.is_empty()));
    obj.insert("matches".into(), Value::Array(matches));
    obj.insert("frameId".into(), Value::String(captured.frame_id));
    obj.insert("screenHash".into(), Value::String(captured.screen_hash));
    obj.insert("changed".into(), Value::Bool(captured.changed));
    obj.insert("source".into(), Value::String(captured.source.to_string()));
    obj.insert("width".into(), json!(captured.width));
    obj.insert("height".into(), json!(captured.height));
    obj.insert("scanMs".into(), json!(scan_ms));
    obj.insert("sampledPixels".into(), json!(scan.sampled));
    obj.insert("matchedPixels".into(), json!(scan.matched_pixels));
    obj.insert("stride".into(), json!(query.stride));
    obj.insert("clusterRadius".into(), json!(query.cluster_radius));
    fg.write_into(&mut obj);
    obj.insert("session".into(), info.to_json());
    obj.insert("ms".into(), json!(ms(started)));
    (Value::Object(obj), None)
}

/// Local UIA reflex: find visible, enabled controls in the foreground window by name and/or
/// control type. Returns control centers/rects and an `isPassword` flag, never a control value.
fn handle_uia_find(request: &Value, state: &mut HelperState, started: Instant) -> (Value, Option<Vec<u8>>) {
    let info = match session_guard() {
        Ok(info) => info,
        Err(resp) => return resp,
    };
    lease_refresh_if_active();
    let query = match reflex::UiaQuery::from_json(request) {
        Ok(query) => query,
        Err(err) => return error_response(err, json!({ "session": info.to_json() })),
    };
    let scan_started = Instant::now();
    match state.uia.find(&query) {
        Ok(found) => {
            let scan_ms = ms(scan_started);
            let matches: Vec<Value> = found
                .matches
                .iter()
                .map(|m| {
                    json!({
                        "name": m.name,
                        "controlType": m.control_type,
                        "x": m.x,
                        "y": m.y,
                        "width": m.width,
                        "height": m.height,
                        "centerX": m.center_x,
                        "centerY": m.center_y,
                        "enabled": m.enabled,
                        "isPassword": m.is_password,
                    })
                })
                .collect();
            let mut obj = Map::new();
            obj.insert("ok".into(), Value::Bool(true));
            obj.insert("windowId".into(), Value::String(found.window_id));
            obj.insert("windowTitle".into(), Value::String(found.window_title));
            obj.insert("windowMatched".into(), Value::Bool(found.window_matched));
            obj.insert("matches".into(), Value::Array(matches));
            obj.insert("visited".into(), json!(found.visited));
            obj.insert("scanMs".into(), json!(scan_ms));
            obj.insert("session".into(), info.to_json());
            obj.insert("ms".into(), json!(ms(started)));
            (Value::Object(obj), None)
        }
        Err(err) => error_response(err, json!({ "session": info.to_json() })),
    }
}

/// Compact, secret-safe foreground control summary: visible, enabled interactive controls of the
/// foreground window (control type + name only; password fields masked as `[password]`; a
/// control Value is never read). Bounded in count and bytes so it can sit next to every
/// observation and tell the planner the exact localized control names on turn 1.
fn handle_uia_list(request: &Value, state: &mut HelperState, started: Instant) -> (Value, Option<Vec<u8>>) {
    let info = match session_guard() {
        Ok(info) => info,
        Err(resp) => return resp,
    };
    lease_refresh_if_active();
    let query = match reflex::UiaListQuery::from_json(request) {
        Ok(query) => query,
        Err(err) => return error_response(err, json!({ "session": info.to_json() })),
    };
    let scan_started = Instant::now();
    match state.uia.list(&query) {
        Ok(found) => {
            let scan_ms = ms(scan_started);
            let include_bounds = query.include_bounds;
            let controls: Vec<Value> = found
                .summary
                .controls
                .iter()
                .map(|control| {
                    let mut item = json!({
                        "name": control.name,
                        "controlType": control.control_type,
                        "isPassword": control.is_password,
                    });
                    if include_bounds {
                        if let Some(obj) = item.as_object_mut() {
                            obj.insert("x".into(), json!(control.x));
                            obj.insert("y".into(), json!(control.y));
                            obj.insert("width".into(), json!(control.width));
                            obj.insert("height".into(), json!(control.height));
                        }
                    }
                    item
                })
                .collect();
            let mut obj = Map::new();
            obj.insert("ok".into(), Value::Bool(true));
            obj.insert("windowId".into(), Value::String(found.window_id));
            obj.insert("windowTitle".into(), Value::String(found.window_title));
            obj.insert("windowMatched".into(), Value::Bool(found.window_matched));
            obj.insert("includeBounds".into(), Value::Bool(include_bounds));
            obj.insert("controls".into(), Value::Array(controls));
            obj.insert("count".into(), json!(found.summary.controls.len()));
            obj.insert("total".into(), json!(found.summary.total));
            obj.insert("truncated".into(), Value::Bool(found.summary.truncated));
            obj.insert("visited".into(), json!(found.visited));
            obj.insert("scanMs".into(), json!(scan_ms));
            obj.insert("session".into(), info.to_json());
            obj.insert("ms".into(), json!(ms(started)));
            (Value::Object(obj), None)
        }
        Err(err) => error_response(err, json!({ "session": info.to_json() })),
    }
}

fn handle_action(request: &Value, state: &mut HelperState) -> (Value, Option<Vec<u8>>) {
    let started = Instant::now();
    let info = match session_guard() {
        Ok(info) => info,
        Err(resp) => return resp,
    };
    let actions = match request.get("actions").and_then(|v| v.as_array()) {
        Some(list) => list.clone(),
        None => return error_response(HelperError::new("INVALID_ARGUMENT", "action requires an 'actions' array"), json!({})),
    };
    if actions.is_empty() || actions.len() > 64 {
        return error_response(HelperError::new("INVALID_ARGUMENT", "actions must contain 1-64 items"), json!({}));
    }
    let (w, h, _, _) = uia::screen_info();
    let show_cursor = request.get("showCursor").and_then(|v| v.as_bool()).unwrap_or(state.show_cursor);
    let glide_ms = request
        .get("glideMs")
        .and_then(|v| v.as_u64())
        .map(|v| v.min(cursor_fx::MAX_GLIDE_MS as u64) as u32)
        .unwrap_or(state.glide_ms);
    let click_ripple = request.get("clickRipple").and_then(|v| v.as_bool()).unwrap_or(state.click_ripple);
    let options = input::ExecuteOptions { show_cursor, glide_ms, click_ripple };

    let keep_armed = request.get("keepArmed").and_then(|v| v.as_bool());
    let lease_ms = request.get("leaseMs").and_then(|v| v.as_u64());
    let force_release = keep_armed == Some(false);

    // Paused from the floating bar: do not touch the desktop until the local user presses [재개].
    if interrupt::is_paused() {
        lease_refresh_if_active();
        return paused_response(&info);
    }

    // Local user emergency interrupt (Esc x2 within 1s / physical mouse move): the hooks are armed
    // just for this batch unless a session-wide guard is already held (gui_run) or the caller
    // asked to keep the control session armed across calls (gui_act session lease).
    let already_armed = interrupt::is_armed();
    if keep_armed == Some(true) {
        if !already_armed {
            interrupt::arm_explicit();
        }
        if interrupt::is_armed() && !interrupt::is_triggered() && !interrupt::is_paused() {
            lease_set(lease_ms.unwrap_or(DEFAULT_SESSION_LEASE_MS));
        } else if interrupt::is_triggered() {
            lease_clear();
        }
    } else if !already_armed {
        interrupt::arm_auto();
        if keep_armed.is_none() && lease_active() {
            lease_refresh_if_active();
        }
    } else if keep_armed.is_none() {
        lease_refresh_if_active();
    }
    if show_cursor && !overlay::is_active() && interrupt::is_armed() {
        overlay_show_at_cursor();
    }
    let outcomes = input::execute_actions_with(&actions, (w, h), &options);
    let triggered = interrupt::is_triggered();
    let reason = interrupt::reason();
    let paused = interrupt::is_paused();
    let session_held = lease_active() && !triggered && !force_release;
    // A one-shot (auto-armed) batch cleans up after itself; a held session lease keeps the bar,
    // cursor and Esc×2 guard armed between gui_act / gui_observe calls; a paused bar stays up.
    if !triggered && !paused && !already_armed && !session_held {
        interrupt::disarm();
        overlay::hide();
    }
    let json_outcomes: Vec<Value> = outcomes
        .iter()
        .map(|o| {
            let mut m = Map::new();
            m.insert("index".into(), json!(o.index));
            m.insert("ok".into(), Value::Bool(o.ok));
            m.insert("ms".into(), json!((o.ms * 100.0).round() / 100.0));
            if let Some(err) = &o.error {
                m.insert("error".into(), Value::String(err.clone()));
            }
            Value::Object(m)
        })
        .collect();
    if triggered {
        // The local user took over: release everything held, end the control session and stop the
        // batch without retrying.
        let _ = input::release_all();
        lease_clear();
        let _ = interrupt::disarm();
        overlay::hide();
        let message = format!(
            "The local user interrupted GUI control ({}); the batch was aborted and held inputs were released.",
            reason
        );
        return error_response(
            HelperError::new("GUI_USER_INTERRUPTED", message),
            json!({
                "interrupted": true,
                "reason": reason,
                "outcomes": json_outcomes,
                "totalMs": ms(started),
                "overlay": overlay::status_json(),
                "lease": lease_json(),
                "session": info.to_json(),
            }),
        );
    }
    if paused {
        // Soft pause: a held session lease or session-wide guard keeps the paused bar for
        // [재개] / [중단]; an auto-armed one-shot batch cleans itself up.
        if !already_armed && !session_held {
            interrupt::disarm();
            overlay::hide();
        }
        let message = "The local user paused GUI control from the floating bar; wait for [재개] (resume) and re-observe the screen.".to_string();
        return error_response(
            HelperError::new("GUI_PAUSED", message),
            json!({
                "paused": true,
                "resumeSeq": interrupt::resume_seq(),
                "interrupted": false,
                "reason": "pause_button",
                "outcomes": json_outcomes,
                "totalMs": ms(started),
                "overlay": overlay::status_json(),
                "lease": lease_json(),
                "session": info.to_json(),
            }),
        );
    }
    if force_release {
        lease_clear();
        let _ = interrupt::disarm();
        overlay::hide();
    } else if session_held {
        lease_refresh_if_active();
    }
    (
        json!({
            "ok": true,
            "outcomes": json_outcomes,
            "interrupted": false,
            "totalMs": ms(started),
            "overlay": overlay::status_json(),
            "lease": lease_json(),
            "session": info.to_json(),
        }),
        None,
    )
}

// ---------------------------------------------------------------------------
// --bench
// ---------------------------------------------------------------------------

fn percentile(values: &mut [f64], p: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((values.len() as f64 - 1.0) * p).round() as usize;
    (values[idx.min(values.len() - 1)] * 100.0).round() / 100.0
}

fn stats(values: &mut Vec<f64>) -> Value {
    let p50 = percentile(values, 0.5);
    let p95 = percentile(values, 0.95);
    json!({ "p50": p50, "p95": p95, "n": values.len() })
}

fn run_bench(iterations: usize) -> Value {
    let info = session::check();
    if let Err(err) = info.ensure_interactive() {
        return json!({ "ok": false, "error": { "code": err.code, "message": err.message }, "session": info.to_json() });
    }
    let (w, h, scale, cursor) = uia::screen_info();
    let mut state = HelperState::default();

    let mut probe_ms = Vec::new();
    let mut capture_ms = Vec::new();
    let mut encode_ms = Vec::new();
    let mut capture_total_ms = Vec::new();
    let mut unchanged_ms = Vec::new();
    let mut jpeg_bytes = Vec::new();
    let mut action_ms = Vec::new();
    let mut source = String::from("unknown");

    for _ in 0..iterations {
        state.uia.probe();
        let t = Instant::now();
        let _ = state.uia.probe();
        probe_ms.push(t.elapsed().as_secs_f64() * 1000.0);

        let t = Instant::now();
        match state.capture.capture("jpeg", 75, true, None) {
            Ok(result) => {
                capture_ms.push(result.capture_ms);
                encode_ms.push(result.encode_ms);
                capture_total_ms.push(t.elapsed().as_secs_f64() * 1000.0);
                jpeg_bytes.push(result.payload_bytes as f64);
                source = result.source.to_string();
            }
            Err(err) => {
                return json!({ "ok": false, "error": { "code": err.code, "message": err.message } });
            }
        }
        let t = Instant::now();
        if let Ok(result) = state.capture.capture("jpeg", 75, true, None) {
            unchanged_ms.push(t.elapsed().as_secs_f64() * 1000.0);
            if result.changed {
                // A changed screen is a fresh capture, not the unchanged fast path.
                unchanged_ms.pop();
            }
        }
        // Input round trip: move the pointer to where it already is via SendInput.
        let t = Instant::now();
        let moved = input::execute_actions(&[json!({ "type": "move", "x": cursor.0, "y": cursor.1 })], (w, h));
        if moved.iter().all(|o| o.ok) {
            action_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        }
    }

    json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "protocol": PROTOCOL_VERSION,
        "iterations": iterations,
        "screen": { "width": w, "height": h, "scale": scale },
        "source": source,
        "probeMs": stats(&mut probe_ms),
        "captureMs": stats(&mut capture_ms),
        "encodeMs": stats(&mut encode_ms),
        "captureTotalMs": stats(&mut capture_total_ms),
        "unchangedCaptureMs": stats(&mut unchanged_ms),
        "jpegBytes": stats(&mut jpeg_bytes),
        "actionMoveMs": stats(&mut action_ms),
    })
}

#[cfg(test)]
mod lease_tests {
    use super::*;

    #[test]
    fn session_lease_set_clamps_refreshes_and_clears() {
        lease_clear();
        assert!(!lease_active());
        assert_eq!(lease_remaining_ms(), 0);
        lease_set(45_000);
        assert!(lease_active());
        let remaining = lease_remaining_ms();
        assert!(remaining <= 45_000 && remaining > 40_000, "remaining={remaining}");
        lease_set(10);
        assert!(lease_remaining_ms() <= MIN_SESSION_LEASE_MS);
        lease_set(10_000_000);
        assert!(lease_remaining_ms() <= MAX_SESSION_LEASE_MS);
        lease_clear();
        assert!(!lease_active());
        assert_eq!(lease_remaining_ms(), 0);
    }
}
