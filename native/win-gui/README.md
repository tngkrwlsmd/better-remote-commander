# brc-gui-helper (native Windows GUI helper)

Rust stdio helper that gives the BRC agent low-latency screen capture and input on Windows without
npm / `computer-use-mcp`. Built with the static MSVC CRT (`-C target-feature=+crt-static`), so the
binary has **no `vcruntime140.dll` / `msvcp140.dll` / `ucrtbase.dll` dependency** and runs on a
plain Windows machine.

## Build

```powershell
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo test --locked --manifest-path native/win-gui/Cargo.toml
cargo build --release --locked --manifest-path native/win-gui/Cargo.toml --target x86_64-pc-windows-msvc
copy native\win-gui\target\x86_64-pc-windows-msvc\release\brc-gui-helper.exe packages\agent\dist\native\win32-x64\
node scripts/check-helper-imports.mjs packages/agent/dist/native/win32-x64/brc-gui-helper.exe
```

CI runs the same steps in the `windows-latest` job. Linux/macOS builds skip the helper and keep the
`computer-use-mcp` compatibility driver.

## CLI

- `brc-gui-helper --version` → `brc-gui-helper <version> (protocol 1)`
- `brc-gui-helper --bench [n]` → JSON timing summary (probe / capture / encode / unchanged capture /
  SendInput move round trip, p50 and p95 in ms), used to measure real timings on a Windows desktop.
- no arguments → serve the stdio protocol until stdin closes.

## Stdio protocol (protocol 1)

Requests and responses are little-endian length-prefixed:

```
request:  [u32 LE header_len][UTF-8 JSON]
response: [u32 LE header_len][UTF-8 JSON header][u8 hasPayload][payload bytes]
```

The response header carries `payloadBytes`; when `hasPayload` is 1 exactly that many bytes follow
(the JPEG/PNG frame for `capture`). Requests are handled one at a time in order. Errors are
`{"ok":false,"error":{"code":"...","message":"..."}}`.

### Commands

| `cmd` | Request fields | Response |
| --- | --- | --- |
| `status` | — | `version`, `protocol`, `session{sessionId,activeConsoleSessionId,interactive,desktopAccessible,reason}`, `screen{width,height,scale}`, `cursor` |
| `probe` | — | `windowId` (foreground hwnd), `windowTitle`, `windowRect`, `pid`, `screen`, `cursor`, `isPassword` (UIA `UIA_IsPasswordPropertyId` on the focused element), `isPasswordKnown`, `changed` (a pending DXGI frame was consumed; it is kept for the next `capture()`, nullable), `frameId`/`screenHash` of the last captured frame, `session`, `ms` |
| `capture` | `format` (`jpeg` default, `png`), `quality` (1-100, default 75), `includeImage` (default true) | `width`, `height`, `mimeType`, `encodedBytes`, `screenHash`, `frameId` (`f_<sha256[..16]>` of the cursor-free desktop pixels), `changed`, `dirtyRects`, `source` (`dxgi` or `gdi`), `cached`, `captureMs`, `encodeMs`, `totalMs`, window/session fields + JPEG/PNG payload |
| `action` | `actions` (1-64 structured actions from `GuiActionSchema`), optional `showCursor` (bool), `glideMs` (0-1000), `clickRipple` (bool) | `outcomes[{index, ok, ms, error?}]`, `interrupted`, `totalMs`, `overlay`; on local takeover `ok:false` with `error.code = GUI_USER_INTERRUPTED`, `interrupted:true`, `reason` (`esc_double` / `mouse_move` / `user_button`) and the partial `outcomes`; on `[일시정지]` `ok:false` with `error.code = GUI_PAUSED`, `paused:true`, `resumeSeq` and the partial `outcomes` |
| `release_all` | — | `released` (number of key/mouse-up events sent); hides the overlay unless paused (the paused bar stays up for `[재개]` / `[중단]`) |
| `options` | optional `showCursor`, `clickRipple`, `glideMs` | current `options{showCursor, clickRipple, glideMs}`, the interrupt guard status and `overlay` |
| `interrupt_arm` | — | `armed`, `explicit`, `triggered`, `reason`, `paused`, `resumeSeq`, `available`, `escWindowMs`, `mouseDeadzonePx`, `note`, `overlay{cursorVisible, controlBarVisible, barState, excludeFromCapture}`. With `showCursor` on it also shows the persistent AI cursor and the control bar |
| `interrupt_disarm` | — | same fields after unhooking (`triggered`/`reason` keep the last takeover until the next arm); hides the overlay |
| `interrupt_status` | — | same fields without changing anything |
| `find_color` | `rgb` `[r,g,b]` (0-255, required), optional `tolerance` (0-255, default 24, Euclidean RGB distance), `roi` (`{x,y,width,height}`, clipped to the frame), `minPixels` (default 4), `clusterRadius` (1-128, default 8), `prefer` (`largest` default / `nearest_center` / `first`), `maxResults` (1-32, default 5), `stride` (1-2, default 1) | `found`, `matches[{x,y,pixels,bbox}]` (cluster centroid = rounded pixel average), `frameId`, `screenHash`, `changed`, `source`, `width`, `height`, `scanMs`, `sampledPixels`, `matchedPixels`, plus the foreground window fields (`windowId`, `windowTitle`, `isPassword`, `isPasswordKnown`) |
| `uia_find` | `name` (1-256 chars, case-insensitive; `exact: true` for whole-name equality only), `controlType` (e.g. `Button`, `Edit`, or numeric UIA control type id), optional `windowId` (pinned foreground hwnd; a different foreground window returns `windowMatched: false` with no matches), `maxResults` (1-20, default 5); at least one of `name` / `controlType` is required | `windowId`, `windowTitle`, `windowMatched`, `matches[{name, controlType, x, y, width, height, centerX, centerY, enabled, isPassword}]`, `visited`, `scanMs`. Only visible, enabled controls with non-empty bounds are returned. With `exact: false` matches are strictly ranked: exact name (ordinal before case-insensitive) → prefix → substring, ties on shorter names, interactive control type, then top-to-bottom / left-to-right. A control's Value is never read; password fields are only flagged `isPassword: true` |
| `uia_list` | optional `windowId` (pinned foreground hwnd; a different foreground window returns `windowMatched: false` with no controls), `maxControls` (1-64, default 40) | `windowId`, `windowTitle`, `windowMatched`, `controls[{name, controlType, isPassword}]`, `count`, `total`, `truncated`, `visited`, `scanMs`. Bounded (count and 4 KiB bytes) summary of visible, enabled interactive controls of the foreground window (deduplicated, top-to-bottom / left-to-right); password fields are masked as `[password]` and a control's Value is never read |

`action` types: `click` (x, y, button), `double_click`, `move`, `drag` (fromX/fromY/toX/toY),
`scroll` (direction, amount, optional x/y), `type` (Unicode via `KEYEVENTF_UNICODE`), `key`
(`ctrl+c`, `enter`, `alt+f4`, ... scan-code keys via `SendInput`), `wait` (ms).

`status` additionally reports `options{showCursor, glideMs, clickRipple}`, the `interrupt` guard
status (including `paused` / `resumeSeq` / `overlay`) and `overlay`.

## Behaviour notes

- **Local reflex primitives (Phase 4)**: `find_color` and `uia_find` back the agent's hybrid
  reflex lines (`CLICK_COLOR` / `CLICK_UIA`) so repeated clicks on a same-coloured target or a
  standard control happen entirely inside the helper without a VLM round trip.
  - `find_color` refreshes the desktop frame through the same DXGI/GDI capture path with
    `includeImage=false` (no WIC encoding; a probe-consumed frame is preserved and an unchanged
    desktop reuses the cached frame), then scans the BGRA pixels in Rust: matching pixels
    (Euclidean RGB distance ≤ `tolerance`) are bucketed into `clusterRadius` grid cells that are
    8-connected-merged, so a blob spanning several cells is one cluster while separate blobs stay
    separate; clusters below `minPixels` are dropped and the rest are ordered by `prefer`.
  - `uia_find` walks visible, enabled UIA descendants of the foreground window (at most 2000
    elements per call), filters by name / control type and returns control centers ranked with
    exact-name priority (an exact "더하기" outranks "메모리 값 더하기"). `uia_list` uses the same
    walk to return a bounded, secret-safe interactive control summary used next to observations
    and in `CLICK_UIA [not_found]` feedback. The pure matcher, summary and colour scan live in
    `src/reflex.rs` and are unit-tested on every OS.

- **Session guard**: `status` reports `interactive` / `desktopAccessible`; every other command fails
  with `GUI_NEEDS_USER` when the helper runs in session 0, in a session whose WTS connect state is
  not `WTSActive` (for example a disconnected Remote Desktop session), or while the input desktop
  is locked/secure. An active Remote Desktop session counts as interactive even when the physical
  console sits at the logon screen.
- **Capture**: DXGI Desktop Duplication (`AcquireNextFrame(0)`), hashed over cursor-free BGRA
  pixels; when DXGI is unavailable/fails it falls back to GDI `BitBlt`, and an unchanged frame
  returns the cached encoding. WIC writes the JPEG/PNG from a BGR24 conversion of the frame.
  **Probe frame preservation**: `probe` peeks with `AcquireNextFrame(0)`; the frame it consumes
  is copied into a pending slot (`ConsumedFrames`) that the next `capture` takes first, so
  `probe() → changed:true` followed by `capture()` always returns the new frame instead of the
  stale pre-change cache.
  **First-frame black guard**: right after `DuplicateOutput` Windows 11 can return an all-zero
  first frame; the helper detects it (`is_black_frame`), discards it and waits up to 120 ms once for
  a real frame. If none arrives (static desktop) or it is still black, that capture uses GDI
  `BitBlt` while the duplicator stays alive so the next desktop change resumes DXGI capture.
- **Persistent AI cursor + floating control bar (on by default)**: `showCursor` defaults to ON so
  anyone watching the screen always sees the AI. While a session is armed (`interrupt_arm`, held by
  `gui_run`) or an action batch runs with `showCursor`, one overlay thread (`brc-overlay`) shows two
  layered windows:
  - the **AI cursor** — a sleek rounded arrow (teal gradient `#22a59b` → `#16746d`, brand teal
    `#1c8a82` between, crisp 1.5 px white border, soft Gaussian drop shadow — no halo while idle)
    that follows every injected `move` / `click` / `drag` / `scroll` coordinate (glide steps
    included), stays visible between actions and plays a ~280 ms cubic ease-out expanding thin
    ripple ring (alpha 0.65 → 0) on click. It is a 32-bit **premultiplied
    alpha** layered window (`UpdateLayeredWindow` + `ULW_ALPHA` + `BLENDFUNCTION AC_SRC_ALPHA`
    from a top-down 32bpp DIBSection) instead of a GDI color key, so every edge is anti-aliased
    with a 4× supersampled pure-Rust software rasterizer (`src/cursor_raster.rs`, no extra crates,
    static CRT kept). `WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW |
    WS_EX_NOACTIVATE`: click-through, never activates, never takes focus; the fallback click ripple
    window (when no persistent cursor is shown) uses the same renderer and layered alpha path;
    preview sheet: `cargo run --release --example cursor_preview -- brc-ai-cursor-preview.png`;
  - the **control bar** anchored top-center of the primary monitor (scaled by DPI), non-activating
    (`WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`), clickable only on its
    two buttons (`WM_NCHITTEST` → `HTTRANSPARENT` everywhere else, `WM_MOUSEACTIVATE` →
    `MA_NOACTIVATE`):
    - active: `AI 제어 중 · Esc×2  [일시정지] [중단]`
    - paused: `일시정지됨  [재개] [중단]`
  Both call `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` (best effort, Windows 10 2004+; the
  error is ignored on older builds) so the helper's own DXGI/GDI screenshots never contain the AI
  cursor or the bar while a human watching the monitor/RDP session sees both.
  `BRC_GUI_SHOW_CURSOR=0` or `showCursor:false` turns the overlay, glide (default ~150 ms, `glideMs`
  / `BRC_GUI_CURSOR_GLIDE_MS`, 0 = instant) and click ring completely off for benchmark mode
  (instant `SendInput` jumps, no overlay thread or window created).
  Injected input never presses bar buttons: every injected mouse event carries
  `dwExtraInfo = INJECTED_EXTRA_INFO` and the bar ignores clicks while a `SendInput` is in flight.
- **Floating bar pause / resume / hard stop**: `[일시정지]` puts the helper into a soft `paused`
  state (separate from the hard stop `triggered`), calls `release_all` immediately, hides the AI
  cursor and leaves the bar in `일시정지됨 [재개] [중단]`; running/next actions answer `GUI_PAUSED`.
  `[재개]` clears `paused`, increments `resumeSeq`, re-seeds the physical mouse origin (so pointer
  movement while paused never counts as a takeover), re-shows the AI cursor and restores the active
  bar. `[중단]` is the same hard stop as `Esc`×2 (`reason: "user_button"`) from either state:
  releases inputs and hides both windows.
- **Local emergency interrupt / takeover**: while an action batch or an explicitly armed session
  (`interrupt_arm`, held by `gui_run`) is active, a watcher thread installs `WH_KEYBOARD_LL` and
  `WH_MOUSE_LL` and unhooks them right after. Physical **`Esc` pressed twice within 1 second**
  (held-key auto-repeat ignored) or **physical mouse movement beyond a 12 px deadzone** from the
  armed cursor position aborts the current action/batch, releases all held inputs
  (`release_all`), hides the overlay and answers `GUI_USER_INTERRUPTED` (`reason`: `esc_double` /
  `mouse_move` / `user_button`). While the floating bar is visible a physical mouse move past the
  deadzone defers the takeover for a short grace window (refreshed while moving, capped at 2 s) and
  is cancelled once the pointer reaches the bar or a bar button is clicked, so the user can reach
  `[일시정지]` / `[중단]` with the mouse; while paused, physical mouse movement never triggers.
  Injected input from the helper itself (`LLKHF_INJECTED` / `LLMHF_INJECTED`) is ignored, so the
  agent never interrupts itself.
- **Input**: `SendInput` with scan codes (`KEYEVENTF_SCANCODE`) and Unicode typing; `release_all`
  sweeps key-up events for every virtual key plus mouse buttons, so keys held by a crashed previous
  helper are released too.
- **No network**, no shell, no child processes. Logs go to stderr only; stdout is protocol frames.

The TypeScript client is `packages/agent/src/runtime/gui-drivers/windows-native-driver.ts`
(spawns the helper lazily, restarts it after a crash, kills it on timeout and sweeps inputs).
