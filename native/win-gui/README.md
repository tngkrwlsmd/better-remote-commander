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
| `probe` | — | `windowId` (foreground hwnd), `windowTitle`, `windowRect`, `pid`, `screen`, `cursor`, `isPassword` (UIA `UIA_IsPasswordPropertyId` on the focused element), `isPasswordKnown`, `changed` (DXGI dirty metadata since last capture, nullable), `frameId`/`screenHash` of the last captured frame, `session`, `ms` |
| `capture` | `format` (`jpeg` default, `png`), `quality` (1-100, default 75), `includeImage` (default true) | `width`, `height`, `mimeType`, `encodedBytes`, `screenHash`, `frameId` (`f_<sha256[..16]>` of the cursor-free desktop pixels), `changed`, `dirtyRects`, `source` (`dxgi` or `gdi`), `cached`, `captureMs`, `encodeMs`, `totalMs`, window/session fields + JPEG/PNG payload |
| `action` | `actions` (1-64 structured actions from `GuiActionSchema`), optional `showCursor` (bool), `glideMs` (0-1000), `clickRipple` (bool) | `outcomes[{index, ok, ms, error?}]`, `interrupted`, `totalMs`; on local takeover `ok:false` with `error.code = GUI_USER_INTERRUPTED`, `interrupted:true`, `reason` (`esc_double` / `mouse_move`) and the partial `outcomes` |
| `release_all` | — | `released` (number of key/mouse-up events sent) |
| `options` | optional `showCursor`, `clickRipple`, `glideMs` | current `options{showCursor, clickRipple, glideMs}` and the interrupt guard status |
| `interrupt_arm` | — | `armed`, `explicit`, `triggered`, `reason`, `available`, `escWindowMs`, `mouseDeadzonePx`, `note` |
| `interrupt_disarm` | — | same fields after unhooking (`triggered`/`reason` keep the last takeover until the next arm) |
| `interrupt_status` | — | same fields without changing anything |

`action` types: `click` (x, y, button), `double_click`, `move`, `drag` (fromX/fromY/toX/toY),
`scroll` (direction, amount, optional x/y), `type` (Unicode via `KEYEVENTF_UNICODE`), `key`
(`ctrl+c`, `enter`, `alt+f4`, ... scan-code keys via `SendInput`), `wait` (ms).

`status` additionally reports `options{showCursor, glideMs, clickRipple}` and the `interrupt` guard
status.

## Behaviour notes

- **Session guard**: `status` reports `interactive` / `desktopAccessible`; every other command fails
  with `GUI_NEEDS_USER` when the helper runs in session 0, in a session whose WTS connect state is
  not `WTSActive` (for example a disconnected Remote Desktop session), or while the input desktop
  is locked/secure. An active Remote Desktop session counts as interactive even when the physical
  console sits at the logon screen.
- **Capture**: DXGI Desktop Duplication (`AcquireNextFrame(0)`), hashed over cursor-free BGRA
  pixels; when DXGI is unavailable/fails it falls back to GDI `BitBlt`, and an unchanged frame
  returns the cached encoding. WIC writes the JPEG/PNG from a BGR24 conversion of the frame.
  **First-frame black guard**: right after `DuplicateOutput` Windows 11 can return an all-zero
  first frame; the helper detects it (`is_black_frame`), discards it and waits up to 120 ms once for
  a real frame. If none arrives (static desktop) or it is still black, that capture uses GDI
  `BitBlt` while the duplicator stays alive so the next desktop change resumes DXGI capture.
- **Visible cursor (opt-in)**: off by default for maximum speed (instant `SendInput` jumps).
  `BRC_GUI_SHOW_CURSOR=1` (or `showCursor: true` on an `action` request / `options` command) turns
  on an eased cursor glide (~150 ms, `glideMs` / `BRC_GUI_CURSOR_GLIDE_MS`, 0 = instant) and a
  tiny click-through, topmost, non-activating translucent ring at click coordinates
  (`WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`, shown
  ~260 ms on its own short-lived thread). It never steals focus, never blocks input and is not
  created at all when disabled, so DXGI capture and benchmarks are untouched.
- **Local emergency interrupt / takeover**: while an action batch or an explicitly armed session
  (`interrupt_arm`, held by `gui_run`) is active, a watcher thread installs `WH_KEYBOARD_LL` and
  `WH_MOUSE_LL` and unhooks them right after. Physical **`Esc` pressed twice within 1 second**
  (held-key auto-repeat ignored) or **physical mouse movement beyond a 12 px deadzone** from the
  armed cursor position aborts the current action/batch, releases all held inputs
  (`release_all`) and answers `GUI_USER_INTERRUPTED` (`reason`: `esc_double` / `mouse_move`).
  Injected input from the helper itself (`LLKHF_INJECTED` / `LLMHF_INJECTED`) is ignored, so the
  agent never interrupts itself.
- **Input**: `SendInput` with scan codes (`KEYEVENTF_SCANCODE`) and Unicode typing; `release_all`
  sweeps key-up events for every virtual key plus mouse buttons, so keys held by a crashed previous
  helper are released too.
- **No network**, no shell, no child processes. Logs go to stderr only; stdout is protocol frames.

The TypeScript client is `packages/agent/src/runtime/gui-drivers/windows-native-driver.ts`
(spawns the helper lazily, restarts it after a crash, kills it on timeout and sweeps inputs).
