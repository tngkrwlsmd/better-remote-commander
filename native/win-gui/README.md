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
| `action` | `actions` (1-64 structured actions from `GuiActionSchema`) | `outcomes[{index, ok, ms, error?}]`, `totalMs` |
| `release_all` | — | `released` (number of key/mouse-up events sent) |

`action` types: `click` (x, y, button), `double_click`, `move`, `drag` (fromX/fromY/toX/toY),
`scroll` (direction, amount, optional x/y), `type` (Unicode via `KEYEVENTF_UNICODE`), `key`
(`ctrl+c`, `enter`, `alt+f4`, ... scan-code keys via `SendInput`), `wait` (ms).

## Behaviour notes

- **Session guard**: `status` reports `interactive` / `desktopAccessible`; every other command fails
  with `GUI_NEEDS_USER` when the helper runs in session 0, in a session whose WTS connect state is
  not `WTSActive` (for example a disconnected Remote Desktop session), or while the input desktop
  is locked/secure. An active Remote Desktop session counts as interactive even when the physical
  console sits at the logon screen.
- **Capture**: DXGI Desktop Duplication (`AcquireNextFrame(0)`), hashed over cursor-free BGRA
  pixels; when DXGI is unavailable/fails it falls back to GDI `BitBlt`, and an unchanged frame
  returns the cached encoding. WIC writes the JPEG/PNG from a BGR24 conversion of the frame.
- **Input**: `SendInput` with scan codes (`KEYEVENTF_SCANCODE`) and Unicode typing; `release_all`
  sweeps key-up events for every virtual key plus mouse buttons, so keys held by a crashed previous
  helper are released too.
- **No network**, no shell, no child processes. Logs go to stderr only; stdout is protocol frames.

The TypeScript client is `packages/agent/src/runtime/gui-drivers/windows-native-driver.ts`
(spawns the helper lazily, restarts it after a crash, kills it on timeout and sweeps inputs).
