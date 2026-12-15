# KORG PC I/F Windows driver (KORGSMDN.DRV) — reverse engineering notes

Analysis of `95thruNT/KORGSMDN.DRV` (identical copy ships as
`95thruNT/NT/KORGSMDN.DRV`): the Windows NT/2000 MME `.DRV` module Korg shipped
for the serial "PC I/F" (NS5R etc.). The on-wire protocol it implements is
extracted into [`serial-protocol.md`](serial-protocol.md); this file documents
the driver itself.

Method: static analysis only — initial pass in Ghidra (project
`ghidra/korg-driver`, program `KORGSMDN.DRV`, image base `0x69F00000`, x86
PE32), full verification pass against the raw binary with radare2, and a
decompiler re-verification pass on 2026-12-15 with GhidraMCP 7.1.0 (the
decompiler works again; see AGENTS.md). The re-verification pass corrected
several readings of the radare2 pass — most notably the `IsMessageEnabled`
argument roles (§ MIDI OUT transmit path) and the sysex-interruption /
F3–F6 behaviour (§ MIDI IN receive path). Where this file and the
radare2-era notes disagree, the decompiled code wins. All function names
below are analysis names applied in that project (addresses are the ground
truth). Notification/message constants were cross-checked against mingw-w64
`mmsyscom.h`/`mmeapi.h`.

## File identity & installation

- PE32 (i386) DLL, image base `0x69F00000`, ~33 KB, 76 functions.
- Exports: `DriverProc` @0x69f01970, `midMessage` @0x69f02690,
  `modMessage` @0x69f02840, `entry` (DllMain) @0x69f01a30.
- DllMain (`entry`) calls `InitDriver` @0x69f012d0 on attach.
- Registered via `OEMSETUP.INF`: `korgsmdn = 1:korgsmdn.drv, "midi",
  "KORG PC I/F MIDI Driver for Windows NT"` — i.e. a multimedia driver in the
  `midi` .drv category (loaded by WINMM/mmdrv the classic MME way).
- Setup dialog title (screenshot `95thruNT/IMAGES/IMAGE7.GIF`):
  **"KORG PC I/F NT Driver 1.31"**.
- 16-bit Win 3.1 / DOS equivalents live in `95thruNT/ME/`
  (`KORGSMD1.DRV`, `KORGSMV1.386`) — not yet analyzed; they are the likely next
  RE target (they additionally document the protocol for Windows 3.1 and may
  contain the framing logic in plain 16-bit code).

## Registry state

HKCU, key `Software\KORG\KORG PC I/F MIDI Driver` (created if absent), both
values DWORD:

| Value | Cached in | Notes |
|---|---|---|
| `COM` | word @0x69f05000 | default `0xFFFF`; forced to 1 if not in 1–4; written back to the registry on load |
| `Messages` | word @0x69f0501c | static default `0x7E7F`; bit 8 (`0x100`) = "Independent Synth / MIDI Out" flag, bits 1–6 = per-category enables for devices 0/1, bits 9–14 = per-category enables for devices 2/3 (see § Setup dialog and § MIDI OUT transmit path) |

Read at `InitDriver` time and whenever the setup dialog saves; both are also
written back by `InitDriver` on load.

## Device model

Device-name pointer table @0x69f04000:

| idx | Name |
|---|---|
| 0 | `KORG PC I/F MIDI Port` |
| 1 | `KORG PC I/F Default MIDI` |
| 2 | `KORG PC I/F MIDI Out` |
| 3 | `KORG PC I/F Synth-A` |
| 4 | `KORG PC I/F Synth-B` |

- **MIDI IN: exactly 1 device** (`GetDeviceCount` @0x69f03640; always name[0]).
- **MIDI OUT: 1 device** normally — dev 0 with szPname = name[0], i.e. it
  carries the same display name as the IN port ("KORG PC I/F MIDI Port") — or
  **4 devices** when the `Messages` word has bit `0x100` ("Independent Synth /
  MIDI Out"): the szPname index becomes `dev + 1`, so dev 0..3 are named
  "Default MIDI", "MIDI Out", "Synth-A", "Synth-B". [confirmed] (The dev→framing
  split is fixed in the write path regardless of the flag: dev 0/1 `FF`-framed,
  dev 2/3 raw — see [`serial-protocol.md`](serial-protocol.md).)
- Device caps (`FillDeviceCaps` @0x69f01aa0): both IN and OUT write a
  template with `cbStruct = 0x37`, `dw4 = 0x11F`; the only difference is the
  word at offset +2: `2` for MIDI IN, `1` for MIDI OUT. Names are taken from
  the table above.

## Module globals

| Addr | Meaning |
|---|---|
| 0x69f04040 | critical section (init/deleted with the module heap) |
| 0x69f04058 | module instance (`HINSTANCE` from `DllMain`) |
| 0x69f0405c | module heap (`HeapCreate(0, 0x320, 0)`) |
| 0x69f05000 | COM port number (1–4) |
| 0x69f05004 | byte bitmask: COM1–COM4 present (probed via `CreateFileW("COM%d", 0)` in `InitDriver`) |
| 0x69f05008 | Shared serial handle (`HANDLE`; −1 = not open) |
| 0x69f0500c | Refcount (word) for the shared serial handle |
| 0x69f05010 | Last device index written to the wire (`F5 <dev>` cache; `0xFFFF` initially, so the first write always selects) |
| 0x69f0501c | `Messages` filter word (bit 8 = Independent; bits 1–6 / 9–14 = per-category enables for devices 0/1 and 2/3, see § Setup dialog) |
| 0x69f0501f[type+dev] | byte per (type, device) pair, 1 = currently open (shared handle re-attach without refcount bump if already set) |
| 0x69f05028 | Heap that owns the shared-serial bookkeeping |

## Driver entry points & dispatch

### DriverProc @0x69f01970

`switch (msg)` cases 1–9 — module-level `DRV_*` plumbing. Every case just
`return 1` except case 7, which opens the setup dialog
(`ShowSetupDialog` @0x69f01950 → `DialogBoxParamW` on dialog template resource
#100 with `SetupDialogProc` @0x69f014e0). Unknown messages fall through to
`DefDriverProc`. The mapping is the published one: 1–6 = `DRV_LOAD`…`DRV_FREE`
(no-ops), 7 = `DRV_CONFIGURE` (opens the dialog), 8 = `DRV_QUERYCONFIGURE`
(returns 1: "has a configuration dialog"), 9 = `DRV_INSTALL`. The earlier
[open] doubt about the mapping is resolved — cases 7/8 behave exactly as
`DRV_CONFIGURE`/`DRV_QUERYCONFIGURE` should.

### modMessage @0x69f02840 (MIDI OUT driver messages)

Dispatches `msg` 1..9 via jump table @0x69f029c0 — the classic `MODM_*`
numbering:

| msg | Name | Behaviour |
|---|---|---|
| 1 | `MODM_GETNUMDEVS` | 1 or 4 (Independent flag) |
| 2 | `MODM_GETDEVCAPS` | `FillDeviceCaps` |
| 3 | `MODM_OPEN` | `OpenInstance` (size 0x6C), open shared serial; notifies `MOM_OPEN` |
| 4 | `MODM_CLOSE` | sends `MOM_CLOSE` (0x3C8), frees instance, decrements refcount |
| 5 | `MODM_PREPARE` | returns 8 (`MMSYSERR_NOTSUPPORTED`) |
| 6 | `MODM_UNPREPARE` | returns 8 |
| 7 | `MODM_DATA` | unpack `dwParam1` bytes → `GetShortMsgTxLength` filter → `SendBytes` |
| 8 | `MODM_LONGDATA` | require `MHDR_PREPARED` (else 0x40 `MIDIERR_UNPREPARED`); gate on `IsMessageEnabled(6, dev)` (exclusive); `SendBytes` of the whole buffer; sets bit 0 (`MHDR_DONE`) of `dwFlags` — it does **not** clear `MHDR_INQUEUE` — and sends `MOM_DONE` (0x3C9) when the write succeeded or was gated off |
| 9 | `MODM_RESET` | calls the receive-pump helper (`RunReceiveMachine`, a no-op on OUT instances), returns 0 |

### midMessage @0x69f02690 (MIDI IN driver messages)

Dispatches `msg` 0x35..0x3E via jump table @0x69f0280a — the classic `MIDM_*`
numbering:

| msg | Name | Behaviour |
|---|---|---|
| 0x35 | `MIDM_GETNUMDEVS` | 1 |
| 0x36 | `MIDM_GETDEVCAPS` | `FillDeviceCaps` |
| 0x37 | `MIDM_OPEN` | `OpenInstance` (size 0x2D0), open shared serial, create receive task; notifies `MIM_OPEN` |
| 0x38 | `MIDM_CLOSE` | asks the task to close; refuses (0x41 `MIDIERR_STILLPLAYING`) while the queued input-header list (`inst+0x1C`) is non-empty; otherwise waits for the task (`inst+0x34` mmTask handle), notifies `MIM_CLOSE` (0x3C2), frees instance |
| 0x39 | `MIDM_PREPARE` | returns 8 |
| 0x3A | `MIDM_UNPREPARE` | returns 8 |
| 0x3B | `MIDM_ADDBUFFER` | require `MHDR_PREPARED` (else 0x40 `MIDIERR_UNPREPARED`), refuse if `MHDR_INQUEUE` already set (0x41); `QueueInBuffer` @0x69f021c0 (clears PREPARED, sets INQUEUE, signals task) |
| 0x3C | `MIDM_START` | sets instance state to 3 and signals the task; the task arms one-byte `ReadFileEx` on all 8 slots (no client notification) |
| 0x3D | `MIDM_STOP` | sets state to 1 and signals the task; task completes/aborts the current header |
| 0x3E | `MIDM_RESET` | sets state to 4 and signals the task; task calls `AbortCurrentHeader` / `FlushInputHeaders` |

## Serial port management

`OpenSerialShared` @0x69f033e0:

1. Device validation (`OpenSerialShared` receives type+dev): dev ≥ 1 on IN, or
   dev ≥ 4 on OUT with the Independent flag set, or dev ≥ 1 on OUT without it,
   returns 2 (`MMSYSERR_BADDEVICEID`).
2. `wsprintfW("COM%d")` from the global, `CreateFileW(...,
   GENERIC_READ|GENERIC_WRITE (0xC0000000, passed in by `OpenInstance`),
   dwShareMode = 0 /* exclusive */, OPEN_EXISTING,
   FILE_FLAG_OVERLAPPED | FILE_ATTRIBUTE_NORMAL = 0x40000080)` → global
   handle at 0x69f05008 (one handle shared by all open instances; an
   already-open handle is re-attached without a refcount bump when the
   (type, dev) open byte is already set; a second caller from a different
   owning heap gets error 4).
3. `GetCommState` → `BuildCommDCBW("baud=38400 parity=N data=8 stop=1")` →
   `SetCommState` (failure → 8). No timeouts, no flow control configured;
   `PurgeComm`/`SetCommMask` are never used.
4. `timeBeginPeriod(1)` on the fresh open; `timeEndPeriod(1)` when the
   refcount drops to 0 in `FreeInstance` (which also `CloseHandle`s the serial
   port and resets the globals).

`SerialWriteRaw` @0x69f01f00: `WriteFile` with the instance's `OVERLAPPED` at
+0x54 and event at +0x64; if it returns FALSE with `ERROR_IO_PENDING` (997),
waits `INFINITE` on the event and treats it as success. Returns 0 on success,
0xB (`MMSYSERR_INVALPARAM` — odd choice) when the shared handle is not open or
the write failed. `SerialWriteFramed` @0x69f01f80 layers the wire protocol on
top (see protocol doc): raw passthrough for dev 2/3, `FF`+≤4-byte chunks for
dev 0/1, stopping the chunk loop on any failed write.
`CommErrorToMmsyserr` @0x69f035a0 maps `ClearCommError` flags to MMSYSERR
codes.

## MIDI OUT transmit path

`modMessage(MODM_DATA)` → `GetShortMsgTxLength` @0x69f02a30 decides how many
bytes of the packed message go out (a select-case byte-table maps the status
category to a handler; jump table @0x69f02bfd, category table @0x69f02c1d):

| Status | Length | Gate |
|---|---|---|
| 0x80 / 0x90 / 0xE0 | 3 | **none — note-off, note-on and pitch-bend are always sent** |
| 0xA0 (Poly Key Pressure) | 3 | `IsMessageEnabled(5, dev)` |
| 0xB0 (Control Change) | 3 | `IsMessageEnabled(2, dev)` **and** (`IsMessageEnabled(3, dev)` **or** `(cc & ~0x20) != 0`) — i.e. category 2 is the master CC enable; bank-select CC (#0/#32) additionally needs code 3, other CCs don't |
| 0xC0 (Program Change) | 2 | `IsMessageEnabled(1, dev)` |
| 0xD0 (Channel Pressure) | 2 | `IsMessageEnabled(4, dev)` |
| 0xF0 / 0xF4 / 0xF5 / 0xF6 / 0xF7 | 1 | — |
| 0xF1 / 0xF3 | 2 | — |
| 0xF2 | 3 | — |
| ≥0xF8 | 1 | — |
| leading byte < 0x80 (not a status) | scratch − 1 | stale-value default; never reached by well-formed messages |

[confirmed] all rows (2026-12-15 decompiler pass; outer F0–F7 jump table
@0x69f02bdd, inner category byte table @0x69f02c1d + jump table @0x69f02bfd).
The earlier "notes are dropped" reading from a previous analysis pass was
**wrong** — the 8/9/E categories share the length-3 handler; the six filter
categories (1=Program Change, 2=Control Change, 3=Bank Select, 4=Channel
Pressure, 5=Poly Key Pressure, 6=Exclusive) line up exactly with the six
checkbox labels in the setup dialog (per device pair — see § Setup dialog),
and there is no note category because notes are never filtered. The earlier
"F3/F4 undefined" row was also **wrong**: F3 shares F1's length-2 handler and
F4 shares the F0/F5–F7 length-1 handler.

`IsMessageEnabled(code, dev)` = `(MessagesWord >> (code + (dev ≥ 2 ? 8 : 0))) & 1`
@0x69f029f0 — argument 1 is the **category code** (1–6), argument 2 the
**device index**. (The radare2 pass had the two swapped — the pushes are
`dev` then the constant — which produced a nonsensical per-device bit layout.)
Devices 0/1 therefore test bits 1–6 (one bit per category, shared by the two
`FF`-framed ports) and devices 2/3 test bits 9–14 (the same six categories,
shared by Synth-A/B). Bits 0, 7, 8 and 15 are not filter bits: 0 is a legacy
always-1 (forced set by the dialog), 8 is the Independent flag, 7/15 unused.
Every category is independently switchable per device pair — see § Setup
dialog.

`MODM_LONGDATA` also marks the header (sets bit 0 of `dwFlags`; bit 2 is left
as the client left it) and sends `MOM_DONE` when the write succeeded or the
message was gated off (result 0); on a failed write it returns the error
without `MOM_DONE`.

Then `SendBytes` @0x69f020f0 → (if length ≠ 0) `SelectActiveDevice` @0x69f020a0
(emit `F5 <dev>` when the global last-device cache @0x69f05010 differs) →
`SerialWriteFramed` @0x69f01f80 (`FF` chunking for dev 0/1, raw for dev 2/3).

## MIDI IN receive path

- `MIDM_OPEN` allocates a 0x2D0-byte instance; the receive task entry
  (`MidiInTask` @0x69f02380) sets its own priority to `TIME_CRITICAL` (15) and
  waits alertably on the task event, re-running the receive machine on
  `WAIT_IO_COMPLETION`.
- The IN instance's slot-0 region doubles as parser state (reachable via the
  ring pointer at `inst+0x48`, ring base = `inst+0x6C`). Ring fields
  (2026-12-15 decompiler pass): `+0x0` started flag (set by `MIDM_START` once
  the reads are armed, cleared by stop/reset — this is `ParseInByte`'s gate),
  `+0x4` packed message dword, `+0x8` sysex write position into the current
  header, `+0xC` running status, `+0xD` sysex-active flag, `+0xE` arm-failed
  flag (once set, `MIDM_START` will not re-arm until `MIDM_RESET`), `+0xF`
  expected-data count, `+0x10` bytes-collected count, `+0x14` idle-time delta
  (`timeGetTime() - inst+0x50`, refreshed per pump pass), `+0x18` a mirror of
  `+0x14` taken at each status byte, `+0x1C` head of the armed-read list.
  Separately, `inst+0x1C` is the head of the **queued input-header list**
  (linked through each header's `+0x14`), and `inst+0x28` parks the
  just-queued header for the task / carries the start-stop-reset sub-command.
  Eight 0x48-byte slots hang off `inst+0x6C`, each with a back-pointer to the
  instance at `slot+0x40`; each read is a `ReadFileEx` record at `slot+0x20`
  with driver extensions: bytes transferred at +0x14, link at +0x18, done flag
  at +0x1C, and the 1-byte staging buffer at +0x30 (it overlaps the next slot
  — staging buffers live inside the ring).
- `MIDM_START` makes the task arm `ReadFileEx` for **one byte** at a time on
  all 8 slots (`ArmSerialRead` @0x69f02120, completion routine
  `ReadByteCompleteApc` @0x69f02260 sets the done flag + byte count).
  `RunReceiveMachine` @0x69f02290 walks the completed armed list and feeds
  every byte to `ParseInByte` @0x69f02d80, re-arming each record as it drains;
  `timeGetTime()` is kept in `inst+0x50`.
- `ParseInByte` is a standard MIDI parser (jump tables @0x69f03228 for
  0xF0–0xF7 and @0x69f03248 for the channel-status expect counts), with these
  verified behaviours:
  - **Input not started (`ring+0x0` clear) → received bytes are silently
    discarded.**
  - Running status: stored at `ring+0xC` on every 0x80–0xEF status and
    **cleared on every 0xF0–0xF7 byte**; when a data byte completes a message
    under a stored status, collection immediately restarts with it (the status
    is OR-ed into the packed dword at the first data byte of the next
    message).
  - Expected-data counts: 0x80–0xBF & 0xE0 → 2, 0xC0/0xD0 → 1, F1/F3 → 1,
    F2 → 2.
  - Real-time bytes ≥0xF8 → immediate `MIM_DATA` (p1 = the byte alone); they
    neither disturb a half-built message nor a running sysex.
  - Completed short messages → `MIM_DATA` with p1 = bytes packed little-endian
    (status in the low byte, running status injected if needed),
    p2 = `ring+0x18`. **Not** a buffer offset — and not a buffer handle
    either: every notification's p2 is the idle-time delta (`ring+0x14`, or
    its `+0x18` mirror); nothing ever stores a header handle in those fields.
    A driver quirk worth knowing about, invisible on Linux.
  - `F0` starts SysEx into the current header (`EmitSysexByte` @0x69f02c80).
    SysEx bytes are written **silently** into the current header's buffer at
    `ring+0x8`; a `MIM_LONGDATA` notification (p1 = header) fires only when
    the buffer fills (rolling over to the next queued header), when `F7`
    closes it (the `F7` itself is stored in the buffer), or on abort. With no
    header queued, sysex bytes are dropped.
  - SysEx interrupted by any status byte other than `F7` is terminated with a
    synthetic **`0xFF`**, which completes the header with `MIM_LONGERROR`
    (bytes recorded so far). The interrupting byte is **not** swallowed: after
    the abort it is processed normally — a channel status becomes the new
    running status, `F0` starts a fresh sysex, `F1`–`F6` are delivered or
    accumulated. `F7` during sysex instead closes it properly (`MIM_LONGDATA`
    with the stored `F7`) and returns.
  - Status arriving with a half-built short message → `MIM_ERROR` (p1 = the
    stale packed dword); orphan data bytes (nothing collected) → `MIM_ERROR`
    (p1 = the byte); unmatched `F7` → `MIM_ERROR`; `F4`/`F5`/`F6` are
    delivered immediately as `MIM_DATA` (p1 = the byte); `F1`/`F3`/`F2`
    accumulate like short messages.
- On stop/reset, `AbortCurrentHeader` @0x69f03360 completes the active header
  with `MIM_LONGERROR` (only if a header is queued and bytes were recorded in
  it), and `FlushInputHeaders` @0x69f032d0 completes **every** queued header
  with `MIM_LONGDATA` and zero recorded bytes.

No framing of any kind is applied to received bytes — device→host is plain MIDI.

## Client notifications

`NotifyClient` @0x69f02640 wraps `DriverCallback`:
`cb = inst+0xC`, `dwFlags = HIWORD(inst+0x44)`, `hInst = inst+0x14`,
`dwUser = inst+0x10`. Codes used, matching `mmsyscom.h` exactly:

| Code | Constant |
|---|---|
| 0x3C1 | `MIM_OPEN` |
| 0x3C2 | `MIM_CLOSE` |
| 0x3C3 | `MIM_DATA` |
| 0x3C4 | `MIM_LONGDATA` |
| 0x3C5 | `MIM_ERROR` |
| 0x3C6 | `MIM_LONGERROR` |
| 0x3C7 | `MOM_OPEN` |
| 0x3C8 | `MOM_CLOSE` (observed on `MODM_CLOSE`) |
| 0x3C9 | `MOM_DONE` |

## Instance layout (allocated by `OpenInstance` @0x69f01b80)

OUT instance 0x6C bytes; IN instance 0x2D0 bytes.

| Off | Meaning |
|---|---|
| +0x04 | device index (0–3) |
| +0x08 | instance type (1 = MIDI IN, 2 = MIDI OUT) |
| +0x0C / +0x10 / +0x14 | callback, dwUser, hInst (for `DriverCallback`) |
| +0x18 | serial handle |
| +0x1C | current input header (IN) |
| +0x20, +0x38, +0x3C | event handles, IN instances only: +0x38 task wake (task waits on it), +0x3c task ack (signalled per command; `SignalInTask` waits on it), +0x20 created but no other user found |
| +0x24 | task command word (`SignalInTask` @0x69f02220 writes it, sets event, then blocks on the ack event; returns `inst+0x40`) |
| +0x28 | instance state (1=stopped, 3=started, 4=reset) — `QueueInBuffer` also parks the just-queued header here for the task |
| +0x34 | receive-task handle (`mmTaskCreate`; waited on by `MIDM_CLOSE`, closed there) |
| +0x40 | task result |
| +0x44 | open flags (HIWORD = DriverCallback flags) |
| +0x48 | pointer to 8-slot input-header ring (IN only; ring base = `inst+0x6C`) |
| +0x4C | scratch dword used by `GetShortMsgTxLength` |
| +0x50 | last receive activity (`timeGetTime`) |
| +0x54 | `OVERLAPPED` for TX writes |
| +0x64 | TX completion event |
| +0x68 | owning heap block |

`FreeInstance` @0x69f01df0 releases everything and clears the (type, device)
bit in the global open bitmap.

## Setup dialog

`SetupDialogProc` @0x69f014e0, template resource #100, invoked from
DriverProc msg 7 (`DRV_CONFIGURE`) and at install. Verified control wiring
(2026-12-15 decompiler pass, fully resolved):

- IDs 0x65–0x68: COM1–COM4 radio buttons (`CheckRadioButton` group 101–104);
  radios for COM ports not found by the `InitDriver` presence probe
  (bitmask @0x69f05004) are disabled.
- IDs 0x71–0x76 — the **"MIDI Out Messages"** group, enabled always: six
  checkboxes ↔ `Messages` **bits 1–6**, i.e. the per-category enables for
  devices 0/1 (Default MIDI, MIDI Out), in the label order Program Change,
  Control Change, Bank Select, Channel Pressure, Poly Key Pressure, Exclusive.
- IDs 0x69–0x6F — the **"Synth Out Messages"** group (anchor 0x69 + six
  checkboxes 0x6A–0x6F): ↔ `Messages` **bits 9–14**, the same six categories
  for devices 2/3 (Synth-A, Synth-B). This whole group is disabled while the
  Independent checkbox is unchecked — those ports only exist then.
- ID 0x77: "&Independent Synth / MIDI Out" ↔ bit 8 (`0x100`).
- OK (ID 1) writes `COM` and the freshly-assembled `Messages` DWORD to the
  registry and updates the globals; Cancel (ID 2) just closes. The assembled
  word starts at 1 (bit 0 forced set) and OR-s in the twelve checkbox bits
  plus bit 8; bits 7 and 15 are never written.
- The screenshot (`95thruNT/IMAGES/IMAGE7.GIF`) shows both label sets fully
  checked with Independent off — exactly the static default `0x7E7F` — with
  the "Synth Out Messages" group greyed, confirming the 0x69–0x6F ↔
  "Synth Out" mapping.

The earlier [open] question — whether the category labels line up with the
filter bits — is **resolved: they do.** The radare2-era reading had
`IsMessageEnabled`'s arguments swapped, which made the bits look per-device
and the labels cosmetic. With the correct expression (bit = category +
8·(dev ≥ 2)), each group's six checkboxes map 1:1 onto the six message
categories and the two groups onto the two device pairs. The dialog is
honest; there is no driver bug to explain.

## Error codes used

| Code | Constant | Where |
|---|---|---|
| 2 | `MMSYSERR_BADDEVICEID` | `OpenSerialShared` device validation |
| 4 | `MMSYSERR_ALLOCATED` | shared serial owned by a different heap |
| 7 | `MMSYSERR_NOMEM` | `OpenInstance` alloc/event/task failures |
| 8 | `MMSYSERR_NOTSUPPORTED` | PREPARE/UNPREPARE on both sides |
| 0xB | `MMSYSERR_INVALPARAM` (serial not open check returns this — odd choice) | SerialWrite paths when handle == −1 |
| 0x40 | `MIDIERR_UNPREPARED` | LONGDATA / ADDBUFFER on unprepared header |
| 0x41 | `MIDIERR_STILLPLAYING` | MIDM_CLOSE while input headers are still queued; ADDBUFFER on an already-queued header |

## Function map

| Address | Analysis name | Role |
|---|---|---|
| 0x69f012d0 | `InitDriver` | load registry, init globals |
| 0x69f014e0 | `SetupDialogProc` | dialog window proc |
| 0x69f01950 | `ShowSetupDialog` | DialogBoxParamW wrapper |
| 0x69f01970 | `DriverProc` (export) | module-level dispatch |
| 0x69f01a30 | `entry` (export) | DllMain → InitDriver |
| 0x69f01a90 | `NoOp` | returns 0 |
| 0x69f01aa0 | `FillDeviceCaps` | caps template + name table |
| 0x69f01b80 | `OpenInstance` | alloc/init instance, serial share |
| 0x69f01df0 | `FreeInstance` | teardown |
| 0x69f01f00 | `SerialWriteRaw` | overlapped WriteFile, event wait |
| 0x69f01f80 | `SerialWriteFramed` | F5/FF wire protocol, dev routing |
| 0x69f020a0 | `SelectActiveDevice` | emit `F5 <dev>` on change |
| 0x69f020f0 | `SendBytes` | select + framed write |
| 0x69f02120 | `ArmSerialRead` | ReadFileEx 1-byte |
| 0x69f021c0 | `QueueInBuffer` | MIDM_ADDBUFFER |
| 0x69f02200 | `PumpReceive` | one pump pass |
| 0x69f02220 | `SignalInTask` | set cmd word + SetEvent |
| 0x69f02260 | `ReadByteCompleteApc` | ReadFileEx completion |
| 0x69f02290 | `RunReceiveMachine` | drain completed bytes |
| 0x69f02380 | `MidiInTask` | mmTask body, alertable wait |
| 0x69f02640 | `NotifyClient` | DriverCallback wrapper |
| 0x69f02690 | `midMessage` (export) | MIDI IN dispatch |
| 0x69f0280a | (jump table) | midMessage cases 0x35–0x3E |
| 0x69f02840 | `modMessage` (export) | MIDI OUT dispatch |
| 0x69f029c0 | (jump table) | modMessage cases 1–9 |
| 0x69f029f0 | `IsMessageEnabled` | filter-bit test |
| 0x69f02a30 | `GetShortMsgTxLength` | TX filter |
| 0x69f02c80 | `EmitSysexByte` | sysex byte into current header |
| 0x69f02d80 | `ParseInByte` | MIDI RX parser |
| 0x69f032d0 | `FlushInputHeaders` | complete/return headers |
| 0x69f03360 | `AbortCurrentHeader` | long-error flush |
| 0x69f033e0 | `OpenSerialShared` | CreateFileW + DCB + refcount |
| 0x69f035a0 | `CommErrorToMmsyserr` | CE_* → MMSYSERR |
| 0x69f03640 | `GetDeviceCount` | respects Independent flag |
| 0x69f03680 | `KorgMemcpy` | inline memcpy helper |

## Notes for the Rust port

- The Linux equivalent maps cleanly: one ALSA sequencer port per logical
  device; shared `termios` handle on the real UART at 38400 8N1 raw;
  `F5 <dev>` cache and `FF`-chunked framing are trivial to reproduce exactly.
- Reproduce the *observed* behaviour first (including the per-category
  message-filter bits), then decide which parts to make configurable — they
  are clearly policy, not protocol.
- RX side needs no framing logic at all: standard byte-stream MIDI parsing,
  optionally note that real-time messages must bypass any chunk buffering.

## Reproducing the analysis

- Project: `ghidra/korg-driver.gpr` (auto-analyzed). Open it via the MCP
  bridge, or use `analyzeHeadless` when the GUI does not hold the project lock.
- The verification pass (2026-11-23) was done entirely with radare2, which
  needs no project at all:
  `nix shell nixpkgs#radare2 -c r2 -q -e scr.color=0 -e asm.bytes=false -c "aa; s <addr>; af; pdf" 95thruNT/KORGSMDN.DRV`
  (jump tables: `pf 9d @<table_addr>`; strings: `iz`, `psw @<addr>`).
- The Ghidra MCP decompiler works as of GhidraMCP 7.1.0 (verified
  2026-12-15): `get_functions` with `fields=decompiled_code` and
  `force_decompile` both return C pseudocode. `disassemble_function` +
  `read_memory` remain the ground truth for jump tables and raw globals
  (`.data` at 0x69f05000 holds the static defaults: COM/last-dev words and
  the `Messages` word `0x7E7F`).
- Analysis names are applied by `ghidra/scripts/RenameKorg.java`:
  `analyzeHeadless ghidra korg-driver -process KORGSMDN.DRV -noanalysis
  -scriptPath ghidra/scripts -postScript RenameKorg.java` (requires the
  project not be open in the Ghidra GUI, which holds the lock).
- NS5R manual (`NS5R_OM_E3.pdf`) is a scan with no text layer — render pages
  with `pdftoppm` and OCR with `tesseract` (both via `nix shell`). Relevant
  pages: 12–24 (Preparations / driver setup), Global [041] BPS Select p.68.
