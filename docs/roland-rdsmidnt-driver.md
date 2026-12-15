# Roland "Serial MIDI" driver (`RDSMIDNT`) architecture

Architecture notes for `serial32_wxp2k/RDSMIDNT/` — Roland's Windows
2000/XP driver that bridges MME MIDI to the serial "Serial MIDI" port of the
SC-8850 / SC-8820 / SK-500 / SC-88(Pro) sound generators
(`RDSMIDNT.DLL` + `RDSMIDNT.SYS` + `RDSMIDNT.EXE`, `DriverVer 07/31/2000,
3.2.0.0`). The wire protocol these move is in
[`roland-serial-protocol.md`](roland-serial-protocol.md).

Evidence tags: **[confirmed]** read directly from the binaries,
**[hypothesis]** inferred, **[open]** unresolved.

Address bases: `RDSMIDNT.SYS` @0x10000 (native), `RDSMIDNT.DLL` @0x6bf00000,
`RDSMIDNT.EXE` @0x400000. Function names come from the appended **COFF
symbol tables** (SYS @file offset 0x5420, 218 records, string table @0x6374;
DLL @0x8220, 327 records, string table @0x991e; **the EXE has no symbol
table** — its `FUN_`/`made_` names are Ghidra-generated). COFF values are
section-relative RVAs; absolute address = ImageBase + RVA. SYS symbols
appear as `$SG####` (Ghidra shows `_SG####`) plus the named entries
(`MMEMidiOutA`, `SoundMidiDispatch`, …). Export directories: only the DLL
has one (`.edata` @RVA 0x7000) with exactly three entries — `DriverProc`,
`midMessage`, `modMessage` (function RVAs 0x11f2/0x29b4/0x2bde); SYS and
EXE have none (an earlier note claiming a "SYS PE export table" was a
misparse and stays retracted). Two earlier address citations were wrong
and are corrected here: `SoundExcludeRoutine` is @**0x112b2** (not
0x11532), and `_SoundMidiInGetCapsC/D/E/F` are **one shared function**
@**0x136e4**.

## Why three components

```
app (MME) ── winmm ──► RDSMIDNT.DLL      (per-process MME driver, 0x6bf00000)
                           │ IOCTLs \\.\RsMidi*
                           ▼
                       RDSMIDNT.SYS      (kernel, Services\rdsmidnt, 0x10000)
                           │ pending IRPs: EXE reads TX ring, writes RX ring
                           ▼
                       RDSMIDNT.EXE      (user-mode serial engine, 0x400000)
                           │ ReadFileEx/WriteFileEx
                           ▼
                       \\.\COM<n>  ──►  instrument (38400 8N1)
```

The kernel driver never touches the COM port; the EXE never talks to apps.
The DLL spawns the EXE on the first port open and signals it to terminate
on close — the EXE actually exits only when the kernel reports the last MME
device handle gone (the WM_CLOSE gate, EXE section). [confirmed]

Install (`RDSMIDNT.INF`, class MEDIA): `rdsmidnt.dll`+`rdsmidnt.exe` →
`%SystemRoot%\System32`, `rdsmidnt.sys` → `System32\drivers`; registered as
MME driver `Drivers\midi\rdsmidnt.dll`. The kernel *service* is **not**
installed by the INF (`AddService=,0x2` with no section) — the DLL creates
and configures `Services\rdsmidnt` itself (`_DrvCreateServicesNode`
@0x6bf03598: `CreateServiceW`, LoadOrderGroup `"Synthesizer Drivers"`,
driver path `\SystemRoot\System32\drivers\`+`rdsmidnt.sys`). [confirmed]

## RDSMIDNT.DLL — MME driver

PE exports: exactly `DriverProc`, `midMessage`, `modMessage`. Everything
else (the config-dialog plumbing `_ConfigDlgProc`, `_SetupComPortItem`,
`_GetComPortUseing`, the device-list helpers, …) is internal, known only
from the COFF symbols. [confirmed]

- Device enumeration (registry-driven): `sndOpenParametersKey` @0x6bf03cea
  `RegCreateKeyW`s `SYSTEM\CurrentControlSet\Services\rdsmidnt\Parameters`;
  `sndFindDevices`/`sndProcessDevices` enumerate its subkeys (one per card
  instance) and their `Devices` values (REG_DWORD/REG_SZ ≥ 4 bytes) into a
  `_DeviceList` of `{next, typeByte, instanceIdx, 0, name}`.
  `sndGetNumDevs(type)` counts entries with typeByte 4 (out) / 3 (in) —
  control (0) is excluded, so there is no phantom device. `sndFindDevice`
  picks the nth of a type; `sndOpenDev` @0x6bf03ad4 opens
  `\\.\` + the stored device name (`wsprintfW(L"\\\\.\\%ls")`). [confirmed]
- `midMessage`/`modMessage` message map [confirmed]:
  - `modMessage`: 1 = `sndGetNumDevs(4)`, 2 = `midiGetDevCaps`,
    3 = open (+ EXE auto-launch), 4 = close (app callback `0x3c8`),
    7 = write (`modMIDIlength` + `midiOutWrite`), 8 = write-long
    (buffer flag bit 1 → `midiOutWriteLongData`, callback `0x3c9` =
    `MOM_DONE`), 9 = `midiSetState(4)` → overlapped `0x1d8208` + flush,
    0xa/0xb = `0x1d4214`/`0x1d4210` (4-byte state — **dead**, see below),
    0xc/0xd = `0x1d8220`/`0x1d8224` (0x100-byte state — **dead**).
  - `midMessage`: 0x35 = `sndGetNumDevs(3)`, 0x36 = caps, 0x37 = open
    (+ launch), 0x38 = close, 0x3b = buffer submit → `midiInWrite` (stores
    the HDR at ctx+0x28) → `midiThreadCall(1)`; 0x3c/0x3d/0x3e store
    3/1/4 at ctx+0x28 then `midiThreadCall(2)` — winmm's input
    **start / reset / stop** (the mapping onto midiInStart/Reset/Stop is a
    hypothesis — winmm itself is not part of these binaries; the worker
    behaviour below is [confirmed]).
  - Input worker thread: created by the **WINMM import `mmTaskCreate`**
    (the MME worker-thread API; DLL jmp-thunk @0x6bf04058 → IAT 0x1120),
    entry @0x6bf027d6 (functionless in Ghidra), `TIME_CRITICAL`. Loop:
    `WaitForSingleObject(ctx+0x38)` → dispatch on ctx+0x24 → `midiFlush`
    → `SetEvent(ctx+0x3c)` (wakes `midiThreadCall`) → **alertable**
    `WaitForSingleObjectEx(ctx+0x38, INFINITE, TRUE)`; on
    `WAIT_IO_COMPLETION` it runs `midiFlush` again — that is how completed
    `ReadFileEx` buffers reach the application. Dispatch: code 1 appends
    the HDR to the pending list at ctx+0x1c; code 2 branches on ctx+0x28 —
    **3 (start)**: arm 8 internal HDR blocks (stride 0x48) via
    `midiInPutBuffer` = `ReadFileEx` 0x20 overlapped on the device handle
    (lands as IRP_MJ_READ → `SoundIoctlMidiRecord`), then `midiSetState` →
    kernel `0x1d8208` state 3; **1 (reset)**: kernel state 4 while armed;
    **4 (stop)**: kernel state 4 + clear the running flag; code 3:
    five-argument helper @0x6bf03c5e; code 4 (close): result 0x41 while
    the pending list is non-empty, else the stop flag. (`midiThreadCall`
    @0x6bf02704 is a synchronous worker dispatch: request code → ctx+0x24,
    set event ctx+0x38, wait, result ← ctx+0x40.) [confirmed — raw
    disassembly + IAT map]
- Open path (`midMessage` 0x37 @0x6bf029b4 / `modMessage` 3 @0x6bf02bde):
    `FindWindowExW(NULL, NULL, "Roland Serial MIDI Driver(Windows NT4.0)
    Control Program", "Roland Serial MIDI Driver(Windows NT4.0) Ver2.00")`;
    if the window exists → `midiOpen` → `sndOpenDev` opens the device
    (`\\.\` + the stored name). If absent → `CreateProcessW` of
    `rdsmidnt.exe` (`GetSystemDirectoryW` + `\`), then a ping loop up to
    1000 × 1 ms: `FindWindowExW` + `SendMessageW(hwnd, 0x2400, 0, 0)` — the
    EXE starts its engine on that message; ping returns 0 (engine ready) →
    open, non-zero (engine failed) or the window never appears → open fails
    with 2. **No registry reads on this path** — `COM Port`/`PortMode`/
    `Handshaking` are read by `_GetDriverConfig` @0x6bf015ae, which only
    the settings dialog uses (the earlier "open reads Parameters + opens
    `\\.\RsMidiOutControl`" claim is retracted). [confirmed]
- Close (`modMessage` 4 / `midMessage` 0x38): app callback (`0x3c8` /
    `0x3c2`), `midiCleanUp` (input close first stops the worker and waits
    on the device handle), then `FindWindowExW` → `Sleep(500)` →
    `SendMessageW(hwnd, WM_CLOSE)` — sent on **every** close; the EXE's
    window procedure only lets the close through when the kernel reports
    no MME device handle open (IOCTL `0x1d4010`, SYS section), so the
    engine typically survives until the last port closes. [confirmed]
- Data out: `WOM_WRITE` → `DeviceIoControl(ctx+0x18, 0x1d821b)` on the
  `\\.\RsMidiOut<N>` handle (MIDIHDR buffer, user buffer length ≤ 0x10000).
  `WOM_WRITE_LONG` runs a filter first: app-emitted `F5` plus its following
  data bytes are stripped (`modMIDIlength` @0x6bf02eee: `F5`→len 0 and
  resets the running-status counter at ctx+0x4c, `F4`→1, `F1`/`F3`/`C0`/`D0`
  →2, `F2`/`E0`/voice (`80`–`B0`) →3, `F0`/`F6`/`F7`/`>F7`→1, else running
  status via the counter) so applications cannot forge port selects; the
  remainder goes out as a MIDIHDR. [confirmed]
- **Dead IOCTL cases**: `modMessage` 0xa–0xd issue `0x1d4210/14` and
  `0x1d8220/24` against MME port devices, but `SoundMidiDispatch` rejects
  every code except `0x1d4204`/`0x1d8208`/`0x1d820c`/`0x1d821b` with
  `STATUS_INVALID_DEVICE_REQUEST`, and those four codes appear **nowhere**
  in `RDSMIDNT.SYS` — residue from an earlier driver generation (the
  NT4-era Ver 2.00 lineage). The live state path is case 9 (`0x1d8208`).
  [confirmed]
- Port presence probe: `_GetComPortUseing` @0x6bf021d0 tries
  `CreateFileW("COM1".."COM4", GENERIC_READ|WRITE, share 0, OPEN_EXISTING)`;
  opening **successfully** *or* failing with `ERROR_ACCESS_DENIED` sets the
  port's bit in a bitmap at 0x6bf0677c — the bitmap means "port exists" and
  is used to default-select the COM radio, to reject unusable selections
  ("Cannot use the selected COM port", string 0x50df) and to gate the
  dialog (empty → all COM controls disabled, 0x50fa box). Kernel side:
  IOCTL `0x1d4014` sets a COM-in-use byte (card base+0x75) — the EXE sets
  it at the end of its startup and clears it at start/stop — and `0x1d4010`
  reports whether **any MME device handle is open** (the per-type open
  counts maintained by `SoundExcludeRoutine`; the EXE's WM_CLOSE gate, EXE
  section). [confirmed]
- Settings dialog: triggered by **DriverProc** @0x6bf011f2 case 7 — a
  Roland-internal message set (1 load, 6 free, 7 configure, 8 query,
  9 install, 10 remove; everything else `DefDriverProc`), **not** by
  `modMessage` (the earlier "modMessage 0x3d1" claim is retracted). Case 7
  → `_DrvCreateServicesNode` + `_Config_8` @0x6bf01428: probe the COM
  bitmap (`_GetComPortUseing`, above; empty → 0x50fa "No COM port
  available" box, and abort only while installing), count the card
  instances (zero → create the first `Parameters` device key; still zero →
  0x4ee8), `_GetDriverConfig` @0x6bf015ae reads `COM Port`/`Handshaking`/
  `PortMode` into `_Configuration` (saved as `_OldConfiguration`), then
  `DialogBoxParamW(template 0x3e8, _ConfigDlgProc @0x6bf01c9a)`; title
  string 38000 "Roland Serial MIDI Driver Settings". Controls: radio group
  `0x514–0x517` = COM1–4 → `COM Port`; checkbox `0x708` "Activate CTS/RTS
  Flow Control" = handshaking (0/1); checkbox `0x5dc` "Use multiple ports"
  (string 7500; off → `PortMode=1`, disables the combo) plus combo `0x6a4`
  ("Sound generator": strings 7700–7703 `SC-88, SC-88Pro`→2, `SC-8850`→100,
  `SC-8820`→200, `SK-500`→300; invalid → reset to default,
  `_GetPortModeItem` @0x6bf0182a / `_SetupPortModeItem` @0x6bf01a9e).
  OK (0x44c) → `_Configure` @0x6bf01e2a: `_SetCurrentConfig` reads the
  controls (no usable radio selection → 0x50dd box, dialog stays), a
  selected COM **not in the in-use bitmap** → 0x50df "Cannot use the
  selected COM port" + `_Configuration` reverted to `_OldConfiguration`
  (dialog stays); otherwise `_SetDriverConfig` @0x6bf01634 writes the
  registry (failure → 0x4eea box) and on success `_DrvConfigureDriver`
  restarts the service, with a status box following (0x4f4c when the
  driver was loaded; otherwise the `Configuration Error` registry value
  picks the message — 1 → 10001, anything else → 10000). Cancel (0x44d) →
  `EndDialog(0)` → `_Config_8` reverts the registry to `_OldConfiguration`
  (+ service restart if loaded), or `_DrvRemoveDriver` in install mode.
  Invalid stored COM values (>4) reset to the first set bit of the in-use
  bitmap, or the default when the bitmap is empty (`_SetupComPortItem`
  @0x6bf01a40; 0x50dc "Error in [COM Ports] setting. Reset to default
  value(CodeNNN)"). **Bug:** `_GetComPortItem` @0x6bf0174e maps the COM4
  radio (`0x517`) to the value **4**, but `_SetupComPortItem` renders
  `CheckRadioButton(value+0x514)` — 4 → nonexistent `0x518`, nothing shown
  checked — and the EXE opens `COM<value+1>`: the correct value for COM4
  is **3**, reachable only by hand-editing the registry; configuring COM4
  through the dialog yields value 4 → the EXE opens COM5. [confirmed]
  About box: "Roland Serial MIDI Driver Ver.3.2", "Copyright(C) 1996-2000
  Roland Corporation".

## RDSMIDNT.SYS — kernel driver

### Instance init and device creation

`DriverEntry` @0x14124 installs a single `SoundDispatch` for every IRP
major function (plus `SoundUnload`/`SoundShutdown`), then
`SoundEnumSubkeys` over the service key's `Parameters` subkeys — **each
subkey is one card instance** — with callback `SoundCardInstanceInit`
@0x1432d. Per instance it:

1. allocates and zeroes the **card context** (0x136a8 bytes; signature
   dwords at +0 and +0x65c8), links it into an instance list (+0/+4 next/
   prev; +0xb0 = DriverObject), and initialises the six port sub-exths and
   the control sub-ext (`HwInitializePortA`…`F` @0x13f40+,
   `HwInitializeRsMidi` @0x1409c — no UART access, they only reset
   per-port software state including the `F5` cache, fill the sub-ext
   vtables and the RsMidi interface: `_HwInitializeRsMidi` stores the
   **B pointer at +0x65a8**, then the seven helper pointers at
   +0x65ac…+0x65c4, § context layout);
2. `RtlQueryRegistryValues` with the `SoundReadConfiguration` @0x1463a
   callback (case-insensitive `COM Port`/`Handshaking`/`PortMode`) fills
   card `+0x13678`/`+0x1367c`/`+0x13680`;
3. calls `RsMidiCreateDevice` @0x141ca for device **types 0…12 in that
   exact order**, aborting the instance on the first failure;
4. registers a shutdown notification on the device object at card `+0x7c`
   (the type-0 device — the never-exposed Out F) and sets the config flag
   at `+0x13674`: **0xff** on success, **0** on registry-query or
   shutdown-registration failure (left at **1** if creation aborted).

`DriverEntry` then writes that byte, per instance, as the `Configuration
Error` DWORD under the instance's registry path. [confirmed]

### Device type table and naming

`RsMidiCreateDevice` indexes a **type table** @rva 0x388 (`_DeviceInit`,
13 blocks × 0x34): +0x18 base UNICODE name, +0x1c DPC routine (types 6–11,
In A–F: `SoundMidiInDeferred` 0x11ed4; type 12 control: 0x119ce — the TX
kick target, § data flow), +0x20 close hook (**`SoundExcludeRoutine`
@0x112b2 for all 13 types** — the per-type open-count hook, § data flow),
+0x24 dispatch (`SoundMidiDispatch` @0x12556 for types 0–11,
`SoundRsMidiDispatch` @0x11c60 for type 12), +0x28 caps function. The
type→port mapping is **reversed** with respect to the port letters:

| Type | 5 | 4 | 3 | 2 | 1 | 0 | 11 | 10 | 9 | 8 | 7 | 6 | 12 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Port | Out A | Out B | Out C | Out D | Out E | Out F | In A | In B | In C | In D | In E | In F | control |
| Caps fn | OutGetCapsA 0x13110 | 〃 B 0x131ec | 〃 C 0x132ca | 〃 D 0x1339a | 〃 E 0x1343c | 〃 F 0x134de | InGetCapsA 0x13562 | InGetCapsB 0x13628 | shared 0x136e4 | 〃 | 〃 | 〃 | RsMidiGetCaps 0x13752 |

Out X and In X **share one sub-ext per letter** (A +0xb8, B +0x1188,
C +0x2258, D +0x3328, E +0x43f8, F +0x54c8, stride 0x10d0; control +0x6598);
vtable @sub-ext+0x28: [+0] = **B** (= card+0x65c8, the runtime base),
+4/+8 = start/stop MIDI-in, +0xC = read, +0x10 = write (`MMEMidiOutX`),
+0x14 = open check.

`SoundCreateDevice` @0x14754 names each device **base name + first free
instance number** (loop 0–99, per base name across all card instances),
creates a 0x3c-byte extension and a `\DosDevices\` symlink (NT4 style), and
stores a priv struct at devObj+0x28: +0x08 = normalised type byte
(**4 = out / 3 = in / 0 = control** — the registry value data), +0x09 =
instance number, +0x38 = type-table entry. Device objects land at card
+0x7c + type·4. With the types-0…12 creation order, instance 1 gets
`RsMidiOut0` = Out F … `RsMidiOut5` = Out A, `RsMidiIn0` = In F …
`RsMidiIn5` = In A, and `RsMidiOutControl0`. [confirmed]

### Per-mode device registration

After each successful creation, `RsMidiCreateDevice` calls
`SoundSaveDeviceName` @0x13b9c, which writes
`Parameters\<instance>\Devices\<kernel device name>` (e.g. `RsMidiOut5`) =
REG_DWORD normalised type byte — but **only for types exposed in the
current `PortMode`**: Out A, In A and control always; Out B in
{2, 100, 200, 300}; Out C in {100, 200, 300}; Out D and Out E in {100}
only; In B in {100, 200, 300}; Out F and In C–F **never**. That filter is
exactly the README port map and matches the caps functions' error patterns.
`SoundCleanup` **deletes** the instance's `Devices` key on driver unload.
[confirmed]

### Context layout (card context — two bases)

`SoundCardInstanceInit` allocates **0x136a8 bytes** (the *allocation base*)
and stores a self-pointer **B = base+0x65c8** at `+0x65a8`. Init-time code
works with the allocation base; **all port/RX/TX runtime code reaches state
through B** (every port vtable slot 0 and the control interface's `+0x10`
hold B). The previous version of this table mixed the two coordinate
systems; corrected here.

Allocation base:

| Offset | Contents |
|---|---|
| `+0x0 / +0x4` | instance list next/prev |
| `+0x68 … +0x73` | per-type MME **open counts** (type t → byte `0x73−t`); incremented/decremented by the `SoundExcludeRoutine` hook, OR-ed by interface CheckDeviceUse |
| `+0x75` | COM-in-use byte (IOCTL `0x1d4014`; the EXE sets it while its pumps run, clears at start/stop) |
| `+0x7c … +0xac` | 13 device-object slots (type 0…12); `*(+0xac)` = the control device — its DPC (device-object `+0x74`) is what the TX helpers kick |
| `+0xb0` | DriverObject (`IoCreateDevice` target; `SoundCleanup` walks its device chain) |
| `+0xb8 … +0x54c8` | port sub-exths A–F (stride 0x10d0; Out X/In X share per letter); `+0x6598` control sub-ext |
| `+0x65a0` | control sub-ext `+8`: head of the **TX cancellable queue** (parked client READ IRPs) |
| `+0x65a8 … +0x65c4` | RsMidi interface: `+0x65a8` **B pointer**, then TxDataRead / RxDataWrite / TxDataCheck / GetComPort / GetHandshaking / CheckDeviceUse / SetComPortUse (control sub-ext `+0x14…+0x2c`; confirmed from `_HwInitializeRsMidi` @0x1409c) |
| `+0x65c8` | **B** — runtime base (self-pointer; all offsets below are also reachable as B+…) |
| `+0x13664` | cached last-TX-selected device number — **one byte shared by all output ports** (F5-prefix suppression; B+0xd09c; init **0xff**, reset by the open hook) |
| `+0x13668 / +0x1366c` | RX `F5`-expect-parameter flag / last RX `F5` parameter (B+0xd0a0/+0xd0a4) |
| `+0x13670` | instance registry path |
| `+0x13674` | config flag: 1 during init, 0xff success, 0 failure (→ `Configuration Error` registry value) |
| `+0x13678 / +0x1367c / +0x13680` | `COM Port` / `Handshaking` / `PortMode` (read by `SoundReadConfiguration`; caps functions read `+0x13680` as PortMode) |
| `+0x1369c` | TX-DPC-pending flag (B+0xd0d4) |
| `+0x136a0` | shutdown-registered flag |

B-relative runtime state:

| Offset | Contents |
|---|---|
| `B+0x4 + q·4` | RX queue active flags (q = 0…3) |
| `B+0x34 + q·4` / `B+0x64 + q·4` | RX queue read / write indices |
| `B+0x94 + q·0x1000` | RX queue data — four 4 KB rings (the old "ring array, stride 0x2000, ring header {read, write, len}" row is retracted — the indices live in separate arrays) |
| `B+0xc094 / +0xc098 / +0xc09c` | TX ring read pointer / write pointer / data — 4 KB declared, **0xfff effective** (full → the excess is dropped) |
| `B+0xd09c` | F5 TX cache (= base+0x13664) |
| `B+0xd0a0 / +0xd0a4` | RX F5 expect flag / parameter |
| `B+0xd0b8` | `PortMode` copy |
| `B+0xd0bc / +0xd0c0` | RX pending-DPC flags (ring A data → In A device, ring B → In B device) |
| `B+0xd0d4` | TX-DPC-pending flag (= base+0x1369c) |

### IOCTLs and dispatch

Both dispatchers are entered through the shared major-function handler
`_SoundDispatch` @0x12c24 (installed for CREATE, CLOSE, READ, WRITE,
DEVICE_CONTROL and CLEANUP) as `(priv, Irp, stackLoc)`, where `stackLoc`
is the stack-location pointer stored at **Irp+0x60**; the switch runs on
the code byte at stackLoc+0 (READ length at +4, IOCTL code at +0xc,
FileObject at +0x18):
0 = CREATE, 2 = CLOSE, 3 = READ, 0xe = DEVICE_CONTROL, 0x12 = CLEANUP.
`_SoundDispatch` serializes each dispatch through the exclude hook: it takes
the dispatch mutex (action 2) before the dispatcher runs and releases it
(action 3) after (§ data flow).
`SoundMidiDispatch` rejects unknown device-control codes with
`STATUS_INVALID_DEVICE_REQUEST` (0xC0000010) and gates READ on a
FileObject+0x27 flag (else 0xC0000022, access denied);
`SoundRsMidiDispatch` (control device) instead returns **STATUS_SUCCESS
(0) for unknown codes** — a silent fall-through, not a rejection.
[confirmed]

`SoundMidiDispatch` (MME port devices, types 0–11) accepts only:

| Code | Purpose |
|---|---|
| `0x1d4204` | get caps blob — forwarded to the type table's +0x28 caps fn: `MIDIOUTCAPS` 0x54 bytes (OUT) / `MIDIINCAPS` 0x4c (IN), string ID at +8 (the DLL's `sndGetData` fetches with these sizes) |
| `0x1d8208` | set MIDI state — input devices: `SoundSetMidiInputState`; output devices with data 4: `SoundMidiResetTable` (DLL `midiSetState` via overlapped `sndSetHandleData`) |
| `0x1d820c` | get MIDI state, `SoundIoctlGetMidiState` @0x1387c — **no shipped client sends it** |
| `0x1d821b` | play: `SoundIoctlMidiPlay` @0x11d88 (`SoundMidiTableSet` note/CC64 tracking, then the per-port `MMEMidiOutX` helper) |
| IRP_MJ_READ (major 3) | input devices only → `SoundIoctlMidiRecord` @0x11e0c — the input data path (DLL `ReadFileEx` 0x20) |

Everything else → `STATUS_INVALID_DEVICE_REQUEST` — including the
`0x1d4210/14` and `0x1d8220/24` the DLL's dead `modMessage` cases issue.

`SoundRsMidiDispatch` (control device, type 12) accepts:

| Code | Handler @ | Purpose |
|---|---|---|
| `0x1d4004` | `SoundRsMidiGetCaps` 0x13752 | 0x54-byte caps-style block: `wMid 0x18`, `wPid 0x79`, version 0x800, szPname = the literal wide string "Serial MIDI Control" (EXE reads it at startup) |
| `0x1d400c` | `SoundSetRsMidiGetControlData` 0x11ac2 | 2 bytes `[COM Port, Handshaking]` via interface GetComPort/GetHandshaking (EXE: context +0x430 / +0x10c1) |
| `0x1d4010` | `SoundSetRsMidiGetRsMidiUseing` 0x11b54 | interface CheckDeviceUse → 1 when **any of the 12 MME open counts** (base+0x68…0x73) is ≠ 0 — the EXE's WM_CLOSE gate |
| `0x1d4014` | `SoundSetRsMidiSetComPortUseing` 0x11bdc | interface SetComPortUse → sets the COM-in-use byte (base+0x75) to the sent value; the EXE sets it (1) at the end of startup and clears it (0) at startup start and at stop |
| `0x1dc008` | `SoundSetRsMidiReadData` 0x11a50 | deliver one RX byte from the EXE → interface RxDataWrite = `RsMidiRxDataWrite` |
| IRP_MJ_READ (major 3) | `SoundRsMidiWriteDataRecord` 0x1192c | the EXE's standing TX read: system-buffer length < 0x1000 → `STATUS_BUFFER_TOO_SMALL` (0xC0000023 — the earlier "STATUS_BAD_LENGTH" note is retracted); otherwise interface TxDataCheck + TxDataRead (`RsMidiTxDataRead` @0xf2e drains the ring); empty ring → IRP parked on the control sub-ext's cancellable queue (base+0x65a0), `STATUS_PENDING` |

The play/rx ioctls lack `ProbeForRead/Write` guards (only an SEH frame and
a length check in some handlers), i.e. an unprivileged caller could aim
kernel copies at arbitrary addresses. **[confirmed]** presence/absence of
probes; noted as an RE observation, not a recommendation.

### Data flow

- **TX**: `SoundIoctlMidiPlay` → letter helper `MMEMidiOutA`…`F`
  (0x10770–0x10e46) pushes the optional `F5 <n>` prefix + payload into the
  TX ring; a full ring **drops** the remainder (0xfff effective capacity).
  Each helper then checks the TX-DPC-pending flag (B+0xd0d4): when clear it
  sets it and queues the **control device's DPC** —
  `KeInsertQueueDpc(*(base+0xac)+0x74)`, routine 0x119ce (type-table type
  12 `+0x1c`). The EXE keeps a standing overlapped `ReadFileEx` on the
  control device (IRP_MJ_READ → `SoundRsMidiWriteDataRecord` @0x1192c →
  `RsMidiTxDataRead` @0xf2e, which drains the ring and clears B+0xd0d4 on
  entry); an empty ring parks the IRP on the cancellable queue: the park
  helper 0x12a76 checks the IRP's cancel flag (+0x24) first — set →
  complete with `STATUS_CANCELLED` (0xC0000120) — else installs the cancel
  routine 0x12a46 into the IRP's +0x38 slot through the InterlockedExchange
  thunk 0x12e28 (site @0x12aaa), links the IRP's +0x58 queue node, and
  returns `STATUS_PENDING` (0x103). The cancel routine, called by the I/O
  manager with the IRP as arg2, unlinks the node, hands the IRQL byte at
  IRP+0x25 to `IoReleaseCancelSpinLock`, and completes the IRP with
  `STATUS_CANCELLED` (0xC0000120). CLEANUP (0x12) drains the same queue
  through the shared helper 0x12a22 — dequeue, `[irp+0x18]` = status,
  `IofCompleteRequest(irp, 8)` — cancelling every remaining parked IRP
  with 0xC0000120.
  The 0x119ce body is **[confirmed — raw disassembly]** and confirms the
  earlier hypothesis (it completes the parked READ IRPs): it derives the
  control sub-ext table (`*(*(DpcContext+0x28)+0x2c)` = base+0x6598),
  takes `KfAcquireSpinLock(state+4)`, then loops while `RsMidiTxDataCheck`
  (`[state+0x1c]` = 0x11210: TX ring head B+0xc094 ≠ tail +0xc098). Each
  iteration dequeues one parked READ IRP from the cancellable queue
  (state+8 = base+0x65a0) via the unlink helper 0x12af0
  (IoAcquireCancelSpinLock, unlink the IRP's +0x58 node,
  InterlockedExchange-clear the +0x38 slot), MDL-maps its buffer
  (`MmMapLockedPages`, or the raw `+0xc` pointer when `[mdl+6]&5`), drains
  up to 0x1000 bytes through `RsMidiTxDataRead` (`[state+0x14]` = 0x10f2e
  — which clears B+0xd0d4), sets IRP+0x18 = 0 / IRP+0x1c = drained count,
  and calls `IofCompleteRequest(irp, 8)`; then it releases the spinlock.
  Note the DPC **never touches B+0xd0d4 itself** — the flag is a
  writer-side guard that only the drain helper clears. The earlier claims
  "EXE read registered via `SoundSetRsMidiReadData`" (that is the
  `0x1dc008` RX-delivery handler) and "`RsMidiTxDataRead` @0x10f2e"
  (mis-citation: 0xf2e is `RsMidiTxDataRead`, 0x10f96 is
  `RsMidiRxDataWrite`) are retracted. [confirmed]
- **RX**: `RsMidiRxDataWrite` @0x10f96 (ioctl `0x1dc008`) implements the
  `F5` state machine and picks ring A vs B (see protocol doc);
  `SoundMidiInDeferred` @0x11ed4 — the **In-device DPC** (type-table types
  6–11) — completes pending client READ IRPs from the cancellable queues,
  the same dequeue→complete skeleton as the TX DPC but against its own
  state object (queues at +0x18/+0x20 — not the control sub-ext table);
  CLEANUP drains the closing handle's queues through the same helper
  0x12a22 (0xC0000120).
  The generic parser `MidiByteRec` @0x11f6c + `MidiRecord` @0x121b0
  timestamp messages (`SoundGetTime` @0x12930 = KeQuerySystemTime + perf
  counter) and `SoundMidiTableSet`/`SoundMidiResetTable` (0x1229a/0x12482)
  track sounding notes so that `MidiFlushDevice` @0x12116 / client close
  can emit note-offs. `SoundExcludeRoutine` @0x112b2 (type-table `+0x20`,
  **all 13 types**) is the per-type open-count/close hook, **not** an
  exclusion filter (the earlier reading is retracted): action 0 = open —
  increment the type's count byte; the first handle opened while nothing
  else is open also resets the F5 cache to 0xff, the TX ring pointers and
  the TX-DPC flag (and touches the RX F5 state, base+0x13668/+0x1366c);
  action 1 = cleanup/close — decrement; actions 2/3 acquire/release a
  dispatch mutex — one each for the Out ports (`base+0x48`), the In ports
  (`base+0x28`) and the control device (`base+8`); `_SoundDispatch` @0x12c24
  takes 2 before the per-type dispatcher and 3 after, so IRP processing is
  serialized within each group; action 4 = count==0 check. [confirmed]
- Caps: the `OutGetCapsA`…`F` / `InGetCapsA/B` functions build plain
  `MIDIOUTCAPS`/`MIDIINCAPS` blobs (layout + per-port `wPid` + per-mode
  string-ID tables in the protocol doc); the name never crosses the kernel
  boundary — blob offset 8 holds a DLL string **ID** the DLL replaces in
  place via `LoadStringW` (through `_InternalLoadString` @0x6bf0400c,
  ≤ 32 chars). Nonexistent ports return `STATUS_INSUFFICIENT_RESOURCES`.
  [confirmed]

## RDSMIDNT.EXE — serial engine

Registers window class `"Roland Serial MIDI Driver(Windows NT4.0) Control
Program"` (title `"...Ver2.00"`; `WM_PAINT` draws the placeholder status
text `サンプル・プログラム` — "sample program"). The EXE's version resource
carries a 1998–1999 copyright, vs 1996–2000 in the DLL/SYS strings — the
EXE is the older code branch. Window procedure `made_402270` @0x402270
[confirmed]:

- `0x2400` — the DLL's ping/start message and the engine's **lazy-start**
  trigger: the first call does `HeapCreate(0, 0x1400, 0)` (fail →
  `PostQuitMessage`) + `FUN_00401000`; returns 0 once the engine is up
  (the DLL reads 0 = ready), 1 on start failure (after posting quit).
- `WM_CLOSE` — gated by `FUN_00401810` @0x401810: sends IOCTL `0x1d4010`
  (CheckDeviceUse); **only when the kernel reports no MME device handle
  open** does it fall through to `DefWindowProc` (→ destroy → quit); while
  any port handle is open the message is swallowed (return 0). The intent
  — the engine survives until the last port closes — [hypothesis].
- `0x1400` — error report: `FUN_00402450` @0x402450 maps the ladder code
  to a message and shows `MessageBoxW` (title "Roland Serial MIDI Control
  Program Error"). **The EXE shows all the error strings, not the DLL**
  (the earlier attribution is retracted). Ladder (code → text): 0x100
  "No Serial MIDI Driver(Code000).", 0x200 "Serial MIDI Driver not
  recognized(Code000).", 0x300 "Serial MIDI Driver does not open(Code000).",
  0x400 "Serial port currently in use(Code000).", 0x500–0x510 "Error has
  occurred in serial port settings(Code000–016).", 0x600 "Error has
  occurred(Code000).", 0x700–0x709 "Error has occurred(Code100–109).",
  0x800 "Debug Message 000。", 0x900–0x904 "Data transmission
  error(Code000–004).", 0xa00–0xa04 "Data reception error(Code000–004).",
  0xb00 "…CTS/RTS flow control cannot be enabled…", 0xc00 "…Device
  currently in use…", 0xd00 "…Timeout in transmission processing…",
  0xe00–0xe02 "Debug Message 001–003。" (unimplemented placeholders).
  **Only codes ≠ 0 and < 0x900 then call `PostQuitMessage`** — fatal
  startup/configuration errors terminate the EXE; runtime data errors
  (≥ 0x900, including 0xb00) only show a box. [confirmed]
- `WM_DESTROY` — `FUN_004016c0` @0x4016c0 stop (clears the COM-in-use flag
  via `0x1d4014` value 0, stops the pumps) + `HeapDestroy` +
  `PostQuitMessage`.

Startup (`FUN_00401000` @0x401000, returns 1 success / 0 failure; the
failure code goes out via `0x1400`) [confirmed]:

1. allocate the 0x10cc-byte engine context from the start heap (0x700),
   create the seven events (0x701–0x707);
2. count the `\\.\RsMidiOutControl<n>` devices (loop-open
   `FUN_00401a00`/`FUN_004018d0`, name `wsprintfW("\\\\.\\RsMidiOutControl%d")`);
   none → 0x100; read control block #0 via `0x1d4004` (0x54 bytes) → 0x200;
   reopen control #0 read-write (ctx+4) → 0x300;
3. IOCTL `0x1d4014` value **0** — clear any COM-in-use flag left by a
   crashed predecessor (0x500); read `[COM Port, Handshaking]` via
   `0x1d400c` (→ ctx+0x430 / +0x10c1) (0x501); open `COM<value+1>`
   (`wsprintfW` "COM%d", share 0) → 0x400 on failure;
4. `GetCommProperties` validation ladder — 0x502 call failed, 0x503
   `dwMaxTxQueue != 0` (the driver owns the buffering, the UART queue must
   be empty), 0x504 subtype ≠ 1 (hardware UART), 0x505 settable-parameter
   bits 1/2/4/8/0x10/0x20, 0x506 settable-baud bit 0x4000, 0x507 no 8-bit
   data, 0x508 stop/parity config, 0x509/0x50a capability bits 0x80/0x40;
5. `GetCommState`→DCB→`SetCommState`: 38400-8-N-1, `fBinary`,
   `fAbortOnError`, DTR disabled, XON/XOFF off; handshaking off →
   `fRtsControl = ENABLE`; on → `fOutxCtsFlow` + `fRtsControl = HANDSHAKE`,
   requiring capability bit 0x2 else fallback-to-RTS-enabled + code 0xb00
   (box only, startup continues); failures 0x50b/0x50c;
6. zero all timeouts (0x50d/0x50e), `SetupComm(4096, 4096)` (0x50f);
7. spawn the TX pump thread (WINMM import `mmTaskCreate` — the same MME
   worker-thread API the DLL uses, § DLL; the EXE's "function" @0x402ba0
   is just its jmp thunk, misread by Ghidra; entry `made_401c30`, 0x708),
   wait its ready event, init (`FUN_00401e40`); spawn the RX pump thread
   (`made_401e80`, 0x709), wait, init (`FUN_004020f0`);
8. IOCTL `0x1d4014` value **1** — mark the COM port in use now that both
   pumps run (0x510); return 1.

Between steps `FUN_00402aa0(1)` pumps the message queue for ~1 ms
(GetTickCount loop + PeekMessage) to keep the UI responsive.

The EXE then runs three tasks:

1. **TX pump** (`made_401c30`): loops overlapped `ReadFileEx` (0x1000
   bytes) on `\\.\RsMidiOutControl0`, `WriteFileEx`s the buffer verbatim to
   the COM port — **the COM handle stays open for the thread's lifetime**
   (the earlier "CloseHandle per TX batch" claim is retracted); 1000 ms
   wait, on timeout purge + drop; on write failure `ClearCommError` +
   `PurgeComm(5)` and retry. [confirmed]
2. **RX pump** (`made_401e80`, TIME_CRITICAL): one-byte overlapped
   `ReadFileEx` + completion-event wait; applies the `F4`-suppression
   filter (exact semantics in the protocol doc); forwards survivors via
   one-byte overlapped `DeviceIoControl(0x1dc008)` (`ERROR_IO_PENDING` →
   `GetOverlappedResult`); stop flag → `PurgeComm` + exit; `ReadFileEx`
   failure → `ClearCommError` + re-arm. [confirmed]
3. **message loop** (main thread).

## Registry summary

`HKLM\SYSTEM\CurrentControlSet\Services\rdsmidnt`:

| Path | Type | Meaning |
|---|---|---|
| `Parameters\<instance>` | key | one subkey per card instance (enumerated by `DriverEntry`) |
| `Parameters\<instance>\COM Port` | DWORD | zero-based COM index, EXE opens `COM<value+1>`; the dialog emits 0/1/2/**4** (4 = broken COM4, see dialog bug above — the correct COM4 value 3 is only reachable by hand-edit) |
| `Parameters\<instance>\Handshaking` | DWORD | 0: RTS held, CTS ignored; 1: RTS/CTS hardware flow |
| `Parameters\<instance>\PortMode` | DWORD | 1 SC-88/Pro single, 2 SC-88/Pro multi, 100 SC-8850, 200 SC-8820, 300 SK-500 — **no mode 0** |
| `Parameters\<instance>\Devices\<name>` | key of DWORDs | one value per **exposed** device: name = kernel device name (e.g. `RsMidiOut5`), data = 4 (out) / 3 (in) / 0 (control); written by `SoundSaveDeviceName` under the per-mode filter, **deleted on driver unload** |
| `Parameters\<instance>\Configuration Error` | DWORD | written by `DriverEntry` after init: 0xff success, 0 config/shutdown-registration failure, 1 creation aborted mid-way |

[confirmed] read by SYS (`SoundReadConfiguration` via
`RtlQueryRegistryValues`) and DLL (`sndOpenParametersKey` @0x6bf03cea).
The user-facing *display* names exist only as DLL string resources (the
kernel deals in string IDs — protocol doc § port map).

## Quirks / bugs worth knowing

- The `F5`-then-realtime corner in the RX state machine can swallow one
  data byte (protocol doc § Quirks). [confirmed path, inferred impact]
- The `F5` TX cache is a **single shared byte** per card instance: every
  port switch re-emits the select by construction; consecutive writes to
  the same port do not. It is reset to 0xff when the **first** device opens
  while no other handle is open (the `SoundExcludeRoutine` open hook) —
  not on close. Deliberate, but not per-port as one might expect.
  [confirmed]
- The COFF name `SoundExcludeRoutine` suggests an exclusion filter; the
  body is a per-type open-count/close hook plus a per-dispatch serialization
  mutex (§ data flow). Same for the interface helper names
  `…RsMidiUseing`/`…ComPortUseing` — they track MME handle counts and one
  COM-in-use byte, nothing else.
- Port letter → device number: part groups 1–4, physical MIDI OUT
  connector 5 (C on SC-8820/SK-500, E on SC-8850 — `MMEMidiOutC` has a
  second branch emitting 5 in modes 200/300). Matches the README port
  semantics; the instruments' expectations are still [open].
- Port F and In C–F exist throughout (device objects, `MMEMidiOutF`, caps
  functions) but no PortMode exposes them: their caps always fail with
  `STATUS_INSUFFICIENT_RESOURCES` and they are never registered. Out E is
  the exception — exposed as the SC-8850's MIDI OUT 1 connector in mode
  100. [confirmed]
- The shutdown notification rides on the type-0 (Out F) device object —
  the never-exposed port carries the driver's shutdown hook. [confirmed]
- The DLL's `modMessage` cases 0xa–0xd issue IOCTLs the SYS rejects
  (dead code from an earlier generation — driver doc § DLL). [confirmed]
- `0x1dc008`/`0x1d821b` ioctl parameter probing is missing (above).
- Window class name says "Windows NT4.0" although the INF only targets
  2000/XP — the EXE is the same codebase as the NT4-era Ver 2.00.

## How this was reverse engineered

`analyzeHeadless` import into a scratch project (`/tmp/opencode/ghidra-roland`,
all three programs analyzed and saved) + whole-program decompile
post-script (`DecompileDump.java`), with `/home/jussi/ghidra_scripts/MakeFuncsDump.java`
to materialise functions Ghidra misses (creates functions at given
absolute addresses, then dumps all decompiled C and saves the project —
used for `SoundCardInstanceInit` @0x1432d → `made_1432d`, the EXE pumps
`made_401c30`/`made_401e80`, the EXE WndProc `made_402270`, and the five
unnamed SYS interface helpers `made_11210/1122a/1123a/1124a/1129e`).
`MakeFuncsDumpAll.java` (same directory) is a variant that writes one dump
file per program and tolerates addresses outside a program's address
space. Dumps live at
`/tmp/opencode/roland/RDSMIDNT.{SYS,SYS2,DLL,EXE,EXE-wndproc,SYS-iface}.c`.
radare2 is **not** installed and was not needed (the earlier
"cross-checks with r2/rabin2" note is retracted).

Naming/addresses come from the appended **COFF symbol tables** (SYS @file
offset 0x5420, DLL @0x8220 — section-relative RVAs, absolute = ImageBase +
RVA; the EXE has none). Only the DLL has a PE export directory (the three
MME entry points — see the note at the top). The `$SG####`/named COFF
symbols are the SYS's real symbols.

`RDSMIDNT.DLL` RT_STRING quirk: string-block resource names are
non-standard (444, 451, …, 2376, 2382, …, 2438); the string IDs used in
code follow `16·(resource-name−1) + position` (0-based within the block),
e.g. ID 38300 = block 2394 position 12. Block data entries are
resource-section-relative, string data image-RVA-relative, and the string
runs are bare `[u16 len][UTF-16LE]` sequences with **no per-block count
prefix**. Record IDs as observed; the DLL resolves them itself
(`_InternalLoadString`).