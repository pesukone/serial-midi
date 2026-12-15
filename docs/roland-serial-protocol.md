# Roland serial MIDI wire protocol (SC-8850 / SC-8820 / SK-500 / SC-88 Pro)

What goes over the RS-232 cable between a PC and the Roland "Serial MIDI"
port, as reverse engineered from `serial32_wxp2k/RDSMIDNT/` (the Windows
2000/XP driver set: `RDSMIDNT.DLL` + `RDSMIDNT.SYS` + `RDSMIDNT.EXE`,
"Roland Serial MIDI Driver Ver.3.2", (C) 1996–2000). Driver internals are in
[`roland-rdsmidnt-driver.md`](roland-rdsmidnt-driver.md).

Evidence tags used below:

- **[confirmed]** — observed directly in the driver disassembly/decompilation.
- **[hypothesis]** — a reasonable inference, not proven.
- **[open]** — unresolved question.

Addresses cited: `RDSMIDNT.SYS` at its native image base (`0x10000`, so
e.g. `RsMidiRxDataWrite` @0x10f96), `RDSMIDNT.DLL` at `0x6bf00000`,
`RDSMIDNT.EXE` at `0x400000`. Function names come from the binaries'
appended COFF symbol tables (SYS @file offset 0x5420, 218 records; DLL
@0x8220, 327 records; the EXE has none — its `FUN_`/`made_` names are
Ghidra-generated). Only the DLL has a PE export directory, with exactly
three entries: `DriverProc`, `midMessage`, `modMessage`. Device-name
strings are `RDSMIDNT.DLL` RT_STRING resource IDs. Card-context offsets
in this document are relative to the runtime base **B** of the driver doc
§ context layout (= allocation base + 0x65c8).

## Summary

The link is **plain MIDI bytes in both directions**, with exactly one
protocol addition: a 2-byte **`F5 <device>` port-select message** that the
host emits before writing to a different logical port, and that the driver
consumes (never shows to applications) in the device→host direction to tell
apart data coming from the instrument's internal groups vs. its physical
MIDI IN jack. There is **no chunking, no escaping, no ACK, and no
checksum** — byte-level transparency apart from the `F5` handling and the
EXE's `F4` suppression filter (below). This is the same idea as the Korg
NS5R's `F5 <dev>` device select
([`serial-protocol.md`](serial-protocol.md)), but without Korg's `FF`
chunking layer.

## Physical layer

| Setting | Value | Evidence |
|---|---|---|
| Baud rate | 38400 | [confirmed] `RDSMIDNT.EXE` serial init @0x401000: DCB `BaudRate = 0x9600`. The UART validation ladder rejects a port whose settable-baud mask lacks bit `0x4000` (error 0x506). |
| Format | 8 data bits, none parity, 1 stop bit | [confirmed] same init: `ByteSize = 8`, parity byte 0; the ladder requires settable 8-bit data (0x507) and the driver's stop/parity configuration (0x508) |
| DTR | never asserted | [confirmed] DCB flags forced to `fDtrControl = DISABLE` |
| Flow control, default (`Handshaking=0`) | `RTS_CONTROL_ENABLE` (RTS held active), CTS **not** honoured | [confirmed] same DCB setup |
| Flow control, `Handshaking=1` | `fOutxCtsFlow` + `RTS_CONTROL_HANDSHAKE`; requires `dwProvCapabilities` bit `0x2`, else falls back to RTS-enabled and reports error `0xb00` ("CTS/RTS flow control cannot be enabled") | [confirmed] same |
| XON/XOFF | never enabled (`fOutX`/`fInX` cleared) | [confirmed] |
| Read timeouts | all zero (`GetCommTimeouts`→zero→`SetCommTimeouts`); the RX pump blocks on one-byte overlapped `ReadFileEx` + event wait | [confirmed] EXE @0x401e80 |
| UART requirements | `GetCommProperties` ladder, each failure its own code: 0x502 call failed, 0x503 `dwMaxTxQueue != 0`, 0x504 subtype `!= 1` (not a hardware UART), 0x505 missing settable-parameter bits (1/2/4/8/0x10/0x20), 0x506 baud bit, 0x507 no 8-bit data, 0x508 stop/parity, 0x509/0x50a capability bits 0x80/0x40; then `GetCommState`/`SetCommState` (0x50b/0x50c), timeouts (0x50d/0x50e), `SetupComm(4096, 4096)` (0x50f), worker-thread creation (0x708+) | [confirmed] EXE @0x401000 |
| Host port choice | driver opens `COM<value+1>` from the stored zero-based `COM Port` value (see driver doc for the COM4 dialog bug) | [confirmed] EXE `wsprintfW("COM%d", v+1)` |
| Instrument side (SC-88 Pro) | `COMPUTER` switch: **PC-2** = serial port at 38 400 bps raw MIDI; PC-1 = 31 250 bps plain MIDI; MIDI = connectors only. The handshaking lines are HSKo/HSKi on the unit's mini DIN-8, wired to the PC's RTS/CTS (DB9: HSKo pin 1 → 7, HSKi pin 2 → 8) | SC-88 Pro manual: `COMPUTER` switch, cable wiring diagrams p.149 |
| Instrument side (SC-8850/8820/SK-500) | Roland "computer" connector (same mini DIN-8 cable family as the SC-88 Pro), driven at 38 400 bps | README.TXT ("computer cable") + driver DCB [confirmed]; per-model jack naming [hypothesis] |
| Device-side receive errors | "Check Sum Error" (bad checksum of a *received* exclusive message) and "MIDI Buff. Full" (received more MIDI data than the unit can process) are errors the **unit displays on its own panel** — receive-side conditions, not wire-level signals | SC-88 Pro manual p.147–148 "If a message appears"; README.TXT troubleshooting |

`README.TXT` warns that cables without CTS/RTS wiring need the
"handshaking" option turned **off** (the default), consistent with the DCB
modes above; with flow control enabled, reconnecting the cable dumps the
whole accumulated buffer at once, which can malfunction the instrument
[confirmed].

## Host → device direction (MIDI OUT)

### Device select — `F5 <n>`

The kernel driver keeps a cached "current device number" byte — **one byte
per card instance** (B+0xd09c = allocation base +0x13664), shared by all
output ports.
Each MME output port has its own helper (`MMEMidiOutA`..`F`,
`RDSMIDNT.SYS` @0x10770–0x10e46 — names per the COFF symbol table). When
the app writes to a port whose device number differs from the cached one,
the driver first pushes `F5 <n>` and then the payload bytes into the TX
ring; otherwise the payload goes out raw:

```
F5 <n>  <raw MIDI bytes ...>
```

[confirmed] `MMEMidiOutX` helpers: compare `+0xd09c` against a per-letter
hardcoded constant, on mismatch write the 2-byte prefix `0xF5, n`, store the
new value, then copy the MIDIHDR bytes.

Device numbers per port letter:

| Port letter | `F5 <n>` | Notes |
|---|---|---|
| A | 1 | part group A — **no `F5` at all in PortMode 1** (single-port mode): `MMEMidiOutA` @0x10770 wraps its whole F5 block in `if (PortMode != 1)`; `F5 01` only in the multi-port modes [confirmed] |
| B | 2 | part group B [confirmed] |
| C | 3 | part group C — but **5** in PortMode 200/300, where C is the physical MIDI OUT connector instead (`MMEMidiOutC` @0x10a16 has both branches) [confirmed] |
| D | 4 | part group D (SC-8850); stays 4 in every PortMode [confirmed] |
| E | 5 | SC-8850 MIDI OUT 1 connector; exposed as an MME port in PortMode 100 only [confirmed] |
| F | 6 | reserved — never exposed as an MME port in any mode [confirmed] |

The pattern: part groups are 1–4, and the physical MIDI OUT *connector*
port uses 5 whenever it is exposed as a separate port (C on SC-8820/SK-500,
E on SC-8850).

The cache starts at **0xff** — which never matches a valid port number
(1–6), so the first write after a driver (re)load always emits the select —
and is shared across ports: any port switch re-emits `F5`, consecutive
writes to the same port do not. Closing ports does not reset it; the open
hook (`SoundExcludeRoutine` @0x112b2, action 0) resets it — together with
the TX ring pointers and the TX DPC flag — whenever a device is opened
while no other handle is open. [confirmed code; hypothesis about
intent]

### Payload

Everything after the (optional) prefix is the application's MIDIHDR bytes
verbatim: status bytes, data bytes, `F0 ... F7` dumps, running status, and
real-time messages all pass through untouched. The driver does **not**
expand running status, does not split buffers, and computes nothing over
the payload. [confirmed] `SoundIoctlMidiPlay` @0x11d88 → per-port helper
(via the port sub-extension vtable) → 4 KB TX ring; `RDSMIDNT.EXE` copies
the ring to the UART with `WriteFileEx`.

The DLL strips app-emitted `F5` messages before they reach the driver
(`modMIDIlength` gives `F5` a length of 0), so applications cannot forge
port selects — the only `F5`s on the wire are driver-inserted ones.
[confirmed]

## Device → host direction (MIDI IN)

The EXE's RX pump (`RDSMIDNT.EXE` @0x401e80, TIME_CRITICAL priority) reads
the UART with one-byte overlapped `ReadFileEx` calls and applies a small
filter before forwarding each surviving byte, one per overlapped
`DeviceIoControl(0x1dc008)` call, to the kernel:

A suppression flag (context `+0x42f`, initialised to **0** at EXE startup)
gates delivery:

1. `0xF4` → **clear** the flag; the `F4` byte itself is dropped.
2. Any other status byte `0x80`–`0xF7` (including `0xF9`) → **set** the
   flag and deliver.
3. While the flag is 0, data bytes (`<0x80`) are dropped. (Status bytes
   `0x80`–`0xF7` always set the flag, so they re-arm and are delivered —
   only `F4` itself is ever dropped among status bytes.)
4. Bytes `≥0xF8` (real-time/system) are **always** delivered and leave the
   flag untouched — they neither re-arm nor extend suppression.

[confirmed] the filter code in the EXE RX pump; [open] the meaning of
`0xF4` — see Open questions.

The kernel's `RsMidiRxDataWrite` @0x10f96 then runs the `F5` state machine
(expect flag B+0xd0a0, parameter B+0xd0a4):

- outside the expect state, `F5` → set the flag and swallow the byte;
- inside the expect state:
  - a **data byte** (`< 0x80`) → clear the flag, store the byte as the
    current device number (B+0xd0a4), swallow it;
  - another `F5` → swallow it, stay in the expect state;
  - any other status (`0x80`–`0xF7`) → clear the flag and deliver;
  - a real-time byte (`≥ 0xF8`) → deliver, **flag untouched** (see Quirks).
- every delivered byte goes into one of the two per-port receive rings:
  - **ring B** (the "second input", surfaced as the physical-MIDI-IN MME
    port) iff `PortMode ∈ {100, 200, 300}` (SC-8850/SC-8820/SK-500) **and**
    the last stored `F5` parameter is non-zero **and** `≥ 5`;
  - **ring A** (port "A", the internal part-groups) otherwise.

[confirmed] `RsMidiRxDataWrite` @0x10f96; the routing compares the
parameter against 5 and `PortMode` against 100/200/300.

So on SC-8850/SC-8820/SK-500 the device is expected to tag its outgoing
stream with `F5 <n>` just like the host does, with `n ≥ 5` meaning "this
came from the physical MIDI IN jack / external keyboard" and `n < 5`
meaning "internal group data". [hypothesis: the exact device-side meaning
of each parameter — e.g. 5 = MIDI IN jack, 6 = keyboard — since only the
`≥5` split is visible in the driver]

On SC-88/SC-88 Pro (PortMode 1/2) everything goes to ring A regardless of
the parameter; a device that still sends `F5 <n>` messages has them
swallowed, the payload delivered to a single input. [confirmed]

### Quirks

- A real-time byte (`≥0xF8`) arriving **between** `F5` and its parameter:
  the state machine delivers it but leaves the "expect parameter" flag set,
  so the *next* data byte is swallowed — and stored as the (wrong) device
  number. [confirmed code path; hypothesis about the observable effect —
  a rare 1-byte drop, only if a device interleaves real-time bytes here]
- Real-time bytes never clear the `F4` suppression flag: an `F4` window
  stays suppressed across an `F8`–`FF` burst until the next non-`F4`
  `0x80`–`0xF7` status arrives (which re-arms and is itself delivered).
  [confirmed]

## Per-model MME port map

How the wire maps to what applications see. `PortMode` is the registry
value set by the DLL's settings dialog ("Use multiple ports" unchecked →
1; checked → 2/100/200/300 by the "Sound generator" combo). **There is no
mode 0.** Device names are `RDSMIDNT.DLL` string resources; the kernel caps
functions return the string **ID** at blob offset 8 and the DLL resolves it
in place (details in the driver doc). Port semantics per `README.TXT`
("The device name of the Roland Serial MIDI Driver will be as follows
depending on the settings in the Driver setting dialog box"):

| PortMode | Sound generator | OUT ports (string IDs) | IN ports (string IDs) |
|---|---|---|---|
| 1 | (multiple unchecked) | `Roland Serial MIDI Out A` (38111) — part group A | `Roland Serial MIDI Input` (38100) |
| 2 | SC-88, SC-88Pro | `Roland Serial MIDI Out A` (38211), `…Out B` (38212) — part groups A/B | `Roland Serial MIDI Input` (38200) |
| 100 | SC-8850 | `…Out A`–`…Out E` (38310–38314) — part groups A–D + MIDI OUT 1 connector | `Roland SC-8850` (38300, part groups A–D), `Roland SC-8850 MIDI IN 1` (38301) |
| 200 | SC-8820 | `…Out A`–`…Out C` (38410–38412) — part groups A/B + MIDI OUT connector | `Roland SC-8820` (38400, part groups A/B), `Roland SC-8820 MIDI IN` (38401) |
| 300 | SK-500 | `…Out A`–`…Out C` (38510–38512) — part groups A/B + MIDI OUT connector | `Roland SK-500 (S)` (38500, part groups A/B), `Roland SK-500 Keyboard (S)` (38501) |

All names [confirmed] as DLL RT_STRING resources; the mode assignment is
[confirmed] — the caps functions branch on `PortMode` exactly this way, and
the kernel's per-mode device registration matches `README.TXT` port for
port. (The earlier table with a "mode 0 legacy" row and string IDs mistaken
for product words is retracted.)

Caps blobs are plain `MIDIOUTCAPS` (0x54 bytes) / `MIDIINCAPS` (0x4c
bytes) structures: `wMid = 0x18`, per-port `wPid` (Out A–E: `0x79`–`0x7d`;
In A `0x81`, In B `0x82`), `vDriverVersion = 0x800` (= 8.00), the string ID
at `+8`, and a fixed tail (OUT: `dwFormats = 1`, `wChannels = 0`,
`wReserved1 = 0xffff`, `dwSupport = 0`; IN: `dwSupport = 0`) — the same
tail in every mode and port. [confirmed]
`SoundMidiOutGetCapsA`…`F` @0x13110–0x134de, `SoundMidiInGetCapsA/B`
@0x13562/0x13628, shared `InGetCapsC–F` @0x136e4.

Ports that don't exist in the current mode fail caps with
`STATUS_INSUFFICIENT_RESOURCES` (In B and Out B–F in modes 1/2, Out D/E
outside mode 100, In C–F and Out F always) — but the DLL never asks: the
device list it enumerates comes from the registry `Devices` key, which
only contains the exposed ports (driver doc). The earlier "caps name is
handed to the kernel via the user-mode config write" hypothesis is
retracted: the name never crosses the kernel boundary — the kernel returns
an ID, the DLL substitutes the text. [confirmed]

## Sequences

Host plays a C-major chord on port B (SC-8850), first transmission:

```
host→dev:  F5 02  90 3C 40  91 44 40  92 4B 40        (select B, then raw)
host→dev:  B0 07 64                                 (same port: no F5)
host→dev:  F5 01  90 3C 40                          (switch to port A: new F5)
```

Device reports keys pressed on its physical MIDI IN jack:

```
dev→host:  F5 05  90 3C 64  80 3C 00                (kernel: F5 05 → ring B)
dev→host:  F0 41 ...  F7                             (exclusive: delivered byte-exact)
```

Device signalling a receive problem with `F4` (hypothesised):

```
dev→host:  F4 01              → F4 dropped; its parameter 01 dropped too
                                (data byte, flag = 0)
dev→host:  90 3C 64           → 0x90 re-arms the flag (delivered),
                                3C 64 follows
dev→host:  F8                 → delivered even mid-suppression (bypass)
```

## Comparison with the other targets

- **Korg NS5R** ([`serial-protocol.md`](serial-protocol.md)): same 38400
  8N1 and same `F5 <dev>` select concept, but Korg additionally wraps
  "Default MIDI"/"MIDI Out" payloads in `FF`-prefixed 1–4-byte chunks.
  Roland has no such layer — a ttymidi-style 3-byte-fixed framing or the
  Korg chunking would both be wrong for Roland.
- **ttymidi**: expects fixed 3-byte frames with padded single-parameter
  messages; Roland's stream is plain MIDI, so an NS5R/ttymidi bridge cannot
  be reused for Roland without dropping that framing.

## Open questions

- **[open]** What is `0xF4`? The driver only ever *suppresses* it: the EXE
  filter drops it and everything after it until the next non-`F4` status
  re-arms (confirmed above); the DLL's long-data splitter gives `F4` a
  length of 1 (a 2-byte message) while stripping app-emitted `F5`
  entirely. No device-side documentation was found. [hypothesis] It is an
  out-of-band receive-side notification from the serial firmware — the
  instruments do display receive errors ("Check Sum Error", "MIDI Buff.
  Full", manual p.147–148; README ties those to bad or rapid exclusive
  data), and the driver never logs or surfaces `F4`.
- **[open]** `0xF9` and `0xFD` are undefined in the MIDI spec but are not
  filtered — `0xF9` is treated exactly like any other re-arming status
  byte. Whether the device ever emits them [unverified].
- **[open]** Whether a device ever sends `F5 06` (device number 6, which
  the host allocates to port F but never uses itself).
- The device-side meaning of `F5` parameters per model: the host-side
  pattern is now confirmed (part groups 1–4; the physical MIDI OUT
  connector port uses 5 — C on SC-8820/SK-500, E on SC-8850, matching the
  README port semantics), but what the *instruments* expect and send per
  model remains [open].
- **[confirmed]** No checksum exists anywhere in the host stack: every TX
  and RX path was checked; nothing computes a running sum. The manual's
  "Check Sum Error" is the instrument's own received-exclusive-message
  check (p.147), unrelated to the serial host link. [hypothesis] the
  SCCI-era checksum idea simply doesn't apply to this protocol.