//! ALSA raw sequencer client, built on the `alsa` crate: exposes one read
//! port (device → system) and one or more write ports (system → device).
//!
//! The FFI surface, the `snd_seq_event_t` layout and the ABI live in
//! `alsa::seq`; this module only adds the parts specific to this bridge —
//! building events for fixed, direct dispatch to subscribers and rendering
//! received events back into plain MIDI wire bytes (see [`event_to_wire`]).

use std::ffi::CString;
use std::io;

use alsa::poll::Descriptors as _;
use alsa::seq::{
    Event, EventType, EvCtrl, EvNote, EvQueueControl, PortCap, PortType, Seq as AlsaSeq,
};
use alsa::Direction;

fn ioerr(ctx: &str, e: alsa::Error) -> io::Error {
    let kind = io::Error::from_raw_os_error(e.errno()).kind();
    io::Error::new(kind, format!("{ctx}: {e}"))
}

/// Handle to an open ALSA sequencer client. The inner `alsa::seq::Seq` is
/// `Send` but not `Sync`; share it through a `Mutex` — both directions use it
/// (the RX thread sends events, the TX loop receives them), serialized there.
pub struct Seq {
    seq: AlsaSeq,
    client_id: u8,
}

impl Seq {
    /// Open the default duplex sequencer client and set its display name.
    pub fn open(client_name: &str) -> io::Result<Self> {
        let seq = AlsaSeq::open(None, None, false)
            .map_err(|e| ioerr("cannot open ALSA sequencer (is snd-seq loaded?)", e))?;
        let name =
            CString::new(client_name).map_err(|_| io::Error::other("client name contains NUL"))?;
        seq.set_client_name(&name)
            .map_err(|e| ioerr("snd_seq_set_client_name", e))?;
        let client_id = seq.client_id().unwrap_or(0).max(0) as u8;
        Ok(Self { seq, client_id })
    }

    pub fn client_id(&self) -> u8 {
        self.client_id
    }

    /// Create a port the system can read from (delivers device → host data).
    pub fn create_read_port(&self, name: &str) -> io::Result<u8> {
        self.create_port(name, PortCap::READ | PortCap::SUBS_READ)
    }

    /// Create a port the system can write to (feeds host → device data).
    pub fn create_write_port(&self, name: &str) -> io::Result<u8> {
        self.create_port(name, PortCap::WRITE | PortCap::SUBS_WRITE)
    }

    fn create_port(&self, name: &str, caps: PortCap) -> io::Result<u8> {
        let name = CString::new(name).map_err(|_| io::Error::other("port name contains NUL"))?;
        let ty = PortType::MIDI_GENERIC | PortType::SYNTH;
        let rc = self
            .seq
            .create_simple_port(&name, caps, ty)
            .map_err(|e| ioerr("snd_seq_create_simple_port", e))?;
        Ok(rc as u8)
    }

    /// The file descriptor to poll for incoming events (POLLIN).
    pub fn poll_fd(&self) -> io::Result<libc::pollfd> {
        let pfds = (&self.seq, Some(Direction::Capture))
            .get()
            .map_err(|e| ioerr("snd_seq_poll_descriptors", e))?;
        pfds.into_iter()
            .next()
            .ok_or_else(|| io::Error::other("no sequencer poll descriptor"))
    }

    /// Dispatch one event directly to all subscribers of its destination. The
    /// kernel stamps the source client from the file handle, so only the source
    /// port needs to be set here (matching `SND_SEQ_QUEUE_DIRECT` +
    /// `SND_SEQ_ADDRESS_SUBSCRIBERS` dispatch the driver relies on).
    fn dispatch(&self, ev: &mut Event, port: u8) -> io::Result<()> {
        ev.set_direct();
        ev.set_subs();
        ev.set_source(port as i32);
        self.seq
            .event_output_direct(ev)
            .map_err(|e| ioerr("snd_seq_event_output_direct", e))?;
        Ok(())
    }

    /// Send a note-type event (`Noteon`/`Noteoff`/`Keypress`) out of read port `port`.
    pub fn send_note(
        &self,
        kind: EventType,
        port: u8,
        ch: u8,
        note: u8,
        vel: u8,
    ) -> io::Result<()> {
        let mut ev = Event::new(
            kind,
            &EvNote {
                channel: ch,
                note,
                velocity: vel,
                off_velocity: 0,
                duration: 0,
            },
        );
        self.dispatch(&mut ev, port)
    }

    /// Send a controller-type event out of read port `port`.
    pub fn send_ctrl(
        &self,
        kind: EventType,
        port: u8,
        ch: u8,
        param: u32,
        value: i32,
    ) -> io::Result<()> {
        let mut ev = Event::new(kind, &EvCtrl { channel: ch, param, value });
        self.dispatch(&mut ev, port)
    }

    /// Send an argument-less event (real-time, tune request, active sensing).
    pub fn send_bare(&self, kind: EventType, port: u8) -> io::Result<()> {
        // Start/continue/stop/clock carry a (queue-control) payload the crate
        // types as `EvQueueControl<()>`; tune request / reset / sensing carry none.
        let mut ev = match kind {
            EventType::Clock
            | EventType::Start
            | EventType::Continue
            | EventType::Stop
            | EventType::QueueSkew => Event::new(kind, &EvQueueControl::<()>::default()),
            _ => Event::new(kind, &()),
        };
        self.dispatch(&mut ev, port)
    }

    /// Send a complete sysex buffer out of read port `port`.
    pub fn send_sysex(&self, port: u8, data: &[u8]) -> io::Result<()> {
        let mut ev = Event::new_ext(EventType::Sysex, data);
        self.dispatch(&mut ev, port)
    }

    /// Drain all pending received events, calling `f` for each. Variable
    /// length (sysex) payloads are reachable via `Event::get_ext` inside the
    /// callback and stay valid only for its duration.
    pub fn receive<F>(&self, mut f: F) -> io::Result<()>
    where
        F: FnMut(&Event),
    {
        let mut input = self.seq.input();
        loop {
            // fetch=true: pull anything readable on the sequencer fd into the
            // local pool first; otherwise pending would stay 0 even when poll()
            // reported readable data.
            let pending = input
                .event_input_pending(true)
                .map_err(|e| ioerr("snd_seq_event_input_pending", e))?;
            if pending == 0 {
                return Ok(());
            }
            let ev = match input.event_input() {
                Ok(ev) => ev,
                // poll() reported readable data, but the pool drained first.
                Err(ref e) if e.errno() == libc::EAGAIN => return Ok(()),
                Err(e) => return Err(ioerr("snd_seq_event_input", e)),
            };
            f(&ev);
        }
    }
}

/// What an incoming sequencer event means on the wire.
pub enum Wire<'a> {
    /// MIDI bytes of a channel-voice / system message.
    Bytes(&'a [u8]),
    /// Nothing to send (queue management, user events, ...).
    Ignore,
}

/// Render an incoming event into MIDI wire bytes, using no running status
/// (exactly like the Windows driver's `MODM_DATA` path). `scratch` is reused
/// for every short message; sysex passes through by reference.
pub fn event_to_wire<'a>(ev: &'a Event, scratch: &'a mut [u8; 12]) -> Wire<'a> {
    // `get_data` returns the typed payload only for matching event types, so
    // each branch below reads the member its event actually carries.
    let n = ev.get_data::<EvNote>().unwrap_or_default();
    let c = ev.get_data::<EvCtrl>().unwrap_or_default();
    let nch = n.channel & 0x0f;
    let ch = c.channel & 0x0f;
    match ev.get_type() {
        EventType::Noteon => fixed(scratch, &[0x90 | nch, n.note, n.velocity]),
        EventType::Noteoff => fixed(scratch, &[0x80 | nch, n.note, n.velocity]),
        EventType::Keypress => fixed(scratch, &[0xA0 | nch, n.note, n.velocity]),
        EventType::Controller => fixed(scratch, &[0xB0 | ch, c.param as u8, c.value as u8]),
        EventType::Pgmchange => fixed(scratch, &[0xC0 | ch, c.value as u8]),
        EventType::Chanpress => fixed(scratch, &[0xD0 | ch, c.value as u8]),
        EventType::Pitchbend => {
            let v = (c.value + 8192).clamp(0, 16383) as u16;
            fixed(scratch, &[0xE0 | ch, (v & 0x7f) as u8, (v >> 7) as u8])
        }
        // 14-bit CC as an explicit MSB/LSB CC pair (LSB number = MSB + 32).
        EventType::Control14 => {
            let lsb_param = (c.param as u8).wrapping_add(32);
            fixed(
                scratch,
                &[
                    0xB0 | ch,
                    c.param as u8,
                    (c.value >> 7) as u8,
                    0xB0 | ch,
                    lsb_param,
                    (c.value & 0x7f) as u8,
                ],
            )
        }
        // NRPN / RPN: param pair + data entry pair, as four CC messages.
        EventType::Nonregparam | EventType::Regparam => {
            let (msb, lsb): (u8, u8) = if ev.get_type() == EventType::Regparam {
                (100, 98)
            } else {
                (101, 99)
            };
            fixed(
                scratch,
                &[
                    0xB0 | ch,
                    msb,
                    (c.param >> 7) as u8,
                    0xB0 | ch,
                    lsb,
                    (c.param & 0x7f) as u8,
                    0xB0 | ch,
                    6, // data entry MSB
                    (c.value >> 7) as u8,
                    0xB0 | ch,
                    38, // data entry LSB
                    (c.value & 0x7f) as u8,
                ],
            )
        }
        EventType::Songpos => fixed(
            scratch,
            &[0xF2, (c.param & 0x7f) as u8, (c.param >> 7) as u8],
        ),
        EventType::Songsel => fixed(scratch, &[0xF3, c.param as u8]),
        EventType::Qframe => fixed(scratch, &[0xF1, c.param as u8]),
        EventType::Clock => fixed(scratch, &[0xF8]),
        EventType::Start => fixed(scratch, &[0xFA]),
        EventType::Continue => fixed(scratch, &[0xFB]),
        EventType::Stop => fixed(scratch, &[0xFC]),
        EventType::TuneRequest => fixed(scratch, &[0xF6]),
        EventType::Sensing => fixed(scratch, &[0xFE]),
        EventType::Reset => fixed(scratch, &[0xF0]),
        EventType::Sysex => match ev.get_ext() {
            Some(b) => Wire::Bytes(b),
            None => Wire::Ignore,
        },
        _ => Wire::Ignore,
    }
}

fn fixed<'a>(scratch: &'a mut [u8; 12], msg: &[u8]) -> Wire<'a> {
    scratch[..msg.len()].copy_from_slice(msg);
    Wire::Bytes(&scratch[..msg.len()])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn note_on_to_wire() {
        let ev = Event::new(
            EventType::Noteon,
            &EvNote {
                channel: 3,
                note: 60,
                velocity: 100,
                off_velocity: 0,
                duration: 0,
            },
        );
        let mut scratch = [0u8; 12];
        match event_to_wire(&ev, &mut scratch) {
            Wire::Bytes(b) => assert_eq!(b, [0x93, 60, 100]),
            Wire::Ignore => panic!("expected bytes"),
        }
    }

    #[test]
    fn sysex_passes_through() {
        let raw = [0xF0, 0x42, 0x30, 0x01, 0xF7];
        let ev = Event::new_ext(EventType::Sysex, &raw[..]);
        let mut scratch = [0u8; 12];
        match event_to_wire(&ev, &mut scratch) {
            Wire::Bytes(b) => assert_eq!(b, raw),
            Wire::Ignore => panic!("expected bytes"),
        }
    }

    #[test]
    fn pitch_bend_centers_on_value() {
        // value -8192..8190 maps to 0..16382 as LSB/MSB, no running status.
        let ev = Event::new(
            EventType::Pitchbend,
            &EvCtrl {
                channel: 1,
                param: 0,
                value: 8190,
            },
        );
        let mut scratch = [0u8; 12];
        match event_to_wire(&ev, &mut scratch) {
            Wire::Bytes(b) => assert_eq!(b, [0xE1, 0x7E, 0x7F]),
            Wire::Ignore => panic!("expected bytes"),
        }
    }
}
