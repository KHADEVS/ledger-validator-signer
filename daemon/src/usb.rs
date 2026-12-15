//! A Ledger Nano S Plus over USB: its HID interface, in reports of 64 bytes.
//!
//! A command or an answer is cut into reports. Each starts with a channel (2 bytes), the tag
//! 0x05 and the number of the report (2 bytes, from 0), and the first one then gives the length
//! of the whole (2 bytes). Integers are big endian, and the last report is filled with zeros.
//!
//! The host picks the channel, and the device answers on the channel of the last report it
//! received. Every command here goes on a channel of its own, and a report that comes back on
//! another one is left out: it answers an earlier command, one the daemon had stopped waiting
//! for. A late answer can still leave on the channel of the command that follows it. What
//! keeps that one away from a duty is in `device.rs`.

use hidapi::{HidApi, HidDevice};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::time::{Duration, Instant};

const LEDGER: u16 = 0x2C97;
/// The interface that takes commands. The device has another one, for FIDO.
const COMMANDS: u16 = 0xFFA0;
const TAG: u8 = 0x05;
const REPORT: usize = 64;
/// The longest wait for an answer: a command that asks on the screen is answered when a button
/// is pressed. `device.rs` gives each command its own wait, up to this.
const PATIENCE: Duration = Duration::from_secs(180);

/// The app is built for the Nano S Plus only. No other Ledger is opened, so none can be sent a
/// command by mistake. The product id is 0x0005 on old versions of its OS, 0x50xx since.
fn nano_s_plus(product: u16) -> bool {
    product == 0x0005 || product >> 8 == 0x50
}

/// The reports that carry `message` on `channel`.
pub fn reports(channel: u16, message: &[u8]) -> io::Result<Vec<[u8; REPORT]>> {
    let length = u16::try_from(message.len()).map_err(|_| io::Error::other("message too long"))?;
    let mut left = length.to_be_bytes().to_vec();
    left.extend_from_slice(message);
    let mut out = Vec::new();
    while !left.is_empty() {
        let number = u16::try_from(out.len()).map_err(|_| io::Error::other("message too long"))?;
        let mut report = [0u8; REPORT];
        report[..2].copy_from_slice(&channel.to_be_bytes());
        report[2] = TAG;
        report[3..5].copy_from_slice(&number.to_be_bytes());
        let taken = left.len().min(REPORT - 5);
        report[5..5 + taken].copy_from_slice(&left[..taken]);
        left.drain(..taken);
        out.push(report);
    }
    Ok(out)
}

/// The answer to one command, put back together one report at a time.
pub struct Answer {
    channel: [u8; 2],
    length: Option<usize>,
    data: Vec<u8>,
    next: u16,
}

impl Answer {
    /// The answer to the command sent on `channel`.
    pub fn on(channel: u16) -> Self {
        Self {
            channel: channel.to_be_bytes(),
            length: None,
            data: Vec::new(),
            next: 0,
        }
    }

    /// Takes one report. True once the answer is whole. A report on another channel answers an
    /// earlier command: it is left out.
    pub fn take(&mut self, report: &[u8]) -> io::Result<bool> {
        let wrong = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
        if report.len() != REPORT {
            return Err(wrong("a report of another size"));
        }
        if report[..2] != self.channel {
            return Ok(false);
        }
        if report[2] != TAG {
            return Err(wrong("a report that is not part of an answer"));
        }
        if report[3..5] != self.next.to_be_bytes() {
            return Err(wrong("a report out of order"));
        }
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| wrong("an answer too long"))?;
        let mut body = &report[5..];
        let length = match self.length {
            Some(length) => length,
            None => {
                let length = usize::from(u16::from_be_bytes([body[0], body[1]]));
                self.length = Some(length);
                body = &body[2..];
                length
            }
        };
        let missing = length - self.data.len();
        self.data
            .extend_from_slice(&body[..missing.min(body.len())]);
        Ok(self.data.len() == length)
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }
}

/// A HID device, as far as this transport goes. The tests have one of their own.
pub trait Hid {
    fn put(&self, report: &[u8; REPORT]) -> io::Result<()>;
    /// The next report, or none within `wait`.
    fn get(&self, wait: Duration) -> io::Result<Option<Vec<u8>>>;
}

fn failed(e: hidapi::HidError) -> io::Error {
    io::Error::other(format!("the USB link failed: {e}"))
}

impl Hid for HidDevice {
    fn put(&self, report: &[u8; REPORT]) -> io::Result<()> {
        // The report number first. The device has a single report, and its number is 0.
        let mut out = [0u8; REPORT + 1];
        out[1..].copy_from_slice(report);
        self.write(&out).map_err(failed)?;
        Ok(())
    }

    fn get(&self, wait: Duration) -> io::Result<Option<Vec<u8>>> {
        let mut report = [0u8; REPORT];
        let wait = i32::try_from(wait.as_millis()).unwrap_or(i32::MAX);
        let read = self.read_timeout(&mut report, wait).map_err(failed)?;
        Ok((read > 0).then(|| report[..read].to_vec()))
    }
}

/// Sends `command` on `channel` and waits for its answer, for as long as `patience`.
fn exchange(
    device: &dyn Hid,
    channel: u16,
    command: &[u8],
    patience: Duration,
) -> io::Result<Vec<u8>> {
    for report in reports(channel, command)? {
        device.put(&report)?;
    }
    let deadline = Instant::now() + patience;
    let mut answer = Answer::on(channel);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let wait = left.clamp(Duration::from_millis(1), Duration::from_secs(1));
        if let Some(report) = device.get(wait)? {
            if answer.take(&report)? {
                return Ok(answer.into_bytes());
            }
        } else if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the device did not answer",
            ));
        }
    }
}

/// The paths of the Nano S Plus devices plugged in: of the interface that takes commands.
fn nano_s_plus_paths(api: &mut HidApi) -> io::Result<Vec<std::ffi::CString>> {
    api.refresh_devices().map_err(failed)?;
    let mut paths: Vec<_> = api
        .device_list()
        .filter(|d| d.vendor_id() == LEDGER && nano_s_plus(d.product_id()))
        .filter(|d| d.interface_number() == 0 || d.usage_page() == COMMANDS)
        .map(|d| d.path().to_owned())
        .collect();
    paths.sort();
    paths.dedup();
    Ok(paths)
}

/// The paths of the Nano S Plus devices plugged in, as `--device usb:PATH` takes them.
pub fn list() -> io::Result<Vec<String>> {
    let mut api = HidApi::new().map_err(failed)?;
    Ok(nano_s_plus_paths(&mut api)?
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect())
}

/// Which of `paths` to open: the one `wanted` names, or the only one. A daemon holds one device,
/// and never sends anything to another: another daemon may hold it.
fn choose<'a>(paths: &'a [String], wanted: Option<&str>) -> io::Result<&'a String> {
    match (wanted, paths) {
        (Some(wanted), _) => paths.iter().find(|p| p.as_str() == wanted).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("no Ledger Nano S Plus is plugged in at {wanted}: --list-devices gives the paths"),
            )
        }),
        (None, []) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no Ledger Nano S Plus is plugged in",
        )),
        (None, [path]) => Ok(path),
        (None, _) => Err(io::Error::other(
            "more than one Ledger Nano S Plus is plugged in: a daemon holds one device, name it with --device usb:PATH (--list-devices gives the paths)",
        )),
    }
}

/// Finds the Nano S Plus, the one at `wanted` if given, and opens it.
fn open_nano_s_plus(api: &mut HidApi, wanted: Option<&str>) -> io::Result<Box<dyn Hid>> {
    let paths = nano_s_plus_paths(api)?;
    let names: Vec<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let chosen = choose(&names, wanted)?;
    let at = names.iter().position(|n| n == chosen).expect("one of them");
    Ok(Box::new(api.open_path(&paths[at]).map_err(failed)?))
}

/// A channel the last run of the daemon is unlikely to have ended on: what that run left
/// unread is then on another one. Std seeds its hasher at random.
fn first_channel() -> u16 {
    RandomState::new().build_hasher().finish() as u16
}

pub type Open = Box<dyn FnMut() -> io::Result<Box<dyn Hid>>>;

pub struct Usb {
    open: Open,
    device: Option<Box<dyn Hid>>,
    /// How many times the device was opened: it is opened again after it was unplugged.
    pub opened: u64,
    /// The channel of the last command.
    channel: u16,
    patience: Duration,
}

impl Usb {
    /// The Nano S Plus at `wanted`, or the only one plugged in.
    pub fn new(wanted: Option<String>) -> io::Result<Self> {
        let mut api = HidApi::new().map_err(failed)?;
        Ok(Self::with(
            Box::new(move || open_nano_s_plus(&mut api, wanted.as_deref())),
            PATIENCE,
        ))
    }

    pub fn with(open: Open, patience: Duration) -> Self {
        Self {
            open,
            device: None,
            opened: 0,
            channel: first_channel(),
            patience,
        }
    }

    /// Opens the Nano S Plus, if it is not open yet.
    pub fn attach(&mut self) -> io::Result<()> {
        if self.device.is_none() {
            self.device = Some((self.open)()?);
            self.opened += 1;
        }
        Ok(())
    }

    /// Sends one command and returns its answer, status word included, waiting as long as the
    /// transport's own patience.
    #[cfg(test)]
    pub fn exchange(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        self.exchange_within(command, self.patience)
    }

    /// Sends one command and returns its answer, status word included, waiting for it for as long
    /// as `patience` at most, and never longer than the transport's own patience.
    pub fn exchange_within(&mut self, command: &[u8], patience: Duration) -> io::Result<Vec<u8>> {
        self.attach()?;
        self.channel = self.channel.wrapping_add(1);
        // The device is put back only if it answered. Unplugged, or silent, it is let go and
        // opened again at the next command.
        let device = self
            .device
            .take()
            .ok_or_else(|| io::Error::other("the device is not open"))?;
        let answer = exchange(
            device.as_ref(),
            self.channel,
            command,
            patience.min(self.patience),
        )?;
        self.device = Some(device);
        Ok(answer)
    }
}

/// A device for the tests, built on what the code of Ledger's SDK does: it answers on the
/// channel of the last report it received, and while the app owes an answer it refuses every
/// other command with 0x6901.
#[cfg(test)]
pub mod fake {
    use super::{reports, Hid, Open, Usb, REPORT};
    use std::cell::{RefCell, RefMut};
    use std::collections::VecDeque;
    use std::io;
    use std::rc::Rc;
    use std::time::Duration;

    /// The command this app asks a press for, as the real one does for an exit.
    pub const ASKS: u8 = 0x30;

    pub struct State {
        pub plugged: bool,
        pub locked: bool,
        pub app_open: bool,
        /// The app is opening or closing: a command that comes now gets no answer, as on the
        /// chip.
        pub switching: bool,
        /// The public key number 0 of this device.
        pub key: Vec<u8>,
        /// The commands that reached the app, and the channel each came on.
        pub seen: Vec<(u16, Vec<u8>)>,
        channel: u16,
        /// The command on its way in, its length first.
        coming: Vec<u8>,
        /// The answer a press will send.
        owed: Option<Vec<u8>>,
        out: VecDeque<[u8; REPORT]>,
    }

    impl State {
        fn send(&mut self, answer: &[u8]) {
            self.out.extend(reports(self.channel, answer).unwrap());
        }

        /// A whole command arrived.
        fn command(&mut self, command: Vec<u8>) {
            if self.switching {
                return;
            }
            let answer = if self.owed.is_some() {
                vec![0x69, 0x01]
            } else if self.locked {
                vec![0x55, 0x15]
            } else if command[0] == 0xB0 {
                // The OS answers this one, with the name of the app or its own.
                let name: &[u8] = if self.app_open {
                    b"ETH Validator"
                } else {
                    b"BOLOS"
                };
                [&[1, name.len() as u8][..], name, b"\x050.0.1\x90\x00"].concat()
            } else if !self.app_open {
                vec![0x6D, 0x02]
            } else {
                let ins = command[1];
                self.seen.push((self.channel, command));
                // A signature that names its command.
                let mut answer = if ins == 0x06 {
                    self.key.clone()
                } else {
                    vec![ins; 96]
                };
                answer.extend_from_slice(&[0x90, 0x00]);
                if ins == ASKS {
                    self.owed = Some(answer);
                    return;
                }
                answer
            };
            self.send(&answer);
        }
    }

    #[derive(Clone)]
    pub struct Fake(Rc<RefCell<State>>);

    impl Fake {
        pub fn new(key: &[u8]) -> Self {
            Self(Rc::new(RefCell::new(State {
                plugged: true,
                locked: false,
                app_open: true,
                switching: false,
                key: key.to_vec(),
                seen: Vec::new(),
                channel: 0,
                coming: Vec::new(),
                owed: None,
                out: VecDeque::new(),
            })))
        }

        pub fn state(&self) -> RefMut<'_, State> {
            self.0.borrow_mut()
        }

        /// A press on the device: the answer that waited for it leaves.
        pub fn press(&self) {
            let mut state = self.0.borrow_mut();
            if let Some(answer) = state.owed.take() {
                state.send(&answer);
            }
        }

        /// Plugged back: the device has started again, and no app is open on it.
        pub fn replug(&self) {
            let mut state = self.0.borrow_mut();
            state.plugged = true;
            state.app_open = false;
            state.owed = None;
            state.coming.clear();
            state.out.clear();
        }

        /// The transport over this device. It stops waiting for an answer at once.
        pub fn usb(&self) -> Usb {
            self.usb_within(Duration::ZERO)
        }

        /// The transport over this device, waiting for an answer for as long as `patience`.
        pub fn usb_within(&self, patience: Duration) -> Usb {
            let fake = self.clone();
            let open: Open = Box::new(move || {
                if fake.0.borrow().plugged {
                    Ok(Box::new(fake.clone()) as Box<dyn Hid>)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "no Ledger Nano S Plus is plugged in",
                    ))
                }
            });
            Usb::with(open, patience)
        }
    }

    impl Hid for Fake {
        fn put(&self, report: &[u8; REPORT]) -> io::Result<()> {
            let mut state = self.0.borrow_mut();
            if !state.plugged {
                return Err(io::Error::other("unplugged"));
            }
            state.channel = u16::from_be_bytes([report[0], report[1]]);
            if report[3..5] == [0, 0] {
                state.coming.clear();
            }
            state.coming.extend_from_slice(&report[5..]);
            let length = usize::from(u16::from_be_bytes([state.coming[0], state.coming[1]]));
            if state.coming.len() >= 2 + length {
                let command = state.coming[2..2 + length].to_vec();
                state.coming.clear();
                state.command(command);
            }
            Ok(())
        }

        fn get(&self, wait: Duration) -> io::Result<Option<Vec<u8>>> {
            let mut state = self.0.borrow_mut();
            if !state.plugged {
                return Err(io::Error::other("unplugged"));
            }
            let report = state.out.pop_front().map(|report| report.to_vec());
            if report.is_none() {
                // Nothing to read: the wait a real device would make, short.
                std::thread::sleep(wait.min(Duration::from_millis(5)));
            }
            Ok(report)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{Fake, ASKS};
    use super::*;

    const KEY: [u8; 48] = [7; 48];
    const WHICH_APP: [u8; 5] = [0xB0, 0x01, 0, 0, 0];

    fn back(channel: u16, reports: &[[u8; REPORT]]) -> Vec<u8> {
        let mut answer = Answer::on(channel);
        for (at, report) in reports.iter().enumerate() {
            let whole = answer.take(report).unwrap();
            assert_eq!(whole, at == reports.len() - 1);
        }
        answer.into_bytes()
    }

    #[test]
    fn the_device_is_the_one_named_or_the_only_one() {
        let one = vec!["a".to_owned()];
        let two = vec!["a".to_owned(), "b".to_owned()];
        assert_eq!(choose(&one, None).unwrap(), "a");
        assert_eq!(choose(&two, Some("b")).unwrap(), "b");
        assert!(choose(&two, None)
            .unwrap_err()
            .to_string()
            .contains("--device usb:PATH"));
        assert!(choose(&two, Some("c"))
            .unwrap_err()
            .to_string()
            .contains("no Ledger Nano S Plus is plugged in at c"));
        assert!(choose(&[], None)
            .unwrap_err()
            .to_string()
            .contains("no Ledger Nano S Plus is plugged in"));
    }

    #[test]
    fn a_short_command_is_one_report() {
        let command = [0xE0, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
        let cut = reports(0x0101, &command).unwrap();
        assert_eq!(cut.len(), 1);
        assert_eq!(cut[0][..7], [0x01, 0x01, 0x05, 0x00, 0x00, 0x00, 0x09]);
        assert_eq!(cut[0][7..16], command);
        assert!(cut[0][16..].iter().all(|b| *b == 0));
        assert_eq!(reports(0xBEEF, &command).unwrap()[0][..2], [0xBE, 0xEF]);
    }

    /// The 260 bytes 0, 1, 2, ... of a command, as Ledger's own library cuts them: ledgerblue
    /// 0.1.58, `wrapCommandAPDU(0x0101, command, 64)`.
    const LEDGERBLUE: [&str; 5] = [
        "01010500000104000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738",
        "0101050001393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f70717273",
        "01010500027475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadae",
        "0101050003afb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9",
        "0101050004eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff00010203000000000000000000000000000000000000000000000000000000000000000000",
    ];

    #[test]
    fn a_long_command_is_cut_as_ledger_s_library_cuts_it() {
        let command: Vec<u8> = (0..260u16).map(|n| n as u8).collect();
        let cut = reports(0x0101, &command).unwrap();
        let cut_hex: Vec<String> = cut.iter().map(hex::encode).collect();
        assert_eq!(cut_hex, LEDGERBLUE);
        assert_eq!(back(0x0101, &cut), command);
    }

    #[test]
    fn every_length_comes_back() {
        for length in [0usize, 1, 2, 56, 57, 58, 115, 116, 117, 255, 260, 1000] {
            let message: Vec<u8> = (0..length).map(|n| (n * 7) as u8).collect();
            let cut = reports(0x4242, &message).unwrap();
            assert_eq!(back(0x4242, &cut), message, "{length} bytes");
        }
    }

    #[test]
    fn a_report_out_of_order_or_of_another_kind_is_refused() {
        let cut = reports(0x0101, &[9u8; 200]).unwrap();
        let mut answer = Answer::on(0x0101);
        assert!(!answer.take(&cut[0]).unwrap());
        assert!(answer.take(&cut[2]).is_err());

        let mut tag = cut[0];
        tag[2] = 0x06;
        assert!(Answer::on(0x0101).take(&tag).is_err());
        assert!(Answer::on(0x0101).take(&cut[0][..63]).is_err());
        // An answer starts at its first report.
        assert!(Answer::on(0x0101).take(&cut[1]).is_err());
    }

    #[test]
    fn a_report_on_another_channel_is_left_out() {
        let stale = reports(0x0101, &[1u8; 98]).unwrap();
        let mine = reports(0x0102, &[2u8; 98]).unwrap();
        let mut answer = Answer::on(0x0102);
        assert!(!answer.take(&stale[0]).unwrap());
        assert!(!answer.take(&mine[0]).unwrap());
        assert!(!answer.take(&stale[1]).unwrap());
        assert!(answer.take(&mine[1]).unwrap());
        assert_eq!(answer.into_bytes(), [2u8; 98]);
    }

    #[test]
    fn only_a_nano_s_plus_is_opened() {
        for product in [0x0005, 0x5000, 0x5011, 0x5015] {
            assert!(nano_s_plus(product), "{product:04x}");
        }
        // Nano S, Nano X, Stax, Flex, in both forms of the product id.
        for product in [
            0x0001, 0x1011, 0x0004, 0x4011, 0x0006, 0x6011, 0x0007, 0x7011,
        ] {
            assert!(!nano_s_plus(product), "{product:04x}");
        }
    }

    #[test]
    fn each_command_has_a_channel_of_its_own() {
        let device = Fake::new(&KEY);
        let mut usb = device.usb();
        let first = usb.exchange(&[0xE0, 0x28, 0, 0, 0]).unwrap();
        assert_eq!(first, [&[0x28; 96][..], &[0x90, 0x00]].concat());
        // A command of three reports.
        let long = [&[0xE0, 0x29, 0, 0, 150][..], &[5; 150]].concat();
        let second = usb.exchange(&long).unwrap();
        assert_eq!(second[..96], [0x29; 96]);
        let seen = &device.state().seen;
        assert_eq!(seen[1].1, long);
        assert_eq!(seen[1].0, seen[0].0.wrapping_add(1));
        assert_eq!(usb.opened, 1);
    }

    #[test]
    fn a_late_answer_is_left_out() {
        let device = Fake::new(&KEY);
        let mut usb = device.usb();
        // The app asks for a press, and the transport stops waiting.
        let silent = usb.exchange(&[0xE0, ASKS, 0, 0, 0]).unwrap_err();
        assert_eq!(silent.kind(), io::ErrorKind::TimedOut);
        // The press comes, and the answer with it. The next command gets its own.
        device.press();
        let next = usb.exchange(&[0xE0, 0x28, 0, 0, 0]).unwrap();
        assert_eq!(next[..96], [0x28; 96]);
        assert_eq!(usb.opened, 2);
    }

    #[test]
    fn a_command_is_refused_while_a_press_is_awaited() {
        let device = Fake::new(&KEY);
        let mut usb = device.usb();
        assert!(usb.exchange(&[0xE0, ASKS, 0, 0, 0]).is_err());
        assert_eq!(usb.exchange(&WHICH_APP).unwrap(), [0x69, 0x01]);
        // The late answer leaves on the channel of the last report the device received, which
        // is the one of the command just refused. The next command is on another.
        device.press();
        let next = usb.exchange(&[0xE0, 0x28, 0, 0, 0]).unwrap();
        assert_eq!(next[..96], [0x28; 96]);
    }

    #[test]
    fn an_unplugged_device_is_opened_again() {
        let device = Fake::new(&KEY);
        let mut usb = device.usb();
        usb.exchange(&WHICH_APP).unwrap();
        device.state().plugged = false;
        assert!(usb.exchange(&WHICH_APP).is_err());
        let gone = usb.exchange(&WHICH_APP).unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::NotFound);
        device.replug();
        let answer = usb.exchange(&WHICH_APP).unwrap();
        assert_eq!(answer[2..7], *b"BOLOS");
        assert_eq!(usb.opened, 2);
    }
}
