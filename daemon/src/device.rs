//! The commands of the app, over USB to a device or over TCP to the emulator.

use crate::usb::Usb;
use std::io::{self, Read, Write};
use std::net::TcpStream;

pub const OK: u16 = 0x9000;
pub const SLASHABLE: u16 = 0xB101;
pub const NOT_ENABLED: u16 = 0xB102;
/// A key the device does not have, or one already started.
pub const BAD_KEY: u16 = 0xB103;
/// Another question is on the screen.
pub const BUSY: u16 = 0xB104;
pub const SETTING: u16 = 0xB106;
/// An import or a floor that the device refuses.
pub const BAD_IMPORT: u16 = 0xB107;
pub const NOT_STARTED: u16 = 0xB108;
pub const STOPPED: u16 = 0xB109;
pub const UNREADABLE: u16 = 0xB10A;
/// A question left on the screen for a minute without an answer, answered no by the app.
pub const UNANSWERED: u16 = 0xB10B;
pub const DENIED: u16 = 0x6985;
/// The device is locked. Its OS answers this itself: the app does not see the command.
pub const LOCKED: u16 = 0x5515;
/// The app still owes the answer to another command, which waits for a press. The SDK the app
/// is built with answers this itself, to every command.
pub const WAITING: u16 = 0x6901;

pub const PUBLIC_KEY: u8 = 0x06;
pub const ENABLE: u8 = 0x20;
pub const ATTESTATION: u8 = 0x21;
pub const BLOCK: u8 = 0x22;
pub const AGGREGATION_SLOT: u8 = 0x27;
pub const RANDAO: u8 = 0x28;
pub const SYNC_MESSAGE: u8 = 0x29;
pub const SYNC_SELECTION: u8 = 0x2A;
pub const BEGIN: u8 = 0x2C;
pub const BITS: u8 = 0x2D;
pub const END: u8 = 0x2E;
pub const EXIT: u8 = 0x30;
pub const REGISTRATION: u8 = 0x32;
pub const PAYLOAD_ATTESTATION: u8 = 0x38;
pub const ENVELOPE: u8 = 0x39;
pub const PREFERENCES: u8 = 0x3A;
pub const DEPOSIT: u8 = 0x3B;
pub const START_KEY: u8 = 0x35;
pub const EXPORT_RECORD: u8 = 0x36;
pub const IMPORT_RECORD: u8 = 0x37;
/// The app refuses the duty as written: here, an envelope of another builder's payload.
pub const BAD_DUTY: u16 = 0xB105;

/// The name the OS of the device gives the app.
const APP: &str = "ETH Validator";
/// Asks the OS which app is open. With none open it answers too, as "BOLOS".
const WHICH_APP: [u8; 5] = [0xB0, 0x01, 0x00, 0x00, 0x00];

enum Link {
    Emulator(TcpStream),
    Usb(Usb),
}

pub struct Device {
    link: Link,
    /// The first public key that was read: which one was asked, and the answer. Over USB it
    /// tells the device from another one.
    first_key: Option<(Vec<u8>, Vec<u8>)>,
    /// The opening of the USB device on which that key was last compared.
    checked: u64,
}

fn with_status(mut answer: Vec<u8>) -> io::Result<(Vec<u8>, u16)> {
    if answer.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "an answer without a status word",
        ));
    }
    let status = answer.split_off(answer.len() - 2);
    Ok((answer, u16::from_be_bytes([status[0], status[1]])))
}

fn length_of(data: &[u8]) -> io::Result<u8> {
    u8::try_from(data.len()).map_err(|_| io::Error::other("command too long"))
}

/// One command to the emulator and its answer, each after its length.
fn emulator(stream: &mut TcpStream, apdu: &[u8]) -> io::Result<Vec<u8>> {
    stream.write_all(&(apdu.len() as u32).to_be_bytes())?;
    stream.write_all(apdu)?;
    let mut size = [0u8; 4];
    stream.read_exact(&mut size)?;
    let mut body = vec![0u8; u32::from_be_bytes(size) as usize + 2];
    stream.read_exact(&mut body)?;
    Ok(body)
}

impl Device {
    /// `address` is `usb`, or the address of the emulator's port.
    pub fn connect(address: &str) -> io::Result<Self> {
        let link = if address == "usb" {
            let mut usb = Usb::new()?;
            usb.attach()?;
            Link::Usb(usb)
        } else {
            Link::Emulator(TcpStream::connect(address)?)
        };
        Ok(Self {
            link,
            first_key: None,
            checked: 0,
        })
    }

    fn opened(&self) -> u64 {
        match &self.link {
            Link::Usb(usb) => usb.opened,
            Link::Emulator(_) => 0,
        }
    }

    fn exchange(&mut self, apdu: &[u8]) -> io::Result<(Vec<u8>, u16)> {
        match &mut self.link {
            Link::Emulator(stream) => emulator(stream, apdu)
                .and_then(with_status)
                .map_err(|e| io::Error::new(e.kind(), format!("no answer from the device: {e}"))),
            Link::Usb(usb) => with_status(usb.exchange(apdu)?),
        }
    }

    /// Over USB, before a duty: the device is unlocked, the app is open on it, and it is the
    /// device the daemon started with. When the app is closed the OS answers on the same
    /// interface, and no command of the app should go to it.
    ///
    /// The question also keeps a late answer away from the duty. It is one report long, and
    /// the app's SDK refuses it, like any command, for as long as the app owes an answer. So
    /// once it is answered the app owes nothing: what was owed left before, on another channel,
    /// and what comes next is the answer to the duty.
    fn ready(&mut self) -> io::Result<()> {
        if !matches!(self.link, Link::Usb(_)) {
            return Ok(());
        }
        let (answer, status) = self.exchange(&WHICH_APP)?;
        if status == WAITING {
            return Err(io::Error::other(
                "the device waits for a press on its screen, and signs nothing meanwhile",
            ));
        }
        if status == LOCKED {
            return Err(io::Error::other("the device is locked: enter its PIN"));
        }
        // 01 | length, name | length, version | ...
        let name = match answer.as_slice() {
            [1, length, rest @ ..] if status == OK && rest.len() >= usize::from(*length) => {
                String::from_utf8_lossy(&rest[..usize::from(*length)]).into_owned()
            }
            _ => {
                return Err(io::Error::other(format!(
                    "the device answered {status:04X} when asked which app is open"
                )))
            }
        };
        if name == "BOLOS" {
            return Err(io::Error::other(format!(
                "no app is open on the device: open \"{APP}\""
            )));
        }
        if name != APP {
            return Err(io::Error::other(format!(
                "\"{name}\" is open on the device, not \"{APP}\""
            )));
        }
        let opened = self.opened();
        if self.checked != opened {
            if let Some((which, known)) = self.first_key.clone() {
                let mut again = vec![0xE0, PUBLIC_KEY, 0, 0, length_of(&which)?];
                again.extend_from_slice(&which);
                let (key, status) = self.exchange(&again)?;
                if status != OK || key != known {
                    return Err(io::Error::other(
                        "this is not the device the daemon started with: restart the daemon",
                    ));
                }
            }
            self.checked = opened;
        }
        Ok(())
    }

    /// Sends one command and returns the answer with its status word.
    pub fn send(&mut self, ins: u8, data: &[u8]) -> io::Result<(Vec<u8>, u16)> {
        let length = length_of(data)?;
        // The parts of a duty follow its first command: the check is made once, before it.
        if ins != BITS && ins != END {
            self.ready()?;
        }
        let mut apdu = vec![0xE0, ins, 0, 0, length];
        apdu.extend_from_slice(data);
        let (answer, status) = self.exchange(&apdu)?;
        if ins == PUBLIC_KEY && status == OK && self.first_key.is_none() {
            self.first_key = Some((data.to_vec(), answer.clone()));
            self.checked = self.opened();
        }
        Ok((answer, status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usb::fake::{Fake, ASKS};

    const KEY: [u8; 48] = [7; 48];

    /// A daemon that has started: it has read the public key number 0.
    fn started(fake: &Fake) -> Device {
        started_with(fake, &[0; 4])
    }

    fn started_with(fake: &Fake, first: &[u8; 4]) -> Device {
        let mut device = Device {
            link: Link::Usb(fake.usb()),
            first_key: None,
            checked: 0,
        };
        assert_eq!(device.send(PUBLIC_KEY, first).unwrap(), (KEY.to_vec(), OK));
        device
    }

    fn refusal(device: &mut Device, ins: u8) -> String {
        device.send(ins, &[]).unwrap_err().to_string()
    }

    /// How many times the app was sent the command `ins`.
    fn sent(fake: &Fake, ins: u8) -> usize {
        let state = fake.state();
        state.seen.iter().filter(|(_, c)| c[1] == ins).count()
    }

    #[test]
    fn a_duty_goes_to_the_app_and_its_answer_comes_back() {
        let fake = Fake::new(&KEY);
        let mut device = started(&fake);
        assert_eq!(
            device.send(RANDAO, &[1, 2, 3]).unwrap(),
            (vec![RANDAO; 96], OK)
        );
        let state = fake.state();
        assert_eq!(
            state.seen.last().unwrap().1,
            [0xE0, RANDAO, 0, 0, 3, 1, 2, 3]
        );
    }

    #[test]
    fn nothing_goes_to_a_closed_app_or_to_a_locked_device() {
        let fake = Fake::new(&KEY);
        let mut device = started(&fake);
        fake.state().app_open = false;
        assert!(refusal(&mut device, RANDAO).contains("no app is open"));
        fake.state().app_open = true;
        fake.state().locked = true;
        assert!(refusal(&mut device, RANDAO).contains("locked"));
        assert_eq!(sent(&fake, RANDAO), 0);
        fake.state().locked = false;
        assert_eq!(device.send(RANDAO, &[]).unwrap(), (vec![RANDAO; 96], OK));
        // The device was not opened again, so its key was not asked again.
        assert_eq!(sent(&fake, PUBLIC_KEY), 1);
    }

    #[test]
    fn after_a_silence_nothing_is_signed_before_the_press() {
        let fake = Fake::new(&KEY);
        let mut device = started(&fake);
        // The app asks for a press, and the daemon stops waiting for it.
        let silent = device.send(ASKS, &[]).unwrap_err();
        assert_eq!(silent.kind(), io::ErrorKind::TimedOut);
        // Meanwhile no duty reaches the app.
        assert!(refusal(&mut device, RANDAO).contains("waits for a press"));
        assert!(refusal(&mut device, ATTESTATION).contains("waits for a press"));
        assert_eq!(sent(&fake, RANDAO) + sent(&fake, ATTESTATION), 0);
        // The press: the answer that waited leaves, late. Each duty then gets its own.
        fake.press();
        assert_eq!(device.send(RANDAO, &[]).unwrap(), (vec![RANDAO; 96], OK));
        assert_eq!(
            device.send(ATTESTATION, &[]).unwrap(),
            (vec![ATTESTATION; 96], OK)
        );
    }

    #[test]
    fn a_press_that_comes_before_the_next_duty() {
        let fake = Fake::new(&KEY);
        let mut device = started(&fake);
        assert!(device.send(ASKS, &[]).is_err());
        fake.press();
        assert_eq!(device.send(RANDAO, &[]).unwrap(), (vec![RANDAO; 96], OK));
        assert_eq!(device.send(BLOCK, &[]).unwrap(), (vec![BLOCK; 96], OK));
    }

    #[test]
    fn unplugged_then_plugged_back() {
        let fake = Fake::new(&KEY);
        let mut device = started(&fake);
        fake.state().plugged = false;
        assert!(device.send(RANDAO, &[]).is_err());
        assert!(refusal(&mut device, RANDAO).contains("no Ledger Nano S Plus"));
        fake.replug();
        assert!(refusal(&mut device, RANDAO).contains("no app is open"));
        fake.state().app_open = true;
        assert_eq!(device.send(RANDAO, &[]).unwrap(), (vec![RANDAO; 96], OK));
        assert_eq!(device.send(RANDAO, &[]).unwrap(), (vec![RANDAO; 96], OK));
        // Its key was asked once more, to tell it from another device.
        assert_eq!(sent(&fake, PUBLIC_KEY), 2);
    }

    #[test]
    fn the_key_asked_again_is_the_first_one_read() {
        // A daemon that holds shares only reads a slot first, not the key number 0.
        let fake = Fake::new(&KEY);
        let slot = [0, 0, 0, 33];
        let mut device = started_with(&fake, &slot);
        assert_eq!(device.send(PUBLIC_KEY, &[0, 0, 0, 34]).unwrap().1, OK);
        fake.state().plugged = false;
        assert!(device.send(RANDAO, &[]).is_err());
        fake.replug();
        fake.state().app_open = true;
        assert_eq!(device.send(RANDAO, &[]).unwrap(), (vec![RANDAO; 96], OK));
        let state = fake.state();
        let asked: Vec<_> = state
            .seen
            .iter()
            .filter(|(_, c)| c[1] == PUBLIC_KEY)
            .collect();
        assert_eq!(asked.len(), 3);
        assert_eq!(asked[2].1[5..], slot);
    }

    #[test]
    fn another_device_is_sent_no_duty() {
        let fake = Fake::new(&KEY);
        let mut device = started(&fake);
        fake.state().plugged = false;
        assert!(device.send(RANDAO, &[]).is_err());
        fake.replug();
        fake.state().app_open = true;
        fake.state().key = vec![8; 48];
        assert!(refusal(&mut device, RANDAO).contains("not the device"));
        assert!(refusal(&mut device, RANDAO).contains("not the device"));
        assert_eq!(sent(&fake, RANDAO), 0);
    }
}
