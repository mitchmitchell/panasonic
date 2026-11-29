use rustix::fd::AsFd;
use std::io;

/// Maps a `TIOCMGET` status word to CTS high (`true`) or low (`false`).
pub fn modem_cts_high(bits: i32) -> bool {
    bits & libc::TIOCM_CTS != 0
}

/// The modem status inputs of a serial line: `true` is high.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModemStatus {
    pub dsr: bool,
    pub cts: bool,
    pub dcd: bool,
}

/// Maps a `TIOCMGET` status word to the three input lines.
pub fn modem_status(bits: i32) -> ModemStatus {
    ModemStatus {
        dsr: bits & libc::TIOCM_DSR != 0,
        cts: modem_cts_high(bits),
        dcd: bits & libc::TIOCM_CAR != 0,
    }
}

fn read_modem_bits<Fd: AsFd>(fd: Fd) -> io::Result<i32> {
    use libc::TIOCMGET;
    use rustix::ffi as c;
    use rustix::ioctl;
    // SAFETY: Linux documents `TIOCMGET` as writing one `c_int` of modem status (tty_ioctl(4)).
    let bits = unsafe {
        let ctl = ioctl::Getter::<{ TIOCMGET as ioctl::Opcode }, c::c_int>::new();
        rustix::ioctl::ioctl(fd, ctl)?
    };
    Ok(bits)
}

/// Reads whether CTS is high via `TIOCMGET`. Never sets modem control lines.
pub fn read_cts<Fd: AsFd>(fd: Fd) -> io::Result<bool> {
    read_modem_bits(fd).map(modem_cts_high)
}

/// Reads DSR, CTS and DCD via `TIOCMGET`. Never sets modem control lines.
pub fn read_modem_status<Fd: AsFd>(fd: Fd) -> io::Result<ModemStatus> {
    read_modem_bits(fd).map(modem_status)
}

#[cfg(test)]
mod tests {
    use super::{modem_cts_high, modem_status, ModemStatus};
    use libc::{TIOCM_CAR, TIOCM_CTS, TIOCM_DSR, TIOCM_DTR};

    #[test]
    fn tiocmget_word_maps_each_input_line_to_its_own_bit() {
        let low = ModemStatus {
            dsr: false,
            cts: false,
            dcd: false,
        };
        assert_eq!(modem_status(0), low);
        assert_eq!(modem_status(TIOCM_DTR), low);
        assert_eq!(modem_status(TIOCM_DSR), ModemStatus { dsr: true, ..low });
        assert_eq!(modem_status(TIOCM_CTS), ModemStatus { cts: true, ..low });
        assert_eq!(modem_status(TIOCM_CAR), ModemStatus { dcd: true, ..low });
    }

    #[test]
    fn tiocmget_cts_bit_set_means_high() {
        assert!(modem_cts_high(TIOCM_CTS));
        assert!(modem_cts_high(TIOCM_CTS | TIOCM_DSR));
        assert!(!modem_cts_high(0));
        assert!(!modem_cts_high(TIOCM_DSR));
    }
}
