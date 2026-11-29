//! Keeps an echoed password out of a record of received bytes.
//!
//! After the password line has been sent, a record of what the PBX sends back must hold
//! its reply but never the password, wherever and however the PBX might send it back:
//! whole, shifted, cut short, with a byte dropped or changed, or more than once.
//! [`EchoFilter`] therefore keys on content, not position. It withholds every received
//! byte that sits next to another received byte in the same order as two neighbouring
//! bytes of the password, in either letter case. So every run of [`MIN_WITHHELD_RUN`] or
//! more bytes that matches any part of the password is withheld, and every other byte
//! is passed on.
//!
//! What this leaves: a single byte of the password with no neighbour from the password
//! beside it is passed on, and the place and length of a withheld run are known.
//!
//! Two things follow for whoever records the output. Text a reader can predict, such as
//! a banner or a fixed reply, should not go through the filter: a withheld run in it
//! shows which pairs of bytes the password holds. And a byte that is held back must not
//! show in the record before it is decided, so the output is written a line at a time,
//! not a read at a time.

use crate::session::{XOFF, XON};
use std::fmt;

/// The shortest run of received bytes that is withheld when it matches part of the
/// password. A password of one byte is the exception: every occurrence is withheld.
pub const MIN_WITHHELD_RUN: usize = 2;

/// One stretch of scanned bytes, in the order received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scanned {
    /// Bytes that are safe to record.
    Clear(Vec<u8>),
    /// This many bytes matched part of the password and are not given.
    Withheld(usize),
}

/// Scans received bytes for any part of a password line. Its `Debug` shows nothing.
///
/// XON, XOFF and NUL are passed on and do not separate the bytes around them, unless
/// the password itself holds one. A sign-on refuses such a password
/// ([`crate::session::check_password`]), so that case arises only when
/// [`Self::new`] is called directly. A byte that could still pair with the next byte to
/// arrive is held back until that byte arrives or [`Self::finish`] is called.
#[derive(Clone)]
pub struct EchoFilter {
    pairs: Vec<[u8; 2]>,
    alphabet: Vec<u8>,
    last: Option<u8>,
    undecided: Vec<u8>,
}

impl fmt::Debug for EchoFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EchoFilter(..)")
    }
}

#[derive(Default)]
struct Segments(Vec<Scanned>);

impl Segments {
    fn clear(&mut self, byte: u8) {
        if let Some(Scanned::Clear(bytes)) = self.0.last_mut() {
            bytes.push(byte);
        } else {
            self.0.push(Scanned::Clear(vec![byte]));
        }
    }

    fn withheld(&mut self) {
        if let Some(Scanned::Withheld(count)) = self.0.last_mut() {
            *count += 1;
        } else {
            self.0.push(Scanned::Withheld(1));
        }
    }
}

impl EchoFilter {
    /// A filter for the password in `line`, which may end with CR and LF. Line ends are
    /// never part of what is withheld. A line that is only a line end gives a filter that
    /// withholds nothing; a sign-on refuses an empty password before it makes a filter.
    pub fn new(line: &[u8]) -> Self {
        let end = line
            .iter()
            .rposition(|b| !matches!(b, b'\r' | b'\n'))
            .map_or(0, |last| last + 1);
        let password = line[..end].to_ascii_lowercase();
        let mut alphabet = password.clone();
        alphabet.sort_unstable();
        alphabet.dedup();
        let mut pairs: Vec<[u8; 2]> = password.windows(2).map(|w| [w[0], w[1]]).collect();
        if let [only] = password.as_slice() {
            pairs.push([*only, *only]);
        }
        pairs.sort_unstable();
        pairs.dedup();
        Self {
            pairs,
            alphabet,
            last: None,
            undecided: Vec::new(),
        }
    }

    #[cfg(test)]
    fn undecided(&self) -> usize {
        self.undecided.len()
    }

    /// Scans the next received bytes. State carries over from the bytes before them.
    pub fn scan(&mut self, data: &[u8]) -> Vec<Scanned> {
        let mut out = Segments::default();
        for &byte in data {
            let lowered = byte.to_ascii_lowercase();
            let in_password = self.alphabet.binary_search(&lowered).is_ok();
            if !in_password && matches!(byte, XON | XOFF | 0x00) {
                if self.undecided.is_empty() {
                    out.clear(byte);
                } else {
                    self.undecided.push(byte);
                }
                continue;
            }
            let follows = self
                .last
                .is_some_and(|before| self.pairs.binary_search(&[before, lowered]).is_ok());
            self.decide(follows, &mut out);
            if follows || self.withholds_alone(lowered) {
                out.withheld();
            } else if in_password {
                self.undecided.push(byte);
            } else {
                out.clear(byte);
            }
            self.last = Some(lowered);
        }
        out.0
    }

    /// Gives up any byte still held back: no further byte will arrive to pair with it.
    pub fn finish(&mut self) -> Vec<Scanned> {
        let mut out = Segments::default();
        self.decide(false, &mut out);
        self.last = None;
        out.0
    }

    fn withholds_alone(&self, lowered: u8) -> bool {
        self.alphabet.as_slice() == [lowered] && self.pairs.len() == 1
    }

    fn decide(&mut self, withheld: bool, out: &mut Segments) {
        let mut held = std::mem::take(&mut self.undecided).into_iter();
        if let Some(first) = held.next() {
            if withheld {
                out.withheld();
            } else {
                out.clear(first);
            }
        }
        for flow_control in held {
            out.clear(flow_control);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{EchoFilter, Scanned, MIN_WITHHELD_RUN};
    use crate::session::{XOFF, XON};

    const LINE: &[u8] = b"s3cr3t\r\n";

    fn clear(bytes: &[u8]) -> Scanned {
        Scanned::Clear(bytes.to_vec())
    }

    fn whole(line: &[u8], data: &[u8]) -> Vec<Scanned> {
        let mut filter = EchoFilter::new(line);
        let mut out = filter.scan(data);
        out.extend(filter.finish());
        out
    }

    #[test]
    fn the_password_coming_back_is_withheld_and_its_line_end_is_not() {
        assert_eq!(whole(LINE, LINE), [Scanned::Withheld(6), clear(b"\r\n")]);
    }

    #[test]
    fn an_echo_behind_a_line_end_a_reply_or_a_stray_byte_is_withheld() {
        assert_eq!(
            whole(LINE, b"\r\ns3cr3t\r\n"),
            [clear(b"\r\n"), Scanned::Withheld(6), clear(b"\r\n")]
        );
        assert_eq!(
            whole(LINE, b"NG\r\ns3cr3t\r\n"),
            [clear(b"NG\r\n"), Scanned::Withheld(6), clear(b"\r\n")]
        );
        assert_eq!(whole(LINE, b" s3cr3t"), [clear(b" "), Scanned::Withheld(6)]);
    }

    #[test]
    fn an_echo_that_lost_its_first_byte_is_withheld() {
        assert_eq!(
            whole(LINE, b"3cr3t\r\n"),
            [Scanned::Withheld(5), clear(b"\r\n")]
        );
    }

    #[test]
    fn an_echo_with_one_byte_changed_gives_up_only_that_byte() {
        assert_eq!(
            whole(LINE, b"s3Xr3t\r\n"),
            [
                Scanned::Withheld(2),
                clear(b"X"),
                Scanned::Withheld(3),
                clear(b"\r\n")
            ]
        );
    }

    #[test]
    fn an_echo_sent_twice_is_withheld_twice() {
        assert_eq!(
            whole(LINE, b"s3cr3t\r\ns3cr3t\r\n"),
            [
                Scanned::Withheld(6),
                clear(b"\r\n"),
                Scanned::Withheld(6),
                clear(b"\r\n")
            ]
        );
    }

    #[test]
    fn an_echo_in_the_other_letter_case_is_withheld() {
        assert_eq!(
            whole(LINE, b"S3CR3T\r\n"),
            [Scanned::Withheld(6), clear(b"\r\n")]
        );
    }

    #[test]
    fn an_echo_split_over_reads_is_withheld_wherever_the_split_falls() {
        for split in 0..=b"NG\r\ns3cr3t\r\n".len() {
            let (first, second) = b"NG\r\ns3cr3t\r\n".split_at(split);
            let mut filter = EchoFilter::new(LINE);
            let mut out = filter.scan(first);
            out.extend(filter.scan(second));
            out.extend(filter.finish());
            let withheld: usize = out
                .iter()
                .map(|s| match s {
                    Scanned::Withheld(n) => *n,
                    Scanned::Clear(_) => 0,
                })
                .sum();
            let passed: Vec<u8> = out
                .iter()
                .flat_map(|s| match s {
                    Scanned::Clear(bytes) => bytes.clone(),
                    Scanned::Withheld(_) => Vec::new(),
                })
                .collect();
            assert_eq!((withheld, passed.as_slice()), (6, b"NG\r\n\r\n".as_slice()));
        }
    }

    #[test]
    fn a_byte_that_may_start_an_echo_is_held_back_until_the_next_byte_decides() {
        let mut filter = EchoFilter::new(LINE);
        assert_eq!(filter.scan(b"\r\ns"), [clear(b"\r\n")]);
        assert_eq!(filter.undecided(), 1);
        assert_eq!(
            filter.scan(b"3cr3t\r\n"),
            [Scanned::Withheld(6), clear(b"\r\n")]
        );
        assert_eq!(filter.undecided(), 0);
        let mut filter = EchoFilter::new(LINE);
        assert_eq!(filter.scan(b"xs"), [clear(b"x")]);
        assert_eq!(filter.finish(), [clear(b"s")]);
    }

    #[test]
    fn a_reply_that_shares_only_single_bytes_with_the_password_is_passed_on_whole() {
        assert_eq!(
            whole(LINE, b"<MODE_START>\r\n"),
            [clear(b"<MODE_START>\r\n")]
        );
        assert_eq!(whole(LINE, b"Test 3\r\n"), [clear(b"Test 3\r\n")]);
    }

    #[test]
    fn two_neighbouring_bytes_of_the_password_in_a_reply_are_withheld_in_place() {
        assert_eq!(MIN_WITHHELD_RUN, 2);
        assert_eq!(
            whole(LINE, b"secret\r\n"),
            [clear(b"se"), Scanned::Withheld(2), clear(b"et\r\n")]
        );
    }

    #[test]
    fn flow_control_bytes_inside_an_echo_are_passed_on_and_do_not_split_it() {
        assert_eq!(
            whole(LINE, &[XOFF, b's', b'3', XON, 0x00, b'c', b'r']),
            [
                clear(&[XOFF]),
                Scanned::Withheld(2),
                clear(&[XON, 0x00]),
                Scanned::Withheld(2)
            ]
        );
        assert_eq!(
            whole(LINE, &[b's', XON, b'3']),
            [Scanned::Withheld(1), clear(&[XON]), Scanned::Withheld(1)]
        );
    }

    #[test]
    fn every_occurrence_of_a_one_byte_password_is_withheld() {
        assert_eq!(
            whole(b"7\r\n", b"a7b77\r\n"),
            [
                clear(b"a"),
                Scanned::Withheld(1),
                clear(b"b"),
                Scanned::Withheld(2),
                clear(b"\r\n")
            ]
        );
    }

    #[test]
    fn debug_shows_nothing_of_the_password() {
        let shown = format!("{:?}", EchoFilter::new(LINE));
        assert_eq!(shown, "EchoFilter(..)");
    }
}
