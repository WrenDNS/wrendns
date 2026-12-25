// SPDX-License-Identifier: AGPL-3.0-or-later
//! The parser: a total function from bytes to a [`Packet`] or a [`WireError`].

use std::net::Ipv4Addr;

use super::{MAGIC, MessageType, Packet};

/// The fixed header and the cookie.
const HEADER_LEN: usize = 240;
/// The longest message the parser takes (a UDP payload of an Ethernet frame).
pub const MAX_PACKET_LEN: usize = 1500;
/// The longest option 61 and option 55 the parser keeps.
const MAX_ID_LEN: usize = 255;

/// Why a message was not parsed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WireError {
    /// Shorter than the fixed header and the cookie.
    TooShort,
    /// Longer than [`MAX_PACKET_LEN`].
    TooLong,
    /// Not a BOOTREQUEST.
    NotRequest,
    /// No DHCP magic cookie.
    BadCookie,
    /// A hardware address length above 16.
    BadHardwareLength,
    /// An option whose length runs past the end of the message.
    TruncatedOption,
    /// An option with a length its code does not allow (53, 50 and 54 carry exactly the stated size).
    BadOptionLength,
    /// No option 53.
    NoMessageType,
    /// An option 53 value that is not 1 to 8.
    UnknownMessageType,
    /// No option 61 and a hardware address that is not a six-byte Ethernet address.
    UnsupportedHardware,
}

fn ip(v: &[u8]) -> Option<Ipv4Addr> {
    let o: [u8; 4] = v.try_into().ok()?;
    Some(Ipv4Addr::from(o))
}

fn word<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn clean_hostname(v: &[u8]) -> Option<String> {
    let h: String = String::from_utf8_lossy(v)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(63)
        .collect();
    (!h.is_empty()).then(|| h.to_ascii_lowercase())
}

/// Appends `v` to `into` up to `cap` bytes (a repeated option is one value, RFC 3396).
fn append(into: &mut Vec<u8>, v: &[u8], cap: usize) {
    let room = cap.saturating_sub(into.len());
    into.extend_from_slice(v.get(..room.min(v.len())).unwrap_or(&[]));
}

/// Parses a BOOTREQUEST with the DHCP cookie. Never panics.
///
/// # Errors
///
/// A [`WireError`] naming the first fault. Padding and the end option are honoured; an option that
/// runs past the end of the message is an error. A message that ends without an end option is read
/// to its last whole option.
pub fn parse(b: &[u8]) -> Result<Packet, WireError> {
    if b.len() > MAX_PACKET_LEN {
        return Err(WireError::TooLong);
    }
    if b.len() < HEADER_LEN {
        return Err(WireError::TooShort);
    }
    if b.first() != Some(&1) {
        return Err(WireError::NotRequest);
    }
    if b.get(236..HEADER_LEN) != Some(&MAGIC[..]) {
        return Err(WireError::BadCookie);
    }
    let hlen = b.get(2).copied().ok_or(WireError::TooShort)?;
    if hlen > 16 {
        return Err(WireError::BadHardwareLength);
    }
    let chaddr: [u8; 16] = word(b, 28).ok_or(WireError::TooShort)?;
    let short = || WireError::TooShort;
    let mut msg_type: Option<MessageType> = None;
    let mut requested = None;
    let mut server_id = None;
    let mut client_id: Vec<u8> = Vec::new();
    let mut hostname_raw: Vec<u8> = Vec::new();
    let mut param_list: Vec<u8> = Vec::new();
    let mut max_size = None;
    let mut vendor_class: Vec<u8> = Vec::new();
    let mut user_class: Vec<u8> = Vec::new();
    let mut arch = None;
    let mut machine_id = None;
    let mut i = HEADER_LEN;
    while i < b.len() {
        let code = *b.get(i).ok_or_else(short)?;
        if code == 255 {
            break;
        }
        i += 1;
        if code == 0 {
            continue;
        }
        let len = usize::from(*b.get(i).ok_or(WireError::TruncatedOption)?);
        let start = i + 1;
        let end = start.checked_add(len).ok_or(WireError::TruncatedOption)?;
        let v = b.get(start..end).ok_or(WireError::TruncatedOption)?;
        match code {
            53 => {
                let [t] = <[u8; 1]>::try_from(v).map_err(|_| WireError::BadOptionLength)?;
                msg_type = Some(MessageType::from_code(t).ok_or(WireError::UnknownMessageType)?);
            }
            50 => requested = Some(ip(v).ok_or(WireError::BadOptionLength)?),
            54 => server_id = Some(ip(v).ok_or(WireError::BadOptionLength)?),
            61 => append(&mut client_id, v, MAX_ID_LEN),
            12 => append(&mut hostname_raw, v, MAX_ID_LEN),
            55 => append(&mut param_list, v, MAX_ID_LEN),
            57 => max_size = <[u8; 2]>::try_from(v).ok().map(u16::from_be_bytes),
            // REQ: OPS-906 - a fault in these never drops the message: the device still needs an
            // address, so an odd value only means that it is not a boot client.
            60 => append(&mut vendor_class, v, MAX_ID_LEN),
            77 => append(&mut user_class, v, MAX_ID_LEN),
            93 => arch = word(v, 0).map(u16::from_be_bytes),
            97 => machine_id = v.try_into().ok(),
            _ => {}
        }
        i = end;
    }
    let msg_type = msg_type.ok_or(WireError::NoMessageType)?;
    let htype = b.get(1).copied().ok_or_else(short)?;
    let client_id = (!client_id.is_empty()).then_some(client_id);
    if client_id.is_none() && (htype != 1 || hlen != 6) {
        return Err(WireError::UnsupportedHardware);
    }
    Ok(Packet {
        xid: u32::from_be_bytes(word(b, 4).ok_or_else(short)?),
        flags: u16::from_be_bytes(word(b, 10).ok_or_else(short)?),
        ciaddr: Ipv4Addr::from(word::<4>(b, 12).ok_or_else(short)?),
        giaddr: Ipv4Addr::from(word::<4>(b, 24).ok_or_else(short)?),
        chaddr,
        hlen,
        htype,
        msg_type,
        requested,
        server_id,
        client_id,
        hostname: clean_hostname(&hostname_raw),
        param_list,
        max_size,
        vendor_class,
        user_class,
        arch,
        machine_id,
    })
}
