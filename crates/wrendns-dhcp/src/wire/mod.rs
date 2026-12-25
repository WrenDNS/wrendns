// SPDX-License-Identifier: AGPL-3.0-or-later
//! The DHCP wire code: the parser and the builder (`docs/design/dhcp.md` section 8).
//!
//! REQ: OPS-008. Recovered from the removed `dhcp.rs` (the parser, the builder, the options and
//! `destination`) and rewritten so that no slice index and no unchecked arithmetic is left: parsing
//! is total (malformed input gives an [`Err`], never a panic), because a panic on port 67 ends the
//! DNS process too (`panic = abort`). The module opens no socket and reads no clock.
//!
//! Relayed requests (T51.8) carry a non-zero `giaddr`; pool selection matches `giaddr` against
//! each relayed pool's `relay_agents`, and [`destination`] unicasts replies back to `(giaddr, 67)`.

mod boot;
mod build;
mod parse;
mod vendor;

#[cfg(test)]
mod tests;

use std::net::{Ipv4Addr, SocketAddrV4};

use crate::types::ClientKey;

pub use boot::{BootClient, BootReply, MACHINE_ID_LEN, MAX_BOOT_FILE_LEN, MAX_BOOT_URL_LEN};
pub use build::{Built, ReplyConfig, build, build_reply, search_list};
pub use parse::{MAX_PACKET_LEN, WireError, parse};
pub use vendor::{MAX_VENDOR_LEN, SubValue, VendorReply, encode_sub_options};

/// The magic cookie after the fixed header (RFC 2131 section 3).
pub const MAGIC: [u8; 4] = [99, 130, 83, 99];

/// The smallest reply the builder sends (the BOOTP minimum).
pub const MIN_REPLY_LEN: usize = 300;

/// A DHCP message type (option 53).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MessageType {
    /// DHCPDISCOVER.
    Discover,
    /// DHCPOFFER.
    Offer,
    /// DHCPREQUEST.
    Request,
    /// DHCPDECLINE.
    Decline,
    /// DHCPACK.
    Ack,
    /// DHCPNAK.
    Nak,
    /// DHCPRELEASE.
    Release,
    /// DHCPINFORM.
    Inform,
}

impl MessageType {
    /// The option 53 value.
    pub const fn code(self) -> u8 {
        match self {
            MessageType::Discover => 1,
            MessageType::Offer => 2,
            MessageType::Request => 3,
            MessageType::Decline => 4,
            MessageType::Ack => 5,
            MessageType::Nak => 6,
            MessageType::Release => 7,
            MessageType::Inform => 8,
        }
    }

    /// The type for an option 53 value; `None` for an unknown one.
    pub const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => MessageType::Discover,
            2 => MessageType::Offer,
            3 => MessageType::Request,
            4 => MessageType::Decline,
            5 => MessageType::Ack,
            6 => MessageType::Nak,
            7 => MessageType::Release,
            8 => MessageType::Inform,
            _ => return None,
        })
    }
}

/// A parsed client message (a BOOTREQUEST with the cookie and a message type).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// The transaction id.
    pub xid: u32,
    /// The flags (bit 15 is the broadcast flag).
    pub flags: u16,
    /// The client's own address (renewing, rebinding, INFORM, RELEASE).
    pub ciaddr: Ipv4Addr,
    /// The relay address; unspecified when the client is on the server's own link.
    pub giaddr: Ipv4Addr,
    /// The client hardware address field, whole.
    pub chaddr: [u8; 16],
    /// The hardware address length, at most 16.
    pub hlen: u8,
    /// The hardware type (1 is Ethernet).
    pub htype: u8,
    /// The message type (option 53).
    pub msg_type: MessageType,
    /// The requested address (option 50).
    pub requested: Option<Ipv4Addr>,
    /// The server identifier (option 54).
    pub server_id: Option<Ipv4Addr>,
    /// The client identifier (option 61), type byte included.
    pub client_id: Option<Vec<u8>>,
    /// The hostname (option 12), cleaned: ASCII letters, digits and hyphens, at most 63, lowercase.
    pub hostname: Option<String>,
    /// The parameter request list (option 55).
    pub param_list: Vec<u8>,
    /// The largest DHCP message the client accepts (option 57), as sent (not yet clamped).
    pub max_size: Option<u16>,
    /// The vendor class (option 60), as sent. Used for the reply only: never stored or shown.
    pub vendor_class: Vec<u8>,
    /// The user class (option 77), as sent. Used for the reply only.
    pub user_class: Vec<u8>,
    /// The first client architecture (option 93).
    pub arch: Option<u16>,
    /// The machine identifier (option 97) when it has its defined length. Returned to a boot
    /// client as sent, never stored or shown.
    pub machine_id: Option<[u8; MACHINE_ID_LEN]>,
}

impl Packet {
    /// The client's key (design rule 9): the client identifier when it sends one, else its six-byte
    /// Ethernet address. The parser rejects a message that has neither, so this always exists.
    pub fn client_key(&self) -> ClientKey {
        if let Some(id) = &self.client_id {
            return ClientKey::Id(id.clone());
        }
        let mut m = [0u8; 6];
        for (d, s) in m.iter_mut().zip(self.chaddr.iter()) {
            *d = *s;
        }
        ClientKey::Mac(m)
    }

    /// The hardware address as `aa:bb:cc:dd:ee:ff` (its first `hlen` bytes).
    pub fn mac_text(&self) -> String {
        self.chaddr
            .iter()
            .take(usize::from(self.hlen))
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    }
}

/// A reply to send: the message type and the address it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    /// OFFER, ACK or NAK.
    pub msg_type: MessageType,
    /// The address given (unspecified for a NAK and for the ACK of an INFORM).
    pub yiaddr: Ipv4Addr,
}

/// Where a reply goes (RFC 2131 section 4.1): the relay, the client's address, or broadcast.
pub fn destination(p: &Packet, reply: &Reply, client_port: u16, server_port: u16) -> SocketAddrV4 {
    if !p.giaddr.is_unspecified() {
        return SocketAddrV4::new(p.giaddr, server_port);
    }
    if reply.msg_type != MessageType::Nak && !p.ciaddr.is_unspecified() {
        return SocketAddrV4::new(p.ciaddr, client_port);
    }
    SocketAddrV4::new(Ipv4Addr::BROADCAST, client_port)
}
