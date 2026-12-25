// SPDX-License-Identifier: AGPL-3.0-or-later
//! The DHCPv6 parser (RFC 9915; `docs/design/dhcp-options-and-v6.md` section 5.1).
//!
//! REQ: OPS-908 (T52.4, ADR-1210). A total function from bytes to a [`Message6`] or a
//! [`Wire6Error`], under the rules of the DHCPv4 parser: no slice index, no unchecked arithmetic,
//! a bounded size and a bounded number of options, because a panic on port 547 would end the DNS
//! process too. It keeps only what listen-only and a stateless answer need: who is asking, which
//! server was named, what was asked for, and whether an address or a prefix was asked for.
//!
//! The reply is [`build_reply6`]; [`may_answer`] says which message gets one (T52.5).
//!
//! Relayed messages are not opened: WrenDNS answers no relay for DHCPv6.

use std::net::Ipv6Addr;

use crate::wire::search_list;

/// The longest message the parser takes (a UDP payload of an Ethernet frame).
pub const MAX_MESSAGE6_LEN: usize = 1500;
/// The most options the parser reads.
pub const MAX_OPTIONS6: usize = 64;
/// The longest DUID: a two-byte type and at most 128 bytes.
pub const MAX_DUID_LEN: usize = 130;
/// The shortest DUID: a two-byte type and one byte.
pub const MIN_DUID_LEN: usize = 3;

/// Client identifier.
const OPT_CLIENTID: u16 = 1;
/// Server identifier.
const OPT_SERVERID: u16 = 2;
/// Identity associations: addresses, temporary addresses (obsolete), prefixes.
const OPT_IAS: [u16; 3] = [3, 4, 25];
/// Option request.
const OPT_ORO: u16 = 6;
/// DNS servers (RFC 3646).
const OPT_DNS: u16 = 23;
/// Domain search list (RFC 3646).
const OPT_DOMAINS: u16 = 24;
/// Information refresh time.
const OPT_REFRESH: u16 = 32;
/// The most DNS servers a reply carries.
pub const MAX_DNS6: usize = 4;
/// The most a reply takes: an IPv6 packet that every link carries (1,280) less its headers.
pub const MAX_REPLY6_LEN: usize = 1232;

/// A DHCPv6 message type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Message6Type {
    /// A client looks for servers that give addresses.
    Solicit,
    /// A server offers.
    Advertise,
    /// A client asks the server it chose.
    Request,
    /// A client checks its addresses after a move.
    Confirm,
    /// A client extends its lease at its server.
    Renew,
    /// A client extends its lease at any server.
    Rebind,
    /// A server answers.
    Reply,
    /// A client gives its addresses back.
    Release,
    /// A client found an address in use.
    Decline,
    /// A server asks a client to come back.
    Reconfigure,
    /// A client asks for settings only.
    InformationRequest,
}

impl Message6Type {
    /// The type for its code; `None` for a relay message and an unknown code.
    pub const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Solicit,
            2 => Self::Advertise,
            3 => Self::Request,
            4 => Self::Confirm,
            5 => Self::Renew,
            6 => Self::Rebind,
            7 => Self::Reply,
            8 => Self::Release,
            9 => Self::Decline,
            10 => Self::Reconfigure,
            11 => Self::InformationRequest,
            _ => return None,
        })
    }

    /// Whether only a server sends it.
    pub const fn from_server(self) -> bool {
        matches!(self, Self::Advertise | Self::Reply | Self::Reconfigure)
    }

    /// A fixed word for metrics and the observations.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Solicit => "solicit",
            Self::Advertise => "advertise",
            Self::Request => "request",
            Self::Confirm => "confirm",
            Self::Renew => "renew",
            Self::Rebind => "rebind",
            Self::Reply => "reply",
            Self::Release => "release",
            Self::Decline => "decline",
            Self::Reconfigure => "reconfigure",
            Self::InformationRequest => "information_request",
        }
    }
}

/// Why a message was not parsed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wire6Error {
    /// Shorter than the type and the transaction ID.
    TooShort,
    /// Longer than [`MAX_MESSAGE6_LEN`].
    TooLong,
    /// A relay message (12 or 13).
    Relayed,
    /// A message type that is not known.
    UnknownType,
    /// An option that runs past the end of the message.
    TruncatedOption,
    /// More than [`MAX_OPTIONS6`] options.
    TooManyOptions,
    /// A client or server identifier with a length that no DUID has, or one that appears twice.
    BadIdentifier,
    /// An option request with an odd length.
    BadOptionRequest,
}

/// A parsed message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message6 {
    /// The type.
    pub msg_type: Message6Type,
    /// The transaction ID.
    pub xid: [u8; 3],
    /// The client's identifier (option 1).
    pub client_id: Option<Vec<u8>>,
    /// The server that the message names (option 2).
    pub server_id: Option<Vec<u8>>,
    /// The options the client asks for (option 6).
    pub requested: Vec<u16>,
    /// Whether the message asks for addresses or prefixes (options 3, 4 and 25).
    pub has_ia: bool,
}

fn take(b: &[u8], n: usize) -> Option<(&[u8], &[u8])> {
    b.split_at_checked(n)
}

fn identifier(slot: &mut Option<Vec<u8>>, v: &[u8]) -> Result<(), Wire6Error> {
    if slot.is_some() || !(MIN_DUID_LEN..=MAX_DUID_LEN).contains(&v.len()) {
        return Err(Wire6Error::BadIdentifier);
    }
    *slot = Some(v.to_vec());
    Ok(())
}

/// Parses a DHCPv6 message. Never panics.
///
/// # Errors
///
/// A [`Wire6Error`] naming the first fault.
pub fn parse6(b: &[u8]) -> Result<Message6, Wire6Error> {
    if b.len() > MAX_MESSAGE6_LEN {
        return Err(Wire6Error::TooLong);
    }
    let [code, x0, x1, x2, rest @ ..] = b else {
        return Err(Wire6Error::TooShort);
    };
    let msg_type = Message6Type::from_code(*code).ok_or(match code {
        12 | 13 => Wire6Error::Relayed,
        _ => Wire6Error::UnknownType,
    })?;
    let mut m = Message6 {
        msg_type,
        xid: [*x0, *x1, *x2],
        client_id: None,
        server_id: None,
        requested: Vec::new(),
        has_ia: false,
    };
    let mut rest = rest;
    let mut count = 0usize;
    while !rest.is_empty() {
        count += 1;
        if count > MAX_OPTIONS6 {
            return Err(Wire6Error::TooManyOptions);
        }
        let [c0, c1, l0, l1, tail @ ..] = rest else {
            return Err(Wire6Error::TruncatedOption);
        };
        let len = usize::from(u16::from_be_bytes([*l0, *l1]));
        let (v, next) = take(tail, len).ok_or(Wire6Error::TruncatedOption)?;
        match u16::from_be_bytes([*c0, *c1]) {
            OPT_CLIENTID => identifier(&mut m.client_id, v)?,
            OPT_SERVERID => identifier(&mut m.server_id, v)?,
            OPT_ORO => {
                if v.len() % 2 != 0 {
                    return Err(Wire6Error::BadOptionRequest);
                }
                let codes = v.as_chunks::<2>().0;
                m.requested
                    .extend(codes.iter().map(|c| u16::from_be_bytes(*c)));
            }
            code if OPT_IAS.contains(&code) => m.has_ia = true,
            _ => {}
        }
        rest = next;
    }
    Ok(m)
}

/// What a stateless answer says.
///
/// REQ: OPS-908 (T52.5, ADR-1210) - DNS servers, the search list and a refresh time. There is no
/// field for an address or a prefix, so no reply can carry one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings6 {
    /// This node's identifier.
    pub server_id: Vec<u8>,
    /// The DNS servers, at most [`MAX_DNS6`].
    pub dns: Vec<Ipv6Addr>,
    /// The search list.
    pub search: Vec<String>,
    /// After how many seconds a device asks again.
    pub refresh_secs: u32,
}

/// Why a message gets no answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NoAnswer {
    /// Not an Information-request: this server gives no addresses, so it stays silent.
    NotInformationRequest,
    /// It did not come to the servers' multicast group.
    NotMulticast,
    /// It names another server.
    OtherServer,
    /// It asks for an address or a prefix.
    AsksForAddress,
}

/// Whether `m` may be answered by the server `own`: only an Information-request that came by
/// multicast, names no other server and asks for no address or prefix.
///
/// # Errors
///
/// The reason for silence.
pub fn may_answer(m: &Message6, multicast: bool, own: &[u8]) -> Result<(), NoAnswer> {
    if m.msg_type != Message6Type::InformationRequest {
        return Err(NoAnswer::NotInformationRequest);
    }
    if !multicast {
        return Err(NoAnswer::NotMulticast);
    }
    if m.server_id.as_deref().is_some_and(|id| id != own) {
        return Err(NoAnswer::OtherServer);
    }
    if m.has_ia {
        return Err(NoAnswer::AsksForAddress);
    }
    Ok(())
}

fn put_option(out: &mut Vec<u8>, code: u16, v: &[u8]) {
    if let Ok(len) = u16::try_from(v.len()) {
        out.extend_from_slice(&code.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(v);
    }
}

/// The Reply to the Information-request `m`, with the options that the device asked for. The search
/// list is left out when the reply would not fit [`MAX_REPLY6_LEN`].
pub fn build_reply6(m: &Message6, s: &Settings6) -> Vec<u8> {
    let mut out = vec![7];
    out.extend_from_slice(&m.xid);
    put_option(&mut out, OPT_SERVERID, &s.server_id);
    if let Some(id) = &m.client_id {
        put_option(&mut out, OPT_CLIENTID, id);
    }
    let asked = |code| m.requested.contains(&code);
    if asked(OPT_DNS) && !s.dns.is_empty() {
        let v: Vec<u8> = s
            .dns
            .iter()
            .take(MAX_DNS6)
            .flat_map(Ipv6Addr::octets)
            .collect();
        put_option(&mut out, OPT_DNS, &v);
    }
    if asked(OPT_REFRESH) {
        put_option(&mut out, OPT_REFRESH, &s.refresh_secs.to_be_bytes());
    }
    let search = search_list(&s.search);
    if asked(OPT_DOMAINS)
        && !search.is_empty()
        && out.len().saturating_add(search.len()).saturating_add(4) <= MAX_REPLY6_LEN
    {
        put_option(&mut out, OPT_DOMAINS, &search);
    }
    out
}

/// This node's identifier: a DUID of type 4 (RFC 6355) from 16 random bytes made once.
pub fn duid_uuid(uuid: [u8; 16]) -> Vec<u8> {
    let mut id = vec![0, 4];
    id.extend_from_slice(&uuid);
    id
}

/// The server that a client's message names, when it is not one of `known`: a foreign DHCPv6
/// server on the network. Clients multicast these messages, so nothing has to be sent to see it.
///
/// REQ: OPS-908 (T52.4) - a server's own message proves it too (one that a listener can hear only
/// when it was sent to this host).
pub fn foreign_server<'a>(m: &'a Message6, known: &[Vec<u8>]) -> Option<&'a [u8]> {
    m.server_id
        .as_deref()
        .filter(|id| !known.iter().any(|k| k == id))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message of type `code` with `options`.
    fn msg(code: u8, options: &[(u16, &[u8])]) -> Vec<u8> {
        let mut b = vec![code, 0xa1, 0xb2, 0xc3];
        for (c, v) in options {
            b.extend_from_slice(&c.to_be_bytes());
            b.extend_from_slice(&u16::try_from(v.len()).unwrap().to_be_bytes());
            b.extend_from_slice(v);
        }
        b
    }

    const CLIENT: &[u8] = &[0, 3, 0, 1, 2, 0, 0, 0, 0, 1];
    const SERVER: &[u8] = &[0, 4, 9, 9, 9, 9];

    #[test]
    fn ops_908_an_information_request_parses() {
        let b = msg(11, &[(1, CLIENT), (6, &[0, 23, 0, 24]), (8, &[0, 0])]);
        let m = parse6(&b).unwrap();
        assert_eq!(m.msg_type, Message6Type::InformationRequest);
        assert_eq!(m.xid, [0xa1, 0xb2, 0xc3]);
        assert_eq!(m.client_id.as_deref(), Some(CLIENT));
        assert_eq!(
            (m.server_id, m.requested, m.has_ia),
            (None, vec![23, 24], false)
        );
        // A client may leave its identifier out.
        assert_eq!(parse6(&msg(11, &[])).unwrap().client_id, None);
    }

    #[test]
    fn ops_908_a_request_for_an_address_or_a_prefix_is_seen() {
        for ia in OPT_IAS {
            let m = parse6(&msg(1, &[(1, CLIENT), (ia, &[0; 12])])).unwrap();
            assert!(m.has_ia, "{ia}");
        }
    }

    #[test]
    fn ops_908_faults_are_errors_never_panics() {
        let long = vec![0u8; MAX_DUID_LEN + 1];
        let many = vec![(8u16, &[][..]); MAX_OPTIONS6 + 1];
        for (b, want) in [
            (vec![], Wire6Error::TooShort),
            (vec![11, 0, 0], Wire6Error::TooShort),
            (vec![11; MAX_MESSAGE6_LEN + 1], Wire6Error::TooLong),
            (msg(12, &[]), Wire6Error::Relayed),
            (msg(13, &[]), Wire6Error::Relayed),
            (msg(0, &[]), Wire6Error::UnknownType),
            (msg(200, &[]), Wire6Error::UnknownType),
            (
                [msg(11, &[]), vec![0, 1, 0]].concat(),
                Wire6Error::TruncatedOption,
            ),
            (
                [msg(11, &[]), vec![0, 1, 0, 9, 1]].concat(),
                Wire6Error::TruncatedOption,
            ),
            (msg(11, &[(1, &[0, 1])]), Wire6Error::BadIdentifier),
            (msg(11, &[(1, &long)]), Wire6Error::BadIdentifier),
            (
                msg(11, &[(1, CLIENT), (1, CLIENT)]),
                Wire6Error::BadIdentifier,
            ),
            (msg(11, &[(6, &[0, 23, 0])]), Wire6Error::BadOptionRequest),
            (msg(11, &many), Wire6Error::TooManyOptions),
        ] {
            assert_eq!(parse6(&b), Err(want));
        }
        // Every prefix of a good message is either read or refused.
        let good = msg(3, &[(1, CLIENT), (2, SERVER), (3, &[0; 12]), (6, &[0, 23])]);
        for n in 0..=good.len() {
            let _ = parse6(good.get(..n).unwrap());
        }
    }

    #[test]
    fn ops_908_a_named_server_that_is_not_ours_is_foreign() {
        let ours = vec![0, 4, 1, 1, 1, 1];
        let known = [ours.clone()];
        for code in [3, 5, 8, 9] {
            let m = parse6(&msg(code, &[(1, CLIENT), (2, SERVER)])).unwrap();
            assert_eq!(foreign_server(&m, &known), Some(SERVER));
            let m = parse6(&msg(code, &[(1, CLIENT), (2, &ours)])).unwrap();
            assert_eq!(foreign_server(&m, &known), None);
        }
        // A client that names nobody proves nothing.
        let m = parse6(&msg(11, &[(1, CLIENT)])).unwrap();
        assert_eq!(foreign_server(&m, &known), None);
    }

    fn settings() -> Settings6 {
        Settings6 {
            server_id: duid_uuid([7; 16]),
            dns: vec!["2001:db8::53".parse().unwrap(), "fd00::53".parse().unwrap()],
            search: vec!["home.arpa".into()],
            refresh_secs: 86_400,
        }
    }

    /// The options of a reply, in order.
    fn options(b: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut rest = &b[4..];
        let mut out = Vec::new();
        while let [c0, c1, l0, l1, tail @ ..] = rest {
            let n = usize::from(u16::from_be_bytes([*l0, *l1]));
            out.push((u16::from_be_bytes([*c0, *c1]), tail[..n].to_vec()));
            rest = &tail[n..];
        }
        assert_eq!(rest, []);
        out
    }

    #[test]
    fn ops_908_only_a_plain_information_request_is_answered() {
        let own = duid_uuid([7; 16]);
        let parse = |code, o: &[(u16, &[u8])]| parse6(&msg(code, o)).unwrap();
        let plain = parse(11, &[(1, CLIENT)]);
        assert_eq!(may_answer(&plain, true, &own), Ok(()));
        assert_eq!(may_answer(&parse(11, &[]), true, &own), Ok(()));
        assert_eq!(may_answer(&parse(11, &[(2, &own)]), true, &own), Ok(()));
        // Each refusal.
        assert_eq!(may_answer(&plain, false, &own), Err(NoAnswer::NotMulticast));
        let other = parse(11, &[(2, SERVER)]);
        assert_eq!(may_answer(&other, true, &own), Err(NoAnswer::OtherServer));
        for ia in OPT_IAS {
            let m = parse(11, &[(ia, &[0; 12])]);
            assert_eq!(may_answer(&m, true, &own), Err(NoAnswer::AsksForAddress));
        }
        for code in 1..=10u8 {
            let m = parse(code, &[(1, CLIENT)]);
            let got = may_answer(&m, true, &own);
            assert_eq!(got, Err(NoAnswer::NotInformationRequest), "{code}");
        }
    }

    #[test]
    fn ops_908_the_reply_carries_what_was_asked_and_nothing_else() {
        let s = settings();
        let m = parse6(&msg(
            11,
            &[(1, CLIENT), (6, &[0, 23, 0, 24, 0, 32, 0, 3, 0, 25])],
        ))
        .unwrap();
        let b = build_reply6(&m, &s);
        assert_eq!(b[..4], [7, 0xa1, 0xb2, 0xc3]);
        let dns: Vec<u8> = s.dns.iter().flat_map(Ipv6Addr::octets).collect();
        let want = vec![
            (2, s.server_id.clone()),
            (1, CLIENT.to_vec()),
            (23, dns),
            (32, 86_400u32.to_be_bytes().to_vec()),
            (24, b"\x04home\x04arpa\0".to_vec()),
        ];
        // An address and a prefix were asked for too, and are not there.
        assert_eq!(options(&b), want);
        // Nothing asked, no client identifier: the server's identifier only.
        let m = parse6(&msg(11, &[])).unwrap();
        assert_eq!(
            options(&build_reply6(&m, &s)),
            vec![(2, s.server_id.clone())]
        );
    }

    #[test]
    fn ops_908_a_reply_always_fits_one_packet() {
        let long = "a".repeat(62);
        let s = Settings6 {
            dns: vec![Ipv6Addr::LOCALHOST; 9],
            search: vec![format!("{long}.{long}.{long}.{long}"); 8],
            ..settings()
        };
        let id = vec![1u8; MAX_DUID_LEN];
        let m = parse6(&msg(11, &[(1, &id), (6, &[0, 23, 0, 24, 0, 32])])).unwrap();
        let b = build_reply6(&m, &s);
        assert!(b.len() <= MAX_REPLY6_LEN, "{}", b.len());
        let codes: Vec<u16> = options(&b).iter().map(|(c, _)| *c).collect();
        assert_eq!(codes, [2, 1, 23, 32], "the search list is what goes");
        assert_eq!(options(&b)[2].1.len(), MAX_DNS6 * 16);
    }
}
