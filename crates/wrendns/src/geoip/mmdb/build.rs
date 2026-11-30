// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-902 (T26.10) - a writer of `MaxMind` DB files for the tests and the fuzz target. It
//! writes the format's version 2 from a list of networks: a search tree of 24, 28 or 32 bit
//! records, the 16 zero bytes, the data section and the metadata. Test code only.
//!
//! Standard library only (the fuzz target includes this file by path).

use std::net::IpAddr;

/// The bytes before the metadata map.
pub(crate) const MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";

/// A value of the data section.
#[derive(Debug, Clone)]
pub(crate) enum V {
    Str(String),
    U16(u16),
    U32(u32),
    U64(u64),
    I32(i32),
    F64(f64),
    F32(f32),
    Bool(bool),
    Bytes(Vec<u8>),
    Map(Vec<(String, V)>),
    Arr(Vec<V>),
    /// A pointer to an offset in the data section, written with the shortest form.
    Ptr(u64),
}

pub(crate) fn s(x: &str) -> V {
    V::Str(x.to_owned())
}

pub(crate) fn map(items: Vec<(&str, V)>) -> V {
    V::Map(items.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

/// The control byte and size bytes for `size` of `ty` (1 to 15, not a pointer).
pub(crate) fn header(ty: u8, size: usize, out: &mut Vec<u8>) {
    let (t, ext) = if ty <= 7 {
        (ty, None)
    } else {
        (0, Some(ty - 7))
    };
    let (low, extra): (u8, Vec<u8>) = if size < 29 {
        (u8::try_from(size).unwrap_or(0), vec![])
    } else if size < 285 {
        (29, vec![u8::try_from(size - 29).unwrap_or(0)])
    } else if size < 65_821 {
        let n = size - 285;
        (
            30,
            vec![u8::try_from(n >> 8).unwrap_or(0), (n & 0xff) as u8],
        )
    } else {
        let n = size - 65_821;
        (
            31,
            vec![
                u8::try_from(n >> 16).unwrap_or(0),
                ((n >> 8) & 0xff) as u8,
                (n & 0xff) as u8,
            ],
        )
    };
    out.push((t << 5) | low);
    if let Some(e) = ext {
        out.push(e);
    }
    out.extend(extra);
}

/// A pointer to `target`, in the shortest of the four forms.
pub(crate) fn pointer(target: u64, out: &mut Vec<u8>) {
    if target < 2048 {
        out.push(0x20 | u8::try_from(target >> 8).unwrap_or(0));
        out.push((target & 0xff) as u8);
    } else if target < 2048 + (1 << 19) {
        let v = target - 2048;
        out.push(0x20 | (1 << 3) | u8::try_from(v >> 16).unwrap_or(0));
        out.extend_from_slice(&[((v >> 8) & 0xff) as u8, (v & 0xff) as u8]);
    } else if target < 526_336 + (1 << 27) {
        let v = target - 526_336;
        out.push(0x20 | (2 << 3) | u8::try_from(v >> 24).unwrap_or(0));
        out.extend_from_slice(&[
            ((v >> 16) & 0xff) as u8,
            ((v >> 8) & 0xff) as u8,
            (v & 0xff) as u8,
        ]);
    } else {
        out.push(0x20 | (3 << 3));
        out.extend_from_slice(&u32::try_from(target).unwrap_or(u32::MAX).to_be_bytes());
    }
}

fn uint(ty: u8, v: u64, out: &mut Vec<u8>) {
    let b = v.to_be_bytes();
    let skip = b.iter().take_while(|x| **x == 0).count();
    header(ty, 8 - skip, out);
    out.extend_from_slice(&b[skip..]);
}

pub(crate) fn encode(v: &V, out: &mut Vec<u8>) {
    match v {
        V::Str(x) => {
            header(2, x.len(), out);
            out.extend_from_slice(x.as_bytes());
        }
        V::U16(x) => uint(5, u64::from(*x), out),
        V::U32(x) => uint(6, u64::from(*x), out),
        V::U64(x) => uint(9, *x, out),
        V::I32(x) => {
            header(8, 4, out);
            out.extend_from_slice(&x.to_be_bytes());
        }
        V::F64(x) => {
            header(3, 8, out);
            out.extend_from_slice(&x.to_be_bytes());
        }
        V::F32(x) => {
            header(15, 4, out);
            out.extend_from_slice(&x.to_be_bytes());
        }
        V::Bool(x) => header(14, usize::from(*x), out),
        V::Bytes(x) => {
            header(4, x.len(), out);
            out.extend_from_slice(x);
        }
        V::Map(items) => {
            header(7, items.len(), out);
            for (k, val) in items {
                encode(&V::Str(k.clone()), out);
                encode(val, out);
            }
        }
        V::Arr(items) => {
            header(11, items.len(), out);
            for val in items {
                encode(val, out);
            }
        }
        V::Ptr(t) => pointer(*t, out),
    }
}

/// What a network points at.
#[derive(Debug, Clone)]
pub(crate) enum Rec {
    /// A value written to the data section for this network.
    Val(V),
    /// An offset of the raw data (`Spec::data_prefix`).
    At(u64),
}

/// A database to write.
#[derive(Debug, Clone)]
pub(crate) struct Spec {
    pub(crate) record_size: u16,
    pub(crate) ip_version: u16,
    pub(crate) database_type: String,
    pub(crate) build_epoch: u64,
    /// Bytes at the start of the data section (hand-made values that records point at).
    pub(crate) data_prefix: Vec<u8>,
    /// Network address, prefix length (of the family of the address) and what it holds. In an
    /// IPv6 tree an IPv4 network sits under `::/96`.
    pub(crate) nets: Vec<(IpAddr, u8, Rec)>,
    /// Zero bytes added to the data section after the records.
    pub(crate) pad: u64,
}

impl Spec {
    pub(crate) fn new(record_size: u16, ip_version: u16) -> Self {
        Self {
            record_size,
            ip_version,
            database_type: "Test-City".to_owned(),
            build_epoch: 1_700_000_000,
            data_prefix: Vec::new(),
            nets: Vec::new(),
            pad: 0,
        }
    }

    pub(crate) fn net(mut self, ip: &str, len: u8, v: V) -> Self {
        self.nets.push((
            ip.parse().unwrap_or(IpAddr::from([0, 0, 0, 0])),
            len,
            Rec::Val(v),
        ));
        self
    }

    pub(crate) fn at(mut self, ip: &str, len: u8, off: u64) -> Self {
        self.nets.push((
            ip.parse().unwrap_or(IpAddr::from([0, 0, 0, 0])),
            len,
            Rec::At(off),
        ));
        self
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Link {
    Empty,
    Node(usize),
    Data(u64),
}

/// The metadata map of a spec for `node_count`.
pub(crate) fn metadata(spec: &Spec, node_count: u32) -> V {
    map(vec![
        ("node_count", V::U32(node_count)),
        ("record_size", V::U16(spec.record_size)),
        ("ip_version", V::U16(spec.ip_version)),
        ("database_type", s(&spec.database_type)),
        ("languages", V::Arr(vec![s("en")])),
        ("binary_format_major_version", V::U16(2)),
        ("binary_format_minor_version", V::U16(0)),
        ("build_epoch", V::U64(spec.build_epoch)),
        (
            "description",
            map(vec![("en", s("A database made by a test"))]),
        ),
    ])
}

/// A tree, its data section and the node count; `None` when a record does not fit the size.
pub(crate) fn parts(spec: &Spec) -> Option<(Vec<u8>, Vec<u8>, u32)> {
    let mut data = spec.data_prefix.clone();
    let mut nodes: Vec<[Link; 2]> = vec![[Link::Empty; 2]];
    for (ip, len, rec) in &spec.nets {
        let off = match rec {
            Rec::At(o) => *o,
            Rec::Val(v) => {
                let o = data.len() as u64;
                encode(v, &mut data);
                o
            }
        };
        // The bits of the network.
        let (octets, prefix): (Vec<u8>, usize) = match ip {
            IpAddr::V4(a) if spec.ip_version == 6 => {
                let mut o = vec![0u8; 12];
                o.extend_from_slice(&a.octets());
                (o, 96 + usize::from(*len))
            }
            IpAddr::V4(a) => (a.octets().to_vec(), usize::from(*len)),
            IpAddr::V6(a) => (a.octets().to_vec(), usize::from(*len)),
        };
        if prefix == 0 {
            return None;
        }
        let mut cur = 0usize;
        for i in 0..prefix {
            let bit = usize::from((octets[i / 8] >> (7 - (i % 8))) & 1);
            if i + 1 == prefix {
                nodes[cur][bit] = Link::Data(off);
            } else {
                match nodes[cur][bit] {
                    Link::Node(n) => cur = n,
                    _ => {
                        nodes.push([Link::Empty; 2]);
                        let n = nodes.len() - 1;
                        nodes[cur][bit] = Link::Node(n);
                        cur = n;
                    }
                }
            }
        }
    }
    let node_count = u32::try_from(nodes.len()).ok()?;
    data.extend(std::iter::repeat_n(0u8, usize::try_from(spec.pad).ok()?));
    let max = match spec.record_size {
        24 => (1u64 << 24) - 1,
        28 => (1u64 << 28) - 1,
        _ => u64::from(u32::MAX),
    };
    let value = |l: Link| -> Option<u64> {
        let v = match l {
            Link::Empty => u64::from(node_count),
            Link::Node(n) => n as u64,
            Link::Data(o) => u64::from(node_count) + 16 + o,
        };
        (v <= max).then_some(v)
    };
    let mut tree = Vec::new();
    for n in &nodes {
        let (l, r) = (value(n[0])?, value(n[1])?);
        match spec.record_size {
            24 => {
                tree.extend_from_slice(&l.to_be_bytes()[5..]);
                tree.extend_from_slice(&r.to_be_bytes()[5..]);
            }
            28 => {
                tree.extend_from_slice(&l.to_be_bytes()[5..]);
                tree.push((((l >> 24) & 0x0f) as u8) << 4 | ((r >> 24) & 0x0f) as u8);
                tree.extend_from_slice(&r.to_be_bytes()[5..]);
            }
            _ => {
                tree.extend_from_slice(&l.to_be_bytes()[4..]);
                tree.extend_from_slice(&r.to_be_bytes()[4..]);
            }
        }
    }
    Some((tree, data, node_count))
}

/// Joins the pieces of a file.
pub(crate) fn assemble(tree: &[u8], data: &[u8], meta: &V) -> Vec<u8> {
    let mut f = tree.to_vec();
    f.extend_from_slice(&[0u8; 16]);
    f.extend_from_slice(data);
    f.extend_from_slice(MARKER);
    encode(meta, &mut f);
    f
}

/// The file of `spec`, or `None` when a record does not fit the record size.
pub(crate) fn build(spec: &Spec) -> Option<Vec<u8>> {
    let (tree, data, nc) = parts(spec)?;
    Some(assemble(&tree, &data, &metadata(spec, nc)))
}
