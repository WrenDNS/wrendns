// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-915 (T36.10e; ADR-1083 points 1 to 3) - the WAN address, as the router itself reports
//! it. Nothing here asks an outside service. The parsers take untrusted JSON and never panic. The
//! read and its parse run on the `wrendns-ddns` thread, never on the main runtime (ADR-912).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use std::sync::Arc;

use serde_json::Value;
use wrendns_config::{RouterConfig, RouterKind};

use crate::routers::{UnifiSession, base64, call_capped, http_client, secret};

/// Most bytes one answer may have (as ADR-912 caps the inventory's extra reads).
const MAX_ANSWER: u64 = 4 << 20;

/// Most WAN interfaces kept from one answer.
const MAX_LINKS: usize = 16;
/// Most IPv6 addresses kept from one interface.
const MAX_V6: usize = 16;

/// One WAN interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WanLink {
    /// The router's name for it (`wan1`, `wan`, `opt1`).
    pub(crate) id: String,
    /// `Some(false)` when the router says it is down.
    pub(crate) up: Option<bool>,
    /// The router says traffic leaves through it now.
    pub(crate) active: bool,
    pub(crate) v4: Option<Ipv4Addr>,
    pub(crate) v6: Vec<Ipv6Addr>,
}

/// A router's latest WAN read: the interfaces, or why they could not be read.
pub(crate) type WanRead = Result<Vec<WanLink>, String>;

/// Reads the router's WAN interfaces. `session` is the router poll's, for UniFi.
pub(crate) async fn read(
    r: &RouterConfig,
    session: Option<&UnifiSession>,
    store: &crate::secrets::SecretStore,
    resolver: &Arc<dyn wrendns_filter::fetch::Resolve>,
) -> Result<Vec<WanLink>, String> {
    let client = http_client(r, resolver)?;
    if r.kind == RouterKind::Unifi {
        let s = session.ok_or("the router has not been read yet, see Routers")?;
        let req = s
            .auth
            .get(&format!("{}/api/s/{}/stat/device", s.root, s.site))?;
        return match call_capped(&client, req, MAX_ANSWER).await? {
            (st, _, v) if st.is_success() => unifi(&v),
            (st, _, _) => Err(format!(
                "the console refused the gateway read: HTTP {st}; its key or user must be an administrator's"
            )),
        };
    }
    let key = secret(r.api_key_file.as_ref(), r.api_key_ref.as_ref(), store)?
        .ok_or("the router has no API key")?;
    let sec = secret(r.api_secret_file.as_ref(), r.api_secret_ref.as_ref(), store)?
        .ok_or("the router has no API secret")?;
    let pair = zeroize::Zeroizing::new(format!("{}:{}", key.expose(), sec.expose()));
    let auth = zeroize::Zeroizing::new(format!("Basic {}", base64(pair.as_bytes())));
    let base = r.url.trim_end_matches('/');
    let mut last = String::new();
    // The older releases spell the action in camel case.
    for action in ["interfaces_info", "interfacesInfo"] {
        let req = http::Request::get(format!("{base}/api/interfaces/overview/{action}"))
            .header("authorization", auth.as_str())
            .header("accept", "application/json")
            .body(Vec::new())
            .map_err(|e| e.to_string())?;
        match call_capped(&client, req, MAX_ANSWER).await? {
            (st, _, v) if st.is_success() && v.get("rows").is_some() => return opnsense(&v),
            (st, _, _) => last = format!("HTTP {st}"),
        }
    }
    Err(format!(
        "the interface overview could not be read ({last}); the key's user needs the Status: Interfaces privilege"
    ))
}

/// The address to publish for one family, or why there is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Wanted {
    Address(IpAddr),
    /// There is an address and it may not be published (`address`: which one, when it is one).
    Refused {
        address: Option<IpAddr>,
        why: String,
    },
    /// The router reports no address (or could not be read).
    None(String),
    /// REQ: DSC-917 (ADR-1231 point 3) - what is published changed since an admin confirmed it.
    Confirm(String),
}

/// An address with or without a prefix length (`198.51.100.7/24`).
fn addr<T: std::str::FromStr>(s: &str) -> Option<T> {
    s.trim().split(['/', '%']).next()?.parse().ok()
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn id_of(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase();
    (!s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .then_some(s)
}

/// Strings in `v`: itself, or an array's (each a string or an object's `ipaddr`).
fn strings(v: Option<&Value>) -> Vec<&str> {
    match v {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().or_else(|| text(x, "ipaddr")))
            .collect(),
        _ => Vec::new(),
    }
}

fn v6_of<'a>(from: impl IntoIterator<Item = &'a str>) -> Vec<Ipv6Addr> {
    let mut out: Vec<Ipv6Addr> = from.into_iter().filter_map(addr).take(MAX_V6).collect();
    out.sort();
    out.dedup();
    out
}

/// UniFi's `stat/device`: the gateway's `wan1`, `wan2` and so on. The active one is the one its
/// `uplink` names (by interface or address).
pub(crate) fn unifi(v: &Value) -> Result<Vec<WanLink>, String> {
    let devices = v
        .get("data")
        .and_then(Value::as_array)
        .ok_or("the console's gateway answer isn't the expected JSON")?;
    let mut out = Vec::new();
    for d in devices {
        let uplink = d.get("uplink");
        for n in 1..=8 {
            let id = format!("wan{n}");
            let Some(w) = d.get(&id).filter(|w| w.is_object()) else {
                continue;
            };
            let v4: Option<Ipv4Addr> = text(w, "ip")
                .and_then(addr)
                .filter(|a: &Ipv4Addr| !a.is_unspecified());
            let same = |key: &str| {
                let of_uplink = uplink.and_then(|u| text(u, key));
                of_uplink.is_some() && of_uplink == text(w, key)
            };
            let by_name = uplink
                .and_then(|u| text(u, "name"))
                .is_some_and(|n| text(w, "ifname") == Some(n));
            out.push(WanLink {
                id,
                up: w.get("up").and_then(Value::as_bool),
                active: w.get("is_uplink").and_then(Value::as_bool) == Some(true)
                    || same("ip")
                    || same("ifname")
                    || by_name,
                v4,
                v6: v6_of(strings(w.get("ipv6"))),
            });
            if out.len() >= MAX_LINKS {
                return Ok(out);
            }
        }
    }
    Ok(out)
}

/// OPNsense's interface overview: the interface called `wan`, and any other that has a gateway.
pub(crate) fn opnsense(v: &Value) -> Result<Vec<WanLink>, String> {
    let rows = v
        .get("rows")
        .and_then(Value::as_array)
        .ok_or("the interface overview isn't the expected JSON")?;
    let mut out = Vec::new();
    for r in rows {
        let Some(id) = text(r, "identifier").and_then(id_of) else {
            continue;
        };
        let has_gateway = !strings(r.get("gateways")).is_empty();
        if id != "wan" && !has_gateway {
            continue;
        }
        let v4 = text(r, "addr4")
            .into_iter()
            .chain(strings(r.get("ipv4")))
            .find_map(addr)
            .filter(|a: &Ipv4Addr| !a.is_unspecified());
        out.push(WanLink {
            up: text(r, "status").map(|s| s.eq_ignore_ascii_case("up")),
            active: false,
            v4,
            v6: v6_of(text(r, "addr6").into_iter().chain(strings(r.get("ipv6")))),
            id,
        });
        if out.len() >= MAX_LINKS {
            break;
        }
    }
    Ok(out)
}

/// The interface to publish: the one `pin` names, else the only one that is up, else the only one
/// the router calls active. Anything else is a guess, so there is none.
fn choose<'a>(links: &'a [WanLink], pin: Option<&str>) -> Result<&'a WanLink, String> {
    let ids = || {
        links
            .iter()
            .map(|l| l.id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    if links.is_empty() {
        return Err("the router reports no WAN interface".to_owned());
    }
    let mut left: Vec<&WanLink> = links.iter().collect();
    if let Some(p) = pin {
        left.retain(|l| l.id.eq_ignore_ascii_case(p.trim()));
        if left.is_empty() {
            return Err(format!(
                "the router reports no WAN interface `{p}` (it reports {})",
                ids()
            ));
        }
    }
    left.retain(|l| l.up != Some(false));
    if left.is_empty() {
        return Err("the router says its WAN interface is down".to_owned());
    }
    if left.len() > 1 && left.iter().any(|l| l.active) {
        left.retain(|l| l.active);
    }
    match left.as_slice() {
        [one] => Ok(one),
        _ => Err(format!(
            "the router has more than one WAN interface and does not say which is active: set `wan` to one of {}",
            ids()
        )),
    }
}

/// The address to publish from a read. `keep` is the address published now: an interface with
/// several IPv6 addresses keeps it while the router still reports it, so the record does not flap.
pub(crate) fn wanted(read: &WanRead, pin: Option<&str>, v6: bool, keep: Option<IpAddr>) -> Wanted {
    let link = match read.as_ref().map(|l| choose(l, pin)) {
        Err(why) => return Wanted::None(why.clone()),
        Ok(Err(why)) => return Wanted::None(why),
        Ok(Ok(l)) => l,
    };
    let all: Vec<IpAddr> = if v6 {
        link.v6.iter().copied().map(IpAddr::V6).collect()
    } else {
        link.v4.into_iter().map(IpAddr::V4).collect()
    };
    let publishable = |a: &IpAddr| wrendns_config::publishable::unpublishable(*a).is_none();
    if let Some(k) = keep.filter(|k| all.contains(k) && publishable(k)) {
        return Wanted::Address(k);
    }
    if let Some(a) = all.iter().find(|a| publishable(a)) {
        return Wanted::Address(*a);
    }
    match all.first() {
        Some(a) => Wanted::Refused {
            address: Some(*a),
            why: format!(
                "the router's WAN address is {}, so it is not published",
                wrendns_config::publishable::unpublishable(*a).unwrap_or("not public")
            ),
        },
        None => Wanted::None(format!(
            "the router reports no {} address on `{}`",
            if v6 { "IPv6" } else { "IPv4" },
            link.id
        )),
    }
}
