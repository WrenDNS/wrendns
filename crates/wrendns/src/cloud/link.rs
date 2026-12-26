// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5; spec/14 §4.4 "The link exchange: HTTPS to the portal", §14.9) — the pure
//! building blocks of the link exchange: the `link_request` JSON and its parameter form, and the
//! parsing and checking of a success answer. No network code and nothing here calls the portal;
//! the flow that does is a later step.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use wrendns_cluster::gate::{self, Feature};
use wrendns_cluster::net::Cluster;
use wrendns_cluster::node::{Meta as ClusterMeta, Role};
use wrendns_filter::fetch::{Client as FetchClient, HttpError};
use wrendns_tunnel::tls::{CaKey, PinSet};
use zeroize::Zeroizing;

use super::binding::{
    BUILTIN_PORTAL_BASE, BindingFile, BindingStore, CloudState, ClusterKeyState, LinkBinding,
    hex_id, https_url, portal_base_ok,
};
use super::identity::{
    CertRefusal, Clock, Fingerprint, Identity, IdentityError, Validity, check_chain,
};
use super::requests::Requests;
use super::sync::{self, CommitMeta};
use crate::http::Sources;

/// "`protocol` | integer | `1`, the version of this exchange".
pub(crate) const PROTOCOL: u32 = 1;
/// `node_version` is at most 64 bytes, `cluster.name` at most 64 bytes.
pub(crate) const MAX_VERSION_BYTES: usize = 64;
pub(crate) const MAX_CLUSTER_NAME_BYTES: usize = 64;
/// `node.name` and `members[].name` are at most 63 bytes.
pub(crate) const MAX_NODE_NAME_BYTES: usize = 63;
/// "`members` | array, at most **15** entries (16 nodes in all, the linking node included)".
pub(crate) const MAX_MEMBERS: usize = 15;
/// "The whole parameter is at most **16 KiB** once decoded".
pub(crate) const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// "an answer body larger than **64 KiB** is refused without reading further (`link_malformed`)".
pub(crate) const MAX_ANSWER_BYTES: usize = 64 * 1024;

// ---- Request 1: the `link_request` parameter ----------------------------------------------------

/// Another full member of the cluster registry, as `members[]` carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkMember {
    pub id: String,
    pub name: String,
    /// The member's cloud key (DER `SubjectPublicKeyInfo`) when it answered in time; "left out" when
    /// not (spec/14 §4.4 "The members' keys").
    pub spki: Option<Vec<u8>>,
}

/// What the node puts in the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkRequestInput {
    pub node_version: String,
    pub cluster_id: String,
    pub cluster_name: String,
    /// REQ: CLD-921 (spec/14 §4.4, §4.6) — the cluster signing key's public half (DER
    /// `SubjectPublicKeyInfo`); left out when this node cannot read it.
    pub signing_spki: Option<Vec<u8>>,
    pub node_id: String,
    pub node_name: String,
    /// The DER PKCS#10 request, signed by the linking node's cloud key.
    pub csr: Vec<u8>,
    /// Every other full member: never the linking node, a resolver pod or a witness.
    pub members: Vec<LinkMember>,
}

impl LinkRequestInput {
    /// The node IDs the request names, in its order: the linking node, then each listed member.
    /// A success answer's `members` is judged against exactly this list ([`SuccessContext`]).
    pub(crate) fn requested_ids(&self) -> Vec<String> {
        std::iter::once(self.node_id.clone())
            .chain(self.members.iter().map(|m| m.id.clone()))
            .collect()
    }
}

/// Why a request cannot be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LinkRequestError {
    /// A field is outside its limit or malformed.
    Invalid(&'static str),
    /// More than 15 other members (16 nodes in all): "A cluster with more than 16 full members
    /// cannot link".
    TooManyMembers,
    /// The JSON is over 16 KiB.
    TooLarge,
}

impl std::fmt::Display for LinkRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(why) => write!(f, "the link request is refused: {why}"),
            Self::TooManyMembers => {
                f.write_str("a cluster with more than 16 full members cannot link")
            }
            Self::TooLarge => f.write_str("the link request is over 16 KiB"),
        }
    }
}

impl std::error::Error for LinkRequestError {}

#[derive(Serialize)]
struct ClusterJson<'a> {
    id: &'a str,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_spki: Option<String>,
}

#[derive(Serialize)]
struct NodeJson<'a> {
    id: &'a str,
    name: &'a str,
    csr: String,
}

#[derive(Serialize)]
struct MemberJson<'a> {
    id: &'a str,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    spki: Option<String>,
}

/// Field order is the order of §4.4's table and of L1: `protocol`, `node_version`, `cluster`,
/// `node`, `members`.
#[derive(Serialize)]
struct RequestJson<'a> {
    protocol: u32,
    node_version: &'a str,
    cluster: ClusterJson<'a>,
    node: NodeJson<'a>,
    members: Vec<MemberJson<'a>>,
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// Builds the `link_request` JSON: "a UTF-8 JSON object with these fields" (spec/14 §4.4
/// "Request 1"), compact, the members in the order given. Base64 inside the JSON is RFC 4648 §4
/// with padding ("`node.csr` | base64 (RFC 4648 §4, with padding) of a DER PKCS#10 request").
pub(crate) fn build_link_request(input: &LinkRequestInput) -> Result<Vec<u8>, LinkRequestError> {
    use LinkRequestError::Invalid;
    if input.node_version.len() > MAX_VERSION_BYTES {
        return Err(Invalid("node_version is over 64 bytes"));
    }
    if input.cluster_name.len() > MAX_CLUSTER_NAME_BYTES {
        return Err(Invalid("the cluster name is over 64 bytes"));
    }
    if input.node_name.len() > MAX_NODE_NAME_BYTES {
        return Err(Invalid("the node name is over 63 bytes"));
    }
    if !hex_id(&input.cluster_id, 16) {
        return Err(Invalid("malformed cluster ID"));
    }
    if !hex_id(&input.node_id, 16) {
        return Err(Invalid("malformed node ID"));
    }
    if input.csr.is_empty() {
        return Err(Invalid("no certificate request"));
    }
    if input.members.len() > MAX_MEMBERS {
        return Err(LinkRequestError::TooManyMembers);
    }
    let mut seen = vec![input.node_id.as_str()];
    for m in &input.members {
        if !hex_id(&m.id, 16) {
            return Err(Invalid("malformed member node ID"));
        }
        if m.name.len() > MAX_NODE_NAME_BYTES {
            return Err(Invalid("a member name is over 63 bytes"));
        }
        if seen.contains(&m.id.as_str()) {
            return Err(Invalid("a member is the linking node or listed twice"));
        }
        seen.push(&m.id);
    }
    let req = RequestJson {
        protocol: PROTOCOL,
        node_version: &input.node_version,
        cluster: ClusterJson {
            id: &input.cluster_id,
            name: &input.cluster_name,
            signing_spki: input.signing_spki.as_ref().map(|k| b64().encode(k)),
        },
        node: NodeJson {
            id: &input.node_id,
            name: &input.node_name,
            csr: b64().encode(&input.csr),
        },
        members: input
            .members
            .iter()
            .map(|m| MemberJson {
                id: &m.id,
                name: &m.name,
                spki: m.spki.as_ref().map(|k| b64().encode(k)),
            })
            .collect(),
    };
    let json = serde_json::to_vec(&req).map_err(|_| Invalid("the request does not serialize"))?;
    if json.len() > MAX_REQUEST_BYTES {
        return Err(LinkRequestError::TooLarge);
    }
    Ok(json)
}

/// The form parameter: "the base64url encoding (RFC 4648 §5, with no padding)" of the JSON. It
/// "uses only characters that a form value carries unescaped, so the parameter needs no
/// percent-encoding".
pub(crate) fn link_request_param(json: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
}

// ---- The success answer -----------------------------------------------------------------------

/// The state the portal gave a member in `members` (shown only): "the four states by name
/// (`confirmed`, `named`, `pending`, `denied`), any other `state` as "unknown (<state>)"" (spec/14
/// §4.4 check 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MemberState {
    Confirmed,
    Named,
    Pending,
    Denied,
    Unknown(String),
}

impl std::fmt::Display for MemberState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Confirmed => f.write_str("confirmed"),
            Self::Named => f.write_str("named"),
            Self::Pending => f.write_str("pending"),
            Self::Denied => f.write_str("denied"),
            Self::Unknown(s) => write!(f, "unknown ({})", shown(s)),
        }
    }
}

/// A string the portal sent, made safe to show: control characters become `?` and it is cut at 64
/// characters (the portal's words are untrusted input).
pub(crate) fn shown(s: &str) -> String {
    s.chars()
        .take(64)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// One entry of the answer's `members`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AnswerMember {
    pub id: String,
    pub state: MemberState,
}

/// A success answer that passed every check (spec/14 §4.4 "What the node checks before it stores
/// anything"): nothing is stored yet.
#[derive(Debug, Clone)]
pub(crate) struct LinkSuccess {
    pub binding: LinkBinding,
    /// The pins of this binding: the answer's current and backup keys (`tunnel-ca.json` starts
    /// from them, with `seq` 0 and no pending key).
    pub pins: PinSet,
    /// The leaf, then the tunnel CA certificate, as DER.
    pub chain: Vec<Vec<u8>>,
    pub validity: Validity,
    /// The node IDs that must make a new cloud key (current full members only).
    pub needs_new_key: Vec<String>,
    /// Entries that name a node ID that is not a current full member: ignored, shown and audited.
    pub ignored_needs_new_key: Vec<String>,
    /// Exactly the entries for the node IDs the request named, in the request's order.
    pub members: Vec<AnswerMember>,
    /// Entries whose node ID the request did not name (or named twice): "ignored, shown and
    /// audited, and the attempt goes on" (ADR-1120 point 14).
    pub ignored_members: Vec<String>,
    /// REQ: CLD-921 (spec/14 §4.4, §4.6) — the cluster signing key that the portal says it pinned
    /// at this linking: the one that the request carried.
    pub signing_key_pinned: Option<Fingerprint>,
}

/// What the node knows when it reads the answer.
#[derive(Debug, Clone)]
pub(crate) struct SuccessContext<'a> {
    /// The linking node's own cloud key (DER `SubjectPublicKeyInfo`), the one its CSR carried.
    pub own_spki: &'a [u8],
    /// The linking node's node ID.
    pub node_id: &'a str,
    /// The node IDs of the current full members of the registry.
    pub full_members: &'a [String],
    /// The node's clock, Unix seconds.
    pub now: u64,
    /// The node IDs the request named: the linking node, then each listed member, in the request's
    /// order (at most 16).
    pub requested: &'a [String],
    /// The cluster signing key that the request carried.
    pub signing_spki: Option<&'a [u8]>,
}

/// Why a success answer is refused, with the code of spec/14 §11.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkError {
    /// `link_malformed`, with the check that failed.
    Malformed(&'static str),
    /// `cert_refused`, with its reason (`wrong_key`, `dates`, `untrusted`).
    CertRefused(CertRefusal),
}

impl LinkError {
    /// `link_malformed` or `cert_refused`.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Malformed(_) => "link_malformed",
            Self::CertRefused(_) => "cert_refused",
        }
    }

    /// The `cert_refused` reason, if this is one.
    pub(crate) fn reason(self) -> Option<&'static str> {
        match self {
            Self::Malformed(_) => None,
            Self::CertRefused(r) => r.reason(),
        }
    }
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "link_malformed ({why})"),
            Self::CertRefused(r) => write!(f, "{r}"),
        }
    }
}

impl std::error::Error for LinkError {}

#[derive(Deserialize)]
struct CaPinsBody {
    current_spki: String,
    backup_spki: String,
}

#[derive(Deserialize)]
struct BindingBody {
    tenant_id: String,
    slug: String,
    suffix: String,
    tunnel_host: String,
    issuer_url: String,
    ca_pins: CaPinsBody,
}

#[derive(Deserialize)]
struct MemberBody {
    id: String,
    state: String,
}

/// The success answer's fields; members not in the table are ignored (serde's default).
#[derive(Deserialize)]
struct SuccessBody {
    binding: BindingBody,
    certificate_chain: Vec<String>,
    needs_new_key: Vec<String>,
    members: Vec<MemberBody>,
    #[serde(default)]
    signing_key_pinned: Option<bool>,
}

/// Parses and checks a success answer (HTTP 200) with the six checks "in this order; the first
/// check that fails ends the attempt, nothing is stored" (spec/14 §4.4):
/// 1. the body is a JSON object with every field of the table, each of its type;
/// 2. the binding's fields (tenant ID, slug, suffix, tunnel host, issuer URL);
/// 3. the two pins are Ed25519 or ECDSA P-256 keys and differ;
/// 4. the chain (2 to 4 entries) and the three checks of the certificate profile;
/// 5. `needs_new_key`;
/// 6. `members`.
pub(crate) fn parse_success(
    body: &[u8],
    ctx: &SuccessContext<'_>,
) -> Result<LinkSuccess, LinkError> {
    use LinkError::Malformed;
    if body.len() > MAX_ANSWER_BYTES {
        return Err(Malformed("the answer is over 64 KiB"));
    }
    // 1.
    let b: SuccessBody = serde_json::from_slice(body)
        .map_err(|_| Malformed("the body is not an object with every field"))?;
    // 2.
    let binding = LinkBinding {
        tenant_id: b.binding.tenant_id,
        slug: b.binding.slug,
        suffix: b.binding.suffix,
        tunnel_host: b.binding.tunnel_host,
        issuer_url: b.binding.issuer_url,
    };
    binding.validate().map_err(Malformed)?;
    // 3.
    let pin = |s: &str| -> Result<CaKey, LinkError> {
        let der = b64()
            .decode(s)
            .map_err(|_| Malformed("a pin is not base64"))?;
        CaKey::from_spki(&der).map_err(|_| Malformed("a pin is not an Ed25519 or P-256 key"))
    };
    let current = pin(&b.binding.ca_pins.current_spki)?;
    let backup = pin(&b.binding.ca_pins.backup_spki)?;
    if current.spki() == backup.spki() {
        return Err(Malformed("the two pins are the same key"));
    }
    let pins = PinSet::new(current, Some(backup));
    // 4.
    if !(super::identity::layout::MIN_CHAIN..=super::identity::layout::MAX_CHAIN)
        .contains(&b.certificate_chain.len())
    {
        return Err(Malformed("the chain has 2 to 4 certificates"));
    }
    let chain = b
        .certificate_chain
        .iter()
        .map(|c| {
            b64()
                .decode(c)
                .map_err(|_| Malformed("a certificate is not base64"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let validity = check_chain(&chain, ctx.own_spki, &pins, ctx.now).map_err(|r| match r {
        CertRefusal::Malformed(why) => Malformed(why),
        other => LinkError::CertRefused(other),
    })?;
    // 5.
    if b.needs_new_key.len() > 16 || !b.needs_new_key.iter().all(|n| hex_id(n, 16)) {
        return Err(Malformed(
            "needs_new_key is malformed or has over 16 entries",
        ));
    }
    if b.needs_new_key.iter().any(|n| n == ctx.node_id) {
        return Err(Malformed("needs_new_key names the linking node"));
    }
    let (needs_new_key, ignored_needs_new_key) = b
        .needs_new_key
        .into_iter()
        .partition::<Vec<_>, _>(|n| ctx.full_members.contains(n));
    // 6. "`members` has at most 16 entries, each a well-formed node ID with a `state`"; "an entry
    // whose node ID the request did not name is ignored, shown and audited, and the attempt goes
    // on" (ADR-1120 point 14).
    if b.members.len() > 16 || !b.members.iter().all(|m| hex_id(&m.id, 16)) {
        return Err(Malformed("members is malformed or has over 16 entries"));
    }
    let mut ignored_members = Vec::new();
    let mut kept: Vec<AnswerMember> = Vec::new();
    for m in b.members {
        if !ctx.requested.contains(&m.id) || kept.iter().any(|k| k.id == m.id) {
            ignored_members.push(m.id);
            continue;
        }
        let state = match m.state.as_str() {
            "confirmed" => MemberState::Confirmed,
            "named" => MemberState::Named,
            "pending" => MemberState::Pending,
            "denied" => MemberState::Denied,
            _ => MemberState::Unknown(m.state),
        };
        kept.push(AnswerMember { id: m.id, state });
    }
    // In the request's order, whatever the answer's.
    let members = ctx
        .requested
        .iter()
        .filter_map(|id| kept.iter().find(|k| &k.id == id).cloned())
        .collect();
    Ok(LinkSuccess {
        binding,
        pins,
        chain,
        validity,
        needs_new_key,
        ignored_needs_new_key,
        members,
        ignored_members,
        signing_key_pinned: ctx
            .signing_spki
            .filter(|_| b.signing_key_pinned == Some(true))
            .map(Fingerprint::of_spki),
    })
}

// ---- The portal's errors and the 429 wait ------------------------------------------------------

/// Which request an error answer belongs to: the table of spec/14 §4.4 "The answers to polling" is
/// read by all three, but `authorization_pending`, `slow_down` and `expired_token` are unknown
/// codes at Request 1, `authorization_pending` and `slow_down` are unknown at the enrol-token
/// grant, and `invalid_token` is the enrol-token grant's own [ADR-1120 point 14].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ErrorSite {
    Request1,
    Polling,
    EnrolToken,
}

/// An error code of the portal's HTTP `400` answer, typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PortalError {
    AuthorizationPending,
    SlowDown,
    AccessDenied,
    ExpiredToken,
    InvalidRequest,
    InvalidClient,
    UnsupportedProtocol,
    KeyDenied,
    KeyInUse,
    ClusterLinkedElsewhere,
    InvalidToken,
    /// Any other code: "unknown (<code>)" (S1).
    Unknown(String),
}

/// What the node does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ErrorAction {
    /// Poll again after `interval`.
    PollAgain,
    /// Add 5 s to `interval` for the rest of this code's life, and poll again.
    SlowDown,
    /// End the attempt.
    End,
}

/// Reads an error code at a request (spec/14 §4.4 table; ADR-1120 point 14).
pub(crate) fn map_error_code(code: &str, site: ErrorSite) -> PortalError {
    use ErrorSite::{EnrolToken, Polling, Request1};
    let unknown = || PortalError::Unknown(code.to_owned());
    match code {
        "authorization_pending" if site == Polling => PortalError::AuthorizationPending,
        "slow_down" if site == Polling => PortalError::SlowDown,
        "expired_token" if site != Request1 => PortalError::ExpiredToken,
        "invalid_token" if site == EnrolToken => PortalError::InvalidToken,
        // The token grant's errors are `invalid_token`, `expired_token` "and the codes of the polling
        // table from `invalid_request` on" (spec/14 §4.4), and `access_denied` is above that row, so
        // there it is an unknown code. This is the stricter of two readings (§4.4 also says the same
        // table reads the token grant's errors); reported to the spec owner.
        "access_denied" if site != EnrolToken => PortalError::AccessDenied,
        "invalid_request" => PortalError::InvalidRequest,
        "invalid_client" => PortalError::InvalidClient,
        "unsupported_protocol" => PortalError::UnsupportedProtocol,
        "key_denied" => PortalError::KeyDenied,
        "key_in_use" => PortalError::KeyInUse,
        "cluster_linked_elsewhere" => PortalError::ClusterLinkedElsewhere,
        _ => unknown(),
    }
}

/// Reads the body of an HTTP `400` from the portal: a JSON object with a string `error`; every
/// other member (`error_description` and so on) is ignored, and a body that is not such an object
/// ends the attempt as `link_malformed` (spec/14 §4.4 "The portal's other answers": "HTTP `400` with
/// the body `bad`" is `link_malformed`).
pub(crate) fn read_error_body(body: &[u8], site: ErrorSite) -> Result<PortalError, LinkError> {
    let v: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| LinkError::Malformed("the portal's error answer is not JSON"))?;
    match v.get("error").and_then(serde_json::Value::as_str) {
        Some(code) => Ok(map_error_code(code, site)),
        None => Err(LinkError::Malformed(
            "the portal's error answer has no `error` string",
        )),
    }
}

/// The polling interval after a `slow_down`: "`interval` 5 becomes 10 for the rest of the code's
/// life, and a second `slow_down` makes it 15" (spec/14 §4.4), that is 5 s more each time.
pub(crate) fn slow_down_interval(interval_secs: u64) -> u64 {
    interval_secs.saturating_add(5)
}

impl PortalError {
    /// What the node does next: only `authorization_pending` and `slow_down` continue.
    pub(crate) fn action(&self) -> ErrorAction {
        match self {
            Self::AuthorizationPending => ErrorAction::PollAgain,
            Self::SlowDown => ErrorAction::SlowDown,
            _ => ErrorAction::End,
        }
    }

    /// Whether the panel offers **Make a new cloud key** (never automatically): `key_denied` and
    /// `key_in_use`.
    pub(crate) fn offers_new_key(&self) -> bool {
        matches!(self, Self::KeyDenied | Self::KeyInUse)
    }

    /// The text the panel shows (spec/14 §4.4's table, "The panel shows").
    pub(crate) fn text(&self) -> String {
        match self {
            Self::AuthorizationPending | Self::SlowDown => {
                "waiting for confirmation in the portal".into()
            }
            Self::AccessDenied => "a tenant admin refused the link in the portal".into(),
            Self::ExpiredToken => "the code expired; start again".into(),
            Self::InvalidRequest => "the portal refused the request (invalid_request)".into(),
            Self::InvalidClient => "the portal refused the request (invalid_client)".into(),
            Self::UnsupportedProtocol => {
                "the portal does not serve this node's version; update the node".into()
            }
            Self::KeyDenied => "this node's cloud key is denied in the cloud".into(),
            Self::KeyInUse => {
                "this node's cloud key is already in use by another node or in another tenant"
                    .into()
            }
            Self::ClusterLinkedElsewhere => {
                "this cluster is linked in another tenant; unlink it there first".into()
            }
            Self::InvalidToken => "the enrolment token is not valid: wrong, used or revoked".into(),
            Self::Unknown(c) => format!("unknown ({})", shown(c)),
        }
    }
}

/// The wait after a `429`: "`Retry-After` is read as delta-seconds (RFC 9110 section 10.2.3),
/// clamped to 1 to 3,600; a missing value or an HTTP date is read as 60 s" (spec/14 §4.4 "Rate
/// limits").
pub(crate) fn retry_after_secs(header: Option<&str>) -> u64 {
    const MISSING: u64 = 60;
    let Some(v) = header.map(str::trim) else {
        return MISSING;
    };
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return MISSING;
    }
    // A run of digits too long for a u64 is far above the clamp.
    v.parse::<u64>().map_or(3_600, |n| n.clamp(1, 3_600))
}

/// The panel's line for a `429`.
pub(crate) fn rate_limit_text(wait_secs: u64) -> String {
    format!("the portal asked to wait {wait_secs} s")
}

// ---- Live HTTPS portal link exchange (`spec/14` §4.4, §14.9; CLD-902) --------------------------

/// OAuth 2.0 public client ID for the device authorization flow (`spec/14` §4.4).
pub(crate) const CLIENT_ID: &str = "wrendns-node";
/// OAuth 2.0 scope for linking (`spec/14` §4.4).
pub(crate) const SCOPE_LINK: &str = "link";
/// RFC 8628 device code grant type.
pub(crate) const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// Enrolment token grant type, form-encoded (`spec/14` §4.4, §14.9).
pub(crate) const GRANT_ENROL_TOKEN_ENCODED: &str =
    "urn%3Awrendns%3Aparams%3Aoauth%3Agrant-type%3Aenrol-token";
/// Required prefix of every enrolment token (`spec/14` §4.4).
pub(crate) const TOKEN_PREFIX: &str = "wren_enrol_";
/// Maximum length of an enrolment token in bytes (`spec/14` §4.4).
pub(crate) const MAX_TOKEN_BYTES: usize = 256;
/// Per-request deadline for HTTPS calls to the portal (`spec/14` §4.4: 30 s).
pub(crate) const REQUEST_DEADLINE: Duration = Duration::from_secs(30);
/// Consecutive transient (`5xx` / transport / timeout) failures before `link_unreachable`.
pub(crate) const MAX_CONSECUTIVE_UNREACHABLE: u32 = 3;
/// Re-send delays after a lost enrolment-token answer (`spec/14` §4.4: 10 s, 30 s, 90 s).
pub(crate) const ENROL_TOKEN_RETRIES: [Duration; 3] = [
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(90),
];

/// Exact refusal reason required on an emergency primary (`spec/14` §4.4, ADR-1120 point 5).
pub(crate) const EMERGENCY_PRIMARY_REFUSAL: &str =
    "the cluster's Git-managed primary is down; link once it is back";

/// Why a link exchange attempt was refused or ended (`spec/14` §4.4, §11).
/// Never embeds raw enrolment tokens or private keys.
#[derive(Debug)]
pub(crate) enum ExchangeError {
    /// Pre-flight refusal ("who links", >16 members, token on bound cluster, bad portal URL).
    Refused(String),
    /// Enrolment token file missing, unreadable, or malformed (`link_token_malformed`).
    TokenMalformed(String),
    /// Portal answered `3xx`; redirects are never followed (`link_redirect`).
    Redirect,
    /// Portal certificate failed `WebPKI` verification (`link_untrusted`).
    Untrusted(String),
    /// Three consecutive `5xx` or transport failures (`link_unreachable`).
    Unreachable(String),
    /// Two `429` responses in a row (`link_rate_limited`).
    RateLimited,
    /// Malformed or oversized (>64 KiB) portal response (`link_malformed`).
    Malformed(&'static str),
    /// Returned certificate chain failed the profile checks (`cert_refused`).
    CertRefused(CertRefusal),
    /// Typed HTTP `400` portal error code (`spec/14` §4.4 table).
    Portal(PortalError),
    /// Could not assemble a valid `link_request`.
    RequestBuild(LinkRequestError),
    /// Local identity file error.
    Identity(IdentityError),
    /// Cluster binding commit error.
    Commit(String),
}

impl ExchangeError {
    /// Spec §11 machine code when one applies.
    #[must_use]
    pub(crate) fn code(&self) -> Option<&'static str> {
        match self {
            Self::TokenMalformed(_) => Some("link_token_malformed"),
            Self::Redirect => Some("link_redirect"),
            Self::Untrusted(_) => Some("link_untrusted"),
            Self::Unreachable(_) => Some("link_unreachable"),
            Self::RateLimited => Some("link_rate_limited"),
            Self::Malformed(_) => Some("link_malformed"),
            Self::CertRefused(_) => Some("cert_refused"),
            Self::Refused(_)
            | Self::Portal(_)
            | Self::RequestBuild(_)
            | Self::Identity(_)
            | Self::Commit(_) => None,
        }
    }
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(why) | Self::Commit(why) => f.write_str(why),
            Self::TokenMalformed(why) => write!(f, "link_token_malformed: {why}"),
            Self::Redirect => {
                f.write_str("link_redirect: the portal responded with a redirect (never followed)")
            }
            Self::Untrusted(why) => {
                write!(f, "link_untrusted: portal TLS verification failed ({why})")
            }
            Self::Unreachable(why) => write!(f, "link_unreachable: {why}"),
            Self::RateLimited => f.write_str("link_rate_limited: the portal rate-limited linking"),
            Self::Malformed(why) => write!(f, "link_malformed ({why})"),
            Self::CertRefused(CertRefusal::Dates) => f.write_str(
                "cert_refused (dates): the certificate is not valid yet by this node's clock; check the node's clock (NTP)",
            ),
            Self::CertRefused(r) => write!(f, "{r}"),
            Self::Portal(e) => f.write_str(&e.text()),
            Self::RequestBuild(e) => write!(f, "{e}"),
            Self::Identity(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ExchangeError {}

impl From<LinkError> for ExchangeError {
    fn from(e: LinkError) -> Self {
        match e {
            LinkError::Malformed(why) => Self::Malformed(why),
            LinkError::CertRefused(r) => Self::CertRefused(r),
        }
    }
}

impl From<LinkRequestError> for ExchangeError {
    fn from(e: LinkRequestError) -> Self {
        Self::RequestBuild(e)
    }
}

impl From<IdentityError> for ExchangeError {
    fn from(e: IdentityError) -> Self {
        Self::Identity(e)
    }
}

// ---- "Who links" enforcement (`spec/14` §4.4, ADR-1120 p5/p6) ---------------------------------

/// Inputs to the "who links" authority check (`spec/14` §4.4).
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)] // mirrors the four independent authority predicates of §4.4
pub(crate) struct WhoLinksInput<'a> {
    /// `None` for a standalone node (no `<data_dir>/cluster/` identity).
    pub role: Option<Role>,
    pub witness: bool,
    pub ephemeral: bool,
    /// Primary label/URL to name when refusing on a replica.
    pub primary_hint: Option<&'a str>,
    /// First full member that does not announce `Feature::Cloud`, if any.
    pub member_missing_cloud: Option<&'a str>,
    /// True when `<data_dir>/cloud/binding.json` already exists (without slug-moved unlink).
    pub already_bound: bool,
    /// True for `--token-file` / enrolment-token linking.
    pub using_token: bool,
}

/// Enforces all "Who links" rules of `spec/14` §4.4 and ADR-1120 points 5 and 6 before any
/// outbound request is made.
pub(crate) fn check_who_links(input: &WhoLinksInput<'_>) -> Result<(), ExchangeError> {
    if input.witness {
        return Err(ExchangeError::Refused(
            "a witness cannot link to WrenDNS Cloud".to_owned(),
        ));
    }
    if input.ephemeral {
        return Err(ExchangeError::Refused(
            "an ephemeral resolver pod cannot link to WrenDNS Cloud".to_owned(),
        ));
    }
    match input.role {
        None => {
            return Err(ExchangeError::Refused(
                "this node is standalone and has no cluster identity; run `wrendns cluster init` first, then link"
                    .to_owned(),
            ));
        }
        Some(Role::Replica) => {
            let msg = match input.primary_hint.filter(|s| !s.is_empty()) {
                Some(p) => format!(
                    "only the cluster primary can link to WrenDNS Cloud; run this on primary {p}"
                ),
                None => "only the cluster primary can link to WrenDNS Cloud".to_owned(),
            };
            return Err(ExchangeError::Refused(msg));
        }
        Some(Role::Emergency) => {
            return Err(ExchangeError::Refused(EMERGENCY_PRIMARY_REFUSAL.to_owned()));
        }
        Some(Role::Primary) => {}
    }
    if let Some(member) = input.member_missing_cloud {
        return Err(ExchangeError::Refused(format!(
            "cannot link while cluster member {member} does not announce cloud support; update to link"
        )));
    }
    if input.using_token && input.already_bound {
        return Err(ExchangeError::Refused(
            "this cluster is already linked; link again by device code, not an enrolment token"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Evaluates [`check_who_links`] against a running [`Cluster`].
pub(crate) fn check_who_links_online(
    cluster: &Cluster,
    already_bound: bool,
    using_token: bool,
) -> Result<(), ExchangeError> {
    let (role, _) = cluster.role();
    let members = cluster.members();
    let primary_hint = members
        .iter()
        .filter(|m| m.primary)
        .max_by_key(|m| m.epoch)
        .map(|m| m.node_id.clone());
    let me = cluster.identity.meta.node_id.as_str();
    let registry = cluster.identity.registry();
    let missing = registry
        .iter()
        .filter(|n| {
            n.node_id != me && !n.witness && !n.ephemeral && !cluster.is_removed(&n.node_id)
        })
        .find_map(|n| {
            let live = members.iter().find(|m| m.node_id == n.node_id);
            match live {
                Some(m) if !gate::knows(&m.features, Feature::Cloud) => Some(n.node_id.clone()),
                _ => None,
            }
        });
    check_who_links(&WhoLinksInput {
        role: Some(role),
        witness: cluster.identity.meta.witness,
        ephemeral: cluster.is_ephemeral(),
        primary_hint: primary_hint.as_deref(),
        member_missing_cloud: missing.as_deref(),
        already_bound,
        using_token,
    })
}

/// Evaluates [`check_who_links`] offline from `<data_dir>/cluster/cluster.json` (used by CLI).
pub(crate) fn check_who_links_offline(
    meta: Option<&ClusterMeta>,
    ephemeral: bool,
    already_bound: bool,
    using_token: bool,
) -> Result<(), ExchangeError> {
    let Some(m) = meta else {
        return check_who_links(&WhoLinksInput {
            role: None,
            witness: false,
            ephemeral,
            primary_hint: None,
            member_missing_cloud: None,
            already_bound,
            using_token,
        });
    };
    let primary_hint = m.primary_urls.first().map(String::as_str);
    check_who_links(&WhoLinksInput {
        role: m.role,
        witness: m.witness,
        ephemeral,
        primary_hint,
        member_missing_cloud: None,
        already_bound,
        using_token,
    })
}

// ---- Enrolment token secret file (`spec/14` §4.4) ---------------------------------------------

/// A validated enrolment token read from a secret file (`spec/14` §4.4).
/// Zeroized on drop; `Debug` exposes only the 8-character SHA-256 audit prefix.
pub(crate) struct EnrolToken {
    secret: Zeroizing<String>,
    sha256_hex: String,
}

impl std::fmt::Debug for EnrolToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrolToken")
            .field("sha256_prefix", &self.audit_prefix())
            .finish()
    }
}

impl EnrolToken {
    /// Reads and validates an enrolment token from `path` (`spec/14` §4.4: `wren_enrol_` + visible
    /// ASCII, at most 256 bytes, at most one trailing newline ignored).
    pub(crate) fn from_file(path: &Path) -> Result<Self, ExchangeError> {
        let meta = std::fs::metadata(path).map_err(|e| {
            ExchangeError::TokenMalformed(format!("cannot read token file {}: {e}", path.display()))
        })?;
        if meta.len() > 512 {
            return Err(ExchangeError::TokenMalformed(
                "enrolment token exceeds 256 bytes".to_owned(),
            ));
        }
        let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
            ExchangeError::TokenMalformed(format!("cannot read token file {}: {e}", path.display()))
        })?);
        Self::parse(&raw)
    }

    /// Parses and validates an enrolment token string (ignoring at most one trailing `\n`/`\r\n`).
    pub(crate) fn parse(raw: &str) -> Result<Self, ExchangeError> {
        let trimmed = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(raw);
        if trimmed.len() > MAX_TOKEN_BYTES {
            return Err(ExchangeError::TokenMalformed(
                "enrolment token exceeds 256 bytes".to_owned(),
            ));
        }
        if !trimmed.starts_with(TOKEN_PREFIX) || trimmed.len() <= TOKEN_PREFIX.len() {
            return Err(ExchangeError::TokenMalformed(
                "enrolment token must start with wren_enrol_".to_owned(),
            ));
        }
        if !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ExchangeError::TokenMalformed(
                "enrolment token must contain visible ASCII characters only".to_owned(),
            ));
        }
        let digest = ring::digest::digest(&ring::digest::SHA256, trimmed.as_bytes());
        let sha256_hex = super::runtime::hex_bytes(digest.as_ref());
        Ok(Self {
            secret: Zeroizing::new(trimmed.to_owned()),
            sha256_hex,
        })
    }

    /// Full 64-char lowercase hex SHA-256 recorded in `requests.json` after success.
    #[must_use]
    pub(crate) fn sha256_hex(&self) -> &str {
        &self.sha256_hex
    }

    /// First 8 hex chars of SHA-256 (the only identifier ever written to audit logs, `spec/14` §4.4).
    #[must_use]
    pub(crate) fn audit_prefix(&self) -> &str {
        self.sha256_hex.get(..8).unwrap_or(&self.sha256_hex)
    }

    /// Refuses re-presenting a token already recorded in `requests.json` `used_tokens`.
    pub(crate) fn check_unused(&self, reqs: &Requests) -> Result<(), ExchangeError> {
        if reqs.used_tokens.iter().any(|h| h == &self.sha256_hex) {
            return Err(ExchangeError::Refused(
                "this enrolment token was already used by this node".to_owned(),
            ));
        }
        Ok(())
    }

    fn bearer_header(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("Bearer {}", self.secret.as_str()))
    }
}

// ---- RFC 8628 Response 1 (`device_authorization`) ---------------------------------------------

/// Validated Response 1 from `POST <base>device_authorization` (`spec/14` §4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeviceAuthResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Deserialize)]
struct DeviceAuthRaw {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: String,
    expires_in: u64,
    #[serde(default)]
    interval: Option<u64>,
}

/// Validates Response 1 of `device_authorization` (`spec/14` §4.4).
pub(crate) fn parse_device_auth(
    body: &[u8],
    portal_base: &str,
) -> Result<DeviceAuthResponse, ExchangeError> {
    if body.len() > MAX_ANSWER_BYTES {
        return Err(ExchangeError::Malformed("the answer is over 64 KiB"));
    }
    let raw: DeviceAuthRaw = serde_json::from_slice(body)
        .map_err(|_| ExchangeError::Malformed("device_authorization answer is not valid JSON"))?;
    if raw.device_code.is_empty()
        || raw.device_code.len() > 1024
        || !raw.device_code.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ExchangeError::Malformed("malformed device_code"));
    }
    let user_chars = raw.user_code.chars().count();
    if !(1..=16).contains(&user_chars) {
        return Err(ExchangeError::Malformed("malformed user_code"));
    }
    let base_host =
        url_host(portal_base).ok_or(ExchangeError::Malformed("malformed portal base host"))?;
    for u in [&raw.verification_uri, &raw.verification_uri_complete] {
        if !https_url(u, 512) {
            return Err(ExchangeError::Malformed(
                "verification_uri is not an https URL <= 512 bytes",
            ));
        }
        let Some(h) = url_host(u) else {
            return Err(ExchangeError::Malformed("verification_uri has no host"));
        };
        if !h.eq_ignore_ascii_case(base_host) {
            return Err(ExchangeError::Malformed(
                "verification_uri host does not match portal base host",
            ));
        }
    }
    if !(1..=600).contains(&raw.expires_in) {
        return Err(ExchangeError::Malformed("expires_in out of 1..=600 range"));
    }
    let interval = match raw.interval {
        None => 5,
        Some(n) if (1..=60).contains(&n) => n,
        Some(_) => return Err(ExchangeError::Malformed("interval out of 1..=60 range")),
    };
    Ok(DeviceAuthResponse {
        device_code: raw.device_code,
        user_code: raw.user_code,
        verification_uri: raw.verification_uri,
        verification_uri_complete: raw.verification_uri_complete,
        expires_in: raw.expires_in,
        interval,
    })
}

fn url_host(u: &str) -> Option<&str> {
    let rest = u.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
    (!host.is_empty()).then_some(host)
}

// ---- Portal HTTPS client (`NodeResolver` + WebPKI; UPS-009) -----------------------------------

/// Timing parameters for [`PortalClient`]; production uses spec/14 constants while tests shorten
/// sleeps so full polling / retry flows execute in milliseconds.
#[derive(Debug, Clone)]
pub(crate) struct ExchangeTuning {
    pub request_deadline: Duration,
    /// Scales polling and `Retry-After` waits (`1.0` in production; e.g. `0.002` in tests).
    pub wait_scale_ms_per_sec: u64,
    pub enrol_retries: [Duration; 3],
}

impl Default for ExchangeTuning {
    fn default() -> Self {
        Self {
            request_deadline: REQUEST_DEADLINE,
            wait_scale_ms_per_sec: 1000,
            enrol_retries: ENROL_TOKEN_RETRIES,
        }
    }
}

impl ExchangeTuning {
    fn scaled_secs(&self, secs: u64) -> Duration {
        Duration::from_millis(secs.saturating_mul(self.wait_scale_ms_per_sec))
    }
}

/// Callbacks invoked during a device-code or enrolment-token link exchange.
pub(crate) trait ExchangeObserver {
    /// Called immediately after Response 1 with the user code and verification URLs.
    fn on_device_code(&mut self, _resp: &DeviceAuthResponse) {}
    /// Called on status updates (`authorization_pending`, `slow_down`, `429` wait message).
    fn on_notice(&mut self, _message: &str) {}
}

/// No-op observer.
#[derive(Debug, Default)]
pub(crate) struct SilentObserver;
impl ExchangeObserver for SilentObserver {}

/// Outbound HTTPS portal client built on [`FetchClient`] + [`crate::node_resolver::shared`]
/// (`REQ: UPS-009`, `spec/14` §4.4: `WebPKI` roots, no redirects, 64 KiB cap, 30 s deadline).
#[derive(Clone, Debug)]
pub(crate) struct PortalClient {
    http: FetchClient,
    tuning: ExchangeTuning,
}

enum PostOutcome {
    Ok(Vec<u8>),
    BadRequest(Vec<u8>),
    RateLimited(u64),
    Transient(String),
}

impl PortalClient {
    /// Production client: built-in Mozilla `WebPKI` roots and [`crate::node_resolver::shared`].
    pub(crate) fn production() -> Result<Self, ExchangeError> {
        // REQ: CLD-902 (T36.5 Step B8) — e2e-only hook loading a test portal root CA from
        // `WRENDNS_E2E_CLOUD_PORTAL_CA_PEM` so the 3-node Docker Compose acceptance harness links
        // against the local fake portal over real TLS without weakening production WebPKI trust.
        #[cfg(feature = "e2e")]
        if let Ok(path) = std::env::var("WRENDNS_E2E_CLOUD_PORTAL_CA_PEM")
            && !path.trim().is_empty()
        {
            let http = FetchClient::with_ca_file(crate::node_resolver::shared(), path.trim())
                .map_err(|e| ExchangeError::Untrusted(format!("TLS client init: {e}")))?;
            let tuning = ExchangeTuning {
                wait_scale_ms_per_sec: 250,
                ..ExchangeTuning::default()
            };
            return Ok(Self { http, tuning });
        }
        let http = FetchClient::new(crate::node_resolver::shared(), &[])
            .map_err(|e| ExchangeError::Untrusted(format!("TLS client init: {e}")))?;
        Ok(Self {
            http,
            tuning: ExchangeTuning::default(),
        })
    }

    /// Custom client (for tests injecting a mock resolver, test CA root, and shortened sleeps).
    #[cfg(test)]
    pub(crate) fn with_client(http: FetchClient, tuning: ExchangeTuning) -> Self {
        Self { http, tuning }
    }

    /// Executes one `POST` to `url` with `application/x-www-form-urlencoded`, optional `Bearer`
    /// authorization, 64 KiB cap, 30 s deadline, and strict no-redirect / `WebPKI` checks.
    async fn post_form(
        &self,
        url: &str,
        body: Vec<u8>,
        bearer: Option<&str>,
    ) -> Result<PostOutcome, ExchangeError> {
        let mut builder = http::Request::builder()
            .method(http::Method::POST)
            .uri(url)
            .header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header(http::header::ACCEPT, "application/json");
        if let Some(auth) = bearer {
            builder = builder.header(http::header::AUTHORIZATION, auth);
        }
        let req = builder
            .body(body)
            .map_err(|_| ExchangeError::Malformed("failed to build HTTP request"))?;

        let res = tokio::time::timeout(
            self.tuning.request_deadline,
            self.http.request(req, MAX_ANSWER_BYTES as u64),
        )
        .await;

        let resp = match res {
            Err(_) => return Ok(PostOutcome::Transient("request timed out".to_owned())),
            Ok(Err(err)) => return classify_http_error(err),
            Ok(Ok(r)) => r,
        };

        let status = resp.status();
        if status.is_redirection() {
            return Err(ExchangeError::Redirect);
        }
        if status == http::StatusCode::OK {
            return Ok(PostOutcome::Ok(resp.into_body()));
        }
        if status == http::StatusCode::BAD_REQUEST {
            return Ok(PostOutcome::BadRequest(resp.into_body()));
        }
        if status == http::StatusCode::TOO_MANY_REQUESTS {
            let hdr = resp
                .headers()
                .get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok());
            return Ok(PostOutcome::RateLimited(retry_after_secs(hdr)));
        }
        if status.is_server_error() {
            return Ok(PostOutcome::Transient(format!("HTTP {}", status.as_u16())));
        }
        Err(ExchangeError::Malformed(
            "unexpected HTTP status from portal",
        ))
    }

    /// Request 1 (`POST <base>device_authorization`, `spec/14` §4.4): validates `portal_base` and
    /// `request_input`, posts the device-authorization form, and returns the parsed user code and
    /// verification URLs.
    pub(crate) async fn request_device_code(
        &self,
        portal_base: &str,
        request_input: &LinkRequestInput,
        observer: &mut impl ExchangeObserver,
    ) -> Result<DeviceAuthResponse, ExchangeError> {
        if !portal_base_ok(portal_base) {
            return Err(ExchangeError::Refused(
                "portal base URL must be an https host URL ending in / with no IP literal, query, fragment, or userinfo"
                    .to_owned(),
            ));
        }
        let req_json = build_link_request(request_input)?;
        let param = link_request_param(&req_json);

        let auth_url = format!("{portal_base}device_authorization");
        let auth_body =
            format!("client_id={CLIENT_ID}&scope={SCOPE_LINK}&link_request={param}").into_bytes();
        let dev_auth = self
            .start_device_authorization(&auth_url, portal_base, auth_body, observer)
            .await?;
        observer.on_device_code(&dev_auth);
        Ok(dev_auth)
    }

    /// Request 2 (`POST <base>token`, `spec/14` §4.4): polls the portal for `dev_auth` honoring
    /// `interval`, `slow_down` (+5 s), `429 Retry-After`, `expires_in`, and the 3-failure
    /// `link_unreachable` cap until confirmed or ended.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) async fn poll_device_code(
        &self,
        portal_base: &str,
        dev_auth: &DeviceAuthResponse,
        request_input: &LinkRequestInput,
        own_spki: &[u8],
        full_members: &[String],
        clock: &dyn Clock,
        observer: &mut impl ExchangeObserver,
    ) -> Result<LinkSuccess, ExchangeError> {
        let requested_ids = request_input.requested_ids();
        let token_url = format!("{portal_base}token");
        let poll_body = format!(
            "grant_type={}&device_code={}&client_id={CLIENT_ID}",
            percent_encode_form(GRANT_DEVICE_CODE),
            percent_encode_form(&dev_auth.device_code),
        )
        .into_bytes();

        let started = Instant::now();
        let expires_at = started + self.tuning.scaled_secs(dev_auth.expires_in);
        let mut interval_secs = dev_auth.interval;
        let mut consecutive_429: u32 = 0;
        let mut consecutive_unreachable: u32 = 0;
        let mut next_wait = self.tuning.scaled_secs(interval_secs);

        loop {
            if Instant::now() + next_wait > expires_at {
                return Err(ExchangeError::Portal(PortalError::ExpiredToken));
            }
            tokio::time::sleep(next_wait).await;

            match self.post_form(&token_url, poll_body.clone(), None).await? {
                PostOutcome::Ok(bytes) => {
                    let ctx = SuccessContext {
                        own_spki,
                        node_id: &request_input.node_id,
                        full_members,
                        now: clock.now_unix(),
                        requested: &requested_ids,
                        signing_spki: request_input.signing_spki.as_deref(),
                    };
                    return Ok(parse_success(&bytes, &ctx)?);
                }
                PostOutcome::BadRequest(bytes) => {
                    consecutive_429 = 0;
                    consecutive_unreachable = 0;
                    let err = read_error_body(&bytes, ErrorSite::Polling)?;
                    match err.action() {
                        ErrorAction::PollAgain => {
                            observer.on_notice(&err.text());
                            next_wait = self.tuning.scaled_secs(interval_secs);
                        }
                        ErrorAction::SlowDown => {
                            interval_secs = slow_down_interval(interval_secs);
                            observer.on_notice(&err.text());
                            next_wait = self.tuning.scaled_secs(interval_secs);
                        }
                        ErrorAction::End => return Err(ExchangeError::Portal(err)),
                    }
                }
                PostOutcome::RateLimited(wait_secs) => {
                    consecutive_unreachable = 0;
                    consecutive_429 = consecutive_429.saturating_add(1);
                    if consecutive_429 >= 2 {
                        return Err(ExchangeError::RateLimited);
                    }
                    observer.on_notice(&rate_limit_text(wait_secs));
                    next_wait = self.tuning.scaled_secs(wait_secs);
                }
                PostOutcome::Transient(why) => {
                    consecutive_429 = 0;
                    consecutive_unreachable = consecutive_unreachable.saturating_add(1);
                    if consecutive_unreachable >= MAX_CONSECUTIVE_UNREACHABLE {
                        return Err(ExchangeError::Unreachable(why));
                    }
                    next_wait = self.tuning.scaled_secs(interval_secs);
                }
            }
        }
    }

    /// Runs the full RFC 8628 device-code link exchange (`Request 1` + `Request 2` polling loop)
    /// against `portal_base` (`spec/14` §4.4).
    pub(crate) async fn exchange_device_code(
        &self,
        portal_base: &str,
        request_input: &LinkRequestInput,
        own_spki: &[u8],
        full_members: &[String],
        clock: &dyn Clock,
        observer: &mut impl ExchangeObserver,
    ) -> Result<LinkSuccess, ExchangeError> {
        let dev_auth = self
            .request_device_code(portal_base, request_input, observer)
            .await?;
        self.poll_device_code(
            portal_base,
            &dev_auth,
            request_input,
            own_spki,
            full_members,
            clock,
            observer,
        )
        .await
    }

    async fn start_device_authorization(
        &self,
        auth_url: &str,
        portal_base: &str,
        body: Vec<u8>,
        observer: &mut impl ExchangeObserver,
    ) -> Result<DeviceAuthResponse, ExchangeError> {
        let mut consecutive_429: u32 = 0;
        let mut consecutive_unreachable: u32 = 0;
        loop {
            match self.post_form(auth_url, body.clone(), None).await? {
                PostOutcome::Ok(bytes) => return parse_device_auth(&bytes, portal_base),
                PostOutcome::BadRequest(bytes) => {
                    let err = read_error_body(&bytes, ErrorSite::Request1)?;
                    return Err(ExchangeError::Portal(err));
                }
                PostOutcome::RateLimited(wait_secs) => {
                    consecutive_429 = consecutive_429.saturating_add(1);
                    if consecutive_429 >= 2 {
                        return Err(ExchangeError::RateLimited);
                    }
                    observer.on_notice(&rate_limit_text(wait_secs));
                    tokio::time::sleep(self.tuning.scaled_secs(wait_secs)).await;
                }
                PostOutcome::Transient(why) => {
                    consecutive_unreachable = consecutive_unreachable.saturating_add(1);
                    if consecutive_unreachable >= MAX_CONSECUTIVE_UNREACHABLE {
                        return Err(ExchangeError::Unreachable(why));
                    }
                    tokio::time::sleep(self.tuning.scaled_secs(2)).await;
                }
            }
        }
    }

    /// Runs the enrolment-token exchange (`POST <base>token` with `Authorization: Bearer ...` and
    /// no `client_id`, `spec/14` §4.4 & §14.9). Re-sends identical request up to 3 times on
    /// transient failure (10 s, 30 s, 90 s in production).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn exchange_enrol_token(
        &self,
        portal_base: &str,
        token: &EnrolToken,
        request_input: &LinkRequestInput,
        own_spki: &[u8],
        full_members: &[String],
        clock: &dyn Clock,
        observer: &mut impl ExchangeObserver,
    ) -> Result<LinkSuccess, ExchangeError> {
        if !portal_base_ok(portal_base) {
            return Err(ExchangeError::Refused(
                "portal base URL must be an https host URL ending in / with no IP literal, query, fragment, or userinfo"
                    .to_owned(),
            ));
        }
        let req_json = build_link_request(request_input)?;
        let param = link_request_param(&req_json);
        let requested_ids = request_input.requested_ids();
        let token_url = format!("{portal_base}token");
        let body =
            format!("grant_type={GRANT_ENROL_TOKEN_ENCODED}&link_request={param}").into_bytes();
        let bearer = token.bearer_header();

        let mut consecutive_429: u32 = 0;
        let mut retry_idx: usize = 0;
        loop {
            match self
                .post_form(&token_url, body.clone(), Some(bearer.as_str()))
                .await?
            {
                PostOutcome::Ok(bytes) => {
                    let ctx = SuccessContext {
                        own_spki,
                        node_id: &request_input.node_id,
                        full_members,
                        now: clock.now_unix(),
                        requested: &requested_ids,
                        signing_spki: request_input.signing_spki.as_deref(),
                    };
                    return Ok(parse_success(&bytes, &ctx)?);
                }
                PostOutcome::BadRequest(bytes) => {
                    let err = read_error_body(&bytes, ErrorSite::EnrolToken)?;
                    return Err(ExchangeError::Portal(err));
                }
                PostOutcome::RateLimited(wait_secs) => {
                    consecutive_429 = consecutive_429.saturating_add(1);
                    if consecutive_429 >= 2 {
                        return Err(ExchangeError::RateLimited);
                    }
                    observer.on_notice(&rate_limit_text(wait_secs));
                    tokio::time::sleep(self.tuning.scaled_secs(wait_secs)).await;
                }
                PostOutcome::Transient(why) => {
                    if let Some(&delay) = self.tuning.enrol_retries.get(retry_idx) {
                        retry_idx += 1;
                        tokio::time::sleep(delay).await;
                    } else {
                        return Err(ExchangeError::Unreachable(why));
                    }
                }
            }
        }
    }
}

fn classify_http_error(err: HttpError) -> Result<PostOutcome, ExchangeError> {
    if err.message.starts_with("response larger than ") {
        return Err(ExchangeError::Malformed("the answer is over 64 KiB"));
    }
    if err.message.starts_with("TLS with ") || err.message.contains("invalid DNS name") {
        return Err(ExchangeError::Untrusted(err.message));
    }
    Ok(PostOutcome::Transient(err.message))
}

fn percent_encode_form(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

// ---- Persisting link success (`spec/14` §4.4 "Storing, and what follows") ----------------------

fn build_cloud_state(
    success: &LinkSuccess,
    portal_base: &str,
    linked_by: &str,
    now_unix: u64,
) -> CloudState {
    let stored_portal = (portal_base != BUILTIN_PORTAL_BASE).then(|| portal_base.to_owned());
    CloudState {
        binding: success.binding.clone(),
        portal_base: stored_portal,
        linked_at: now_unix,
        linked_by: linked_by.to_owned(),
        needs_new_key: success.needs_new_key.clone(),
        removals: Vec::new(),
        names_seq: 0,
        names_result: None,
        unlink: None,
        // REQ: CLD-921 (spec/14 §4.6) — a new link starts a new chain: statements name the tenant
        // that they were made for.
        key_statements: Vec::new(),
        cluster_key: success.signing_key_pinned.map(|f| ClusterKeyState {
            result: super::cluster_key::KEY_PINNED.to_owned(),
            reason: None,
            pinned: Some(f.to_hex()),
        }),
        // REQ: CLD-923 (spec/14 §6.6) — a new linking makes a new generation at the next look.
        device_keys: None,
        view: None,
    }
}

fn record_used_token(identity: &Identity, token_sha256: &str) -> Result<(), IdentityError> {
    let mut reqs = identity.load_requests()?.unwrap_or_default();
    if !reqs.used_tokens.iter().any(|h| h == token_sha256) {
        reqs.used_tokens.push(token_sha256.to_owned());
        identity.save_requests(&reqs)?;
    }
    Ok(())
}

/// Persists a verified [`LinkSuccess`] on a running primary node: writes `tunnel-ca.json` and
/// `cloud-cert.json` atomically, records `used_tokens` if an enrolment token was used, and commits
/// `cloud_binding` via [`sync::commit_binding`] (with `allow_emergency: false`!).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn persist_link_success_online(
    sources: &Arc<Sources>,
    cluster: &Arc<Cluster>,
    identity: &Identity,
    success: &LinkSuccess,
    portal_base: &str,
    used_token_sha256: Option<&str>,
    actor: wrendns_api::auth::Actor,
    clock: &dyn Clock,
) -> Result<BindingFile, ExchangeError> {
    let now = clock.now_unix();
    identity.save_pins(&success.pins)?;
    identity.store_certificate(&success.chain, &success.pins, clock)?;
    if let Some(hash) = used_token_sha256 {
        record_used_token(identity, hash)?;
    }
    let next_state = build_cloud_state(success, portal_base, &cluster.identity.meta.node_id, now);
    let mut detail = serde_json::json!({
        "portalBase": portal_base,
        "members": success.members.len(),
    });
    if let Some(hash) = used_token_sha256
        && let Some(obj) = detail.as_object_mut()
    {
        obj.insert(
            "tokenSha256Prefix".to_owned(),
            serde_json::Value::String(hash.get(..8).unwrap_or(hash).to_owned()),
        );
    }
    let meta = CommitMeta {
        actor,
        action: "cloud.link",
        detail,
        allow_emergency: false,
    };
    sync::commit_binding(sources, cluster, meta, move |_| Ok(Some(next_state)))
        .await
        .map_err(ExchangeError::Commit)
}

/// Persists a verified [`LinkSuccess`] offline from the CLI on a primary node: verifies
/// `Role::Primary` (refusing replica and emergency primary), saves `tunnel-ca.json`,
/// `cloud-cert.json`, `used_tokens`, and `binding.json` atomically.
pub(crate) fn persist_link_success_offline(
    cluster_meta: &ClusterMeta,
    identity: &Identity,
    success: &LinkSuccess,
    portal_base: &str,
    used_token_sha256: Option<&str>,
    clock: &dyn Clock,
) -> Result<BindingFile, ExchangeError> {
    check_who_links_offline(Some(cluster_meta), false, false, false)?;
    let now = clock.now_unix();
    identity.save_pins(&success.pins)?;
    identity.store_certificate(&success.chain, &success.pins, clock)?;
    if let Some(hash) = used_token_sha256 {
        record_used_token(identity, hash)?;
    }
    let current = identity.load_binding()?;
    let epoch = cluster_meta.epoch.max(1);
    let (new_epoch, new_seq) =
        sync::next_stamp(current.as_ref(), epoch).map_err(ExchangeError::Commit)?;
    let state = build_cloud_state(success, portal_base, &cluster_meta.node_id, now);
    let file = BindingFile::new(new_epoch, new_seq, state);
    match identity.save_binding(&file)? {
        BindingStore::Stored => Ok(file),
        BindingStore::Stale => Err(ExchangeError::Commit(
            "cloud_binding stamp did not advance over stored copy".to_owned(),
        )),
    }
}
