// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5; spec/14 §4.4 "The link exchange: HTTPS to the portal", §14.9) — the pure
//! building blocks of the link exchange: the `link_request` JSON and its parameter form, and the
//! parsing and checking of a success answer. No network code and nothing here calls the portal;
//! the flow that does is a later step.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use wrendns_tunnel::tls::{CaKey, PinSet};

use super::binding::{LinkBinding, hex_id};
use super::identity::{CertRefusal, Validity, check_chain};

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
