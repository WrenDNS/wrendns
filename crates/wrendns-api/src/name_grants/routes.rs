// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, CLU-003 (ADR-1237 points 2 to 5) - the routes of name grants.
//!
//! **The companion's** need no sign-in. This node checks how a call came in: over the API's own HTTPS,
//! directly from the companion, whose address the connection must have. It passes what it got to the
//! primary, which checks the signature and every rule itself. No token, cookie or password is looked at.
//!
//! **The administrator's** need a signed-in session of an administrator at home. On another node than
//! the primary they go there as identity changes ([`crate::auth::identity_forward`]), and those that
//! give something need the administrator's password.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{Extensions, HeaderMap, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};

use super::model::{
    AdminCaller, AdminOp, AdminReply, CompanionCall, CompanionOp, CompanionReply, NameGrantAddress,
    NameGrantAnswer, NameGrantApprove, NameGrantAsk, NameGrantAsked, NameGrantCertificate,
    NameGrantCertificateAction, NameGrantConfirm, NameGrantDevices, NameGrantHomeAssistants,
    NameGrantInfo, NameGrantList, NameGrantMatch, NameGrantOpen, NameGrantPaired,
    NameGrantPairedKey, NameGrantPatch, NameGrantPreview, NameGrantRefuse, NameGrantResult,
    NameGrantReveal, NameGrantRevealed, NameGrantWindow, SignedCall,
};
use super::proof::{HEADER, SignedHeader};
use crate::Shared;
use crate::auth::identity_forward::Forwarded;
use crate::auth::routes::{
    TlsConnection, authenticate, blocking, has_forwarding_headers, now, principal, reason, remote,
};
use crate::auth::{Auth, ListenerMeta, Principal, Via, is_relayed};
use crate::problem::{Code, Problem};

/// The largest body of a companion's call.
pub const MAX_BODY: usize = 2 * 1024;

type St = State<(Shared, Arc<Auth>)>;

// ---- the companion's calls

/// What arrived, for the checks that every call goes through.
pub(super) struct Arrived<'a> {
    pub(super) auth: &'a Auth,
    pub(super) ext: &'a Extensions,
    pub(super) headers: &'a HeaderMap,
}

/// REQ: API-917 (section 3) - a companion registers the address that it calls from, and no other.
fn same_address(stated: IpAddr, source: IpAddr) -> Result<(), Problem> {
    if stated.to_canonical() == source {
        return Ok(());
    }
    Err(Problem::new(
        Code::AddressRefused,
        format!(
            "the companion says that its address is {stated}, but the call comes from {source}"
        ),
    )
    .reason("not_the_source")
    .hint("A companion that is reached at another address than it calls from (a container bridge or NAT) asks with `separateAddress: true`, and an administrator confirms both."))
}

fn small(body: &Bytes) -> Result<&str, Problem> {
    if body.len() > MAX_BODY {
        return Err(Problem::new(
            Code::BodyTooLarge,
            format!("at most {MAX_BODY} octets"),
        ));
    }
    std::str::from_utf8(body).map_err(|_| Problem::invalid("the body is no UTF-8"))
}

fn read<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, Problem> {
    serde_json::from_str(small(body)?).map_err(|e| Problem::invalid(format!("the body: {e}")))
}

impl Arrived<'_> {
    /// The address of the companion, when the call came straight from it over this node's own HTTPS.
    pub(super) fn source(&self) -> Result<IpAddr, Problem> {
        if is_relayed(self.ext) {
            return Err(Problem::new(
                Code::RemoteNotAllowed,
                "companions are answered in the home's network only",
            ));
        }
        if self.ext.get::<TlsConnection>().is_none() {
            return Err(Problem::new(
                Code::InsecureTransport,
                "companions are answered over this node's own HTTPS only",
            ));
        }
        let peer = self
            .ext
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip())
            .ok_or_else(|| Problem::internal("the connection has no address"))?;
        let source = peer.to_canonical();
        let listed = self.auth.trusted_proxies().iter().any(|(n, l)| {
            crate::auth::in_network(peer, *n, *l) || crate::auth::in_network(source, *n, *l)
        });
        let listener = self
            .ext
            .get::<ListenerMeta>()
            .is_some_and(|m| m.public || m.proxy_protocol);
        if listed || listener || has_forwarding_headers(self.headers) {
            return Err(Problem::new(
                Code::AddressRefused,
                "this call came through a proxy, so its address is only the proxy's word",
            )
            .reason("proxied")
            .hint("Call the node's own HTTPS address."));
        }
        Ok(source)
    }

    /// The signed call, not yet checked against a key or its address: only the primary knows the keys.
    fn signed(
        &self,
        method: &str,
        uri: &Uri,
        body: &Bytes,
    ) -> Result<(IpAddr, SignedCall), Problem> {
        let source = self.source()?;
        if uri.query().is_some() {
            return Err(Problem::invalid("a signed call has no query"));
        }
        let mut values = self.headers.get_all(HEADER).iter();
        let value = values
            .next()
            .filter(|_| values.next().is_none())
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                Problem::new(
                    Code::Unauthorized,
                    "this needs one X-Wrendns-Name-Grant header",
                )
            })?;
        let header = SignedHeader::parse(value)?;
        // What it states is judged by the primary, which knows whether the grant has a second address.
        let call = SignedCall {
            header,
            method: method.to_owned(),
            path: uri.path().to_owned(),
            body: small(body)?.to_owned(),
        };
        Ok((source, call))
    }
}

async fn ask_backend(
    b: &Shared,
    source: IpAddr,
    op: CompanionOp,
) -> Result<CompanionReply, Problem> {
    b.name_grant_call(CompanionCall { source, op }).await
}

fn mixed_up() -> Problem {
    Problem::internal("the primary gave another answer than this call has")
}

fn certificate_of(r: CompanionReply) -> Result<Json<NameGrantCertificate>, Problem> {
    match r {
        CompanionReply::Certificate(c) => Ok(Json(*c)),
        _ => Err(mixed_up()),
    }
}

fn answer(r: CompanionReply) -> Result<Json<NameGrantAnswer>, Problem> {
    match r {
        CompanionReply::Answer(a) => Ok(Json(a)),
        _ => Err(mixed_up()),
    }
}

/// REQ: API-917 - ask for names. No sign-in: taken only while an administrator has opened *Approve a companion*.
///
/// Over HTTPS only, straight from the companion. 404 while no administrator takes requests: show that,
/// and try again after 5 seconds. Then compute the code from both nonces, show it with the address and
/// the MAC in the companion's own log, and send the nonce (`…/reveal`).
#[utoipa::path(post, path = "/api/v1/name-grants/requests", tag = "config", security(()),
    request_body = NameGrantAsk,
    responses(
        (status = 200, body = NameGrantAsked, description = "The request is taken; it ends after 10 minutes."),
        (status = 400, body = Problem, description = "Something in the request can't be used."),
        (status = 422, body = Problem, description = "`address_refused`: the stated address isn't the one of the call, it came through a proxy, or no companion may have it."),
        (status = 403, body = Problem, description = "Not over the node's own HTTPS, or over the remote connection."),
        (status = 404, body = Problem, description = "No administrator takes requests now, or not from this address."),
        (status = 429, body = Problem, description = "Too many requests from this address (5 in 10 minutes), or every place is taken."),
        (status = 503, body = Problem, description = "The primary can't be reached. Nothing was made.")))]
pub(crate) async fn ask_for_names(
    State((backend, auth)): St,
    ext: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<NameGrantAsked>, Problem> {
    let arrived = Arrived {
        auth: &auth,
        ext: &ext,
        headers: &headers,
    };
    let source = arrived.source()?;
    let ask: NameGrantAsk = read(&body)?;
    let stated = ask
        .address
        .parse()
        .map_err(|_| Problem::invalid("`address` is no IP address"))?;
    if !ask.separate_address {
        same_address(stated, source)?;
    }
    match ask_backend(&backend, source, CompanionOp::Ask { ask }).await? {
        CompanionReply::Asked(a) => Ok(Json(a)),
        _ => Err(mixed_up()),
    }
}

/// REQ: API-917 - send the nonce whose hash the request had. From then on the code can be typed in WrenDNS.
///
/// Only from the address that asked, and while requests are taken. A wrong nonce ends the request.
#[utoipa::path(post, path = "/api/v1/name-grants/requests/{requestId}/reveal", tag = "config", security(()),
    params(("requestId" = String, Path, description = "From the answer to the request.")),
    request_body = NameGrantReveal,
    responses(
        (status = 200, body = NameGrantRevealed, description = "Show the code now."),
        (status = 400, body = Problem, description = "The nonce isn't the one of the hash; the request has ended."),
        (status = 404, body = Problem, description = "No such request of this address."),
        (status = 503, body = Problem, description = "The primary can't be reached.")))]
pub(crate) async fn reveal_nonce(
    State((backend, auth)): St,
    Path(request): Path<String>,
    ext: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<NameGrantRevealed>, Problem> {
    let arrived = Arrived {
        auth: &auth,
        ext: &ext,
        headers: &headers,
    };
    let source = arrived.source()?;
    let reveal = read(&body)?;
    match ask_backend(&backend, source, CompanionOp::Reveal { request, reveal }).await? {
        CompanionReply::Revealed(a) => Ok(Json(a)),
        _ => Err(mixed_up()),
    }
}

/// REQ: API-917 - the result of a request, asked with a signed call until the request ends.
///
/// Ask every 5 seconds. With `approved` come the names and the members of the cluster, with the hashes of
/// their certificates' keys. Nothing in the answer is secret.
#[utoipa::path(get, path = "/api/v1/name-grants/requests/{requestId}", tag = "config", security(()),
    params(
        ("requestId" = String, Path, description = "From the answer to the request."),
        ("X-Wrendns-Name-Grant" = String, Header, description = "The companion's signature.")),
    responses(
        (status = 200, body = NameGrantResult, description = "Waiting, approved or refused."),
        (status = 401, body = Problem, description = "The signature isn't the one of the key in the request."),
        (status = 404, body = Problem, description = "The request has ended."),
        (status = 409, body = Problem, description = "`name_counter_old`: the counter isn't higher than the last one."),
        (status = 503, body = Problem, description = "The primary can't be reached.")))]
pub(crate) async fn request_result(
    State((backend, auth)): St,
    Path(request): Path<String>,
    uri: Uri,
    ext: Extensions,
    headers: HeaderMap,
) -> Result<Json<NameGrantResult>, Problem> {
    let arrived = Arrived {
        auth: &auth,
        ext: &ext,
        headers: &headers,
    };
    let (source, call) = arrived.signed("GET", &uri, &Bytes::new())?;
    match ask_backend(&backend, source, CompanionOp::Result { request, call }).await? {
        CompanionReply::Result(a) => Ok(Json(a)),
        _ => Err(mixed_up()),
    }
}

/// REQ: API-917, DNS-010 - replace everything that is answered under the companion's own names, in one step.
///
/// Send the full set at each start, when an address changes, and every 10 minutes; the same set again
/// is a sign of life and changes nothing. Only the address that the call comes from is taken, so a
/// companion with both families sends the set over each.
#[utoipa::path(put, path = "/api/v1/name-grants/{id}/records", tag = "config", security(()),
    params(
        ("id" = String, Path, description = "The companion's ID."),
        ("X-Wrendns-Name-Grant" = String, Header, description = "The companion's signature.")),
    request_body = super::model::NameGrantRecords,
    responses(
        (status = 200, body = NameGrantAnswer, description = "What is answered now, on every connected node within seconds."),
        (status = 400, body = Problem, description = "The set breaks a limit."),
        (status = 422, body = Problem, description = "`address_refused`."),
        (status = 401, body = Problem, description = "`name_grant_removed`: the grant ended, for good. `unauthorized`: the signature is wrong."),
        (status = 403, body = Problem, description = "Not over the node's own HTTPS, or over the remote connection."),
        (status = 409, body = Problem, description = "`name_counter_old` (with the last counter as the reason), `name_grant_in_use` (another copy with this key was there first), `name_grant_on_hold` (after a restore, until an administrator confirms), or `name_taken`."),
        (status = 429, body = Problem, description = "6 changes a minute, 60 an hour, and the same set once a minute."),
        (status = 503, body = Problem, description = "No primary: the last records stay.")))]
pub(crate) async fn put_own_records(
    State((backend, auth)): St,
    Path(id): Path<String>,
    uri: Uri,
    ext: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<NameGrantAnswer>, Problem> {
    let arrived = Arrived {
        auth: &auth,
        ext: &ext,
        headers: &headers,
    };
    let (source, call) = arrived.signed("PUT", &uri, &body)?;
    answer(ask_backend(&backend, source, CompanionOp::Records { id, call }).await?)
}

/// REQ: API-917 - sign off: the records go, the names stay reserved for this companion.
///
/// For a companion that is stopped for good, not for a restart. Its next set brings the records back.
#[utoipa::path(delete, path = "/api/v1/name-grants/{id}/records", tag = "config", security(()),
    params(
        ("id" = String, Path, description = "The companion's ID."),
        ("X-Wrendns-Name-Grant" = String, Header, description = "The companion's signature.")),
    responses(
        (status = 200, body = NameGrantAnswer, description = "Nothing is answered any more."),
        (status = 401, body = Problem, description = "`name_grant_removed`, or the signature is wrong."),
        (status = 409, body = Problem, description = "As for the records."),
        (status = 503, body = Problem, description = "No primary: the last records stay.")))]
pub(crate) async fn sign_off(
    State((backend, auth)): St,
    Path(id): Path<String>,
    uri: Uri,
    ext: Extensions,
    headers: HeaderMap,
) -> Result<Json<NameGrantAnswer>, Problem> {
    let arrived = Arrived {
        auth: &auth,
        ext: &ext,
        headers: &headers,
    };
    let (source, call) = arrived.signed("DELETE", &uri, &Bytes::new())?;
    answer(ask_backend(&backend, source, CompanionOp::SignOff { id, call }).await?)
}

/// REQ: API-917 - send a new key, signed by the old one and by the new one. The old key ends with the first
/// call that uses the new one, and a new key that isn't used within an hour lapses.
///
/// An administrator can ask for it (`newKeyWanted` in an answer). Every change is shown to administrators.
#[utoipa::path(post, path = "/api/v1/name-grants/{id}/key", tag = "config", security(()),
    params(
        ("id" = String, Path, description = "The companion's ID."),
        ("X-Wrendns-Name-Grant" = String, Header, description = "The signature with the old key.")),
    request_body = super::model::NameGrantNewKey,
    responses(
        (status = 200, body = NameGrantAnswer, description = "Use the new key from now on."),
        (status = 400, body = Problem, description = "The new key's own signature is wrong."),
        (status = 401, body = Problem, description = "`name_grant_removed`, or the signature is wrong."),
        (status = 403, body = Problem, description = "Not from the registered address, and not by the copy that set the records."),
        (status = 409, body = Problem, description = "As for the records."),
        (status = 503, body = Problem, description = "No primary.")))]
pub(crate) async fn new_name_key(
    State((backend, auth)): St,
    Path(id): Path<String>,
    uri: Uri,
    ext: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<NameGrantAnswer>, Problem> {
    let arrived = Arrived {
        auth: &auth,
        ext: &ext,
        headers: &headers,
    };
    let (source, call) = arrived.signed("POST", &uri, &body)?;
    answer(ask_backend(&backend, source, CompanionOp::NewKey { id, call }).await?)
}

/// REQ: API-917, ADR-102 (ADR-1237 point 17) - the devices with these addresses: name, MAC and CMDB ID.
///
/// For a companion with the read `devices`, and only from the address that its records have: set the
/// records first. Ask for the companion's own clients only, by single private addresses. One that is
/// unknown, or of which nothing may be told, is left out of the answer. At most 32 addresses in a call,
/// and 64 different ones in an hour; the same address again costs nothing.
#[utoipa::path(post, path = "/api/v1/name-grants/{id}/devices", tag = "config", security(()),
    params(
        ("id" = String, Path, description = "The companion's ID."),
        ("X-Wrendns-Name-Grant" = String, Header, description = "The companion's signature.")),
    request_body = super::model::NameGrantDevicesAsk,
    responses(
        (status = 200, body = NameGrantDevices, description = "The devices that are known."),
        (status = 400, body = Problem, description = "No address, more than 32, or something that is no single address."),
        (status = 401, body = Problem, description = "`name_grant_removed`, or the signature is wrong."),
        (status = 403, body = Problem, description = "`name_read_not_granted`: the companion doesn't have this read. Its names go on."),
        (status = 409, body = Problem, description = "As for the records."),
        (status = 422, body = Problem, description = "`address_refused`; with the reason `not_registered` the companion's records don't have this address."),
        (status = 429, body = Problem, description = "More than 64 different addresses in an hour."),
        (status = 503, body = Problem, description = "No primary.")))]
pub(crate) async fn read_devices(
    State((backend, auth)): St,
    Path(id): Path<String>,
    uri: Uri,
    ext: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<NameGrantDevices>, Problem> {
    let arrived = Arrived {
        auth: &auth,
        ext: &ext,
        headers: &headers,
    };
    let (source, call) = arrived.signed("POST", &uri, &body)?;
    match ask_backend(&backend, source, CompanionOp::Devices { id, call }).await? {
        CompanionReply::Devices(d) => Ok(Json(d)),
        _ => Err(mixed_up()),
    }
}

/// REQ: API-917 (ADR-1237 point 17) - the configured Home Assistant entries: name and address, nothing else.
///
/// For a companion with the read `home_assistant`, and only from the address that its records have. No
/// other integration is told, and no credential, nor the name of one.
#[utoipa::path(get, path = "/api/v1/name-grants/{id}/home-assistant", tag = "config", security(()),
    params(
        ("id" = String, Path, description = "The companion's ID."),
        ("X-Wrendns-Name-Grant" = String, Header, description = "The companion's signature.")),
    responses(
        (status = 200, body = NameGrantHomeAssistants, description = "An empty list when none is configured."),
        (status = 401, body = Problem, description = "`name_grant_removed`, or the signature is wrong."),
        (status = 403, body = Problem, description = "`name_read_not_granted`: the companion doesn't have this read. Its names go on."),
        (status = 409, body = Problem, description = "As for the records."),
        (status = 422, body = Problem, description = "`address_refused`; with the reason `not_registered` the companion's records don't have this address."),
        (status = 503, body = Problem, description = "No primary.")))]
pub(crate) async fn read_home_assistant(
    State((backend, auth)): St,
    Path(id): Path<String>,
    uri: Uri,
    ext: Extensions,
    headers: HeaderMap,
) -> Result<Json<NameGrantHomeAssistants>, Problem> {
    let arrived = Arrived {
        auth: &auth,
        ext: &ext,
        headers: &headers,
    };
    let (source, call) = arrived.signed("GET", &uri, &Bytes::new())?;
    match ask_backend(&backend, source, CompanionOp::HomeAssistant { id, call }).await? {
        CompanionReply::HomeAssistant(l) => Ok(Json(l)),
        _ => Err(mixed_up()),
    }
}

/// REQ: API-918 - send the request (CSR) for the companion's certificate.
///
/// The companion makes the key and keeps it. `csr` is the DER form in base64url without padding, with
/// the allowed name as its only DNS name; the contract has the one form that is taken. The same key
/// for the same name again changes nothing. A request isn't refused because something isn't set up:
/// it is kept, and the order follows.
#[utoipa::path(put, path = "/api/v1/name-grants/{id}/certificate", tag = "config", security(()),
    params(
        ("id" = String, Path, description = "The companion's ID."),
        ("X-Wrendns-Name-Grant" = String, Header, description = "The companion's signature.")),
    request_body = super::model::NameGrantCertificateRequest,
    responses(
        (status = 200, body = NameGrantCertificate, description = "Where the certificate stands."),
        (status = 400, body = Problem, description = "`invalid_parameter`, field `csr`, with the reason `csr_form`, `csr_signature`, `csr_key_revoked` or `csr_key_refused`."),
        (status = 401, body = Problem, description = "`name_grant_removed`, or the signature is wrong."),
        (status = 403, body = Problem, description = "`name_certificate_not_granted`: the companion doesn't have the right. With the reason `revoked`, stop using the key. Also: not over the node's own HTTPS."),
        (status = 409, body = Problem, description = "As for the records."),
        (status = 422, body = Problem, description = "`address_refused`; with the reason `not_registered` the companion's records don't have this address."),
        (status = 429, body = Problem, description = "6 changes a minute, 60 an hour."),
        (status = 503, body = Problem, description = "No primary, or one that doesn't know certificates for companions. Keep the certificate in use.")))]
pub(crate) async fn put_companion_certificate(
    State((backend, auth)): St,
    Path(id): Path<String>,
    uri: Uri,
    ext: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<NameGrantCertificate>, Problem> {
    let arrived = Arrived {
        auth: &auth,
        ext: &ext,
        headers: &headers,
    };
    let (source, call) = arrived.signed("PUT", &uri, &body)?;
    certificate_of(ask_backend(&backend, source, CompanionOp::PutCertificate { id, call }).await?)
}

/// REQ: API-918 - the state of the companion's certificate, and its chain.
///
/// After a request ask again after `askAgain` seconds; later the records answer says when `leaf` is
/// another one.
#[utoipa::path(get, path = "/api/v1/name-grants/{id}/certificate", tag = "config", security(()),
    params(
        ("id" = String, Path, description = "The companion's ID."),
        ("X-Wrendns-Name-Grant" = String, Header, description = "The companion's signature.")),
    responses(
        (status = 200, body = NameGrantCertificate, description = "Where the certificate stands."),
        (status = 401, body = Problem, description = "`name_grant_removed`, or the signature is wrong."),
        (status = 403, body = Problem, description = "`name_certificate_not_granted`; with the reason `revoked`, stop using the key."),
        (status = 409, body = Problem, description = "As for the records."),
        (status = 422, body = Problem, description = "`address_refused`; with the reason `not_registered` the companion's records don't have this address."),
        (status = 503, body = Problem, description = "No primary, or one that doesn't know certificates for companions.")))]
pub(crate) async fn get_companion_certificate(
    State((backend, auth)): St,
    Path(id): Path<String>,
    uri: Uri,
    ext: Extensions,
    headers: HeaderMap,
) -> Result<Json<NameGrantCertificate>, Problem> {
    let arrived = Arrived {
        auth: &auth,
        ext: &ext,
        headers: &headers,
    };
    let (source, call) = arrived.signed("GET", &uri, &Bytes::new())?;
    certificate_of(ask_backend(&backend, source, CompanionOp::Certificate { id, call }).await?)
}

/// REQ: API-918 - the companion doesn't want the certificate any more.
///
/// The request and the chain go and the renewal stops; the right stays. Only from an address that was
/// confirmed for the companion.
#[utoipa::path(delete, path = "/api/v1/name-grants/{id}/certificate", tag = "config", security(()),
    params(
        ("id" = String, Path, description = "The companion's ID."),
        ("X-Wrendns-Name-Grant" = String, Header, description = "The companion's signature.")),
    responses(
        (status = 200, body = NameGrantCertificate, description = "There is no request any more."),
        (status = 401, body = Problem, description = "`name_grant_removed`, or the signature is wrong."),
        (status = 403, body = Problem, description = "`name_certificate_not_granted`."),
        (status = 409, body = Problem, description = "As for the records."),
        (status = 422, body = Problem, description = "`address_refused`; with the reason `not_registered` or `not_confirmed`."),
        (status = 503, body = Problem, description = "No primary, or one that doesn't know certificates for companions.")))]
pub(crate) async fn drop_companion_certificate(
    State((backend, auth)): St,
    Path(id): Path<String>,
    uri: Uri,
    ext: Extensions,
    headers: HeaderMap,
) -> Result<Json<NameGrantCertificate>, Problem> {
    let arrived = Arrived {
        auth: &auth,
        ext: &ext,
        headers: &headers,
    };
    let (source, call) = arrived.signed("DELETE", &uri, &Bytes::new())?;
    certificate_of(ask_backend(&backend, source, CompanionOp::DropCertificate { id, call }).await?)
}

/// The companion's routes, which need no sign-in.
pub(crate) fn companion_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/name-grants/requests", post(ask_for_names))
        .route(
            "/api/v1/name-grants/requests/{requestId}",
            get(request_result),
        )
        .route(
            "/api/v1/name-grants/requests/{requestId}/reveal",
            post(reveal_nonce),
        )
        .route(
            "/api/v1/name-grants/{id}/records",
            put(put_own_records).delete(sign_off),
        )
        .route("/api/v1/name-grants/{id}/key", post(new_name_key))
        .route(
            "/api/v1/name-grants/{id}/certificate",
            put(put_companion_certificate)
                .get(get_companion_certificate)
                .delete(drop_companion_certificate),
        )
        .route("/api/v1/name-grants/{id}/devices", post(read_devices))
        .route(
            "/api/v1/name-grants/{id}/home-assistant",
            get(read_home_assistant),
        )
        // Nobody is signed in: a large body isn't even read. [`MAX_BODY`] is what counts below this.
        .layer(axum::extract::DefaultBodyLimit::max(8 * MAX_BODY))
        .with_state((backend, auth))
}

/// `DELETE /api/v1/name-grants/{id}` is the companion's when the call has its signature, and else the
/// administrator's, who is then authenticated as everywhere.
async fn companion_or_admin(State((backend, auth)): St, req: Request, next: Next) -> Response {
    if !req.headers().contains_key(HEADER) {
        return authenticate(State(auth), req, next).await;
    }
    let (parts, _) = req.into_parts();
    let arrived = Arrived {
        auth: &auth,
        ext: &parts.extensions,
        headers: &parts.headers,
    };
    let given_up = async {
        let (source, call) = arrived.signed("DELETE", &parts.uri, &Bytes::new())?;
        // The path is signed, and the primary compares it with the ID.
        let id = call.header.id.clone();
        answer(ask_backend(&backend, source, CompanionOp::GiveUp { id, call }).await?)
    };
    given_up.await.into_response()
}

// ---- the administrator's calls

/// A signed-in administrator at home, never a token, an agent, a wall display or the remote connection.
pub(crate) fn admin_at_home(ext: &Extensions) -> Result<Principal, Problem> {
    let p = principal(ext)?;
    if p.agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            "agents can't see or change the names that companions set",
        )
        .hint("An administrator does this, signed in to the web UI."));
    }
    crate::auth::routes::admin_floor(&p)?;
    if !matches!(p.via, Via::Session { .. }) || p.display.is_some() {
        return Err(Problem::new(
            Code::Forbidden,
            "this needs a signed-in administrator; an API token can't do it",
        )
        .hint("Sign in to the web UI as an administrator."));
    }
    let hosted = p
        .session
        .as_ref()
        .is_some_and(|s| s.origin != crate::auth::SessionOrigin::Lan);
    if is_relayed(ext) || hosted {
        return Err(Problem::new(
            Code::RemoteNotAllowed,
            "companions are approved and removed from the home's network only",
        )
        .hint("Open WrenDNS at home."));
    }
    Ok(p)
}

/// REQ: API-917 (ADR-1237 point 4) - [`admin_at_home`] before anything of the body is read.
async fn only_admin_at_home(req: Request, next: Next) -> Response {
    match admin_at_home(req.extensions()) {
        Ok(_) => next.run(req).await,
        Err(p) => p.into_response(),
    }
}

/// Runs `op` for the administrator on the primary, which this must be. `gives`: it hands something out,
/// so the sign-in must be of the last 10 minutes.
async fn run(
    (backend, auth): (Shared, Arc<Auth>),
    ext: &Extensions,
    headers: &HeaderMap,
    gives: bool,
    op: AdminOp,
) -> Result<AdminReply, Problem> {
    let p = admin_at_home(ext)?;
    auth.identity_writable()?;
    if gives {
        let (a, who) = (Arc::clone(&auth), p.clone());
        blocking(move || a.recent_sign_in(&who, now())).await?;
    }
    let mut actor = auth.actor(&p, remote(&auth, ext, headers), reason(headers));
    if let Some(f) = ext.get::<Forwarded>() {
        actor.name = f.by(&actor.name);
    }
    let by = AdminCaller {
        username: p.username,
        actor,
    };
    backend.name_grant_admin(op, by).await
}

fn unexpected() -> Problem {
    Problem::internal("another answer than this route has")
}

fn window_of(r: AdminReply) -> Result<Json<NameGrantWindow>, Problem> {
    match r {
        AdminReply::Window(w) => Ok(Json(w)),
        _ => Err(unexpected()),
    }
}

fn grant_of(r: AdminReply) -> Result<Json<NameGrantInfo>, Problem> {
    match r {
        AdminReply::Grant(g) => Ok(Json(*g)),
        _ => Err(unexpected()),
    }
}

/// REQ: API-917 - the companions that set their own names, and whether requests are taken now.
///
/// On another node than the primary the primary is asked; without it the grants are those that this
/// node answers from.
#[utoipa::path(get, path = "/api/v1/name-grants", tag = "config",
    responses(
        (status = 200, body = NameGrantList, description = "The approved companions, and the window."),
        (status = 403, body = Problem, description = "Administrators at home only; no token.")))]
pub(crate) async fn list_name_grants(
    State((backend, _)): St,
    ext: Extensions,
) -> Result<Json<NameGrantList>, Problem> {
    admin_at_home(&ext)?;
    backend.name_grants().await.map(Json)
}

/// REQ: API-917 - *Approve a companion*: for 10 minutes every node takes requests. Again: 10 minutes more,
/// or from one device only.
///
/// Nothing is approved by it. On another node than the primary the administrator's password is needed, so
/// that a node that was taken over can't let companions ask.
#[utoipa::path(post, path = "/api/v1/name-grants/window", tag = "config",
    request_body = NameGrantOpen,
    responses(
        (status = 200, body = NameGrantWindow, description = "The window as it is now."),
        (status = 403, body = Problem, description = "Administrators at home only, with a sign-in of the last 10 minutes (`reauth_required`)."),
        (status = 409, body = Problem, description = "No domain for the names (`conflict`), or a member runs a version without name grants (`upgrade_required`)."),
        (status = 503, body = Problem, description = "This cluster has no regular primary now.")))]
pub(crate) async fn open_name_window(
    State(st): St,
    ext: Extensions,
    headers: HeaderMap,
    Json(open): Json<NameGrantOpen>,
) -> Result<Json<NameGrantWindow>, Problem> {
    window_of(run(st, &ext, &headers, true, AdminOp::Open(open)).await?)
}

/// REQ: API-917 - take no more requests. The open ones end.
///
/// Nothing that was approved changes. On another node than the primary no password is asked.
#[utoipa::path(delete, path = "/api/v1/name-grants/window", tag = "config",
    responses((status = 200, body = NameGrantWindow, description = "The window as it is now."), (status = 403, body = Problem, description = "Only an administrator who is signed in at home; never a token or an agent.")))]
pub(crate) async fn close_name_window(
    State(st): St,
    ext: Extensions,
    headers: HeaderMap,
) -> Result<Json<NameGrantWindow>, Problem> {
    window_of(run(st, &ext, &headers, false, AdminOp::Close).await?)
}

/// REQ: API-917 - *Clear*: end the open requests and go on taking new ones.
///
/// For when every place is taken by a request with a code. The window stays open as long as it was.
#[utoipa::path(post, path = "/api/v1/name-grants/window/clear", tag = "config",
    responses((status = 200, body = NameGrantWindow, description = "The window as it is now."), (status = 403, body = Problem, description = "Only an administrator who is signed in at home; never a token or an agent.")))]
pub(crate) async fn clear_name_requests(
    State(st): St,
    ext: Extensions,
    headers: HeaderMap,
) -> Result<Json<NameGrantWindow>, Problem> {
    window_of(run(st, &ext, &headers, false, AdminOp::Clear).await?)
}

/// REQ: API-917 - the request that shows this code, and what approving it would do. Changes nothing.
///
/// Codes of open requests are never told. Five wrong ones lock an administrator's approvals for 10
/// minutes, and 20 close the window.
#[utoipa::path(post, path = "/api/v1/name-grants/match", tag = "config",
    request_body = NameGrantMatch,
    responses(
        (status = 200, body = NameGrantPreview, description = "What this companion would get."),
        (status = 403, body = Problem, description = "Administrators at home only, with a sign-in of the last 10 minutes (`reauth_required`)."),
        (status = 404, body = Problem, description = "No open request has this code."),
        (status = 429, body = Problem, description = "Too many wrong codes."),
        (status = 503, body = Problem, description = "This cluster has no regular primary now.")))]
pub(crate) async fn match_name_code(
    State(st): St,
    ext: Extensions,
    headers: HeaderMap,
    Json(m): Json<NameGrantMatch>,
) -> Result<Json<NameGrantPreview>, Problem> {
    match run(st, &ext, &headers, true, AdminOp::Match(m)).await? {
        AdminReply::Preview(p) => Ok(Json(*p)),
        _ => Err(unexpected()),
    }
}

/// REQ: API-917 - give the companion that shows this code the right to set its own names, and the reads in
/// `reads`, of those that it asked for. Without `reads` it reads nothing.
///
/// The names are reserved from here on; the companion sets the records itself with its first call. On
/// another node than the primary the administrator's password is needed.
#[utoipa::path(post, path = "/api/v1/name-grants/approve", tag = "config",
    request_body = NameGrantApprove,
    responses(
        (status = 200, body = NameGrantInfo, description = "The companion as it is now."),
        (status = 400, body = Problem, description = "The label can't be used, or a read that the companion didn't ask for."),
        (status = 422, body = Problem, description = "`address_refused`."),
        (status = 403, body = Problem, description = "Administrators at home only, with a sign-in of the last 10 minutes (`reauth_required`)."),
        (status = 404, body = Problem, description = "No open request has this code."),
        (status = 409, body = Problem, description = "`name_taken`; `conflict`: the ID is in use, and `replace` or `sameApp` isn't set; or `upgrade_required` with `certificate.allowed`."),
        (status = 429, body = Problem, description = "Too many wrong codes."),
        (status = 503, body = Problem, description = "This cluster has no regular primary now, or `certificate.allowed` can't be handled by this node. Nothing was made.")))]
pub(crate) async fn approve_name_grant(
    State(st): St,
    ext: Extensions,
    headers: HeaderMap,
    Json(a): Json<NameGrantApprove>,
) -> Result<Json<NameGrantInfo>, Problem> {
    grant_of(run(st, &ext, &headers, true, AdminOp::Approve(a)).await?)
}

/// REQ: API-917 - refuse the request that a code showed. The companion is told.
///
/// Nothing is given or taken. The companion may ask again while the window is open.
#[utoipa::path(post, path = "/api/v1/name-grants/refuse", tag = "config",
    request_body = NameGrantRefuse,
    responses(
        (status = 200, body = NameGrantWindow, description = "The window as it is now."),
        (status = 403, body = Problem, description = "Only an administrator who is signed in at home; never a token or an agent."),
        (status = 404, body = Problem, description = "The request has ended.")))]
pub(crate) async fn refuse_name_request(
    State(st): St,
    ext: Extensions,
    headers: HeaderMap,
    Json(r): Json<NameGrantRefuse>,
) -> Result<Json<NameGrantWindow>, Problem> {
    window_of(run(st, &ext, &headers, false, AdminOp::Refuse(r)).await?)
}

/// REQ: API-917 - *Ask me first*, *New key*, what the companion may read, and that the findings have been seen.
/// REQ: API-918 - and whether it has the right to a certificate (`certificate.allowed`): giving it needs
/// `seen: true` while a finding is unseen.
///
/// Only what is in the body changes. `reads` is the whole list: a read that isn't in it ends at once, and
/// the companion's names go on. The companion learns of both from its next answer.
#[utoipa::path(patch, path = "/api/v1/name-grants/{id}", tag = "config",
    params(("id" = String, Path, description = "The companion's ID.")),
    request_body = NameGrantPatch,
    responses(
        (status = 200, body = NameGrantInfo, description = "The companion as it is now."),
        (status = 400, body = Problem, description = "An unknown read."),
        (status = 403, body = Problem, description = "Only an administrator who is signed in at home, with a sign-in of the last 10 minutes (`reauth_required`) and, on another node than the primary, the password (`password_required`)."),
        (status = 404, body = Problem, description = "No such grant."),
        (status = 409, body = Problem, description = "The certificate can't be given: a finding is unseen (send `seen: true`), or a member runs a version without certificates for companions (`upgrade_required`)."),
        (status = 503, body = Problem, description = "The certificate can't be handled by this node. Nothing was changed.")))]
pub(crate) async fn patch_name_grant(
    State(st): St,
    Path(id): Path<String>,
    ext: Extensions,
    headers: HeaderMap,
    Json(p): Json<NameGrantPatch>,
) -> Result<Json<NameGrantInfo>, Problem> {
    grant_of(run(st, &ext, &headers, true, AdminOp::Patch(id, p)).await?)
}

/// REQ: API-917 - take or refuse the new address of a grant with *Ask me first*.
///
/// Until then the old records are answered. Name the addresses that were shown, so that a newer one is
/// never taken by mistake.
#[utoipa::path(post, path = "/api/v1/name-grants/{id}/address", tag = "config",
    params(("id" = String, Path, description = "The companion's ID.")),
    request_body = NameGrantAddress,
    responses(
        (status = 200, body = NameGrantInfo, description = "The companion as it is now."),
        (status = 403, body = Problem, description = "Only an administrator who is signed in at home, with a sign-in of the last 10 minutes (`reauth_required`) and, on another node than the primary, the password (`password_required`)."),
        (status = 404, body = Problem, description = "No such grant."),
        (status = 409, body = Problem, description = "Another address waits by now, or none.")))]
pub(crate) async fn decide_name_address(
    State(st): St,
    Path(id): Path<String>,
    ext: Extensions,
    headers: HeaderMap,
    Json(a): Json<NameGrantAddress>,
) -> Result<Json<NameGrantInfo>, Problem> {
    grant_of(run(st, &ext, &headers, true, AdminOp::Address(id, a)).await?)
}

/// REQ: API-918 - what an administrator does about a companion's certificate: order it now, allow or
/// refuse a new key, or order for the home's new domain.
///
/// A key or a name that isn't the present one is refused, so nothing is allowed by mistake. Giving and
/// taking the right is in the change of the grant (`certificate.allowed`).
#[utoipa::path(post, path = "/api/v1/name-grants/{id}/certificate", tag = "config",
    params(("id" = String, Path, description = "The companion's ID.")),
    request_body = NameGrantCertificateAction,
    responses(
        (status = 200, body = NameGrantInfo, description = "The companion as it is now."),
        (status = 403, body = Problem, description = "Only an administrator who is signed in at home, with a sign-in of the last 10 minutes (`reauth_required`) and, on another node than the primary, the password (`password_required`)."),
        (status = 404, body = Problem, description = "No such grant."),
        (status = 409, body = Problem, description = "Another key or name is the present one, or an order can't be made now."),
        (status = 503, body = Problem, description = "Certificates for companions can't be handled by this node or the primary.")))]
pub(crate) async fn decide_companion_certificate(
    State(st): St,
    Path(id): Path<String>,
    ext: Extensions,
    headers: HeaderMap,
    Json(a): Json<NameGrantCertificateAction>,
) -> Result<Json<NameGrantInfo>, Problem> {
    grant_of(run(st, &ext, &headers, true, AdminOp::Certificate(id, a)).await?)
}

/// REQ: API-917, API-007 - confirm the grants that came back with a backup. One that isn't wanted any more
/// is removed instead.
///
/// Until then their records are answered and the companions can't change them, because one that was
/// removed after the backup is among them.
#[utoipa::path(post, path = "/api/v1/name-grants/confirm", tag = "config",
    request_body = NameGrantConfirm,
    responses(
        (status = 200, body = [NameGrantInfo], description = "The grants that were confirmed."),
        (status = 403, body = Problem, description = "Only an administrator who is signed in at home, with a sign-in of the last 10 minutes (`reauth_required`) and, on another node than the primary, the password (`password_required`)."),
        (status = 404, body = Problem, description = "No such grant; none was confirmed.")))]
pub(crate) async fn confirm_restored_grants(
    State(st): St,
    ext: Extensions,
    headers: HeaderMap,
    Json(c): Json<NameGrantConfirm>,
) -> Result<Json<Vec<NameGrantInfo>>, Problem> {
    match run(st, &ext, &headers, true, AdminOp::Confirm(c)).await? {
        AdminReply::Grants(g) => Ok(Json(g)),
        _ => Err(unexpected()),
    }
}

/// REQ: API-917 - end a grant: its records and the reservation of its names go in the same step.
///
/// An administrator does this on any node. A companion gives its own grant up with the same call and
/// its signature (`X-Wrendns-Name-Grant`), and gets its last answer (200).
#[utoipa::path(delete, path = "/api/v1/name-grants/{id}", tag = "config",
    params(("id" = String, Path, description = "The companion's ID.")),
    responses(
        (status = 200, body = NameGrantAnswer, description = "The companion gave it up."),
        (status = 204, description = "Removed by an administrator."),
        (status = 401, body = Problem, description = "The signature is wrong, or nobody is signed in."),
        (status = 403, body = Problem, description = "Only an administrator who is signed in at home; never a token or an agent."),
        (status = 404, body = Problem, description = "No such grant.")))]
pub(crate) async fn remove_name_grant(
    State(st): St,
    Path(id): Path<String>,
    ext: Extensions,
    headers: HeaderMap,
) -> Result<StatusCode, Problem> {
    match run(st, &ext, &headers, false, AdminOp::Remove(id)).await? {
        AdminReply::Done => Ok(StatusCode::NO_CONTENT),
        _ => Err(unexpected()),
    }
}

/// The administrator's routes but for the removal.
pub(crate) fn admin_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/name-grants", get(list_name_grants))
        .route(
            "/api/v1/name-grants/window",
            post(open_name_window).delete(close_name_window),
        )
        .route(
            "/api/v1/name-grants/window/clear",
            post(clear_name_requests),
        )
        .route("/api/v1/name-grants/match", post(match_name_code))
        .route("/api/v1/name-grants/approve", post(approve_name_grant))
        .route("/api/v1/name-grants/refuse", post(refuse_name_request))
        .route("/api/v1/name-grants/confirm", post(confirm_restored_grants))
        .route("/api/v1/name-grants/{id}", patch(patch_name_grant))
        .route(
            "/api/v1/name-grants/{id}/certificate",
            post(decide_companion_certificate),
        )
        .route(
            "/api/v1/name-grants/{id}/address",
            post(decide_name_address),
        )
        .route_layer(axum::middleware::from_fn(only_admin_at_home))
        .with_state((backend, auth))
}

/// The removal, by an administrator or by the companion itself.
pub(crate) fn removal_route(backend: Shared, auth: Arc<Auth>) -> Router {
    let st = (backend, auth);
    Router::new()
        .route("/api/v1/name-grants/{id}", delete(remove_name_grant))
        .route_layer(axum::middleware::from_fn(only_admin_at_home))
        .route_layer(axum::middleware::from_fn_with_state(
            st.clone(),
            crate::auth::routes::require_admin_guarded,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            st.clone(),
            companion_or_admin,
        ))
        .with_state(st)
}

/// REQ: API-917, API-906 (section 2) - a paired companion with the scope `names:own` gets the grant for its own
/// ID and host name, without a code: an administrator gave the scope.
///
/// Authenticated by the companion's token, which the primary checks itself.
#[utoipa::path(post, path = "/api/v1/companions/self/name-key", tag = "config",
    request_body = NameGrantPairedKey,
    responses(
        (status = 200, body = NameGrantPaired, description = "The names that the key may set."),
        (status = 400, body = Problem, description = "The key or the host name can't be used."),
        (status = 403, body = Problem, description = "The companion doesn't have the scope `names:own`."),
        (status = 409, body = Problem, description = "`name_taken`; or a member runs a version without name grants."),
        (status = 503, body = Problem, description = "The primary can't be reached.")))]
pub(crate) async fn companion_self_name_key(
    State((backend, auth)): St,
    ext: Extensions,
    Json(k): Json<NameGrantPairedKey>,
) -> Result<Json<NameGrantPaired>, Problem> {
    let p = principal(&ext)?;
    let grant = p
        .companion
        .filter(|c| c.scopes.contains("names:own"))
        .ok_or_else(|| {
            Problem::new(
                Code::CompanionTokenRefused,
                "this needs a companion's token with the scope `names:own`",
            )
        })?;
    auth.identity_writable()?;
    backend
        .name_grant_pair(grant.companion_id, k.public_key)
        .await
        .map(Json)
}

/// The route of a paired companion.
pub(crate) fn paired_route(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route(
            "/api/v1/companions/self/name-key",
            post(companion_self_name_key),
        )
        .with_state((backend, auth))
}
