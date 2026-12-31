// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917 (ADR-1237) - what a companion and an administrator send and get.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::proof::SignedHeader;
use std::net::IpAddr;

/// REQ: API-917 (ADR-1237 point 17) - what a companion may be allowed to read, each apart: `devices` (the
/// name, MAC and CMDB ID of addresses that it names) and `home_assistant` (the names and addresses of
/// the configured Home Assistant entries).
pub const READS: [&str; 2] = ["devices", "home_assistant"];

/// Those of `asked` that this node knows, each once, in the order of [`READS`]. A companion may ask for one
/// that came later.
#[must_use]
pub fn known_reads(asked: &[String]) -> Vec<String> {
    READS
        .iter()
        .filter(|r| asked.iter().any(|a| a == *r))
        .map(|r| (*r).to_owned())
        .collect()
}

/// The most addresses in one call of the read `devices`.
pub const MAX_DEVICES: usize = 32;

// ---- the companion's side

/// `POST /api/v1/name-grants/requests`: a companion asks for its names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantAsk {
    /// The companion's Ed25519 public key: 32 octets, base64url without padding.
    pub public_key: String,
    /// The companion's ID (`^[a-z][a-z0-9-]{1,31}$`); its service names are `_<id>._tcp` and `_<id>._udp`.
    #[schema(example = "films-app")]
    pub id: String,
    /// The host label that it would like.
    #[schema(example = "films")]
    pub label: String,
    /// Its name for people, at most 64 characters.
    pub display_name: String,
    /// Its own address, which must be the one that the call comes from; with `separateAddress`, the address
    /// where it is reached.
    #[schema(example = "192.0.2.80")]
    pub address: String,
    /// It is reached at `address` and calls from another one (a container behind a bridge, or NAT). The
    /// administrator sees both and confirms them. The code covers `address`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub separate_address: bool,
    /// The MAC of the interface with that address, lowercase; left out when it can't be read, and by a
    /// container behind a bridge, whose address is its host's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(example = "02:00:5e:10:00:01")]
    pub mac: Option<String>,
    /// SHA-256 of `wrendns-names-commit/1` and the companion's nonce, base64url.
    pub commit: String,
    /// What it would like to read: `devices`, `home_assistant`. The administrator decides about each. A
    /// value that the node doesn't know is ignored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(example = json!(["devices", "home_assistant"]))]
    pub reads: Vec<String>,
    /// REQ: API-918 - the companion can use a certificate that browsers trust. The administrator
    /// decides. The code doesn't cover this: only the companion's key can use the right.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<NameGrantCertificateAsk>,
}

/// REQ: API-918 - the companion's wish for a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantCertificateAsk {
    /// The port where it serves HTTPS.
    #[schema(example = 443)]
    pub port: u16,
}

/// REQ: API-918 - `PUT /api/v1/name-grants/{id}/certificate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NameGrantCertificateRequest {
    /// The certificate request in DER, base64url without padding, at most 1024 octets of DER.
    pub csr: String,
    /// The port where the companion serves HTTPS.
    #[schema(example = 443)]
    pub port: u16,
}

/// REQ: API-918 - the answer to all three calls about the certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantCertificate {
    /// `request_needed` (make a new key and send a request), `revoked` (stop using the key, then as
    /// `request_needed`), `waiting`, `ordering` or `ready`.
    #[schema(example = "ready")]
    pub state: String,
    /// The name that the administrator allowed: the one that goes into the request.
    #[schema(example = "films.home.example.net")]
    pub name: String,
    /// With `waiting`, the first that applies: `not_set_up`, `outside_zone`, `restored`,
    /// `name_changed`, `admin`, `limit`, `dns`, `failed` or `queued`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// A sentence for people. Never a provider's words, a credential or a command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Ask again after this many seconds; absent with `ready`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_again: Option<u32>,
    /// With the reason `failed`: when the node tries again (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_try: Option<String>,
    /// The key of the request in use, `spki_sha256:<base64url>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_key: Option<String>,
    /// The key of a request that waits for the administrator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_key: Option<String>,
    /// The chain in PEM, the certificate first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    /// The key that the chain is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_key: Option<String>,
    /// SHA-256 of the certificate, `sha256:<base64url>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf: Option<String>,
    /// RFC 3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    /// RFC 3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
}

/// REQ: API-918 - what the records answer says about the certificate, so that a companion needs no
/// poll of its own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantCertificateState {
    /// As in [`NameGrantCertificate`].
    pub state: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_key: Option<String>,
    /// Fetch the chain when this differs from the certificate in use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf: Option<String>,
}

/// The node's half of the code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantAsked {
    pub request_id: String,
    /// The node's nonce: 32 random octets, base64url.
    pub nonce_n: String,
    /// The cluster's name in the code and in every signature.
    #[schema(example = "wrendns:reg:AAAAAAAAAAAAAAAAAAAAAA")]
    pub issuer: String,
    /// When the request ends (RFC 3339).
    pub expires: String,
}

/// `POST /api/v1/name-grants/requests/{requestId}/reveal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantReveal {
    /// The companion's nonce, whose hash it sent before: 32 octets, base64url.
    pub nonce_c: String,
}

/// The code can be typed from now on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantRevealed {
    /// When the request ends (RFC 3339).
    pub expires: String,
}

/// One member of the cluster, for the companion's own list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantMember {
    pub node: String,
    /// Where its API is, best first.
    pub api: Vec<String>,
    /// SHA-256 of the SPKI of its certificate, and of one that is announced (`spki_sha256:<base64url>`);
    /// `webpki` when a public authority signed it.
    pub pins: Vec<String>,
}

/// `GET /api/v1/name-grants/requests/{requestId}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantResult {
    /// `waiting`, `approved` or `refused`.
    pub state: String,
    /// With `approved`: the names that are the companion's now, the host first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// With `approved`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<NameGrantMember>,
    /// With `approved`: the reads that the administrator gave.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reads: Vec<String>,
}

/// A service of the companion.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct NameGrantService {
    /// An SRV record for each, at most 2. The target is always the companion's own host name.
    #[schema(example = json!([443]))]
    pub ports: Vec<u16>,
    /// The strings of the one TXT record: `key=value`, at most 10 and 512 octets in all, printable ASCII.
    pub txt: Vec<String>,
}

impl NameGrantService {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ports.is_empty() && self.txt.is_empty()
    }
}

/// `PUT /api/v1/name-grants/{id}/records`: everything that is to be answered. What isn't in it goes away.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NameGrantRecords {
    /// At most 2 of each family. The address of the call must be among them. Another one counts only
    /// once a call has come from it, so a companion with both families sends the same set over each.
    #[schema(example = json!(["192.0.2.80"]))]
    pub addresses: Vec<String>,
    /// `_<id>._tcp`.
    #[serde(default, skip_serializing_if = "NameGrantService::is_empty")]
    pub tcp: NameGrantService,
    /// `_<id>._udp`.
    #[serde(default, skip_serializing_if = "NameGrantService::is_empty")]
    pub udp: NameGrantService,
    /// 30 to 300 seconds; 60 when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
}

/// The answer to every call of a grant's holder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantAnswer {
    /// `active`; `waiting_for_admin` (the new address waits for an administrator, the old records stay);
    /// `signed_off`; or `ended`.
    pub state: String,
    pub names: Vec<String>,
    /// What is answered now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub records: Option<NameGrantRecords>,
    /// Addresses of the set that no call has come from yet, so they are not answered.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unconfirmed: Vec<String>,
    /// An administrator asks for a new key (`POST …/key`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub new_key_wanted: bool,
    /// The members of the cluster now.
    pub members: Vec<NameGrantMember>,
    /// What the companion may read now. An administrator can take a read away, or give one, at any time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reads: Vec<String>,
    /// REQ: API-918 - there when the companion has the right to a certificate. When it is gone, ask
    /// once for the reason (`GET …/certificate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<Box<NameGrantCertificateState>>,
}

/// `POST /api/v1/name-grants/{id}/devices`: which devices have these addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NameGrantDevicesAsk {
    /// 1 to 32 addresses of the companion's own clients. No network, range or wildcard.
    #[schema(example = json!(["192.0.2.31"]))]
    pub addresses: Vec<String>,
}

/// One device, as far as the node knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantDevice {
    /// The address that was asked for, in its shortest form.
    #[schema(example = "192.0.2.31")]
    pub address: String,
    /// Its name; at query-log privacy level 1 a keyed hash, as everywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(example = "Living room TV")]
    pub name: Option<String>,
    /// Lowercase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(example = "02:00:5e:10:00:31")]
    pub mac: Option<String>,
    /// The device's ID in the CMDB; left out when the CMDB is off or runs somewhere else than on the
    /// node that answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdb_id: Option<String>,
}

/// The answer to `POST /api/v1/name-grants/{id}/devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantDevices {
    /// The devices that are known. An address that isn't here is unknown, or nothing may be told of it: the
    /// two are not told apart.
    pub devices: Vec<NameGrantDevice>,
}

/// One Home Assistant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantHomeAssistant {
    /// The entry's name in WrenDNS.
    #[schema(example = "home")]
    pub name: String,
    /// Its scheme, host and port, and nothing else.
    #[schema(example = "http://homeassistant.home.example.net:8123")]
    pub url: String,
}

/// The answer to `GET /api/v1/name-grants/{id}/home-assistant`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantHomeAssistants {
    pub home_assistant: Vec<NameGrantHomeAssistant>,
}

/// `POST /api/v1/name-grants/{id}/key`, signed with the old key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NameGrantNewKey {
    /// The new public key: 32 octets, base64url.
    pub public_key: String,
    /// The new key's signature over `wrendns-names-key/1`, the issuer, the ID, the new key and the
    /// counter of this call.
    pub proof: String,
}

/// `POST /api/v1/companions/self/name-key`: a paired companion with the scope `names:own`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NameGrantPairedKey {
    /// The companion's Ed25519 public key: 32 octets, base64url.
    pub public_key: String,
}

/// The grant that a paired companion got.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantPaired {
    pub issuer: String,
    pub names: Vec<String>,
    pub members: Vec<NameGrantMember>,
}

/// A signed call as the node that took it in passes it to the primary: the primary checks the signature
/// itself, over these very octets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCall {
    pub header: SignedHeader,
    pub method: String,
    pub path: String,
    pub body: String,
}

/// What a companion wants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CompanionOp {
    Ask {
        ask: NameGrantAsk,
    },
    Reveal {
        request: String,
        reveal: NameGrantReveal,
    },
    Result {
        request: String,
        call: SignedCall,
    },
    Records {
        id: String,
        call: SignedCall,
    },
    SignOff {
        id: String,
        call: SignedCall,
    },
    GiveUp {
        id: String,
        call: SignedCall,
    },
    NewKey {
        id: String,
        call: SignedCall,
    },
    /// REQ: API-918 - the request for a certificate (`PUT`).
    PutCertificate {
        id: String,
        call: SignedCall,
    },
    /// REQ: API-918 - its state and chain (`GET`).
    Certificate {
        id: String,
        call: SignedCall,
    },
    /// REQ: API-918 - the companion doesn't want it any more (`DELETE`).
    DropCertificate {
        id: String,
        call: SignedCall,
    },
    Devices {
        id: String,
        call: SignedCall,
    },
    HomeAssistant {
        id: String,
        call: SignedCall,
    },
}

impl CompanionOp {
    #[must_use]
    pub const fn signed(&self) -> Option<&SignedCall> {
        match self {
            Self::Ask { .. } | Self::Reveal { .. } => None,
            Self::Result { call, .. }
            | Self::Records { call, .. }
            | Self::SignOff { call, .. }
            | Self::GiveUp { call, .. }
            | Self::NewKey { call, .. }
            | Self::PutCertificate { call, .. }
            | Self::Certificate { call, .. }
            | Self::DropCertificate { call, .. }
            | Self::Devices { call, .. }
            | Self::HomeAssistant { call, .. } => Some(call),
        }
    }

    /// REQ: API-918, CLU-010 - one of the three calls about the certificate, which an older primary
    /// doesn't know.
    #[must_use]
    pub const fn is_certificate(&self) -> bool {
        matches!(
            self,
            Self::PutCertificate { .. } | Self::Certificate { .. } | Self::DropCertificate { .. }
        )
    }
}

/// A companion's call as the node saw it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanionCall {
    /// The address that the connection came from.
    pub source: IpAddr,
    pub op: CompanionOp,
}

/// What a companion gets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "answer", rename_all = "snake_case")]
pub enum CompanionReply {
    Asked(NameGrantAsked),
    Revealed(NameGrantRevealed),
    Result(NameGrantResult),
    Answer(NameGrantAnswer),
    Devices(NameGrantDevices),
    HomeAssistant(NameGrantHomeAssistants),
    Certificate(Box<NameGrantCertificate>),
}

// ---- the administrator's side

/// `GET /api/v1/name-grants`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantList {
    /// Why no companion can be approved now, as a stable word: `no_zone` (no `[local] device_domain`),
    /// `no_primary`, `upgrade_required` or `full` (16 grants).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
    /// The same in a sentence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_detail: Option<String>,
    /// The domain that the names are in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// Absent when the primary can't be asked: then `grants` is what this node last got, without what
    /// only the primary knows (`lastHeard`, `conflict`, the open requests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<NameGrantWindow>,
    pub grants: Vec<NameGrantInfo>,
    /// The IDs of grants whose stored rows can't be read. Their last names are still reserved and answered,
    /// and no call changes them: remove each, and approve the companion again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreadable: Vec<String>,
    /// How companions find WrenDNS, as the node that answers this does it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery: Option<super::discovery::NameGrantDiscovery>,
    /// The most grants of a cluster.
    pub max: u32,
    /// This node isn't the primary: approving asks for the administrator's password here.
    pub password_needed: bool,
}

/// The time in which companions may ask.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantWindow {
    pub open: bool,
    /// When it closes (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    /// The same as seconds from now, for a page whose clock is another one.
    pub seconds_left: u32,
    /// Only this device may ask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opened_by: Option<String>,
    /// How many requests are open; which ones is never told. The most is `maxRequests`.
    pub requests: u32,
    /// How many of them have a code that can be typed.
    pub ready: u32,
    pub max_requests: u32,
    /// Every place is taken by a request with a code: *Clear*, or take only one device.
    pub full: bool,
    /// Wrong codes since the window was opened; 20 close it.
    pub wrong_codes: u32,
}

/// `POST /api/v1/name-grants/window`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct NameGrantOpen {
    /// Take requests from this address only (*Take only this device*). The requests of others end.
    #[schema(example = "192.0.2.80")]
    pub only: Option<String>,
}

/// `POST /api/v1/name-grants/match`: the code that the companion shows.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NameGrantMatch {
    #[schema(example = "K7QD-9MXA")]
    pub code: String,
    /// Another host label than the one that the companion asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// `POST /api/v1/name-grants/approve`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)] // independent answers of the administrator
pub struct NameGrantApprove {
    #[schema(example = "K7QD-9MXA")]
    pub code: String,
    /// The host label that the administrator confirmed.
    #[schema(example = "films")]
    pub label: String,
    /// The grant that has this ID now ends (`replaces` in the preview).
    #[serde(default)]
    pub replace: bool,
    /// The registered companion with this ID is the same app (`companion` in the preview).
    #[serde(default)]
    pub same_app: bool,
    /// The reads that the administrator gives, of those in the preview. Left out: none.
    #[serde(default)]
    pub reads: Vec<String>,
    /// *Can be found on the network*: its service is in the lists that apps of the home read without a
    /// sign-in. Left out: no.
    #[serde(default)]
    pub findable: bool,
    /// REQ: API-918 - the right to a certificate. Left out: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<NameGrantCertificateAllow>,
    /// *Yes, this app is reached at another address.* Required when the preview has `callsFrom`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub separate_address: bool,
}

/// REQ: API-918 - an administrator's word about the right to a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NameGrantCertificateAllow {
    /// Only `true` gives it.
    pub allowed: bool,
}

/// REQ: API-918 - what the box *Give it a certificate that browsers trust* needs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantCertificateOffer {
    /// The name that would be ordered; absent without a domain for the names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(example = "films.home.example.net")]
    pub name: Option<String>,
    /// The port that the companion serves HTTPS on.
    #[schema(example = 443)]
    pub port: u16,
    /// The entry `_companions` is there and on. Without it the box has the form for the DNS provider
    /// and Let's Encrypt's terms.
    pub set_up: bool,
    /// The DNS providers that cover the name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<String>,
    /// Why the box is off: `domain_not_public`, `no_provider` or `upgrade_required`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
    /// The same in a sentence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_detail: Option<String>,
}

macro_rules! no_code_in_debug {
    ($($t:ident),+) => {$(
        /// The code is good for an approval while its request is open.
        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($t)).field("label", &self.label).finish_non_exhaustive()
            }
        }
    )+};
}
no_code_in_debug!(NameGrantMatch, NameGrantApprove);

/// Why an approval can't be given, or what stands in its way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantObstacle {
    /// `label` (choose another one), `name_taken`, `address` or `full`.
    pub kind: String,
    /// The name or the address it is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub text: String,
}

/// The request that a typed code belongs to, and what approving it would do. Nothing is changed.
#[allow(clippy::struct_excessive_bools)] // independent facts of one request, as the page shows them
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantPreview {
    pub request_id: String,
    pub id: String,
    /// What the companion calls itself. WrenDNS cannot check who this is.
    pub display_name: String,
    pub label: String,
    /// Where the companion is reached: compare it with the one beside the code. The address that the request
    /// came from, unless `callsFrom` says another.
    pub address: String,
    /// What the companion says its MAC is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// What the node's own data calls the device with that address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// The address that the request came from, when the companion asks to be reached at another one. It isn't
    /// part of the code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calls_from: Option<String>,
    /// What the node's own data calls the device with that address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calls_from_device_name: Option<String>,
    /// The router or the DHCP server gives the address to this MAC now. Otherwise the MAC is only what
    /// the companion states, and nothing is told by it.
    pub mac_confirmed: bool,
    /// The maker of the network interface, by a confirmed MAC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// The node that took the request.
    pub node: String,
    /// The exact names, the host first.
    pub names: Vec<String>,
    /// Why the ID has no service names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_services: Option<String>,
    /// A grant has this ID now, and would end.
    pub replaces: bool,
    /// A registered companion has this ID: confirm that it is the same app.
    pub companion: bool,
    /// Its entry has a DNS record that WrenDNS manages. The entry changes to `record = "own"` with the
    /// approval, so that only one of the two sets the address.
    pub managed_record_ends: bool,
    /// Records made in WrenDNS that hold one of the names. The companion takes them over when it sets
    /// just the same content, and is refused otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub existing_records: Vec<String>,
    /// While there is one, the approval is refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obstacles: Vec<NameGrantObstacle>,
    /// What the companion would like to read. Nothing of it is given unless the approval names it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reads: Vec<String>,
    /// REQ: API-918 - there when the companion can use a certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<NameGrantCertificateOffer>,
    /// When the request ends (RFC 3339).
    pub expires: String,
}

/// `POST /api/v1/name-grants/refuse`: the request that a preview showed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NameGrantRefuse {
    pub request_id: String,
}

/// `PATCH /api/v1/name-grants/{id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct NameGrantPatch {
    /// *Ask me first*: a new address waits for an administrator.
    pub ask_first: Option<bool>,
    /// *New key*: the companion is asked for a new key with the answer to its next call.
    pub new_key: Option<bool>,
    /// The findings have been seen.
    pub seen: Option<bool>,
    /// Everything that the companion may read from now on: `devices`, `home_assistant`, or none.
    pub reads: Option<Vec<String>>,
    /// *Can be found on the network*: whether its service is in the lists.
    pub findable: Option<bool>,
    /// REQ: API-918 - give or take the right to a certificate. Giving it is refused while there is a
    /// finding that wasn't seen, unless `seen` is `true` in the same call.
    pub certificate: Option<NameGrantCertificateAllow>,
}

/// `POST /api/v1/name-grants/{id}/address`: the address that waits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NameGrantAddress {
    /// The addresses that the administrator saw waiting. When others wait by now, nothing is changed.
    pub addresses: Vec<String>,
    /// `waiting.callsFrom` as the administrator saw it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calls_from: Option<String>,
    pub accept: bool,
}

/// `POST /api/v1/name-grants/confirm`: grants that came back with a backup.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NameGrantConfirm {
    /// The IDs that the administrator confirms.
    pub ids: Vec<String>,
}

/// Something that an administrator should look at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantFinding {
    /// `new_machine` (a new address together with a new MAC), `key_changed`, `address_lost`, `name_taken`
    /// or `in_use`.
    pub kind: String,
    /// RFC 3339.
    pub at: String,
    pub text: String,
}

/// An address that waits for an administrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantWaiting {
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// The address that the call came from, for a companion that was confirmed with two: the new pair.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calls_from: Option<String>,
    /// What the node's data calls the device at `callsFrom`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calls_from_device_name: Option<String>,
    /// What the node's data calls the device at the first of `addresses`, for such a companion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// The two that the grant has now, on a companion that was confirmed with two.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calls_from_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_before: Option<String>,
    pub at: String,
}

/// Two running copies of a companion with one key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantConflict {
    /// The address of the one that was there first. Its records are kept.
    pub first: String,
    /// The address of the other, which gets `name_grant_in_use`.
    pub other: String,
    pub since: String,
}

/// One grant.
#[allow(clippy::struct_excessive_bools)] // independent marks of one row, as the page shows them
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantInfo {
    pub id: String,
    pub display_name: String,
    pub label: String,
    /// The names, reserved whether or not they are answered; empty without a domain.
    pub names: Vec<String>,
    /// `active`; `unused` (approved, and nothing set yet); `signed_off`; `silent` (7 days without a call,
    /// not answered); `address_lost` or `name_taken` (not answered).
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub records: Option<NameGrantRecords>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// Where its calls come from, when the administrator confirmed that it is reached somewhere else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calls_from: Option<String>,
    /// SHA-256 of the public key, its first 16 hexadecimal digits.
    pub key: String,
    /// RFC 3339.
    pub approved: String,
    pub approved_by: String,
    /// When the records changed last (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<String>,
    /// When the companion called last (RFC 3339), as the primary knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_heard: Option<String>,
    /// It has not called for more than an hour.
    pub quiet: bool,
    /// The grant and its names end then, if it stays silent (RFC 3339); from 14 days before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends: Option<String>,
    pub ask_first: bool,
    /// It came back with a backup: its records are answered, and nothing is changed until an
    /// administrator confirms it.
    pub on_hold: bool,
    pub new_key_wanted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting: Option<NameGrantWaiting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict: Option<NameGrantConflict>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<NameGrantFinding>,
    /// A `[[companion]]` entry has the same ID.
    pub companion: bool,
    /// What it may read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reads: Vec<String>,
    /// *Can be found on the network*: its service is in the lists.
    #[serde(default)]
    pub findable: bool,
    /// REQ: API-918 - there when the companion can use a certificate or has the right to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<NameGrantCertificateInfo>,
}

/// REQ: API-918 - a new key that waits for an administrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantCertificateKey {
    /// `spki_sha256:<base64url>`: name it in `allow_key` or `refuse_key`.
    pub key: String,
    /// The address that sent the request.
    pub address: String,
    /// RFC 3339.
    pub at: String,
}

/// REQ: API-918 - one grant's certificate, as its page shows it.
#[allow(clippy::struct_excessive_bools)] // independent marks, as the page shows them
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantCertificateInfo {
    pub allowed: bool,
    /// `off`, `request_needed`, `waiting`, `ordering`, `ready` or `revoked`.
    pub state: String,
    /// The port that the companion serves HTTPS on, as it said last.
    pub port: u16,
    /// The name that an administrator allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The home's domain changed: the name that would be ordered now (`confirm_name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_name: Option<String>,
    /// With `waiting`, as in the answer to the companion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// For the administrator: what is wrong and what to do, with the commands when the DNS provider
    /// refuses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// RFC 3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    /// RFC 3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    /// RFC 3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_try: Option<String>,
    /// When the companion fetched the chain (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched: Option<String>,
    /// A renewed chain that the companion didn't fetch for 3 days.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_fetched: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_key: Option<NameGrantCertificateKey>,
    /// A certificate for the name is valid, so *Revoke* has something to do.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub revocable: bool,
    /// A certificate for the name is marked and the authority hasn't accepted yet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub being_revoked: bool,
    /// While the right isn't given, and with `reason` `not_set_up`: what the box and the set-up need.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer: Option<NameGrantCertificateOffer>,
}

/// REQ: API-918 - `POST /api/v1/name-grants/{id}/certificate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum NameGrantCertificateAction {
    /// *Order now*: skips the wait after a failure, not the limits.
    Order,
    /// Allow the new key that was shown.
    AllowKey { key: String },
    /// Refuse the new key that was shown.
    RefuseKey { key: String },
    /// Order for the name that the home's domain gives now.
    ConfirmName { name: String },
}

/// What an administrator wants, on the primary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminOp {
    Open(NameGrantOpen),
    Close,
    Clear,
    Match(NameGrantMatch),
    Approve(NameGrantApprove),
    Refuse(NameGrantRefuse),
    Patch(String, NameGrantPatch),
    Address(String, NameGrantAddress),
    Certificate(String, NameGrantCertificateAction),
    Confirm(NameGrantConfirm),
    Remove(String),
}

/// What it gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminReply {
    Window(NameGrantWindow),
    Preview(Box<NameGrantPreview>),
    Grant(Box<NameGrantInfo>),
    Grants(Vec<NameGrantInfo>),
    Done,
}

/// The administrator who asks, for the limits and the audit log.
#[derive(Debug, Clone)]
pub struct AdminCaller {
    /// The account, whose wrong codes are counted.
    pub username: String,
    /// Who the audit log names.
    pub actor: crate::auth::Actor,
}
