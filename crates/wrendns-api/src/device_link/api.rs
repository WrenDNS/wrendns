// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-909, API-907 (T42.4; ADR-1123 points 2, 3, 8, 13 and 14, ADR-1222) - the routes that make,
//! use and end device links.
//!
//! An administrator's routes are under `/api/v1/clients/{id}/links` and take a signed-in session: no
//! API token, no Basic credentials, no agent. A computer has two: `POST /api/v1/auth/link`, where it
//! exchanges a one-time code for its token, and `DELETE /api/v1/self`, where it ends its own link.
//!
//! The node that takes a call makes the code or the token here and sends the primary its hash.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use wrendns_observation::safe_string::{clean_text, is_hidden_format};

use super::ops::{
    Caller, Exchange, LinkNow, LinkOp, LinkWrite, NewLink, TokenOf, device_actor, fingerprint,
    lost_version,
};
use super::rows::{
    Claimed, CodeHash, ConflictField, DeviceAnswers, EndReason, LAPSE_SECS, Link, LinkState,
    LostKind, MAX_LINKS, ManagedReason, REMOVAL_SECS, Rows, TokenHash,
};
use super::store::Linked;
use crate::Shared;
use crate::auth::routes::{body, now, principal, refuse_relayed, remote};
use crate::auth::{Auth, Principal, Role, crypto};
use crate::problem::{Code, Problem};
use crate::time::format_us;

type Ctx = (Shared, Arc<Auth>);

/// What a code begins with, so that nothing else takes it for a token.
const CODE_PREFIX: &str = "wrendns_lc_";
/// The longest link string.
const MAX_LINK_STRING: usize = 4096;
/// Links not seen for this long are listed for the administrator.
const UNSEEN_SECS: u64 = 90 * 86_400;
/// After this long without a call, a managed link whose computer is in use gets a finding.
const SILENT_SECS: u64 = 86_400;

/// A configured device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkDevice {
    pub id: String,
    pub name: String,
    /// Its last DNS query on any node (Unix seconds); `None` above privacy level 0.
    pub last_query: Option<u64>,
}

/// What a node itself sees of an address, for one device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent facts
pub struct SourceView {
    /// The address is this device's, by a matcher of one host.
    pub attributed: bool,
    /// The device has a matcher of one host.
    pub per_host: bool,
    /// The MAC the node holds for the address.
    pub mac: Option<String>,
    pub randomised: bool,
    /// The address is another device's.
    pub other: bool,
}

/// Where a linked computer reaches the API, and the keys it accepts there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Addresses {
    pub api: Vec<String>,
    pub pins: Vec<String>,
    /// Where it answers plain DNS on port 53.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<IpAddr>,
}

/// What the node knows of a linked computer at the time of a read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfFacts {
    /// The display name of its group.
    pub group: Option<String>,
    /// The call came from an address of this computer.
    pub matched: bool,
    /// The kind of matcher that recognised the call's address.
    pub by: Option<String>,
    /// Whether it asked a DNS query lately, or why the node can't say.
    pub recent: Result<bool, &'static str>,
    pub resolvers: Vec<IpAddr>,
    pub node: String,
}

impl Default for SelfFacts {
    fn default() -> Self {
        Self {
            group: None,
            matched: false,
            by: None,
            recent: Err("incomplete"),
            resolvers: Vec::new(),
            node: String::new(),
        }
    }
}

/// Where a device link is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceLinkState {
    /// The code was made and nobody has used it.
    Offered,
    /// A computer used the code; an administrator must confirm it.
    Pending,
    Active,
    /// The removal began; the computer has not finished it.
    Removing,
    Ended,
}

/// Something about a link that an administrator should look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceLinkFinding {
    /// Its token crossed the network in clear, so the link ended.
    Exposed,
    /// Its last call came from an address that is not this computer's.
    OtherSource,
    /// The code was used again after the link was confirmed: the computer may not have its token.
    LateRepeat,
    /// Two installs of the app used its token.
    TwoInstalls,
    /// Managed, and no call for 24 hours while the computer made DNS queries.
    Silent,
    /// No call for 90 days.
    Unseen,
    /// The administrator who made or confirmed it is disabled or gone.
    MakerGone,
    /// Its app reported a MAC or a serial that belongs to another device. Operators and administrators only.
    ReportConflict,
    /// The app reports other MACs than the one the node sees at the address that used the code. Operators
    /// and administrators only.
    OtherMac,
}

/// One use of a link's code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceLinkSource {
    #[schema(example = "192.0.2.70")]
    pub address: String,
    pub at: String,
    /// Whether the node knows the address as this computer's.
    pub attributed: bool,
}

/// What the app says about its computer. The node has not checked any of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceLinkClaims {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_account: Option<String>,
    pub os_family: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    pub app_version: String,
}

/// A matcher the administrator may give the device, from what the node itself saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceLinkMatcher {
    /// A MAC, or the address when the node holds no MAC for it.
    #[schema(example = "02:00:5e:00:53:01")]
    pub matcher: String,
    /// The app reported this MAC too.
    pub reported: bool,
    /// The MAC is one that the computer makes up and may change.
    pub randomised: bool,
}

/// A claimed value that another device has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DeviceReportConflict {
    /// `mac` or `serial`.
    #[schema(value_type = String)]
    pub field: ConflictField,
    /// The other device's registry ID.
    pub device: String,
    /// Its name here, unless it is gone.
    pub name: Option<String>,
}

/// A device link, as the device's page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceLinkInfo {
    #[schema(example = "ln_3f9a1c2b4d5e6f708192a3b4c5d6e7f8")]
    pub id: String,
    /// The profile's label.
    #[schema(example = "Sam's account")]
    pub label: String,
    pub state: DeviceLinkState,
    /// Decided as managed: a child's profile, or one treated like it.
    pub managed: bool,
    /// Why: `own`, `child_uses_computer` or `other_link_managed`.
    pub managed_reason: Option<String>,
    /// The person may stop the app's DNS part. Only on a managed link.
    pub user_may_stop_dns: bool,
    /// An administrator shows this profile the names blocked on a computer that several people use. Only on
    /// a link that is not managed.
    pub show_names: bool,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_expires_at: Option<String>,
    pub ends_at: Option<String>,
    /// The first use of the code.
    pub linked_at: Option<String>,
    /// While it waits: when it ends if nobody confirms it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lapses_at: Option<String>,
    /// In a removal: when the node completes it by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal_ends_at: Option<String>,
    /// The last contact with this link's token. Not proof that the app is installed or running.
    pub last_used_at: Option<String>,
    /// The install's fingerprint, once the link is confirmed. A link that waits never shows it: it is
    /// typed from the computer's screen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    /// `revoked`, `unlinked`, `exposed`, `unconfirmed`, `removed`, `ended` or `device_deleted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_reason: Option<String>,
    pub findings: Vec<DeviceLinkFinding>,
    /// When the app last reported about its computer.
    pub reported_at: Option<String>,
    /// What its last report shares with other devices. Operators and administrators only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub report_conflicts: Vec<DeviceReportConflict>,
    /// Operators and administrators only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_source: Option<String>,
    /// Operators and administrators only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed: Option<DeviceLinkClaims>,
    /// Where the code was used from. Operators and administrators only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<DeviceLinkSource>,
    /// On a link that waits: a matcher to give the device. Administrators only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered_matcher: Option<DeviceLinkMatcher>,
}

/// A change that the current primary never saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceLinkConflict {
    pub link_id: String,
    pub label: String,
    /// `linked` (applying it brings the link back) or `ended` (applying it ends the link).
    #[schema(value_type = String)]
    pub kind: LostKind,
    /// What you see, to send back when you settle it.
    #[schema(example = "9f86d081884c7d65")]
    pub version: String,
}

/// The links of one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceLinks {
    /// The device's registry ID.
    pub id: String,
    /// Its name, at most 64 characters of it.
    #[schema(example = "Study PC")]
    pub name: String,
    /// More than one person uses this computer. Null before its first link.
    pub shared_use: Option<bool>,
    /// A child uses this computer. Null before its first link.
    pub child_use: Option<bool>,
    /// The device has a matcher of one host, so that its own data can be told from others'.
    pub per_host_matcher: bool,
    pub links: Vec<DeviceLinkInfo>,
    pub conflicts: Vec<DeviceLinkConflict>,
    /// The most links a device may have.
    pub max: u32,
}

/// `POST /api/v1/clients/{id}/links`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceLinkInput {
    /// The profile as people know it: 1 to 64 characters.
    #[schema(example = "Sam's account")]
    pub label: String,
    /// Required: is this a child's profile?
    pub managed: Option<bool>,
    /// Required with a device's first link, refused after it: does more than one person use this
    /// computer?
    pub shared_use: Option<bool>,
    /// Required with a device's first link, refused after it: does a child use this computer?
    pub child_use: Option<bool>,
    /// When the link ends (RFC 3339). Absent or null: no end.
    pub ends_at: Option<String>,
    /// Only on a managed link: the person may stop the app's DNS part. Absent: no.
    pub user_may_stop_dns: Option<bool>,
    /// How long the one-time code lives: 1 to 60, 15 when absent.
    pub expires_in_minutes: Option<u32>,
}

/// A new link. The link string and the code are **shown only here**.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewDeviceLink {
    /// One line to paste into the app on the computer.
    pub link_string: String,
    /// The one-time code, which is also in the link string.
    pub code: String,
    pub info: DeviceLinkInfo,
}

/// `PATCH /api/v1/clients/{id}/links`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceAnswersInput {
    pub shared_use: Option<bool>,
    pub child_use: Option<bool>,
}

/// `PATCH /api/v1/clients/{id}/links/{linkId}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceLinkPatch {
    /// Only on a managed link.
    pub user_may_stop_dns: Option<bool>,
    /// Only on a link that is not managed. One of the two in a call.
    pub show_names: Option<bool>,
}

/// `POST /api/v1/clients/{id}/links/{linkId}/confirm`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceLinkConfirm {
    /// The fingerprint typed from the computer's screen; case and the `-` don't matter.
    #[schema(example = "OURA-7ZCF")]
    pub fingerprint: Option<String>,
}

/// `POST /api/v1/clients/{id}/links/{linkId}/conflict`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceLinkConflictInput {
    /// `linked` or `ended`, as the list names it.
    #[schema(value_type = String)]
    pub kind: LostKind,
    /// `version` from the list: 409 when the link or the change is not as you saw it.
    #[schema(example = "9f86d081884c7d65")]
    pub version: String,
    /// `true` applies the change now, `false` drops it.
    pub apply: bool,
}

/// `POST /api/v1/auth/link`, from the app on the computer.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkExchange {
    /// The one-time code, as issued.
    #[schema(value_type = String)]
    pub code: serde_json::Value,
    /// Made by the app before the exchange: 22 to 64 characters of `A-Z a-z 0-9 - _`.
    #[schema(value_type = String)]
    pub install_id: serde_json::Value,
    #[schema(value_type = String)]
    pub app_version: serde_json::Value,
    #[schema(value_type = LinkExchangeOs)]
    pub os: serde_json::Value,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub host_name: serde_json::Value,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub os_account: serde_json::Value,
}

/// The computer's operating system, as the app says.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LinkExchangeOs {
    /// `windows`, `macos` or `linux`.
    pub family: String,
    pub version: Option<String>,
}

/// A link as its own computer sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelfLink {
    pub id: String,
    pub label: String,
    pub managed: bool,
    pub managed_reason: Option<String>,
    /// Only on a managed link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_may_stop_dns: Option<bool>,
    /// `pending`, `active` or `removing`.
    pub state: DeviceLinkState,
    pub ends_at: Option<String>,
    pub lapses_at: Option<String>,
}

/// The device's name, until the link is confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SelfDeviceName {
    pub name: String,
}

/// Whether the node knows this call's address as this computer's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SelfAttribution {
    pub matched: bool,
    /// `client_id`, `mac`, `workload`, `address`, `network`, `router_name` or `default`; null when the
    /// address is another device's. Left out on a managed link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub by: Option<serde_json::Value>,
}

/// Whether this computer used WrenDNS lately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelfUsage {
    pub available: bool,
    /// `privacy_level`, `querylog_off`, `unmatched`, `shared_attribution` or `incomplete`.
    pub reason: Option<String>,
    /// A query in the current 5-minute step of the node's clock or the three before it. Only with
    /// `available: true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent_query: Option<bool>,
}

/// How the computer's blocked names are read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelfRead {
    /// `shown` or `hidden`.
    pub names: String,
    /// `shared_computer` when hidden.
    pub names_reason: Option<String>,
}

/// The device as its linked computer sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SelfDevice {
    /// Left out until the link is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
}

/// `GET /api/v1/self`. While the link waits or is being removed, only `link`, `device.name`, `contracts`,
/// `apiAddresses` and `apiPins` are here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelfState {
    pub link: SelfLink,
    pub device: SelfDevice,
    /// The versions this node serves of each contract, by its name.
    #[schema(example = json!({"blocked": [1], "link": [1], "report": [1]}))]
    pub contracts: std::collections::BTreeMap<String, Vec<u32>>,
    /// Every member's API address, to try in order.
    pub api_addresses: Vec<String>,
    /// Every member's certificate key, `sha256/` and base64. Empty: the certificates are checked by chain.
    pub api_pins: Vec<String>,
    /// The display name of the device's group, or null. Left out until the link is active, as is all below.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub group: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<SelfAttribution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<SelfUsage>,
    /// The addresses the devices here should use for DNS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolvers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<SelfRead>,
    /// The member that answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

/// The answer to an exchange. The token is **shown only here**.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkToken {
    /// The link token: it reads and reports this computer's own state, and nothing else.
    pub token: String,
    pub link: SelfLink,
    pub device: SelfDeviceName,
}

// A code or a token is in no log line.
impl std::fmt::Debug for NewDeviceLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewDeviceLink")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for LinkToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkToken")
            .field("link", &self.link)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for LinkExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinkExchange(..)")
    }
}

fn at(secs: u64) -> String {
    format_us(secs.saturating_mul(1_000_000))
}

fn word<T: Serialize>(v: &T) -> Option<String> {
    serde_json::to_value(v).ok()?.as_str().map(str::to_owned)
}

const fn state_of(l: &Link) -> DeviceLinkState {
    match l.state {
        LinkState::Offered => DeviceLinkState::Offered,
        LinkState::Pending => DeviceLinkState::Pending,
        LinkState::Active => DeviceLinkState::Active,
        LinkState::Removing => DeviceLinkState::Removing,
        LinkState::Ended => DeviceLinkState::Ended,
    }
}

/// The link as its own computer sees it. A field that a managed link withholds is not here either.
#[must_use]
pub fn self_link(l: &Link, id: &str, managed: Option<ManagedReason>) -> SelfLink {
    SelfLink {
        id: id.to_owned(),
        label: l.label.clone(),
        managed: managed.is_some(),
        managed_reason: managed.and_then(|m| word(&m)),
        user_may_stop_dns: managed.map(|_| l.user_may_stop_dns),
        state: state_of(l),
        ends_at: l.ends_at.map(at),
        lapses_at: (l.state == LinkState::Pending).then(|| at(l.linked + LAPSE_SECS)),
    }
}

/// Who reads a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reader {
    /// A viewer or an agent: nothing claimed, no address.
    Plain,
    Operator,
    Admin,
}

fn reader(p: &Principal) -> Reader {
    match p.role {
        _ if p.agent.is_some() || p.is_custom_role => Reader::Plain,
        Role::Admin => Reader::Admin,
        Role::Operator => Reader::Operator,
        Role::Viewer => Reader::Plain,
    }
}

/// What an administrator should know of `l`.
fn findings(
    l: &Link,
    managed: bool,
    d: &LinkDevice,
    maker_gone: bool,
    t: u64,
) -> Vec<DeviceLinkFinding> {
    use DeviceLinkFinding as F;
    if l.ended.is_some_and(|e| e.reason == EndReason::Exposed) {
        return vec![F::Exposed];
    }
    if !l.live() {
        return Vec::new();
    }
    let seen = l.used.as_ref().map_or(l.linked, |u| u.at);
    let silent =
        managed && t.saturating_sub(seen) >= SILENT_SECS && d.last_query.is_some_and(|q| q > seen);
    [
        (
            l.used.as_ref().is_some_and(|u| !u.attributed),
            F::OtherSource,
        ),
        (l.late_repeat, F::LateRepeat),
        (l.install_conflict, F::TwoInstalls),
        (silent, F::Silent),
        (t.saturating_sub(seen) >= UNSEEN_SECS, F::Unseen),
        (maker_gone, F::MakerGone),
    ]
    .into_iter()
    .filter_map(|(yes, f)| yes.then_some(f))
    .collect()
}

/// What the list says of one link. `see` is what this node sees of an address, and `name` gives a
/// device's name by its ID.
fn info(
    now_link: &LinkNow,
    d: &LinkDevice,
    reader: Reader,
    maker_gone: bool,
    see: &dyn Fn(IpAddr) -> SourceView,
    name: &dyn Fn(&str) -> Option<String>,
    t: u64,
) -> DeviceLinkInfo {
    let (l, managed) = (&now_link.link, now_link.managed);
    let shown = reader >= Reader::Operator;
    let pending = l.state == LinkState::Pending;
    let macs = l.report.as_ref().map_or(&[][..], |r| &r.macs);
    // REQ: DSC-922 (design section 3, Confirmation) - whether the app reported the MAC `m`, which the node saw
    // itself; `None`: it reported none.
    let agrees = |m: &str| {
        let m = m.replace(':', "");
        (!macs.is_empty()).then(|| macs.contains(&m))
    };
    let other_mac = shown
        && pending
        && l.sources
            .last()
            .and_then(|s| see(s.from.parse().ok()?).mac)
            .is_some_and(|m| agrees(&m) == Some(false));
    let conflicts: Vec<_> = l
        .report
        .iter()
        .filter(|_| shown)
        .flat_map(|r| &r.conflicts)
        .collect();
    let mut found = findings(l, managed.is_some(), d, maker_gone, t);
    if !conflicts.is_empty() {
        found.push(DeviceLinkFinding::ReportConflict);
    }
    if other_mac {
        found.push(DeviceLinkFinding::OtherMac);
    }
    let offered_matcher = (reader == Reader::Admin && pending)
        .then(|| l.sources.last()?.from.parse::<IpAddr>().ok())
        .flatten()
        .and_then(|ip| {
            let s = see(ip);
            // A device that is matched already gets no second computer, and no address of another device
            // is offered. The app's own word can only take the offer away.
            (!s.other && !s.per_host && !other_mac).then(|| DeviceLinkMatcher {
                reported: s.mac.as_deref().and_then(agrees) == Some(true),
                matcher: s.mac.clone().unwrap_or_else(|| ip.to_string()),
                randomised: s.randomised,
            })
        });
    DeviceLinkInfo {
        id: now_link.id.clone(),
        label: l.label.clone(),
        state: state_of(l),
        managed: managed.is_some(),
        managed_reason: managed.and_then(|m| word(&m)),
        user_may_stop_dns: managed.is_some() && l.user_may_stop_dns,
        show_names: managed.is_none() && l.show_names,
        created_at: at(l.created),
        code_expires_at: (l.state == LinkState::Offered)
            .then(|| l.code.as_ref().map(|c| at(c.until)))
            .flatten(),
        ends_at: l.ends_at.map(at),
        linked_at: (l.linked > 0).then(|| at(l.linked)),
        lapses_at: pending.then(|| at(l.linked + LAPSE_SECS)),
        removal_ends_at: (l.state == LinkState::Removing).then(|| at(l.removing + REMOVAL_SECS)),
        last_used_at: l.used.as_ref().map(|u| at(u.at)),
        fingerprint: (l.confirmed > 0)
            .then(|| l.install.as_deref().and_then(fingerprint))
            .flatten(),
        ended_at: l.ended.map(|e| at(e.at)),
        end_reason: l.ended.and_then(|e| word(&e.reason)),
        findings: found,
        reported_at: l.report.as_ref().map(|r| at(r.at)),
        report_conflicts: conflicts
            .into_iter()
            .map(|c| DeviceReportConflict {
                field: c.field,
                device: c.device.clone(),
                name: name(&c.device),
            })
            .collect(),
        last_source: l.used.as_ref().filter(|_| shown).map(|u| u.from.clone()),
        claimed: l
            .claimed
            .as_ref()
            .filter(|_| shown)
            .map(|c| DeviceLinkClaims {
                host_name: c.host_name.clone(),
                os_account: c.os_account.clone(),
                os_family: c.os_family.clone(),
                os_version: c.os_version.clone(),
                app_version: c.app_version.clone(),
            }),
        sources: if shown {
            l.sources
                .iter()
                .map(|s| DeviceLinkSource {
                    address: s.from.clone(),
                    at: at(s.at),
                    attributed: s.attributed,
                })
                .collect()
        } else {
            Vec::new()
        },
        offered_matcher,
    }
}

fn no_device() -> Problem {
    Problem::not_found("no configured device with a registry ID answers to this")
        .hint("GET /api/v1/clients lists the configured devices with their IDs. A computer must be a device here before it can be linked.")
}

/// Whether the person who made or confirmed `l` can still sign in. Blocking.
fn maker_gone(auth: &Auth, l: &Link) -> bool {
    [Some(&l.created_by), l.confirmed_by.as_ref()]
        .into_iter()
        .flatten()
        .any(|n| {
            auth.state()
                .user_by_name(n)
                .is_ok_and(|u| u.is_none_or(|u| u.disabled))
        })
}

fn now_of(rows: &Rows, id: &str, l: &Link) -> LinkNow {
    LinkNow {
        id: id.to_owned(),
        link: l.clone(),
        managed: rows.managed_reason(id),
    }
}

/// Device links.
///
/// API-909. The links of a configured device, and what an administrator should look at. A link that
/// waits for its confirmation never shows its fingerprint: it is typed from the computer's screen.
/// Viewers and agents (`config:read`) get no claimed account, host name or address.
#[utoipa::path(get, path = "/api/v1/clients/{id}/links", tag = "config",
    params(("id" = String, Path, description = "The device's registry ID, or its configured name.")),
    responses(
        (status = 200, body = DeviceLinks, description = "The device's links, the ended ones included."),
        (status = 404, body = Problem, description = "No configured device with a registry ID answers to this."),
        (status = 503, body = Problem, description = "This node's device links can't be read."),
    ))]
pub(crate) async fn list_device_links(
    State((backend, auth)): State<Ctx>,
    Path(id): Path<String>,
    ext: axum::http::Extensions,
) -> Result<Json<DeviceLinks>, Problem> {
    let p = principal(&ext)?;
    let reader = reader(&p);
    crate::auth::routes::blocking(move || {
        let d = backend.device_link_device(&id).ok_or_else(no_device)?;
        let held = auth.links().held()?;
        let rows = &held.rows;
        let see = |ip| backend.device_link_source(&d.id, ip);
        let name = |id: &str| backend.device_link_device(id).map(|d| d.name);
        let t = now();
        let mut links: Vec<_> = rows
            .links
            .iter()
            .filter(|(_, l)| l.device == d.id)
            .collect();
        links.sort_by_key(|(_, l)| (l.state == LinkState::Ended, std::cmp::Reverse(l.created)));
        let answers = rows.devices.get(&d.id);
        Ok(Json(DeviceLinks {
            shared_use: answers.map(|a| a.shared_use),
            child_use: answers.map(|a| a.child_use),
            per_host_matcher: see(IpAddr::from([0, 0, 0, 0])).per_host,
            links: links
                .into_iter()
                .map(|(id, l)| {
                    let gone = l.live() && maker_gone(&auth, l);
                    info(&now_of(rows, id, l), &d, reader, gone, &see, &name, t)
                })
                .collect(),
            conflicts: rows
                .lost
                .iter()
                .filter(|x| x.row.device == d.id)
                .map(|x| DeviceLinkConflict {
                    link_id: x.link.clone(),
                    label: x.row.label.clone(),
                    kind: x.kind,
                    version: lost_version(rows, x),
                })
                .collect(),
            max: u32::try_from(MAX_LINKS).unwrap_or(u32::MAX),
            name: super::gate::device_name(&d.name),
            id: d.id,
        }))
    })
    .await
}

/// An administrator's signed-in session, on the local network.
fn admin(
    ctx: &Ctx,
    headers: &HeaderMap,
    ext: &axum::http::Extensions,
) -> Result<(Caller, IpAddr), Problem> {
    refuse_relayed(ext, "changing device links")?;
    let p = principal(ext)?;
    if p.agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            "an agent can't change device links",
        ));
    }
    Auth::require_session(&p)?;
    let caller = Caller::Session {
        name: p.username,
        role: p.role,
    };
    Ok((caller, remote(&ctx.1, ext, headers)))
}

fn write(op: LinkOp, caller: Caller, from: IpAddr) -> LinkWrite {
    LinkWrite {
        op,
        caller,
        remote: Some(from.to_string()),
        node: String::new(),
    }
}

/// Runs an administrator's write on the device `id`, and answers with the link as it is now.
async fn change(
    ctx: &Ctx,
    headers: &HeaderMap,
    ext: &axum::http::Extensions,
    id: &str,
    op: impl FnOnce(String) -> LinkOp,
) -> Result<Option<DeviceLinkInfo>, Problem> {
    let (caller, from) = admin(ctx, headers, ext)?;
    // A removed device has no entry, and its links must still end: its ID is enough for that.
    let d = ctx.0.device_link_device(id);
    let device = d.as_ref().map_or_else(|| id.to_owned(), |d| d.id.clone());
    let done = ctx
        .0
        .device_link_write(write(op(device), caller, from))
        .await?;
    let d = d.unwrap_or(LinkDevice {
        id: id.to_owned(),
        name: String::new(),
        last_query: None,
    });
    let see = |ip| ctx.0.device_link_source(&d.id, ip);
    let name = |id: &str| ctx.0.device_link_device(id).map(|d| d.name);
    Ok(done.map(|l| info(&l, &d, Reader::Admin, false, &see, &name, now())))
}

fn stated<T>(v: Option<T>, field: &str) -> Result<T, Problem> {
    v.ok_or_else(|| {
        Problem::invalid(format!("`{field}` needs an answer: there is no default")).field(field)
    })
}

/// A label as an administrator types it.
fn label(raw: &str) -> Result<String, Problem> {
    let l = raw.trim();
    let bad = |c: char| c.is_control() || is_hidden_format(c);
    if l.is_empty() || l.chars().count() > 64 || l.chars().any(bad) {
        return Err(Problem::invalid(
            "`label`: 1 to 64 characters, without control, hidden or text-direction characters",
        )
        .field("label"));
    }
    Ok(l.to_owned())
}

/// 160 random bits after the prefix.
fn new_code() -> String {
    let id = crypto::base32(&rand::random::<[u8; 20]>()).to_ascii_lowercase();
    format!("{CODE_PREFIX}{id}")
}

fn code_hash(code: &str) -> String {
    crypto::hex(&crypto::secret_hash(code))
}

/// REQ: API-909 (AC 1) - the line a person copies: at most 8 addresses, 16 pins and 4,096 characters.
fn link_string(a: &Addresses, code: &str) -> Result<String, Problem> {
    let api: Vec<_> = a
        .api
        .iter()
        .filter(|u| u.starts_with("https://"))
        .take(8)
        .collect();
    if api.is_empty() {
        return Err(Problem::new(
            Code::Conflict,
            "this node has no https:// address for its API, and a computer is linked over HTTPS only",
        )
        .reason("no_https_address")
        .hint("Turn on [api] tls, or set [api] public_url to the address of your TLS proxy."));
    }
    let pins: Vec<_> = a.pins.iter().take(16).collect();
    let v = serde_json::json!({ "api": api, "pins": pins, "code": code });
    let s = format!("wrendns-link:1:{}", URL_SAFE_NO_PAD.encode(v.to_string()));
    if s.len() > MAX_LINK_STRING {
        return Err(Problem::internal("the link string would be too long"));
    }
    Ok(s)
}

/// Never kept by a browser or a proxy: the answer holds a secret.
pub(super) fn no_store(status: StatusCode, v: impl IntoResponse) -> Response {
    let mut r = (status, v).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// Link a computer's profile to a device (admin).
///
/// API-909. Makes a link and its one-time code. Give `linkString` to the person at the computer, who
/// pastes it into the Wren app; then confirm the link here with the fingerprint that the app shows. A
/// device's first link needs the answers `sharedUse` and `childUse`. The code works once and for 15
/// minutes unless `expiresInMinutes` says otherwise. A device has at most 8 links, unused codes included, and 5 unused codes.
/// Needs a signed-in admin session. Audited as `device.link.create`.
#[utoipa::path(post, path = "/api/v1/clients/{id}/links", tag = "config",
    params(("id" = String, Path, description = "The device's registry ID, or its configured name.")),
    request_body = DeviceLinkInput,
    responses(
        (status = 201, body = NewDeviceLink, description = "The link, with its link string and code (shown only now)."),
        (status = 400, body = Problem, description = "An answer is missing or not allowed here; `field` names it."),
        (status = 403, body = Problem, description = "Not a signed-in administrator (API tokens, Basic credentials and agents included)."),
        (status = 404, body = Problem, description = "No configured device with a registry ID answers to this."),
        (status = 409, body = Problem, description = "The device has its most links or codes, `reason: no_https_address`, or `upgrade_required`: a member's build does not know device links."),
        (status = 503, body = Problem, description = "`reason: primary_unreachable`."),
    ))]
#[allow(clippy::many_single_char_names)] // the request's parts, by letter
pub(crate) async fn create_device_link(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<DeviceLinkInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let (caller, from) = admin(&ctx, &headers, &ext)?;
    let i = body(b)?;
    let d = ctx.0.device_link_device(&id).ok_or_else(no_device)?;
    let t = now();
    let minutes = i.expires_in_minutes.unwrap_or(15);
    if !(1..=60).contains(&minutes) {
        return Err(Problem::invalid("`expiresInMinutes`: 1 to 60").field("expiresInMinutes"));
    }
    let ends_at = match i.ends_at.as_deref() {
        None => None,
        Some(s) => Some(
            crate::time::parse_time(s, t)
                .ok()
                .filter(|e| *e > t)
                .ok_or_else(|| {
                    Problem::invalid("`endsAt`: a time in the future (RFC 3339)").field("endsAt")
                })?,
        ),
    };
    let answers = match (i.shared_use, i.child_use) {
        (None, None) => None,
        (s, c) => Some(DeviceAnswers {
            shared_use: stated(s, "sharedUse")?,
            child_use: stated(c, "childUse")?,
        }),
    };
    let code = new_code();
    let string = link_string(&ctx.0.device_link_addresses().await, &code)?;
    let op = LinkOp::Make {
        device: d.id.clone(),
        link: format!("ln_{}", crypto::hex(&rand::random::<[u8; 16]>())),
        new: NewLink {
            label: label(&i.label)?,
            managed: stated(i.managed, "managed")?,
            answers,
            ends_at,
            user_may_stop_dns: i.user_may_stop_dns.unwrap_or(false),
            code: CodeHash {
                hash: code_hash(&code),
                until: t + u64::from(minutes) * 60,
            },
        },
    };
    let l = ctx
        .0
        .device_link_write(write(op, caller, from))
        .await?
        .ok_or_else(|| Problem::internal("the link vanished"))?;
    let see = |ip| ctx.0.device_link_source(&d.id, ip);
    let made = NewDeviceLink {
        link_string: string,
        code,
        info: info(&l, &d, Reader::Admin, false, &see, &|_| None, t),
    };
    Ok(no_store(StatusCode::CREATED, Json(made)))
}

/// Change the answers about a computer (admin).
///
/// API-909. `sharedUse` hides the names in the read of every profile; `childUse` makes every link of the
/// computer managed. `sharedUse: false` is refused while the device has two or more links. Needs a
/// signed-in admin session. Audited as `device.link.answers`.
#[utoipa::path(patch, path = "/api/v1/clients/{id}/links", tag = "config",
    params(("id" = String, Path, description = "The device's registry ID, or its configured name.")),
    request_body = DeviceAnswersInput,
    responses(
        (status = 204, description = "Changed."),
        (status = 400, body = Problem, description = "`field: sharedUse`: the computer has two or more links."),
        (status = 403, body = Problem, description = "Not a signed-in administrator."),
        (status = 404, body = Problem, description = "The device has no link yet."),
    ))]
pub(crate) async fn patch_device_answers(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<DeviceAnswersInput>, JsonRejection>,
) -> Result<StatusCode, Problem> {
    let i = body(b)?;
    change(&ctx, &headers, &ext, &id, |device| LinkOp::Answers {
        device,
        shared_use: i.shared_use,
        child_use: i.child_use,
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn told(l: Option<DeviceLinkInfo>) -> Result<Json<DeviceLinkInfo>, Problem> {
    l.map(Json)
        .ok_or_else(|| Problem::internal("the link vanished"))
}

enum Switch {
    MayStopDns(bool),
    ShowNames(bool),
}

/// Change what a link allows (admin).
///
/// API-909, API-908. One switch in a call, both off by default. `userMayStopDns` (managed links only): the person
/// may stop the app's DNS part. Nothing on the node changes, and the finding about 24 hours of silence
/// stays. `showNames` (links that are not managed only): on a computer that several people use, this
/// profile sees the names that were blocked, whoever asked for them. The app learns either at its next
/// read. Needs a signed-in admin session. Audited as `device.link.update` with the old and the new value.
#[utoipa::path(patch, path = "/api/v1/clients/{id}/links/{link_id}", tag = "config",
    params(("id" = String, Path, description = "The device's registry ID, or its configured name."),
        ("link_id" = String, Path, description = "The link's ID.")),
    request_body = DeviceLinkPatch,
    responses(
        (status = 200, body = DeviceLinkInfo, description = "The link as it is now."),
        (status = 400, body = Problem, description = "Not one switch in the body, or one that this link does not have."),
        (status = 403, body = Problem, description = "Not a signed-in administrator."),
        (status = 404, body = Problem, description = "The device has no such link."),
    ))]
pub(crate) async fn patch_device_link(
    State(ctx): State<Ctx>,
    Path((id, link)): Path<(String, String)>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<DeviceLinkPatch>, JsonRejection>,
) -> Result<Json<DeviceLinkInfo>, Problem> {
    let i = body(b)?;
    let switch = match (i.user_may_stop_dns, i.show_names) {
        (Some(allow), None) => Switch::MayStopDns(allow),
        (None, Some(show)) => Switch::ShowNames(show),
        _ => return Err(Problem::invalid("give `userMayStopDns` or `showNames`")),
    };
    told(
        change(&ctx, &headers, &ext, &id, |device| match switch {
            Switch::MayStopDns(allow) => LinkOp::MayStopDns {
                device,
                link,
                allow,
            },
            Switch::ShowNames(show) => LinkOp::ShowNames { device, link, show },
        })
        .await?,
    )
}

/// Confirm a link that waits (admin).
///
/// API-909. Type the fingerprint that the app shows on the computer you made the link for. If the app
/// there shows none, someone else used the code: revoke the link. A link that nobody confirms ends 24
/// hours after the code was used. Needs a signed-in admin session. Audited as `device.link.confirm`.
#[utoipa::path(post, path = "/api/v1/clients/{id}/links/{link_id}/confirm", tag = "config",
    params(("id" = String, Path, description = "The device's registry ID, or its configured name."),
        ("link_id" = String, Path, description = "The link's ID.")),
    request_body = DeviceLinkConfirm,
    responses(
        (status = 200, body = DeviceLinkInfo, description = "The link, active."),
        (status = 400, body = Problem, description = "`field: fingerprint`: not the app that used the code."),
        (status = 403, body = Problem, description = "Not a signed-in administrator."),
        (status = 404, body = Problem, description = "The device has no such link."),
        (status = 409, body = Problem, description = "The link does not wait for a confirmation."),
    ))]
pub(crate) async fn confirm_device_link(
    State(ctx): State<Ctx>,
    Path((id, link)): Path<(String, String)>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<DeviceLinkConfirm>, JsonRejection>,
) -> Result<Json<DeviceLinkInfo>, Problem> {
    let i = body(b)?;
    told(
        change(&ctx, &headers, &ext, &id, |device| LinkOp::Confirm {
            device,
            link,
            fingerprint: i.fingerprint,
        })
        .await?,
    )
}

/// Remove a link: the normal way to end one (admin).
///
/// API-909. The app deletes what it holds, ends the link and says so on its screen. The node completes
/// the removal after 14 days, or at once with `DELETE`. Needs a signed-in admin session. Audited as
/// `device.link.remove`.
#[utoipa::path(post, path = "/api/v1/clients/{id}/links/{link_id}/remove", tag = "config",
    params(("id" = String, Path, description = "The device's registry ID, or its configured name."),
        ("link_id" = String, Path, description = "The link's ID.")),
    responses(
        (status = 200, body = DeviceLinkInfo, description = "The link, in removal."),
        (status = 403, body = Problem, description = "Not a signed-in administrator."),
        (status = 404, body = Problem, description = "The device has no such link."),
        (status = 409, body = Problem, description = "The code is not used yet, or the removal has begun."),
    ))]
pub(crate) async fn remove_device_link(
    State(ctx): State<Ctx>,
    Path((id, link)): Path<(String, String)>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<DeviceLinkInfo>, Problem> {
    told(
        change(&ctx, &headers, &ext, &id, |device| LinkOp::Remove {
            device,
            link,
        })
        .await?,
    )
}

/// Revoke a link at once (admin).
///
/// API-909. For a lost or stolen computer, a link you don't recognise, or to complete a removal. Its token
/// ends within 30 seconds on every node that reaches the primary, and within 16 minutes on any other.
/// It can't be taken back. Needs a signed-in admin session. Audited as `device.link.revoke`.
#[utoipa::path(delete, path = "/api/v1/clients/{id}/links/{link_id}", tag = "config",
    params(("id" = String, Path, description = "The device's registry ID, or its configured name."),
        ("link_id" = String, Path, description = "The link's ID.")),
    responses(
        (status = 200, body = DeviceLinkInfo, description = "The link, ended."),
        (status = 403, body = Problem, description = "Not a signed-in administrator."),
        (status = 404, body = Problem, description = "The device has no such link, or it is over."),
    ))]
pub(crate) async fn revoke_device_link(
    State(ctx): State<Ctx>,
    Path((id, link)): Path<(String, String)>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<DeviceLinkInfo>, Problem> {
    told(
        change(&ctx, &headers, &ext, &id, |device| LinkOp::Revoke {
            device,
            link,
        })
        .await?,
    )
}

/// Clear the finding of two installs (admin).
///
/// API-909. Two installs of the app used this link's token. If you know why, clear it, and the computer's
/// reports are taken again; if not, revoke the link. Needs a signed-in admin session. Audited as
/// `device.link.installs.clear`.
#[utoipa::path(post, path = "/api/v1/clients/{id}/links/{link_id}/clear-installs", tag = "config",
    params(("id" = String, Path, description = "The device's registry ID, or its configured name."),
        ("link_id" = String, Path, description = "The link's ID.")),
    responses(
        (status = 200, body = DeviceLinkInfo, description = "The link, without the finding."),
        (status = 403, body = Problem, description = "Not a signed-in administrator."),
        (status = 404, body = Problem, description = "The device has no such link."),
        (status = 409, body = Problem, description = "The link has no such finding."),
    ))]
pub(crate) async fn clear_device_link_installs(
    State(ctx): State<Ctx>,
    Path((id, link)): Path<(String, String)>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<DeviceLinkInfo>, Problem> {
    told(
        change(&ctx, &headers, &ext, &id, |device| LinkOp::ClearInstalls {
            device,
            link,
        })
        .await?,
    )
}

/// Settle a change under Conflicts (admin).
///
/// CLU-901. An earlier primary made or ended a link, and the current one never saw it. `apply: true` does
/// it now; `apply: false` drops it. Needs a signed-in admin session. Audited.
#[utoipa::path(post, path = "/api/v1/clients/{id}/links/{link_id}/conflict", tag = "config",
    params(("id" = String, Path, description = "The device's registry ID, or its configured name."),
        ("link_id" = String, Path, description = "The link's ID.")),
    request_body = DeviceLinkConflictInput,
    responses(
        (status = 204, description = "Settled."),
        (status = 403, body = Problem, description = "Not a signed-in administrator."),
        (status = 404, body = Problem, description = "There is no such conflict."),
        (status = 409, body = Problem, description = "Not as you saw it (`version`), the link is over since, or the device has its most links."),
    ))]
pub(crate) async fn settle_device_link_conflict(
    State(ctx): State<Ctx>,
    Path((id, link)): Path<(String, String)>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<DeviceLinkConflictInput>, JsonRejection>,
) -> Result<StatusCode, Problem> {
    let i = body(b)?;
    let (kind, seen) = (i.kind, i.version);
    change(&ctx, &headers, &ext, &id, |device| {
        if i.apply {
            LinkOp::Reapply {
                device,
                link,
                kind,
                seen,
            }
        } else {
            LinkOp::Dismiss {
                device,
                link,
                kind,
                seen,
            }
        }
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The list (viewers; agents: `config:read`).
pub(crate) fn read_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/clients/{id}/links", get(list_device_links))
        .route(
            "/api/v1/clients/{id}/links/{link_id}/report",
            get(read_device_link_report),
        )
        .with_state((backend, auth))
}

/// The changes: admin sessions only. Each handler asks for the session again.
pub(crate) fn admin_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    let link = "/api/v1/clients/{id}/links/{link_id}";
    Router::new()
        .route(
            "/api/v1/clients/{id}/links",
            post(create_device_link).patch(patch_device_answers),
        )
        .route(link, delete(revoke_device_link).patch(patch_device_link))
        .route(&format!("{link}/confirm"), post(confirm_device_link))
        .route(&format!("{link}/remove"), post(remove_device_link))
        .route(
            &format!("{link}/clear-installs"),
            post(clear_device_link_installs),
        )
        .route(
            &format!("{link}/conflict"),
            post(settle_device_link_conflict),
        )
        .with_state((backend, auth))
}

/// The routes of a linked computer, behind [`super::gate::guard`].
pub(crate) fn own_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/auth/link", post(exchange_link_code))
        .route("/api/v1/self", get(read_self).delete(unlink_self))
        .route(
            "/api/v1/self/blocked",
            get(super::blocked::read_self_blocked),
        )
        .route("/api/v1/self/report", put(report_self))
        .with_state((
            Arc::clone(&backend),
            Arc::clone(&auth),
            Arc::new(Failures::default()),
        ))
        .layer(axum::middleware::from_fn_with_state(
            (backend, auth),
            super::gate::guard,
        ))
}

/// More failed exchanges than this from one address in [`WINDOW`] limit it.
const FREE_FAILURES: usize = 10;
const WINDOW: u64 = 15 * 60;
/// Addresses remembered; the one that failed longest ago goes first.
const MAX_FAILING: usize = 4096;

/// REQ: API-909 (ADR-1123 point 8) - failed exchanges by address, on this node. Apart from the sign-in
/// lockout, so that a wrong code locks no administrator out.
#[derive(Debug, Default)]
pub(crate) struct Failures(Mutex<HashMap<IpAddr, Failed>>);

#[derive(Debug, Default)]
struct Failed {
    at: VecDeque<u64>,
    /// While limited: when the last exchange went to the primary.
    sent: u64,
}

impl Failed {
    fn limited(&mut self, t: u64) -> bool {
        while self
            .at
            .front()
            .is_some_and(|a| t >= a.saturating_add(WINDOW))
        {
            self.at.pop_front();
        }
        self.at.len() > FREE_FAILURES
    }
}

impl Failures {
    /// Whether an exchange from `ip` may go to the primary now: a limited address, once a second.
    fn may_send(&self, ip: IpAddr, t: u64) -> Result<(), Problem> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(f) = all.get_mut(&ip) else {
            return Ok(());
        };
        if !f.limited(t) {
            return Ok(());
        }
        if f.sent == t {
            return Err(too_many(1));
        }
        f.sent = t;
        Ok(())
    }

    /// Notes a failure from `ip`. An error when the address was limited already: then it is told when
    /// that ends, and the failure does not make it longer.
    fn failed(&self, ip: IpAddr, t: u64) -> Result<(), Problem> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !all.contains_key(&ip) && all.len() >= MAX_FAILING {
            let oldest = all
                .iter()
                .min_by_key(|(_, f)| f.at.back().copied())
                .map(|(ip, _)| *ip);
            if let Some(o) = oldest {
                all.remove(&o);
            }
        }
        let f = all.entry(ip).or_default();
        if f.limited(t) {
            let end = f.at.front().map_or(t, |a| a + WINDOW);
            return Err(too_many(end.saturating_sub(t).max(1)));
        }
        f.at.push_back(t);
        Ok(())
    }
}

fn too_many(wait: u64) -> Problem {
    Problem::new(
        Code::RateLimited,
        "too many codes from this address were not accepted",
    )
    .retry_after(wait)
}

/// The SHA-256 of an install ID of the right form, in hexadecimal.
#[must_use]
pub fn install_hash(id: &str) -> Option<String> {
    let ok = (22..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then(|| crypto::hex(digest(&SHA256, id.as_bytes()).as_ref()))
}

/// A text the app claims: never a reason to refuse, so it is cleaned and cut.
fn claim(v: &serde_json::Value, field: &str, max: usize) -> Result<Option<String>, Problem> {
    match v {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(s) => {
            let clean = clean_text(s, s.len());
            let cut: String = clean.chars().take(max).collect();
            Ok(Some(cut.trim_end().to_owned()).filter(|s| !s.is_empty()))
        }
        _ => Err(Problem::invalid(format!("`{field}` must be a text")).field(field)),
    }
}

fn needed(v: &serde_json::Value, field: &str, max: usize) -> Result<String, Problem> {
    if v.is_null() {
        return Err(Problem::invalid(format!("`{field}` is missing")).field(field));
    }
    Ok(claim(v, field, max)?.unwrap_or_default())
}

fn claims(x: &LinkExchange) -> Result<Claimed, Problem> {
    let os =
        x.os.as_object()
            .ok_or_else(|| Problem::invalid("`os` must be an object").field("os"))?;
    let part = |k: &str| os.get(k).cloned().unwrap_or_default();
    let family = needed(&part("family"), "os.family", 16)?;
    Ok(Claimed {
        app_version: needed(&x.app_version, "appVersion", 32)?,
        os_family: match family.as_str() {
            "windows" | "macos" | "linux" => family,
            _ => "other".to_owned(),
        },
        os_version: claim(&part("version"), "os.version", 64)?,
        host_name: claim(&x.host_name, "hostName", 253)?,
        os_account: claim(&x.os_account, "osAccount", 64)?,
    })
}

/// A code of the form this node makes, by its hash.
fn read_code(v: &serde_json::Value) -> Result<String, Problem> {
    let ok = |c: &&str| {
        c.strip_prefix(CODE_PREFIX).is_some_and(|r| {
            r.len() == 32 && r.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
        })
    };
    v.as_str()
        .filter(ok)
        .map(code_hash)
        .ok_or_else(|| Problem::invalid("`code` is not a link code").field("code"))
}

pub(super) type OwnCtx = (Shared, Arc<Auth>, Arc<Failures>);

/// Exchange a one-time code for a link token (the app on the computer).
///
/// API-909, API-907. HTTPS only. The link then waits for an administrator, who types the fingerprint of
/// the install into the device's page. While it waits and the code lives, the same code and `installId`
/// give a fresh token and end the earlier one, so a lost answer costs nothing. Every other code gets the
/// same 401. After more than 10 failures from one address in 15 minutes a wrong code gets 429; a right
/// one still works. Audited as `device.link.open`.
#[utoipa::path(post, path = "/api/v1/auth/link", tag = "auth", request_body = LinkExchange,
    responses(
        (status = 200, body = LinkToken, description = "The link token (shown only now). The link is `pending`."),
        (status = 400, body = Problem, description = "A malformed code or `installId`, a missing field or a wrong type; `field` names it."),
        (status = 401, body = Problem, description = "The code is not accepted. The answer never says why."),
        (status = 403, body = Problem, description = "`insecure_transport`: over plain HTTP. The code is spent."),
        (status = 429, body = Problem, description = "Too many failed codes from this address; `Retry-After` says when."),
        (status = 503, body = Problem, description = "`reason: primary_unreachable`. The code is not used."),
    ))]
pub(crate) async fn exchange_link_code(
    State((backend, auth, failures)): State<OwnCtx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<LinkExchange>, JsonRejection>,
) -> Result<Response, Problem> {
    let x = body(b)?;
    let code = read_code(&x.code)?;
    let install = x
        .install_id
        .as_str()
        .and_then(install_hash)
        .ok_or_else(|| {
            Problem::invalid("`installId`: 22 to 64 characters of A-Z a-z 0-9 - _")
                .field("installId")
        })?;
    let claimed = claims(&x)?;
    let ip = remote(&auth, &ext, &headers);
    let t = now();
    failures.may_send(ip, t)?;
    // The device is known from this node's rows; a member that has not heard of the code yet leaves the
    // answer to the primary's list, where the first call with the token corrects it.
    let attributed = auth.links().held().is_ok_and(|h| {
        h.rows
            .links
            .values()
            .find(|l| l.code.as_ref().is_some_and(|c| c.hash == code))
            .is_some_and(|l| backend.device_link_source(&l.device, ip).attributed)
    });
    let (id, secret) = (crypto::random_id(), crypto::random_secret());
    let op = LinkOp::Exchange(Box::new(Exchange {
        code,
        install,
        token: TokenHash {
            id: id.clone(),
            hash: crypto::hex(&crypto::secret_hash(&secret)),
        },
        claimed,
        attributed,
    }));
    let l = match backend.device_link_write(write(op, Caller::Code, ip)).await {
        Ok(l) => l.ok_or_else(|| Problem::internal("the link vanished"))?,
        Err(p) if p.status == 401 => {
            failures.failed(ip, t)?;
            return Err(p);
        }
        Err(p) => return Err(p),
    };
    let name = backend
        .device_link_device(&l.link.device)
        .map(|d| super::gate::device_name(&d.name))
        .unwrap_or_default();
    let out = LinkToken {
        token: format!("tt_{id}_{secret}"),
        link: self_link(&l.link, &l.id, l.managed),
        device: SelfDeviceName { name },
    };
    Ok(no_store(StatusCode::OK, Json(out)))
}

/// REQ: API-908 (ADR-1223) - the addresses and pins of `all`, one of each member before a second of any. When one
/// member is checked by its chain, all are: a client with pins would refuse that one.
#[must_use]
pub fn join_addresses<'a>(all: impl IntoIterator<Item = &'a Addresses>) -> Addresses {
    let all: Vec<_> = all.into_iter().filter(|a| !a.api.is_empty()).collect();
    let mut out = Addresses::default();
    for i in 0..all.iter().map(|a| a.api.len()).max().unwrap_or(0) {
        for a in all.iter().filter_map(|a| a.api.get(i)) {
            if out.api.len() < 8 && !out.api.contains(a) {
                out.api.push(a.clone());
            }
        }
    }
    if all.iter().all(|a| !a.pins.is_empty()) {
        for p in all.iter().flat_map(|a| &a.pins) {
            if out.pins.len() < 16 && !out.pins.contains(p) {
                out.pins.push(p.clone());
            }
        }
    }
    out
}

fn or_null(v: Option<String>) -> serde_json::Value {
    v.map_or(serde_json::Value::Null, serde_json::Value::String)
}

/// This computer's own state (the app on the computer).
///
/// API-908. With the link token, over HTTPS. The state of the link, the device as the node knows it, whether
/// the node knows this call's address as the computer's, whether the computer used WrenDNS in the last
/// 15 to 20 minutes, and where the node is reached. It names no other device, address or list. While the
/// link waits or is being removed the answer is short. At most 12 calls a minute for each token.
#[utoipa::path(get, path = "/api/v1/self", tag = "auth",
    responses(
        (status = 200, body = SelfState, description = "The state of the link, and of the computer once the link is active."),
        (status = 401, body = Problem, description = "The token is not accepted. The answer never says why."),
        (status = 403, body = Problem, description = "Not a link token, or `insecure_transport`: over plain HTTP, and the link is ended."),
        (status = 429, body = Problem, description = "More than 12 calls in a minute; `Retry-After` says when."),
        (status = 503, body = Problem, description = "`reason: identities_stale`: this node has not heard from the primary."),
    ))]
pub(crate) async fn read_self(
    State((backend, auth, _)): State<OwnCtx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    let l = ext.get::<Linked>().ok_or_else(super::store::unknown)?;
    let device = l.link.device.clone();
    let name = backend
        .device_link_device(&device)
        .map(|d| super::gate::device_name(&d.name))
        .unwrap_or_default();
    let held = auth.links().held()?;
    let managed = held.rows.managed_reason(&l.id);
    // Until the primary has written them down: what the members say now.
    let at = if held.rows.members.is_empty() {
        backend.device_link_addresses().await
    } else {
        join_addresses(held.rows.members.values())
    };
    let mut out = SelfState {
        link: self_link(&l.link, &l.id, managed),
        device: SelfDevice { id: None, name },
        contracts: ["link", "blocked", "report"]
            .map(|c| (c.to_owned(), vec![1]))
            .into(),
        api_addresses: at.api,
        api_pins: at.pins,
        group: None,
        attribution: None,
        usage: None,
        resolvers: None,
        read: None,
        node: None,
    };
    if l.link.state == LinkState::Active {
        let ip = remote(&auth, &ext, &headers);
        let f = backend.device_link_self(device.clone(), ip).await;
        if f.matched && !backend.device_link_source(&device, ip).attributed {
            // Another member knows the address: this call is no finding.
            let last = super::rows::LastUse {
                at: now(),
                from: ip.to_string(),
                attributed: true,
            };
            auth.links().note_use(l, last, false);
        }
        let hidden = held.rows.names_hidden(&l.id);
        out.device.id = Some(device);
        out.group = Some(or_null(f.group));
        out.attribution = Some(SelfAttribution {
            matched: f.matched,
            by: if managed.is_some() {
                None
            } else {
                Some(or_null(f.by))
            },
        });
        out.usage = Some(SelfUsage {
            available: f.recent.is_ok(),
            reason: f.recent.err().map(str::to_owned),
            recent_query: f.recent.ok(),
        });
        out.resolvers = Some(
            f.resolvers
                .iter()
                .take(16)
                .map(ToString::to_string)
                .collect(),
        );
        out.read = Some(SelfRead {
            names: if hidden { "hidden" } else { "shown" }.to_owned(),
            names_reason: hidden.then(|| "shared_computer".to_owned()),
        });
        out.node = Some(f.node.chars().take(64).collect());
    }
    Ok(no_store(StatusCode::OK, Json(out)))
}

/// End this computer's own link (the app on the computer).
///
/// API-909, API-907. With the link token, over HTTPS. A managed link is ended by an administrator: here it
/// is accepted only once they started the removal. A repeat after success gets the common 401. Audited as
/// `device.link.revoke` by `device:<deviceId>/<linkId>`.
#[utoipa::path(delete, path = "/api/v1/self", tag = "auth",
    responses(
        (status = 204, description = "The link is over, and the token with it."),
        (status = 401, body = Problem, description = "The token is not accepted. The answer never says why."),
        (status = 403, body = Problem, description = "`managed_link`, or not a link token, or `insecure_transport`."),
        (status = 503, body = Problem, description = "`reason: primary_unreachable` or `identities_stale`."),
    ))]
pub(crate) async fn unlink_self(
    State((backend, auth, _)): State<OwnCtx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<StatusCode, Problem> {
    let l = ext.get::<Linked>().ok_or_else(super::store::unknown)?;
    let token = TokenOf::from(l);
    let caller = Caller::Device {
        name: device_actor(&token.device, &token.link),
    };
    let ip = remote(&auth, &ext, &headers);
    backend
        .device_link_write(write(LinkOp::Unlink { token }, caller, ip))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Report this computer's network side (the app on the computer).
///
/// DSC-922. With the link token, over HTTPS; also while the link waits for its confirmation. Replaces the
/// link's last report. The report is a claim: an administrator sees it marked as such, and it never becomes
/// a matcher, moves the device to another group or changes a DNS answer. Values are cleaned and cut, never
/// refused; only the size, the JSON, `schema` and the type of a member can refuse a report. At most one
/// report a minute for each link.
#[utoipa::path(put, path = "/api/v1/self/report", tag = "auth", request_body = super::report::DeviceReport,
    responses(
        (status = 204, description = "Kept as this link's last report."),
        (status = 400, body = Problem, description = "No JSON, another `schema`, or a member of a wrong type; `field` names it."),
        (status = 401, body = Problem, description = "The token is not accepted. The answer never says why."),
        (status = 403, body = Problem, description = "`link_not_active` with `reason: removing`; `forbidden` with `reason: install_conflict`; or not a link token, or `insecure_transport`."),
        (status = 413, body = Problem, description = "`too_large`: more than 16 KiB."),
        (status = 429, body = Problem, description = "A second report within a minute; `Retry-After` says when."),
        (status = 503, body = Problem, description = "`reason: primary_unreachable` or `identities_stale`."),
    ))]
pub(crate) async fn report_self(
    State((backend, auth, _)): State<OwnCtx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    req: Request,
) -> Result<StatusCode, Problem> {
    let l = ext.get::<Linked>().ok_or_else(super::store::unknown)?;
    let bytes = axum::body::to_bytes(req.into_body(), super::report::MAX_BODY)
        .await
        .map_err(|_| super::report::too_large())?;
    let report = Box::new(super::report::read(&bytes)?);
    let token = TokenOf::from(l);
    let caller = Caller::Device {
        name: device_actor(&token.device, &token.link),
    };
    let install = headers
        .get("wren-install-id")
        .and_then(|v| v.to_str().ok())
        .and_then(install_hash);
    let op = LinkOp::Report {
        token,
        install,
        report,
    };
    let ip = remote(&auth, &ext, &headers);
    backend.device_link_write(write(op, caller, ip)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// What a linked computer last reported.
///
/// DSC-922. For operators and administrators, on the local network. All of `claimed` is what the app on the
/// computer says; the node checks none of it and uses none of it as a matcher. The primary keeps the report,
/// so after a failover there is none until the computer reports again (within 6 hours).
#[utoipa::path(get, path = "/api/v1/clients/{id}/links/{link_id}/report", tag = "config",
    params(("id" = String, Path, description = "The device's registry ID, or its configured name."),
        ("link_id" = String, Path, description = "The link's ID.")),
    responses(
        (status = 200, body = super::report::DeviceLinkReport, description = "The last report, and the addresses reported in the last 7 days."),
        (status = 403, body = Problem, description = "Not an operator or administrator, an agent, or a call through the cloud."),
        (status = 404, body = Problem, description = "The device has no such link, or there is no report of it here."),
        (status = 503, body = Problem, description = "`reason: primary_unreachable`."),
    ))]
pub(crate) async fn read_device_link_report(
    State((backend, _)): State<Ctx>,
    Path((id, link)): Path<(String, String)>,
    ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    refuse_relayed(&ext, "reading what a linked computer reported")?;
    if reader(&principal(&ext)?) < Reader::Operator {
        return Err(Problem::new(
            Code::Forbidden,
            "what a linked computer reported is for operators and administrators",
        ));
    }
    let d = backend.device_link_device(&id).ok_or_else(no_device)?;
    let r = backend
        .device_link_report(d.id, link)
        .await?
        .ok_or_else(|| {
            Problem::not_found("there is no report of this link")
                .hint("After a change of the primary the computer reports again within 6 hours.")
        })?;
    Ok(no_store(StatusCode::OK, Json(super::report::view(r))))
}

/// REQ: API-907 (ADR-1123 point 6) - the hash of the code in a request that came over plain HTTP, if it
/// holds one.
#[must_use]
pub(crate) fn code_in(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    read_code(v.get("code")?).ok()
}

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;
