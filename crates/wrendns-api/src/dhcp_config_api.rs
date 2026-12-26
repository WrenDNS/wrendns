// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905, CLU-903, DSC-919 (T51.3, T51.9, ADR-1132) - the reads of the DHCP
//! configuration: the pools and the reservations in effect, each with where it comes from. Writes
//! (`PUT` and `DELETE /api/v1/dhcp/pools/{name}` and `/api/v1/dhcp/reservations/{mac}`) are in
//! `config_api`, admin only (reservations may also be planned by an admin-owned agent with
//! `config:write:dhcp`; pools never), audited as `dhcp.pool.create|update|delete` and
//! `dhcp.reservation.create|update|delete`. A reservation never changes a client's group or writes
//! the CMDB.

use axum::Json;
use axum::extract::{Path, State};
use axum::routing::get;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::Shared;
use crate::problem::Problem;

/// The fields of one `[[dhcp.pool]]` (also the body of `PUT /api/v1/dhcp/pools/{name}`: the name
/// comes from the path). Addresses are IPv4 strings; times are seconds.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct DhcpPoolBody {
    /// The pool's name (the path's, on a write).
    #[serde(default)]
    pub name: String,
    /// The network as an IPv4 CIDR (`192.0.2.0/24`), prefix 8 to 30.
    pub network: String,
    /// The first address handed out.
    pub range_start: String,
    /// The last address handed out.
    pub range_end: String,
    /// The default router (option 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<String>,
    /// DNS servers (option 6); empty: the serving nodes' own addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    /// The domain name (option 15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// The domain search list (option 119).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub search: Vec<String>,
    /// NTP servers (option 42).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ntp: Vec<String>,
    /// The lease time in seconds, 60 to 2592000; default 86400.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_time_secs: Option<u32>,
    /// The renewal time T1 in seconds (option 58).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t1_secs: Option<u32>,
    /// The rebinding time T2 in seconds (option 59).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t2_secs: Option<u32>,
    /// The maximum client lead time in seconds, 300 to 86400; default 900.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mclt_secs: Option<u32>,
    /// The longest lease time before the last time it was lowered. Set by the system in the same
    /// change that lowers `lease_time_secs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_lease_time_secs: Option<u32>,
    /// The MCLT before the last time it was lowered, set the same way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_mclt_secs: Option<u32>,
    /// Addresses inside the range never handed out: `192.0.2.5` or `192.0.2.10-192.0.2.20`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<String>,
    /// The least listen-only time in seconds before the switch-on is offered, 600 to 86400.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_only_min_secs: Option<u32>,
    /// REQ: OPS-008 (T51.8) — relay agent IPv4 addresses or IPv4 CIDRs (`giaddr` match).
    /// Empty means direct LAN only; non-empty means relayed pool matched by `giaddr`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_agents: Vec<String>,
    /// REQ: OPS-906 (T52.2) — network boot: one entry per client type. Empty: no boot fields are
    /// sent. A device that does not ask to boot gets the same reply with and without entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boot: Vec<DhcpBootBody>,
    /// REQ: OPS-907 (T52.3) — options for devices of a named vendor class. Empty: none are sent.
    /// No other device's reply changes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vendor: Vec<DhcpVendorBody>,
}

/// What devices of one vendor class are told: `controller` or `sub_options` (option 43),
/// `tftp_name` (66), `tftp_servers` (150); at least one of them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DhcpVendorBody {
    /// Matches a device whose option 60 starts with it (case matters; the longest match wins). At
    /// most 64 characters, each class once in a pool.
    pub class: String,
    /// A UniFi controller's IPv4 address (option 43, sub-option 1). Not with `sub_options`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller: Option<String>,
    /// The sub-options of option 43, at most 16 and 255 bytes in all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sub_options: Vec<DhcpSubOptionBody>,
    /// The TFTP server name (option 66).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tftp_name: Option<String>,
    /// The TFTP server addresses (option 150), at most 4.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tftp_servers: Vec<String>,
}

/// One sub-option of option 43: a code (1 to 254) and exactly one typed value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DhcpSubOptionBody {
    /// The code, each once in an entry.
    pub code: u8,
    /// IPv4 addresses, at most 8.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4: Vec<String>,
    /// Text, at most 64 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// A number of one byte.
    #[serde(default, rename = "u8", skip_serializing_if = "Option::is_none")]
    pub u8_value: Option<u8>,
    /// A number of two bytes.
    #[serde(default, rename = "u16", skip_serializing_if = "Option::is_none")]
    pub u16_value: Option<u16>,
    /// A number of four bytes.
    #[serde(default, rename = "u32", skip_serializing_if = "Option::is_none")]
    pub u32_value: Option<u32>,
}

/// What one kind of network boot client is told: `server` and `file`, or `url`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DhcpBootBody {
    /// `bios`, `uefi-x86`, `uefi-x64`, `uefi-arm64`, `http-x64`, `http-arm64` or `ipxe`; each at most
    /// once in a pool.
    pub client: String,
    /// The TFTP server's IPv4 address, with `file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// The file name on `server`, at most 127 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The boot URL instead of `server` and `file` (the `http` types and `ipxe`), at most 255
    /// characters, with no user name or password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// One pool in effect.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpPoolEntry {
    /// The pool, with the defaults filled in.
    pub pool: DhcpPoolBody,
    /// `file` (the config files define it: read-only here, shown as set by file) or `api`.
    pub source: String,
    /// True when the config files define the pool.
    pub set_by_file: bool,
}

/// The pools (`GET /api/v1/dhcp/pools`) and the section's switches.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpPoolList {
    /// `[dhcp] enabled`: whether DHCPv4 may run in this cluster (opt-in, off by default).
    pub enabled: bool,
    /// `[dhcp] eligible_nodes` (empty: this node).
    pub eligible_nodes: Vec<String>,
    /// True when the config files set `enabled` or `eligible_nodes`.
    pub switches_set_by_file: bool,
    /// The pools.
    pub items: Vec<DhcpPoolEntry>,
}

/// The fields of one `[[dhcp.reservation]]` (also the body of `PUT /api/v1/dhcp/reservations/{mac}`:
/// the MAC comes from the path).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct DhcpReservationBody {
    /// The MAC, lowercase with colons (the path's, on a write).
    #[serde(default)]
    pub mac: String,
    /// The address, inside a pool's network.
    pub ip: String,
    /// The host name the device is told (option 12): one DNS label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// The `[[client]]` this belongs to, by its id. A link only: it changes no group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// A note for people, at most 128 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One reservation in effect.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpReservationEntry {
    /// The reservation.
    pub reservation: DhcpReservationBody,
    /// `file` or `api`.
    pub source: String,
    /// True when the config files define the reservation.
    pub set_by_file: bool,
    /// The name of the `[[client]]` the link points at, when it exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
}

/// The reservations (`GET /api/v1/dhcp/reservations`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpReservationList {
    /// The reservations.
    pub items: Vec<DhcpReservationEntry>,
}

/// The read routes (viewers and up; agents need `dhcp:read`).
pub(crate) fn read_routes(backend: Shared) -> axum::Router {
    axum::Router::new()
        .route("/api/v1/dhcp/pools", get(list_dhcp_pools))
        .route("/api/v1/dhcp/pools/{name}", get(get_dhcp_pool))
        .route("/api/v1/dhcp/reservations", get(list_dhcp_reservations))
        .route("/api/v1/dhcp/reservations/{mac}", get(get_dhcp_reservation))
        .with_state(backend)
}

/// The DHCP pools in effect.
///
/// OPS-008 (T51.3, T51.8, ADR-1132). Each pool with the defaults filled in and where it comes from
/// (the config files, which win and are read-only here, or the API). Also the section's switches.
#[utoipa::path(get, path = "/api/v1/dhcp/pools", tag = "dhcp",
    responses((status = 200, body = DhcpPoolList, description = "The pools.")))]
pub(crate) async fn list_dhcp_pools(State(b): State<Shared>) -> Json<DhcpPoolList> {
    let b = crate::request_backend(&b);
    Json(
        tokio::task::spawn_blocking(move || b.dhcp_pools())
            .await
            .unwrap_or_default(),
    )
}

/// One DHCP pool.
///
/// OPS-008 (T51.3). The same entry `GET /api/v1/dhcp/pools` lists.
#[utoipa::path(get, path = "/api/v1/dhcp/pools/{name}", tag = "dhcp",
    params(("name" = String, Path, description = "The pool's name.")),
    responses(
        (status = 200, body = DhcpPoolEntry, description = "The pool."),
        (status = 404, body = Problem, description = "No such pool."),
    ))]
pub(crate) async fn get_dhcp_pool(
    State(b): State<Shared>,
    Path(name): Path<String>,
) -> Result<Json<DhcpPoolEntry>, Problem> {
    let b = crate::request_backend(&b);
    let list = tokio::task::spawn_blocking(move || b.dhcp_pools())
        .await
        .unwrap_or_default();
    list.items
        .into_iter()
        .find(|p| p.pool.name == name)
        .map(Json)
        .ok_or_else(|| Problem::not_found(format!("no DHCP pool `{name}`")))
}

/// The DHCP reservations in effect.
///
/// OPS-008, DSC-919 (T51.3). Each reservation (MAC, address, host name, the `[[client]]` it is linked
/// to) and where it comes from. A reservation never changes a client's group and never writes the
/// CMDB.
#[utoipa::path(get, path = "/api/v1/dhcp/reservations", tag = "dhcp",
    responses((status = 200, body = DhcpReservationList, description = "The reservations.")))]
pub(crate) async fn list_dhcp_reservations(State(b): State<Shared>) -> Json<DhcpReservationList> {
    let b = crate::request_backend(&b);
    Json(
        tokio::task::spawn_blocking(move || b.dhcp_reservations())
            .await
            .unwrap_or_default(),
    )
}

/// One DHCP reservation.
///
/// OPS-008, DSC-919 (T51.3). The same entry `GET /api/v1/dhcp/reservations` lists; the path is the
/// MAC (any case, colons or hyphens).
#[utoipa::path(get, path = "/api/v1/dhcp/reservations/{mac}", tag = "dhcp",
    params(("mac" = String, Path, description = "The MAC address.")),
    responses(
        (status = 200, body = DhcpReservationEntry, description = "The reservation."),
        (status = 404, body = Problem, description = "No such reservation."),
    ))]
pub(crate) async fn get_dhcp_reservation(
    State(b): State<Shared>,
    Path(mac): Path<String>,
) -> Result<Json<DhcpReservationEntry>, Problem> {
    let want = mac.trim().to_ascii_lowercase().replace('-', ":");
    let b = crate::request_backend(&b);
    let list = tokio::task::spawn_blocking(move || b.dhcp_reservations())
        .await
        .unwrap_or_default();
    list.items
        .into_iter()
        .find(|r| r.reservation.mac == want)
        .map(Json)
        .ok_or_else(|| Problem::not_found(format!("no DHCP reservation for `{mac}`")))
}
