// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-908, API-902 (T52.5, ADR-1210) - the guarded switch for DHCPv6 answers
//! (`dhcp-v6-serve`), separate from DHCPv4's. An answer changes the DNS servers of every device that
//! asks, so it is refused for every reason of [`crate::dhcp6_answer::refusals`]; the listener judges
//! the same reasons again after every start.

use serde_json::{Value, json};
use wrendns_api::guarded::GuardedCheck;
use wrendns_api::problem::{Code, Problem};
use wrendns_config::Config;

use super::dhcp::parse_serve;
use super::engine::{Applier, CheckCx, Checked};
use crate::dhcp6_answer::{listen_min_ms, refusals};

pub(crate) struct DhcpV6Serve;

impl Applier for DhcpV6Serve {
    fn current(&self, cfg: &Config) -> Value {
        json!({"serve": cfg.node.dhcp_v6_serve})
    }

    fn overlay(&self, cfg: &mut Config, value: &Value) {
        if let Ok(serve) = parse_serve(value) {
            cfg.node.dhcp_v6_serve = serve;
        }
    }

    fn check(&self, cx: &CheckCx<'_>) -> Result<Checked, Problem> {
        if !parse_serve(cx.value)? {
            return Ok(Checked {
                effect: format!(
                    "Stops DHCPv6 answers on {}; it goes on listening. Devices keep the settings they have until they ask again.",
                    cx.node
                ),
                ..Checked::default()
            });
        }
        if !cx.cfg.dhcp.v6.enabled {
            return Err(Problem::new(
                Code::InvalidConfig,
                "cannot switch DHCPv6 answers on while `[dhcp.v6] enabled` is false",
            ));
        }
        let view = cx.host.dhcp6_guard(cx.cfg);
        // Always as a new start: a node that answers already is judged by the listener.
        let why = refusals(&view, listen_min_ms(), false);
        if !why.is_empty() {
            let text: Vec<String> = why.iter().map(ToString::to_string).collect();
            return Err(Problem::new(
                Code::InvalidConfig,
                format!("DHCPv6 answers refused: {}", text.join("; ")),
            ));
        }

        let mut warnings = vec![
            "A DHCPv6 server that gives settings only is not seen by listening. Use Check now first."
                .to_owned(),
        ];
        for (link, _) in view.dns.iter().filter(|(_, d)| d.is_empty()) {
            warnings.push(format!(
                "Devices on {link} get no answer: this node has no stable address there that its DNS answers on."
            ));
        }
        for (link, flag) in view.router_flags.iter().filter(|(_, f)| *f != "set") {
            warnings.push(if *flag == "not_set" {
                format!("On {link} the router does not tell devices to ask for DHCPv6 settings, so they will not ask.")
            } else {
                format!("On {link} it is not known whether the router tells devices to ask for DHCPv6 settings.")
            });
        }
        let given: Vec<String> = view
            .dns
            .iter()
            .filter(|(_, d)| !d.is_empty())
            .map(|(link, d)| {
                let list: Vec<String> = d.iter().map(ToString::to_string).collect();
                format!("{link}: {}", list.join(", "))
            })
            .collect();
        Ok(Checked {
            effect: format!(
                "{} answers DHCPv6 information requests while it is the active node. Devices that ask get these DNS servers: {}. No device gets an address.",
                cx.node,
                given.join("; ")
            ),
            warnings,
            checks: vec![GuardedCheck {
                name: "listen-only".to_owned(),
                ok: true,
                detail: "The node listened for at least 10 minutes and saw no other DHCPv6 server."
                    .to_owned(),
            }],
            weakening: true,
            ..Checked::default()
        })
    }
}
