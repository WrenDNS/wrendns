// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-909, AGT-001 (T42.8; ADR-1123 point 2) - a device's links as the MCP tool `list_device_links` gives
//! them.
//!
//! Only what is named here leaves: a field that the list of links gets later stays out until somebody adds
//! it here. The rule holds for every caller. An administrator's own token also calls tools, and what a
//! computer claims about itself or where it was is not for a model's context.

use serde_json::{Map, Value, json};

use super::gate::device_name;

/// Times of a link: none of them says where a computer was.
const TIMES: [&str; 9] = [
    "createdAt",
    "codeExpiresAt",
    "linkedAt",
    "lapsesAt",
    "endsAt",
    "removalEndsAt",
    "lastUsedAt",
    // When the app last reported, which a viewer sees too; nothing of the report.
    "reportedAt",
    "endedAt",
];
const STATES: [&str; 5] = ["offered", "pending", "active", "removing", "ended"];

/// `links`, the answer of `GET /api/v1/clients/{id}/links`, cut to IDs, labels, states, times, counts and the
/// fingerprint of a link that an administrator confirmed.
#[must_use]
pub fn for_agents(links: &Value) -> Value {
    let all = links["links"].as_array().map_or(&[][..], Vec::as_slice);
    let count = |s: &str| all.iter().filter(|l| l["state"] == s).count();
    let counts: Map<String, Value> = STATES
        .iter()
        .map(|s| ((*s).to_owned(), count(s).into()))
        .collect();
    json!({
        "id": links["id"],
        "name": text(&links["name"]),
        "links": all.iter().map(one).collect::<Vec<_>>(),
        "counts": counts,
        "conflicts": links["conflicts"].as_array().map_or(0, Vec::len),
        "max": links["max"],
    })
}

/// A label, as any text of a device that reaches a model (DSC-015).
fn text(v: &Value) -> Value {
    v.as_str().map_or(Value::Null, |s| device_name(s).into())
}

fn one(l: &Value) -> Value {
    let state = l["state"].as_str().filter(|s| STATES.contains(s));
    let mut out = Map::new();
    out.insert("id".into(), l["id"].clone());
    out.insert("label".into(), text(&l["label"]));
    out.insert("state".into(), state.into());
    for t in TIMES {
        if let Some(v) = l.get(t).filter(|v| v.is_string()) {
            out.insert(t.into(), v.clone());
        }
    }
    // A link that waits is confirmed with the fingerprint from the computer's screen, and from nowhere else.
    if let Some(f) = l.get("fingerprint").filter(|f| f.is_string())
        && matches!(state, Some("active" | "removing"))
    {
        out.insert("fingerprint".into(), f.clone());
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ: DOC-006 (T42.9 AC 1) - the administrator's page names every route, finding and setting of device links, so
    // one that is added is written about too.
    #[test]
    fn doc_006_the_link_page_names_every_route_and_finding() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
        let page = std::fs::read_to_string(root.join("device-link.md")).unwrap();
        let api = std::fs::read_to_string(root.join("api/openapi.json")).unwrap();
        let api: Value = serde_json::from_str(&api).unwrap();
        let ours = |p: &str| {
            let of = |x: &str| {
                p.strip_prefix(x)
                    .is_some_and(|r| r.is_empty() || r.starts_with('/'))
            };
            of("/api/v1/clients/{id}/links") || of("/api/v1/self") || of("/api/v1/auth/link")
        };
        let mut seen = 0;
        for (path, methods) in api["paths"].as_object().unwrap() {
            if path.starts_with("/api/v1/api-key") {
                assert!(page.contains(&format!("`{path}`")), "{path}");
            }
            for m in methods.as_object().unwrap().keys().filter(|_| ours(path)) {
                let named = format!("| `{} {path}` |", m.to_uppercase());
                assert!(page.contains(&named), "{named}");
                seen += 1;
            }
        }
        assert_eq!(seen, 15);
        let findings = &api["components"]["schemas"]["DeviceLinkFinding"];
        let words = findings["enum"].as_array().into_iter().flatten().chain(
            findings["oneOf"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|x| x["enum"].as_array().into_iter().flatten()),
        );
        let words: Vec<&str> = words.filter_map(Value::as_str).collect();
        assert_eq!(words.len(), 9, "{findings}");
        for f in words {
            assert!(page.contains(&format!("| `{f}` |")), "{f}");
        }
        for setting in [
            "[api] tls",
            "public_url",
            "trusted_proxies",
            "`resolvers`",
            "`display_name`",
            "`fixed`",
            "`showNames`",
            "`userMayStopDns`",
            "`sharedUse`",
            "`childUse`",
            "`list_device_links`",
            "wrendns_device_app_requests_total",
            // The buttons that confirm a link, and that settle an end under Conflicts either way.
            "choose **Confirm the link**",
            "**End it now**",
            "**Keep the link…**, then **Keep the link working**",
        ] {
            assert!(page.contains(setting), "{setting}");
        }
    }

    // REQ: API-909, AGT-001 (T42.8) - the tool says all that a link can do, so an agent does not answer that a
    // linked computer can only read.
    #[test]
    fn agt_001_the_tool_says_what_a_link_can_do() {
        let tools = crate::mcp::catalog();
        let tool = tools
            .as_array()
            .into_iter()
            .flatten()
            .find(|t| t["name"] == "list_device_links");
        let said = tool.and_then(|t| t["description"].as_str()).unwrap();
        for can in [
            "read the computer's own state and its own recent blocks",
            "report what the computer's network side looks like",
            "end its own link when it is not managed",
        ] {
            assert!(said.contains(can), "{can}: {said}");
        }
    }

    // REQ: API-909, AGT-001 (AC 1, 2) - exactly the fields that are named, whatever the list holds.
    #[test]
    fn api_909_only_the_named_fields_leave() {
        let made = "2026-12-26T00:00:00Z";
        let link = |state: &str| {
            json!({
                "id": "ln_1", "label": "Sam\u{202e}'s\u{7} account", "state": state,
                "createdAt": "2026-12-26T00:00:00Z", "endsAt": null, "fingerprint": "PLANTED-F",
                "claimed": { "osAccount": "PLANTED" }, "lastSource": "PLANTED", "sources": ["PLANTED"],
                "offeredMatcher": "PLANTED", "findings": ["PLANTED"], "reportedAt": made, "reportConflicts": ["PLANTED"], "later": "PLANTED",
            })
        };
        let all = ["offered", "pending", "active", "active", "new_state"].map(link);
        let out = for_agents(&json!({
            "id": "dev_1", "name": "Sam's pc", "links": all, "later": "PLANTED",
            "conflicts": [{ "label": "PLANTED" }], "max": 8, "sharedUse": true,
        }));
        let said = |state: Value| json!({ "id": "ln_1", "label": "Sam's account", "state": state, "createdAt": made, "reportedAt": made });
        let mut active = said(json!("active"));
        active["fingerprint"] = json!("PLANTED-F");
        assert_eq!(
            out,
            json!({
                "id": "dev_1", "name": "Sam's pc",
                "links": [said(json!("offered")), said(json!("pending")), active, active, said(Value::Null)],
                "counts": { "offered": 1, "pending": 1, "active": 2, "removing": 0, "ended": 0 },
                "conflicts": 1, "max": 8,
            })
        );
    }
}
