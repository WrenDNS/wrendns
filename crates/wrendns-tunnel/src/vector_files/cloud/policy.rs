// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-922 (spec/14 §6.4) — the policy inside the vectors' cloud view: full bodies of revision 1,
//! made from the configuration's own types, and the check of a body as the table gives it. The
//! crate's `open_view` checks an entry only against its hash; what is in the bodies is the next step's,
//! which the vectors mark as `policy`.

use serde::Deserialize;
use serde_json::{Map, Value, json};
use wrendns_config::{
    BlockMode, Config, EdeKind, MatchKind, RuleAction, ScheduleAction, YoutubeRestrict,
};

use crate::cloud::CloudViewSigned;

/// RFC 8785: no spaces, members sorted by name. The bodies hold strings, whole numbers, booleans and
/// `null`, for which `serde_json` writes the canonical form itself.
pub(super) fn canonical(v: &Value) -> Vec<u8> {
    fn write(v: &Value, out: &mut String) {
        match v {
            Value::Object(m) => {
                let mut names: Vec<&String> = m.keys().collect();
                names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                out.push('{');
                for (i, n) in names.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&json!(n).to_string());
                    out.push(':');
                    write(&m[n], out);
                }
                out.push('}');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(x, out);
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut out = String::new();
    write(v, &mut out);
    out.into_bytes()
}

/// The configuration that the vectors' view is made from.
fn config() -> Config {
    toml::from_str(
        r#"
        [[group]]
        name = "default"
        [[group]]
        name = "kids"
        priority = 10
        lists = ["ads"]
        block_mode = "nxdomain"
        blocked_services = ["tiktok"]
        schedules = ["bedtime"]
        safe_search = true
        safe_search_engines = ["google"]
        rebinding_protection = true
        rewrite = [{ domain = "play.example", answer = "calm.example.net" }]
        [[rule]]
        id = "homework"
        action = "allow"
        domain = "school.example"
        [[schedule]]
        name = "bedtime"
        action = "block_all"
        window = [{ days = ["daily"], start = "21:00", end = "07:00" }]
        "#,
    )
    .expect("the vectors' configuration")
}

fn body(fields: &[(&str, Value)]) -> Value {
    Value::Object(
        fields
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect::<Map<_, _>>(),
    )
}

/// The entries of the view as (`kind`, `name`, body), in their order. `category_lists` of `kids` is
/// what the node's catalog resolved: one list of a category and one of none, as ad block's.
pub(super) fn entries() -> Vec<(&'static str, String, Value)> {
    let cfg = config();
    let mut out = vec![(
        "filter",
        "filter".to_owned(),
        body(&[("max_regexes", json!(cfg.filter.max_regexes))]),
    )];
    for g in &cfg.group {
        let categories = if g.name.as_str() == "kids" {
            json!([
                {"list": "cat-later", "category": "Betting"},
                {"list": "cat-none", "category": null},
            ])
        } else {
            json!([])
        };
        out.push((
            "group",
            g.name.to_string(),
            body(&[
                ("priority", json!(g.priority)),
                ("lists", json!(g.lists)),
                ("block_mode", json!(g.block_mode)),
                ("block_ips", json!(g.block_ips)),
                ("block_ttl", json!(g.block_ttl)),
                ("ede", json!(g.ede)),
                ("ede_text", json!(g.ede_text)),
                ("blocked_services", json!(g.blocked_services)),
                ("schedules", json!(g.schedules)),
                ("safe_search", json!(g.safe_search)),
                ("safe_search_engines", json!(g.safe_search_engines)),
                ("youtube_restrict", json!(g.youtube_restrict)),
                ("rebinding_protection", json!(g.rebinding_protection)),
                ("block_answer_ips", json!(g.block_answer_ips)),
                ("rewrite", json!(g.rewrite)),
                ("filter_aaaa", json!(g.filter_aaaa)),
                ("category_lists", categories),
            ]),
        ));
    }
    for r in &cfg.rule {
        out.push((
            "rule",
            r.id.to_string(),
            body(&[
                ("action", json!(r.action)),
                ("domain", json!(r.domain)),
                ("match", json!(r.match_kind)),
                ("devices", json!([format!("dev_{}", "0a".repeat(16))])),
                ("groups", json!(r.groups)),
                ("expires", json!(r.expires)),
            ]),
        ));
    }
    for s in &cfg.schedule {
        out.push((
            "schedule",
            s.name.to_string(),
            body(&[
                ("action", json!(s.action)),
                ("lists", json!(s.lists)),
                ("services", json!(s.services)),
                ("tz", json!("Europe/Berlin")),
                ("window", json!(s.window)),
            ]),
        ));
    }
    let s = &cfg.special;
    out.push((
        "special",
        "special".to_owned(),
        body(&[
            ("block_firefox_canary", json!(s.block_firefox_canary)),
            ("localhost", json!(s.localhost)),
            ("private_ptr_nxdomain", json!(s.private_ptr_nxdomain)),
            ("refuse_chaos", json!(s.refuse_chaos)),
            (
                "block_icloud_private_relay",
                json!(s.block_icloud_private_relay),
            ),
            ("single_label_nxdomain", json!(s.single_label_nxdomain)),
        ]),
    ));
    out
}

// The bodies of revision 1 as types: a value that the configuration cannot hold does not parse.

#[allow(dead_code)] // parsed, not read
#[derive(Deserialize)]
struct Rewrite {
    domain: String,
    answer: String,
}

#[derive(Deserialize)]
struct CategoryList {
    list: String,
    #[allow(dead_code)]
    category: Option<String>,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct Group {
    priority: i32,
    lists: Option<Vec<String>>,
    block_mode: BlockMode,
    block_ips: Vec<std::net::IpAddr>,
    block_ttl: u32,
    ede: EdeKind,
    ede_text: bool,
    blocked_services: Vec<String>,
    schedules: Vec<String>,
    safe_search: bool,
    safe_search_engines: Vec<String>,
    youtube_restrict: YoutubeRestrict,
    rebinding_protection: bool,
    block_answer_ips: Vec<wrendns_config::Cidr>,
    rewrite: Vec<Rewrite>,
    filter_aaaa: bool,
    category_lists: Vec<CategoryList>,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct Rule {
    action: RuleAction,
    domain: String,
    #[serde(rename = "match")]
    match_kind: MatchKind,
    devices: Vec<String>,
    groups: Vec<String>,
    expires: Option<String>,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct Schedule {
    action: ScheduleAction,
    lists: Vec<String>,
    services: Vec<String>,
    tz: String,
    window: Vec<wrendns_config::ScheduleWindow>,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct Special {
    block_firefox_canary: bool,
    localhost: bool,
    private_ptr_nxdomain: bool,
    refuse_chaos: bool,
    block_icloud_private_relay: bool,
    single_label_nxdomain: bool,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct Filter {
    max_regexes: u32,
}

/// The fields of `kind`'s body in revision 1.
fn fields(kind: &str) -> Vec<String> {
    entries()
        .into_iter()
        .find(|(k, _, _)| *k == kind)
        .and_then(|(_, _, b)| b.as_object().map(|m| m.keys().cloned().collect()))
        .unwrap_or_default()
}

/// The policy step for a view that `open_view` took: `accept`, `malformed` or `unsupported`.
pub(super) fn judge(v: &CloudViewSigned) -> &'static str {
    let mut lists_used: Vec<String> = Vec::new();
    for e in &v.entries {
        let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(&e.body) else {
            return "malformed";
        };
        let want = fields(&e.kind);
        if m.keys().any(|k| !want.contains(k)) {
            return "unsupported";
        }
        let all = want.iter().all(|k| m.contains_key(k));
        let b = Value::Object(m);
        if !all || canonical(&b) != e.body {
            return "malformed";
        }
        // serde takes a missing `category` for `null`: only the JSON itself tells them apart.
        let category_said = |c: &Value| match c.get("category") {
            Some(Value::Null) => true,
            Some(Value::String(s)) => !s.is_empty(),
            _ => false,
        };
        let categories = b.get("category_lists").and_then(Value::as_array);
        if !categories.is_none_or(|c| c.iter().all(category_said)) {
            return "malformed";
        }
        let typed = match e.kind.as_str() {
            "group" => match serde_json::from_value::<Group>(b) {
                Ok(g) => {
                    // An engine that the view's table does not hold would leave its names as they are.
                    let known = |id: &String| v.safe_search.iter().any(|e| e.id == *id);
                    if !g.safe_search_engines.iter().all(known) {
                        return "malformed";
                    }
                    lists_used.extend(g.category_lists.into_iter().map(|c| c.list));
                    lists_used.extend(g.lists.into_iter().flatten());
                    lists_used.extend(g.blocked_services.iter().map(|s| format!("svc-{s}")));
                    true
                }
                Err(_) => false,
            },
            "rule" => serde_json::from_value::<Rule>(b).is_ok(),
            "schedule" => match serde_json::from_value::<Schedule>(b) {
                Ok(s) => {
                    // As the node's validation: a schedule turns something on, at some time.
                    let empty = match s.action {
                        ScheduleAction::EnableLists => s.lists.is_empty(),
                        ScheduleAction::BlockServices => s.services.is_empty(),
                        ScheduleAction::BlockAll => false,
                    };
                    if empty || s.window.is_empty() {
                        return "malformed";
                    }
                    lists_used.extend(s.lists);
                    lists_used.extend(s.services.iter().map(|s| format!("svc-{s}")));
                    true
                }
                Err(_) => false,
            },
            "special" => serde_json::from_value::<Special>(b).is_ok(),
            _ => serde_json::from_value::<Filter>(b).is_ok(),
        };
        if !typed {
            return "malformed";
        }
    }
    // A list that the policy names and the view does not hold protects nobody, unseen.
    let held = |l: &String| v.lists.iter().any(|x| x.name == *l);
    if !lists_used.iter().all(held) {
        return "malformed";
    }
    "accept"
}
