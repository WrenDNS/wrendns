// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904, OPS-014 (T59.2; ADR-1149 decision 2 and its amendment; `docs/design/assistant.md`
//! sections 5, 6 and 9) - `[assistant]`, the troubleshooting assistant's shared settings.
//!
//! Off by default, and it cannot be switched on without a monthly cap: with no cap or no key no
//! task is spawned and no outbound connection is made (design section 3). The key itself is a
//! secret (`assistant.anthropic_key`), never a field here. `api_base` exists only in builds with
//! the `assistant-test` feature and accepts only a literal loopback address, so a release build
//! sends the key to the fixed host and nowhere else (design section 5 item 4).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The secret that holds the owner's Anthropic API key (design section 5).
pub const ANTHROPIC_KEY_SECRET: &str = "assistant.anthropic_key";

/// REQ: AGT-904 - the key gates apply to the trimmed, lower-cased secret name, so a padded or
/// case-changed name cannot slip past them (design section 5 item 1).
pub fn is_anthropic_key_name(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(ANTHROPIC_KEY_SECRET)
}

/// The prefix of the secret names reserved for the assistant (the key, and any later one).
pub const ASSISTANT_SECRET_PREFIX: &str = "assistant.";

/// REQ: AGT-904 (T59.2; design section 5 item 4) - a secret reserved for the assistant: its key
/// (and any name under `assistant.`), compared trimmed and case-folded. No `*_ref` credential
/// field may name one, and the secrets store gives one only to the assistant's own client, so the
/// key is only ever sent to the Anthropic API.
pub fn is_assistant_secret_name(name: &str) -> bool {
    let n = name.trim();
    is_anthropic_key_name(n)
        || n.get(..ASSISTANT_SECRET_PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(ASSISTANT_SECRET_PREFIX))
}

/// REQ: AGT-904 (T59.2; design section 9) - the floor of one call's worst-case reservation, in US
/// dollars, at a model's rates: a minimal prompt of [`FLOOR_PROMPT_TOKENS`] read twice (the
/// refusal fallback's second input pass) at the cache-write rate, and [`CALL_MAX_TOKENS`] of
/// output (twice for the month and the day, [`RESERVED_OUTPUT_PASSES`]). A budget or cap below it
/// refuses every call, so the settings refuse it. The node's price table must agree
/// (`agt_904_call_floor_matches_the_price_table` in the node crate).
pub const CALL_MAX_TOKENS: u64 = 16_000;
/// The smallest prompt a call carries (tool list, system prompt and a short message).
pub const FLOOR_PROMPT_TOKENS: u64 = 2_000;

/// The dearest rates the node may be billed, in US dollars per million tokens: the price table's
/// ceiling (cache write, output), at which the month and the day are reserved.
pub const CEILING_RATES_USD_PER_MTOK: (f64, f64) = (6.25, 25.0);
/// The dearest model a conversation may ask for (Claude Opus 5.5): its rates (cache write,
/// output), at which the conversation budget is checked.
pub const DEAREST_MODEL_RATES_USD_PER_MTOK: (f64, f64) = (5.0, 20.0);

/// How many times one call's output is reserved from the month and the day: a refusal mid-output
/// bills the first model's output, and the fallback model writes up to `max_tokens` again (design
/// section 4). The conversation budget counts one pass, at the requested model's price.
pub const RESERVED_OUTPUT_PASSES: u64 = 2;

/// One call's worst case at `(cache_write, output)` dollars per million tokens, with one output
/// pass: the conversation budget's floor at the dearest model a conversation asks for.
pub fn call_floor_usd(rates: (f64, f64)) -> f64 {
    floor_usd(rates, 1)
}

/// REQ: AGT-904 (T59.2; design section 9) - one call's reservation from the month and the day at
/// the price table's ceiling: the prompt read twice and [`CALL_MAX_TOKENS`] of output on
/// [`RESERVED_OUTPUT_PASSES`] passes ($0.825). A monthly cap or daily budget below it refuses
/// every call.
pub fn reservation_floor_usd() -> f64 {
    floor_usd(CEILING_RATES_USD_PER_MTOK, RESERVED_OUTPUT_PASSES)
}

fn floor_usd(rates: (f64, f64), output_passes: u64) -> f64 {
    // REQ: AGT-904 - token counts far below 2^52, exact in f64.
    #[allow(clippy::cast_precision_loss)]
    let (input, output) = (
        (2 * FLOOR_PROMPT_TOKENS) as f64,
        (output_passes * CALL_MAX_TOKENS) as f64,
    );
    (input * rates.0 + output * rates.1) / 1_000_000.0
}

/// The models the node can ask for (design section 4; prices in the node's price table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub enum AssistantModel {
    /// Claude Sonnet 5.5, the default.
    #[default]
    #[serde(rename = "claude-sonnet-5-5")]
    Sonnet55,
    /// Claude Opus 5.5, for hard cases.
    #[serde(rename = "claude-opus-5-5")]
    Opus55,
}

/// Every model a conversation may ask for.
pub const ALL_MODELS: [AssistantModel; 2] = [AssistantModel::Sonnet55, AssistantModel::Opus55];

impl AssistantModel {
    /// The model id the API takes.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Sonnet55 => "claude-sonnet-5-5",
            Self::Opus55 => "claude-opus-5-5",
        }
    }
}

/// `output_config.effort`, always sent explicitly (design section 4, Q9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AssistantEffort {
    Low,
    /// The default (Q9).
    #[default]
    Medium,
    High,
}

impl AssistantEffort {
    /// The word the API takes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// `[assistant]` (REQ: AGT-904; ADR-1149). Shared across a cluster; written only by the
/// configuration file and `PUT /api/v1/assistant/settings` (design section 11.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct AssistantConfig {
    /// On or off. It can be on only with `monthly_cap_usd` set; without the key it stays idle.
    pub enabled: bool,
    /// The default model of a new conversation.
    pub model: AssistantModel,
    /// The default effort of a new conversation.
    pub effort: AssistantEffort,
    /// The cluster's monthly spending cap in US dollars (no default: an admin sets one to switch
    /// the assistant on, Q10). Warning at 80 %, new calls refused at 100 %. Until the persisted
    /// cluster-wide ledger lands, caps are enforced per node in memory (each node may spend up to
    /// the cap and restarts reset its count).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_cap_usd: Option<f64>,
    /// One person's spending per day in US dollars. Unset: 20 % of the monthly cap (Q7).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daily_budget_usd: Option<f64>,
    /// One conversation's budget in US dollars (0.05 to 10, default 0.50).
    pub conversation_budget_usd: f64,
    /// Days a conversation is kept (0 to 90, default 30; never longer than the query log, Q4).
    pub retention_days: u32,
    /// Placeholders for device names and addresses by default (design section 7.3).
    pub pseudonymize: bool,
    /// Viewers may ask questions (never approve). Off by default (Q7).
    pub viewers: bool,
    /// REQ: AGT-904 - the model API's address, for the fake model server only: a literal
    /// loopback address (`http://127.0.0.1:PORT` or `http://[::1]:PORT`). Absent from release
    /// builds: without the `assistant-test` feature the field is unknown and refused.
    #[cfg(feature = "assistant-test")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_base: Option<String>,
}

impl Default for AssistantConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            model: AssistantModel::default(),
            effort: AssistantEffort::default(),
            monthly_cap_usd: None,
            daily_budget_usd: None,
            conversation_budget_usd: 0.5,
            retention_days: 30,
            pseudonymize: true,
            viewers: false,
            #[cfg(feature = "assistant-test")]
            api_base: None,
        }
    }
}

/// The largest monthly cap the node takes, in US dollars (a typo guard, not a policy).
pub const MAX_MONTHLY_CAP_USD: f64 = 10_000.0;

impl AssistantConfig {
    /// The per-person daily budget in effect: the setting, or 20 % of the monthly cap.
    pub fn daily_budget(&self) -> Option<f64> {
        self.daily_budget_usd
            .or_else(|| self.monthly_cap_usd.map(|c| c * 0.2))
    }

    /// The model API's address in this build: the fixed host, or a test build's loopback
    /// override.
    // REQ: AGT-904 - with the `assistant-test` feature the answer borrows `api_base`.
    #[allow(clippy::unnecessary_literal_bound)]
    pub fn api_base(&self) -> &str {
        #[cfg(feature = "assistant-test")]
        if let Some(b) = self.api_base.as_deref() {
            return b;
        }
        "https://api.anthropic.com"
    }

    /// Every problem with these settings, as `(field, reason)`; empty when they are valid.
    pub fn problems(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        let money = |v: f64| v.is_finite() && v >= 0.0;
        match self.monthly_cap_usd {
            Some(c) if !money(c) || c > MAX_MONTHLY_CAP_USD => out.push((
                "assistant.monthly_cap_usd",
                format!("from 0 to {MAX_MONTHLY_CAP_USD} US dollars"),
            )),
            None if self.enabled => out.push((
                "assistant.monthly_cap_usd",
                "a monthly cap is needed to switch the assistant on".to_owned(),
            )),
            _ => {}
        }
        if let Some(d) = self.daily_budget_usd {
            let cap = self.monthly_cap_usd.unwrap_or(MAX_MONTHLY_CAP_USD);
            if !money(d) || d > cap {
                out.push((
                    "assistant.daily_budget_usd",
                    "from 0 to the monthly cap".to_owned(),
                ));
            }
        }
        if !(0.05..=10.0).contains(&self.conversation_budget_usd) {
            out.push((
                "assistant.conversation_budget_usd",
                "from 0.05 to 10 US dollars".to_owned(),
            ));
        }
        // REQ: AGT-904 (T59.2; design section 9) - with the assistant on, every budget must hold
        // at least one call's worst-case reservation, or every call would be refused.
        if self.enabled {
            let mut floors = Vec::new();
            self.floor_problems(&mut floors);
            for f in floors {
                if !out.iter().any(|(k, _)| *k == f.0) {
                    out.push(f);
                }
            }
        }
        if self.retention_days > 90 {
            out.push(("assistant.retention_days", "from 0 to 90".to_owned()));
        }
        #[cfg(feature = "assistant-test")]
        if let Some(b) = self.api_base.as_deref()
            && let Err(e) = loopback_base(b)
        {
            out.push(("assistant.api_base", e));
        }
        out
    }
}

impl AssistantConfig {
    fn floor_problems(&self, out: &mut Vec<(&'static str, String)>) {
        let at_ceiling = reservation_floor_usd();
        let per_conversation = call_floor_usd(DEAREST_MODEL_RATES_USD_PER_MTOK);
        if let Some(c) = self.monthly_cap_usd
            && c < at_ceiling
        {
            out.push((
                "assistant.monthly_cap_usd",
                format!(
                    "at least ${at_ceiling:.3}: one call reserves up to that (16,000 output tokens on each of a refusal fallback's two attempts, at the dearest rate), so a smaller cap refuses every call"
                ),
            ));
        }
        if let Some(d) = self.daily_budget()
            && d < at_ceiling
            && self.monthly_cap_usd.is_some_and(|c| c >= at_ceiling)
        {
            let why = if self.daily_budget_usd.is_some() {
                format!(
                    "at least ${at_ceiling:.3}: one call reserves up to that, so a smaller daily budget refuses every call"
                )
            } else {
                format!(
                    "the default daily budget (20 % of the monthly cap, ${d:.2}) is below one call's reservation of ${at_ceiling:.3}: set a daily budget of at least that, or a monthly cap of at least ${:.3}",
                    at_ceiling * 5.0
                )
            };
            out.push(("assistant.daily_budget_usd", why));
        }
        if self.conversation_budget_usd < per_conversation {
            out.push((
                "assistant.conversation_budget_usd",
                format!(
                    "at least ${per_conversation:.2}: one call on claude-opus-5-5 reserves up to that, so a smaller budget refuses every call"
                ),
            ));
        }
    }
}

/// REQ: AGT-904 (design section 5 item 4) - a test build's `api_base`: `http://` and a literal
/// loopback address with a port, nothing else (no name, no path, no user part). Returns the
/// address and port.
pub fn loopback_base(base: &str) -> Result<std::net::SocketAddr, String> {
    let bad = || {
        "only http://127.0.0.1:PORT or http://[::1]:PORT (a literal loopback address)".to_owned()
    };
    let rest = base.strip_prefix("http://").ok_or_else(bad)?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let addr: std::net::SocketAddr = rest.parse().map_err(|_| bad())?;
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return Err(bad());
    }
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agt_904_off_by_default_and_on_needs_a_cap() {
        let c = AssistantConfig::default();
        assert!(!c.enabled);
        assert_eq!(c.problems(), Vec::<(&str, String)>::new());
        let on = AssistantConfig {
            enabled: true,
            ..AssistantConfig::default()
        };
        assert_eq!(on.problems()[0].0, "assistant.monthly_cap_usd");
        let capped = AssistantConfig {
            monthly_cap_usd: Some(20.0),
            ..on
        };
        assert_eq!(capped.problems(), Vec::<(&str, String)>::new());
        assert_eq!(capped.daily_budget(), Some(4.0));
        assert_eq!(capped.api_base(), "https://api.anthropic.com");
    }

    #[test]
    fn agt_904_ranges() {
        let c = AssistantConfig {
            monthly_cap_usd: Some(f64::NAN),
            daily_budget_usd: Some(-1.0),
            conversation_budget_usd: 0.01,
            retention_days: 91,
            ..AssistantConfig::default()
        };
        let fields: Vec<_> = c.problems().into_iter().map(|p| p.0).collect();
        assert_eq!(
            fields,
            [
                "assistant.monthly_cap_usd",
                "assistant.daily_budget_usd",
                "assistant.conversation_budget_usd",
                "assistant.retention_days"
            ]
        );
        let over = AssistantConfig {
            monthly_cap_usd: Some(10.0),
            daily_budget_usd: Some(11.0),
            ..AssistantConfig::default()
        };
        assert_eq!(over.problems()[0].0, "assistant.daily_budget_usd");
    }

    #[test]
    fn agt_904_budgets_below_one_call_are_refused_when_on() {
        let on = |cap: f64, day: Option<f64>, conv: f64| AssistantConfig {
            enabled: true,
            monthly_cap_usd: Some(cap),
            daily_budget_usd: day,
            conversation_budget_usd: conv,
            ..AssistantConfig::default()
        };
        let fields =
            |c: AssistantConfig| -> Vec<&str> { c.problems().into_iter().map(|p| p.0).collect() };
        // One call's reservation from the month and the day: 4,000 input tokens at $6.25 and
        // 2 x 16,000 output (a refusal fallback's two attempts) at $25 per million = $0.825.
        assert!((reservation_floor_usd() - 0.825).abs() < 1e-9);
        assert!((call_floor_usd(CEILING_RATES_USD_PER_MTOK) - 0.425).abs() < 1e-9);
        assert!((call_floor_usd(DEAREST_MODEL_RATES_USD_PER_MTOK) - 0.34).abs() < 1e-9);
        // The review's cases: a $0.10 conversation budget, a $2 cap (daily default $0.40).
        assert_eq!(
            fields(on(20.0, None, 0.10)),
            ["assistant.conversation_budget_usd"]
        );
        let two = on(2.0, None, 0.5).problems();
        assert_eq!(two.len(), 1);
        assert_eq!(two[0].0, "assistant.daily_budget_usd");
        assert!(two[0].1.contains("20 %"), "{}", two[0].1);
        assert_eq!(fields(on(0.30, None, 0.5)), ["assistant.monthly_cap_usd"]);
        assert_eq!(fields(on(0.80, None, 0.5)), ["assistant.monthly_cap_usd"]);
        assert_eq!(
            fields(on(20.0, Some(0.8), 0.5)),
            ["assistant.daily_budget_usd"]
        );
        // Enough for one call everywhere: accepted (the default $0.50 conversation budget too).
        assert_eq!(on(4.2, None, 0.5).problems(), Vec::<(&str, String)>::new());
        assert_eq!(
            fields(on(4.0, None, 0.5)),
            ["assistant.daily_budget_usd"],
            "a $4 cap's default day ($0.80) is under one reservation"
        );
        assert_eq!(
            on(1.0, Some(0.83), 0.34).problems(),
            Vec::<(&str, String)>::new()
        );
        // Off, the floors don't apply (the stored values do nothing).
        let off = AssistantConfig {
            enabled: false,
            ..on(0.3, None, 0.1)
        };
        assert_eq!(off.problems(), Vec::<(&str, String)>::new());
    }

    #[test]
    fn agt_904_assistant_secret_names_are_reserved() {
        for n in [
            "assistant.anthropic_key",
            " Assistant.Anthropic_KEY ",
            "assistant.other",
            "ASSISTANT.x",
        ] {
            assert!(is_assistant_secret_name(n), "{n}");
        }
        for n in [
            "assistant",
            "assistants.key",
            "unifi",
            "my.assistant.key",
            "",
        ] {
            assert!(!is_assistant_secret_name(n), "{n}");
        }
    }

    #[test]
    fn agt_904_key_name_is_trimmed_and_case_folded() {
        assert!(is_anthropic_key_name("assistant.anthropic_key"));
        assert!(is_anthropic_key_name(" Assistant.Anthropic_KEY \t"));
        assert!(!is_anthropic_key_name("assistant.anthropic_key2"));
        assert!(!is_anthropic_key_name("assistant"));
    }

    #[test]
    fn agt_904_api_base_only_literal_loopback() {
        assert!(loopback_base("http://127.0.0.1:8080").is_ok());
        assert!(loopback_base("http://[::1]:9/").is_ok());
        for bad in [
            "https://127.0.0.1:8080",
            "http://localhost:8080",
            "http://10.0.0.1:80",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:80/v1",
            "http://user@127.0.0.1:80",
            "http://api.anthropic.com:443",
        ] {
            assert!(loopback_base(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn agt_904_toml_round_trip_and_unknown_fields() {
        let c: AssistantConfig = toml::from_str(
            "enabled = true\nmodel = \"claude-opus-5-5\"\neffort = \"high\"\nmonthly_cap_usd = 25.0\n",
        )
        .unwrap();
        assert_eq!(c.model, AssistantModel::Opus55);
        assert_eq!(c.effort.as_str(), "high");
        assert!(toml::from_str::<AssistantConfig>("anthropic_key = \"x\"").is_err());
        assert!(toml::from_str::<AssistantConfig>("model = \"claude-3\"").is_err());
    }

    #[cfg(not(feature = "assistant-test"))]
    #[test]
    fn agt_904_release_build_has_no_api_base() {
        let e = toml::from_str::<AssistantConfig>("api_base = \"http://127.0.0.1:9\"");
        assert!(
            e.is_err(),
            "api_base must be an unknown field without the test feature"
        );
    }
}
