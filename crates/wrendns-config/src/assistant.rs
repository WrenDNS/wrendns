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
    /// the assistant on, Q10). Warning at 80 %, new calls refused at 100 %.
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
