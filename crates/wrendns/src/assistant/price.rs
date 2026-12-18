// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904 (T59.2; ADR-1149 decision 2; design sections 4 and 9) - the price table in the
//! binary, the cost of a response from its `usage`, and the worst case reserved before a call.
//!
//! Money is counted in nano-dollars (10^-9 US dollar) as `u64`: the cheapest rate in the table is
//! a whole number of nano-dollars per token, and a month of the largest cap fits many times over.
//! Prices are from Anthropic's Pricing page, checked on [`CHECKED`] (T59.1).

use serde::{Deserialize, Serialize};

/// Nano-dollars per US dollar.
pub(crate) const NANO: u64 = 1_000_000_000;

/// The day the table was checked against the Pricing page (design section 4, T59.1).
pub(crate) const CHECKED: &str = "2026-12-18";

/// A table older than this many days shows a notice (design section 9).
pub(crate) const STALE_AFTER_DAYS: i64 = 180;

/// One model's rates, in nano-dollars per token (equal to US dollars per million tokens times
/// 1,000).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Price {
    pub model: &'static str,
    pub input: u64,
    /// A write to the 5-minute cache (1.25 times input).
    pub cache_write: u64,
    pub cache_read: u64,
    pub output: u64,
}

/// The table: the two models the node asks for, then the models a refusal fallback may answer
/// with (design section 9, T59.1).
pub(crate) const TABLE: &[Price] = &[
    Price {
        model: "claude-sonnet-5-5",
        input: 2_000,
        cache_write: 2_500,
        cache_read: 100,
        output: 10_000,
    },
    Price {
        model: "claude-opus-5-5",
        input: 4_000,
        cache_write: 5_000,
        cache_read: 200,
        output: 20_000,
    },
    Price {
        model: "claude-sonnet-5",
        input: 2_000,
        cache_write: 2_500,
        cache_read: 200,
        output: 10_000,
    },
    Price {
        model: "claude-opus-5",
        input: 5_000,
        cache_write: 6_250,
        cache_read: 500,
        output: 25_000,
    },
    Price {
        model: "claude-opus-4-8",
        input: 5_000,
        cache_write: 6_250,
        cache_read: 500,
        output: 25_000,
    },
];

/// The highest rate of each kind in the table: what an unknown model and a fallback are priced
/// at (design section 9).
pub(crate) const fn ceiling() -> Price {
    let mut c = Price {
        model: "",
        input: 0,
        cache_write: 0,
        cache_read: 0,
        output: 0,
    };
    let mut i = 0;
    while i < TABLE.len() {
        let p = TABLE[i];
        if p.input > c.input {
            c.input = p.input;
        }
        if p.cache_write > c.cache_write {
            c.cache_write = p.cache_write;
        }
        if p.cache_read > c.cache_read {
            c.cache_read = p.cache_read;
        }
        if p.output > c.output {
            c.output = p.output;
        }
        i += 1;
    }
    c
}

/// A model's rates, or the ceiling and `true` (flagged on the usage view) when the table does not
/// hold it.
pub(crate) fn price_of(model: &str) -> (Price, bool) {
    TABLE
        .iter()
        .find(|p| p.model == model)
        .map_or((ceiling(), true), |p| (*p, false))
}

/// The token counts of one attempt, as the API reports them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_field_names)] // the API's own names
pub(crate) struct Usage {
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub cache_creation_input_tokens: u64,
    #[serde(default)]
    pub cache_read_input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
}

impl Usage {
    /// The cost of these tokens at `p`, in nano-dollars (saturating: never wraps).
    pub(crate) fn cost(&self, p: &Price) -> u64 {
        self.input_tokens
            .saturating_mul(p.input)
            .saturating_add(
                self.cache_creation_input_tokens
                    .saturating_mul(p.cache_write),
            )
            .saturating_add(self.cache_read_input_tokens.saturating_mul(p.cache_read))
            .saturating_add(self.output_tokens.saturating_mul(p.output))
    }
}

/// What one response cost: the sum over its attempts, each at its own model's rates (design
/// section 4: the top-level `usage` covers only the attempt that produced the message).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Cost {
    pub nanos: u64,
    /// A model the table does not hold answered; it was priced at the ceiling.
    pub unknown_model: bool,
    /// A refusal fallback answered.
    pub fallback: bool,
}

/// The cost of a response: `iterations` when the response carries them, else the top-level
/// usage at the reported model.
pub(crate) fn response_cost(
    model: &str,
    usage: &Usage,
    iterations: &[(String, String, Usage)],
) -> Cost {
    if iterations.is_empty() {
        let (p, unknown) = price_of(model);
        return Cost {
            nanos: usage.cost(&p),
            unknown_model: unknown,
            fallback: false,
        };
    }
    let mut c = Cost::default();
    for (kind, m, u) in iterations {
        let (p, unknown) = price_of(m);
        c.nanos = c.nanos.saturating_add(u.cost(&p));
        c.unknown_model |= unknown;
        c.fallback |= kind == "fallback_message";
    }
    c
}

/// How many times one call's input may be billed: the first attempt, and a refusal fallback's
/// own pass over the same input (design section 4: the cost is summed over `usage.iterations`).
pub(crate) const INPUT_PASSES: u64 = 2;

/// How many times one call's output may be billed: a refusal mid-output bills what the first
/// model wrote, and the fallback model then writes up to `max_tokens` again (design section 4).
/// The month and the day are reserved for both ([`reservation`]); the conversation budget is
/// checked at one pass at the requested model's price (design section 9, T59.1).
pub(crate) const OUTPUT_PASSES: u64 = wrendns_config::assistant::RESERVED_OUTPUT_PASSES;

/// The worst case of one call at `p` with one output pass: every input token written to the
/// cache (the dearest input rate) on each of [`INPUT_PASSES`] passes, and `max_tokens` of output.
/// The conversation budget is checked against it at the requested model's price.
pub(crate) fn worst_case(input_tokens: u64, max_tokens: u64, p: &Price) -> u64 {
    input_tokens
        .saturating_mul(INPUT_PASSES)
        .saturating_mul(p.cache_write.max(p.input))
        .saturating_add(max_tokens.saturating_mul(p.output))
}

/// REQ: AGT-904 (T59.2; design section 9) - what one call reserves from the month and the day:
/// the input on [`INPUT_PASSES`] passes and `max_tokens` of output on [`OUTPUT_PASSES`] passes,
/// at the table's ceiling. A refusal fallback that bills output on both attempts, at any model
/// the table holds, settles within it, so a call the caps admit never passes them.
pub(crate) fn reservation(input_tokens: u64, max_tokens: u64) -> u64 {
    let c = ceiling();
    input_tokens
        .saturating_mul(INPUT_PASSES)
        .saturating_mul(c.cache_write.max(c.input))
        .saturating_add(
            max_tokens
                .saturating_mul(OUTPUT_PASSES)
                .saturating_mul(c.output),
        )
}

/// A rough count of the tokens in a request body: a byte count over 3, rounded up (the
/// tokenizer of these models makes about one token per 3 to 4 bytes of English and JSON; the
/// reservation errs high).
pub(crate) fn estimate_tokens(body_len: usize) -> u64 {
    (body_len as u64).div_ceil(3)
}

/// Whether the table is older than [`STALE_AFTER_DAYS`] on `today` (days since the epoch).
pub(crate) fn table_stale(today_days: i64) -> bool {
    let checked = days_from_civil(2026, 12, 18);
    today_days - checked > STALE_AFTER_DAYS
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
pub(crate) const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agt_904_table_matches_the_pricing_page() {
        let s = price_of("claude-sonnet-5-5").0;
        // $2 / $2.50 / $0.10 / $10 per million tokens.
        assert_eq!(
            (s.input, s.cache_write, s.cache_read, s.output),
            (2_000, 2_500, 100, 10_000)
        );
        let o = price_of("claude-opus-5-5").0;
        assert_eq!(
            (o.input, o.cache_write, o.cache_read, o.output),
            (4_000, 5_000, 200, 20_000)
        );
        for p in TABLE {
            // Cache writes are 1.25 times input on the 5-minute cache.
            assert_eq!(p.cache_write * 4, p.input * 5, "{}", p.model);
        }
        assert_eq!(CHECKED, "2026-12-18");
    }

    #[test]
    fn agt_904_unknown_model_is_priced_at_the_ceiling_and_flagged() {
        let (p, unknown) = price_of("claude-fable-9");
        assert!(unknown);
        assert_eq!((p.input, p.output), (5_000, 25_000));
        assert!(!price_of("claude-opus-5-5").1);
    }

    #[test]
    fn agt_904_cost_sums_the_iterations() {
        let u = |i, o| Usage {
            input_tokens: i,
            output_tokens: o,
            ..Usage::default()
        };
        // A refusal on Sonnet 5.5 before any output, then a fallback answer from Opus 4.8.
        let it = vec![
            (
                "message".to_owned(),
                "claude-sonnet-5-5".to_owned(),
                u(1_000, 0),
            ),
            (
                "fallback_message".to_owned(),
                "claude-opus-4-8".to_owned(),
                u(1_000, 100),
            ),
        ];
        let c = response_cost("claude-opus-4-8", &u(1_000, 100), &it);
        assert_eq!(c.nanos, 1_000 * 2_000 + 1_000 * 5_000 + 100 * 25_000);
        assert!(c.fallback && !c.unknown_model);
        // Without iterations, the top-level usage at the reported model.
        let one = response_cost("claude-sonnet-5-5", &u(10, 10), &[]);
        assert_eq!(one.nanos, 10 * 2_000 + 10 * 10_000);
        // A typical cached call: 15,000 read from the cache, 2,000 new, 800 out, on Sonnet 5.5.
        let cached = Usage {
            input_tokens: 2_000,
            cache_read_input_tokens: 15_000,
            output_tokens: 800,
            ..Usage::default()
        };
        assert_eq!(
            cached.cost(&price_of("claude-sonnet-5-5").0),
            2_000 * 2_000 + 15_000 * 100 + 800 * 10_000
        );
    }

    /// REQ: AGT-904 - the settings' floors are a minimal call's reservation at this table's
    /// ceiling (`reservation_floor_usd`, for the month and the day) and its worst case at the
    /// dearest model a conversation asks for (`call_floor_usd`), so a budget the settings accept
    /// holds at least one call.
    #[test]
    fn agt_904_call_floor_matches_the_price_table() {
        use wrendns_config::assistant as a;
        let usd = |n: u64| {
            #[allow(clippy::cast_precision_loss)]
            let d = n as f64 / NANO as f64;
            d
        };
        let c = ceiling();
        let per_mtok = |n: u64| {
            #[allow(clippy::cast_precision_loss)]
            let d = n as f64 / 1_000.0;
            d
        };
        assert_eq!(
            (per_mtok(c.cache_write), per_mtok(c.output)),
            a::CEILING_RATES_USD_PER_MTOK
        );
        let o = price_of("claude-opus-5-5").0;
        assert_eq!(
            (per_mtok(o.cache_write), per_mtok(o.output)),
            a::DEAREST_MODEL_RATES_USD_PER_MTOK
        );
        for m in wrendns_config::assistant::ALL_MODELS {
            assert!(price_of(m.id()).0.output <= o.output, "{}", m.id());
        }
        assert_eq!(a::CALL_MAX_TOKENS, super::super::request::MAX_TOKENS);
        let floor = reservation(a::FLOOR_PROMPT_TOKENS, a::CALL_MAX_TOKENS);
        assert!((usd(floor) - a::reservation_floor_usd()).abs() < 1e-9);
        let conv = worst_case(a::FLOOR_PROMPT_TOKENS, a::CALL_MAX_TOKENS, &o);
        assert!((usd(conv) - a::call_floor_usd(a::DEAREST_MODEL_RATES_USD_PER_MTOK)).abs() < 1e-9);
    }

    #[test]
    fn agt_904_worst_case_and_staleness() {
        let s = price_of("claude-sonnet-5-5").0;
        // 15,000 input at the cache-write rate, twice (a refusal fallback reads it again), and
        // 16,000 output: 2 x $0.0375 + $0.16.
        assert_eq!(worst_case(15_000, 16_000, &s), 2 * 37_500_000 + 160_000_000);
        assert_eq!(worst_case(u64::MAX, 2, &s), u64::MAX);
        // The month's and the day's reservation: the input twice and the output twice at the
        // ceiling ($6.25 and $25 per million): 2 x $0.09375 + 2 x $0.40.
        assert_eq!(
            reservation(15_000, 16_000),
            2 * 93_750_000 + 2 * 400_000_000
        );
        assert_eq!(reservation(1, u64::MAX), u64::MAX);
        assert_eq!(estimate_tokens(10), 4);
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        let checked = days_from_civil(2026, 12, 18);
        assert!(!table_stale(checked + 180));
        assert!(table_stale(checked + 181));
    }
}
