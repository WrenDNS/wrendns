// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: FLT-010 — which schedules are on now, per group.

/// REQ: FLT-010 (T7.10) — which schedules are on, per group (`ClientTable` order), as the
/// 15-second ticker last computed it. Empty vectors when nothing is on.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScheduleNow {
    /// Per group: the block-everything schedule that's on (its block reason and query-log
    /// reference).
    pub block_all: Vec<Option<(String, u16)>>,
    /// Per group: the lists (and `svc-` service lists) schedules add right now.
    pub extras: Vec<Vec<String>>,
    /// Lists and services that only schedules turn on: off for a group outside its windows,
    /// even when it uses every list.
    pub scheduled: Vec<String>,
    /// Every schedule's query-log reference and name.
    pub names: Vec<(u16, String)>,
}

impl ScheduleNow {
    /// The state at `now` for `groups` (`ClientTable` order).
    pub fn compute(
        cfg: &wrendns_config::Config,
        compiled: &[wrendns_config::schedule::Compiled],
        groups: &[wrendns_policy::Group],
        now: i64,
    ) -> Self {
        let on: Vec<bool> = compiled.iter().map(|s| s.is_on(now)).collect();
        let mut block_all = vec![None; groups.len()];
        let mut extras = vec![Vec::new(); groups.len()];
        for (i, g) in groups.iter().enumerate() {
            let Some(gc) = cfg.group.iter().find(|x| x.name.as_str() == &*g.name) else {
                continue;
            };
            for (s, on) in compiled.iter().zip(&on) {
                if !*on || !gc.schedules.iter().any(|n| n.as_str() == s.name) {
                    continue;
                }
                if s.action == wrendns_config::ScheduleAction::BlockAll {
                    if block_all[i].is_none() {
                        block_all[i] = Some((
                            format!("blocked by schedule {}", s.name),
                            wrendns_policy::quick_ref(&s.name),
                        ));
                    }
                } else {
                    extras[i].extend(s.list_names());
                }
            }
        }
        let mut scheduled: Vec<String> = compiled
            .iter()
            .flat_map(wrendns_config::schedule::Compiled::list_names)
            .collect();
        scheduled.sort();
        scheduled.dedup();
        Self {
            block_all: if block_all.iter().any(Option::is_some) {
                block_all
            } else {
                Vec::new()
            },
            extras: if extras.iter().any(|e| !e.is_empty()) {
                extras
            } else {
                Vec::new()
            },
            scheduled,
            names: compiled
                .iter()
                .map(|s| (wrendns_policy::quick_ref(&s.name), s.name.clone()))
                .collect(),
        }
    }
}
