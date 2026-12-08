// SPDX-License-Identifier: AGPL-3.0-or-later
//! One test per rule that the simulator can catch: the same schedule as the sequence test, with the
//! rule broken by a switch in `Mutations`, must produce a violation (the code is named). A mutation
//! that no schedule in this crate catches has no test here; the list is in AMBIGUITIES.md and the
//! matrix is printed by the ignored tests in `catalog.rs`.

#![allow(clippy::pedantic, clippy::nursery, clippy::too_many_lines)]

mod common;
use common::*;

fn with(ms: &[Mutation]) -> Mutations {
    ms.iter().fold(Mutations::none(), |a, m| a.with(*m))
}

macro_rules! caught {
    ($name:ident, $doc:expr, [$($m:expr),+], $sc:expr, $code:expr) => {
        #[doc = $doc]
        #[test]
        fn $name() {
            let sc = ($sc)(&with(&[$($m),+]));
            sc.assert_violation($code);
        }
    };
}

use Mutation::*;

caught!(
    dhcp_sim_mut_rule1_replica_answers,
    "Rule 1 and rule 3 broken together (a replica answers without a contact check): seq 1.",
    [ReplicaAnswers, NoContactCheck],
    s01,
    "P1"
);
caught!(
    dhcp_sim_mut_rule3_no_contact_check,
    "Rule 3: no contact check at all: seq 3.",
    [NoContactCheck],
    |m| s03(m).0,
    "P1"
);
caught!(
    dhcp_sim_mut_rule3_ack_of_any_age,
    "Rule 3: an acknowledgement of any age counts: seq 3.",
    [AckAnyAge],
    |m| s03(m).0,
    "P1"
);
caught!(
    dhcp_sim_mut_rule3_without_i,
    "Rule 3: the window I dropped from W (exact timing of seq 3).",
    [WithoutI],
    |m| s03(m).0,
    "P1"
);
caught!(
    dhcp_sim_mut_rule3_acks_kept_across_restart,
    "Rule 3: acknowledgements of the previous process count: seq 44. Reaches only the audit P2/I2 (the schedule shows the wrong right, no second holder).",
    [KeepAcksAcrossRestart],
    s44,
    "P2/I2"
);
caught!(
    dhcp_sim_mut_rule3_ack_from_active_and_rival_ignored,
    "Rule 3 and the rival rule: an acknowledgement from the active counts and a rival record costs nothing: seq 29.",
    [AckFromActive, IgnoreRival],
    s29,
    "P1"
);
caught!(
    dhcp_sim_mut_rule4_extension_without_contact,
    "Rule 4: an extension without contact: seq 11.",
    [ExtendWithoutContact],
    |m| s11(m).0,
    "P1"
);
caught!(
    dhcp_sim_mut_rule6_no_checked_requirement,
    "Rule 6 (and rule 4 restricted renewals): an unchecked node grants and extends fully: seq 39.",
    [NoCheckedRequirement],
    s39,
    "P1"
);
caught!(
    dhcp_sim_mut_rule6_no_current_requirement,
    "Rule 6: a node that is not current answers: seq 33.",
    [NoCurrentRequirement],
    s33,
    "P1"
);
caught!(
    dhcp_sim_mut_rule5_no_w,
    "Rule 5: no W after a takeover: seq 2.",
    [NoW],
    |m| s02(m).0,
    "P1"
);
caught!(
    dhcp_sim_mut_rule5_no_wl,
    "Rule 5: no Wl after a lost store or a pool taken over: seq 24.",
    [NoWl],
    s24,
    "P1"
);
caught!(
    dhcp_sim_mut_rule5_waits_not_kept_across_restart,
    "Rule 5: a wait is not stored: seq 36.",
    [WaitsNotKeptAcrossRestart],
    s36,
    "P1"
);
caught!(
    dhcp_sim_mut_rule5_no_reuse_wait,
    "Rule 5: an address reused at once: seq 16.",
    [NoReuseWait],
    s16,
    "P1"
);
caught!(
    dhcp_sim_mut_rule5_reuse_ignores_p,
    "Rule 5: the reuse deadline ignores P (the unacknowledged lease end): seq 10.",
    [ReuseIgnoresP],
    s10,
    "P1"
);
caught!(
    dhcp_sim_mut_rule5_release_from_anyone,
    "Rule 5: a RELEASE from any identifier frees the address at once: seq 20.",
    [ReleaseFromAnyone, ReleaseFreesNow],
    s20,
    "P1"
);
caught!(
    dhcp_sim_mut_rule2_loosening_immediate,
    "Rule 2: a loosening version takes effect at once: seq 25.",
    [LooseningImmediate],
    |m| s25(m).0,
    "P1"
);
caught!(
    dhcp_sim_mut_rule2_removal_needs_no_ack,
    "Rule 2: a removal without the removed node's acknowledgement: seq 25.",
    [RemovalNeedsNoAck],
    |m| s25(m).0,
    "P1"
);
caught!(
    dhcp_sim_mut_rule2_takeover_drops_everyone,
    "Rule 2/9: a takeover drops every node and not only the active: seq 12.",
    [DropEveryone],
    s12,
    "P1"
);
caught!(
    dhcp_sim_mut_election_lease_ignored,
    "A5: the node-side election lease end is ignored: seq 28.",
    [IgnoreElectionLease],
    |m| s28(m).0,
    "P1"
);
caught!(
    dhcp_sim_mut_commit_before_ack_dropped,
    "Rule 2: a commit is not forced to disk before the ACK: seq 46.",
    [NoFsync],
    s46,
    "P1"
);

// ---- mutations added with the second review -----------------------------------------------------

caught!(
    dhcp_sim_mut_rule8_merge_keeps_last_writer,
    "Rule 8: the merge lets the last writer win, so a merge can shorten an end or an older RELEASE replace a later grant: P5 (the audit), seq 13 (a removal by statement that is true here: the rows meet again).",
    [MergeKeepsLastWriter],
    |m| s13(m, true),
    "P5"
);

/// Rule 6, supersession: without it the superseded generation does not confirm, so the node never
/// leaves "not checked" (a liveness break, not a duplicate): sequence 49.
#[test]
fn dhcp_sim_mut_rule6_no_supersession_blocks_checked() {
    let (base_sc, _) = s49(&Mutations::none());
    let (sc, _) = s49(&with(&[NoSupersession]));
    let nc = |s: &Sc| s.trace_count("n0   starts Wl (not checked)");
    assert!(
        nc(&sc) > nc(&base_sc),
        "without supersession A stays unchecked: {} vs {}",
        nc(&sc),
        nc(&base_sc)
    );
}

/// The edge sweep of `sequences.rs` (clocks at the limits of A2, the grant at every moment of the
/// window) with a rule broken; true when some run shows a duplicate (P1).
fn sweep_finds(mu: &Mutations) -> bool {
    for z in (500..16_000).step_by(100) {
        for crash_a in [false, true] {
            let (sc, _) = unrep_pair(
                mu,
                &U {
                    z_at: z,
                    promote_at: 50,
                    y_at: 16_500,
                    crash_a,
                    pause: Some(1_000),
                    heal_at: None,
                    edge: true,
                    run: min(35.0),
                },
            );
            if sc.w.has_code("P1") {
                return true;
            }
        }
    }
    false
}

#[test]
fn dhcp_sim_mut_edge_sweep_baseline_and_wi() {
    assert!(
        !sweep_finds(&Mutations::none()),
        "the rules hold in the sweep"
    );
    assert!(sweep_finds(&with(&[WithoutI])), "W without I is caught");
}

/// Rule 5/7: no rate margin rho in W (and in the reuse wait): the sweep with clocks at the limits of
/// A2 finds the duplicate.
#[test]
fn dhcp_sim_mut_rule5_no_rho_edge_sweep() {
    assert!(sweep_finds(&with(&[NoRho])), "NoRho is caught by the sweep");
}

// ---- mutations of the fixes for H1, B2571 and RECLOSS ---------------------------------------------

caught!(
    dhcp_sim_mut_rule6_no_recheck_after_unseen_active,
    "Rule 6 (B2571, C36): no re-check when a node is elected again above its record's epoch + 1: seq 54.",
    [NoRecheckAfterUnseenActive],
    s54,
    "P1"
);

caught!(
    dhcp_sim_mut_rule6_checked_flag_survives_the_recheck,
    "Rule 6 (finding 3): the re-check after an unseen active does not clear the checked flag: seq 54.",
    [CheckedSurvivesRecheck],
    s54,
    "P1"
);

/// Sequence 55 is not a duplicate even without the re-check, in this model: after C dies A has no
/// majority of the three voters, so its election lease ends within 15 s and A cannot grant. The
/// re-check is the rule that covers it where a third voter keeps the lease (a witness with three
/// nodes is outside the generator and this crate).
#[test]
fn dhcp_sim_seq_55_has_no_duplicate_even_without_the_recheck() {
    for d in (0..8_000).step_by(500) {
        let sc = s55(&with(&[NoRecheckAfterUnseenActive]), d);
        sc.assert_p_holds();
    }
}

/// Rule 6 (RECLOSS, C16): a store created empty is lost only while the record exists. In this
/// schedule (seq 56) the settled rule and the not-checked Wl cover it too, so it takes both breaks
/// together. `tests/h1.rs` (`dhcp_sim_recloss_alone_*`) has the schedule that the mutation breaks
/// alone: the replica's whole disk lost while the active is restored without the typed action.
#[test]
fn dhcp_sim_mut_rule6_record_loss_counts_as_lost_store() {
    // The heads in an adopted record are a third defence (the node that adopts the record sees
    // that the peer holds rows of its own *G* that its new store lacks), so it goes off too.
    let sc = s56(&with(&[
        LostOnlyWithRecord,
        UnsettledConfirms,
        NoHeadsInRecord,
    ]));
    sc.assert_violation("P1");
    s56(&with(&[LostOnlyWithRecord, UnsettledConfirms])).assert_p_holds();
    s56(&with(&[LostOnlyWithRecord])).assert_p_holds();
    s56(&with(&[UnsettledConfirms])).assert_p_holds();
}
