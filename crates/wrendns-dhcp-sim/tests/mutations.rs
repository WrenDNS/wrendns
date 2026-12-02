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
    "P"
);
caught!(
    dhcp_sim_mut_rule3_no_contact_check,
    "Rule 3: no contact check at all: seq 3.",
    [NoContactCheck],
    |m| s03(m).0,
    "P"
);
caught!(
    dhcp_sim_mut_rule3_ack_of_any_age,
    "Rule 3: an acknowledgement of any age counts: seq 3.",
    [AckAnyAge],
    |m| s03(m).0,
    "P"
);
caught!(
    dhcp_sim_mut_rule3_without_i,
    "Rule 3: the window I dropped from W (exact timing of seq 3).",
    [WithoutI],
    |m| s03(m).0,
    "P"
);
caught!(
    dhcp_sim_mut_rule3_acks_kept_across_restart,
    "Rule 3: acknowledgements of the previous process count: seq 44.",
    [KeepAcksAcrossRestart],
    s44,
    "P"
);
caught!(
    dhcp_sim_mut_rule3_ack_from_active_and_rival_ignored,
    "Rule 3 and the rival rule: an acknowledgement from the active counts and a rival record costs nothing: seq 29.",
    [AckFromActive, IgnoreRival],
    s29,
    "P"
);
caught!(
    dhcp_sim_mut_rule4_extension_without_contact,
    "Rule 4: an extension without contact: seq 11.",
    [ExtendWithoutContact],
    |m| s11(m).0,
    "P"
);
caught!(
    dhcp_sim_mut_rule4_unchecked_extension_is_not_restricted,
    "Rule 4 restricted renewals: an unchecked node extends fully: seq 39.",
    [NoCheckedRequirement],
    s39,
    "P"
);
caught!(
    dhcp_sim_mut_rule4_current_not_required,
    "Rule 4: a node that is not current answers: seq 33.",
    [NoCurrentRequirement],
    s33,
    "P"
);
caught!(
    dhcp_sim_mut_rule5_no_w,
    "Rule 5: no W after a takeover: seq 2.",
    [NoW],
    |m| s02(m).0,
    "P"
);
caught!(
    dhcp_sim_mut_rule5_no_wl,
    "Rule 5: no Wl after a lost store or a pool taken over: seq 24.",
    [NoWl],
    s24,
    "P"
);
caught!(
    dhcp_sim_mut_rule5_waits_not_kept_across_restart,
    "Rule 5: a wait is not stored: seq 36.",
    [WaitsNotKeptAcrossRestart],
    s36,
    "P"
);
caught!(
    dhcp_sim_mut_rule6_no_reuse_wait,
    "Rule 6: an address reused at once: seq 16.",
    [NoReuseWait],
    s16,
    "P"
);
caught!(
    dhcp_sim_mut_rule6_reuse_ignores_p,
    "Rule 6: the reuse deadline ignores P (the unacknowledged lease end): seq 10.",
    [ReuseIgnoresP],
    s10,
    "P"
);
caught!(
    dhcp_sim_mut_rule6_release_from_anyone,
    "Rule 6: a RELEASE from any identifier frees the address at once: seq 20.",
    [ReleaseFromAnyone, ReleaseFreesNow],
    s20,
    "P"
);
caught!(
    dhcp_sim_mut_rule8_loosening_immediate,
    "Rule 8: a loosening version takes effect at once: seq 25.",
    [LooseningImmediate],
    |m| s25(m).0,
    "P"
);
caught!(
    dhcp_sim_mut_rule8_removal_needs_no_ack,
    "Rule 8: a removal without the removed node's acknowledgement: seq 25.",
    [RemovalNeedsNoAck],
    |m| s25(m).0,
    "P"
);
caught!(
    dhcp_sim_mut_rule9_drop_everyone,
    "Rule 9: a takeover drops every node and not only the active: seq 12.",
    [DropEveryone],
    s12,
    "P"
);
caught!(
    dhcp_sim_mut_election_lease_ignored,
    "A5: the node-side election lease end is ignored: seq 28.",
    [IgnoreElectionLease],
    |m| s28(m).0,
    "P"
);
caught!(
    dhcp_sim_mut_commit_before_ack_dropped,
    "Rule 2: a commit is not forced to disk before the ACK: seq 46.",
    [NoFsync],
    s46,
    "P"
);
