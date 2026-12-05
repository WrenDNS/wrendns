// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-903 (T51.7, ADR-1132 point 18) — test-only rule-mutation switches for the failover
//! simulator (`wrendns-dhcp-sim`).
//!
//! Without the `sim-mutations` Cargo feature (every production build of `wrendns`), [`SimMut`] is
//! a zero-sized type and [`mutated!`] expands to `false` at compile time, so zero mutation code
//! reaches any binary. With `sim-mutations` enabled (only in `wrendns-dhcp-sim`'s test builds),
//! [`SimMut`] is a compact `u64` bitmask allowing O(1) rule-break checks directly inside the
//! product's pure rule functions.

/// Each switch breaks one failover rule of `docs/design/dhcp.md` section 4.5 (section 11: "each
/// rule mutation-checked").
#[cfg(feature = "sim-mutations")]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[repr(u8)]
pub enum SimMutation {
    /// Rule 1: a node that is not the active answers too.
    ReplicaAnswers = 0,
    /// Rule 3: contact is always true.
    NoContactCheck = 1,
    /// Rule 3 (a): an acknowledgement counts whatever its age (not only within the last I).
    AckAnyAge = 2,
    /// Rule 3 (a) and rule 7: acknowledgements survive a restart and the clock ID is not compared.
    KeepAcksAcrossRestart = 3,
    /// Rule 3: an acknowledgement from a node that says it is active counts.
    AckFromActive = 4,
    /// Rule 3 (a): the acker need not be current (heads), so a node that lost its store counts.
    AckIgnoresHeads = 5,
    /// Rule 4, fact 3: a node without contact still extends ("MCLT from now").
    ExtendWithoutContact = 6,
    /// Rule 5: no W at an activation.
    NoW = 7,
    /// Rule 5: W counted from the activation only, not from the last message of the replaced node.
    WFromActivation = 8,
    /// Rule 5: W without the isolation delay I.
    WithoutI = 9,
    /// Rule 6: no Wl at all (lost, restored or older stores wait nothing).
    NoWl = 10,
    /// Rule 5: reuse without the reuse wait.
    NoReuseWait = 11,
    /// Rule 5: the reuse wait counts E only, not every P.
    ReuseIgnoresP = 12,
    /// Rule 5: ABANDONED does not wait the longer.
    NoAbandonWait = 13,
    /// Rule 6: a node grants from a store that is not checked.
    NoCheckedRequirement = 14,
    /// Rule 6: a node grants from a store that is not current.
    NoCurrentRequirement = 15,
    /// Rule 6: no comparison of the heads (no older-store detection).
    NoOlderDetection = 16,
    /// Rule 7: a restart keeps every Back.
    RestartKeepsBack = 17,
    /// Rule 4: while the store is not checked the active extends INIT-REBOOT and SELECTING too.
    UncheckedExtendsAnyKind = 18,
    /// Rule 2: a loosening version takes effect when written.
    LooseningImmediate = 19,
    /// Rule 3: no fencing by a higher epoch.
    NoFencing = 20,
    /// Rule 2: a new primary drops every other node, not only the record's active.
    DropEveryone = 21,
    /// Rule 3 (b): the automatic allowance uses a flag and not the election lease end.
    IgnoreElectionLease = 22,
    /// Rule 2: a lowered MCLT or lease time shortens every wait at once (no windows).
    NoWindows = 23,
    /// Rule 4: Back uses the current MCLT, not the MCLT stored with the row.
    BackUsesCurrentMclt = 24,
    /// Rule 9: a RELEASE counts from anyone.
    ReleaseFromAnyone = 25,
    /// Rule 5: a RELEASE frees the address at once.
    ReleaseFreesNow = 26,
    /// Rule 5: a restart forgets the waits in progress.
    WaitsNotKeptAcrossRestart = 27,
    /// Rule 8: the lease store commits without a sync, so a power cut loses recent commits.
    NoFsync = 28,
    /// Rule 2: two records at one epoch from different writers are ordered by counter and adopted.
    AdoptRecordAtSameEpoch = 29,
    /// Rule 2: at start the record is rebuilt from configuration, not read from its file.
    RecordRebuiltAtStart = 30,
    /// Rule 7: no relay factor (1.004 per relay).
    NoRelayFactor = 31,
    /// Rule 5/7: no rate margin rho in W and the reuse wait.
    NoRho = 32,
    /// Rule 2: an acknowledged removal is not needed.
    RemovalNeedsNoAck = 33,
    /// Rule 3 (b): the automatic allowance does not test that every node in the set stored a
    /// version with mode automatic and this voter set.
    ContactBNoStoredVersion = 34,
    /// Rule 8: a row whose write is older replaces a newer one (the merge can shorten an end).
    MergeKeepsLastWriter = 35,
    /// Rule 6: a node's heads do not carry its own G at n = 0.
    HeadsWithoutOwnG = 36,
    /// Rule 2: a writer that sees another writer's record at its own epoch keeps the right.
    IgnoreRival = 37,
    /// Rule 6: a superseded chain entry does not confirm and starts Wl again at every connection.
    NoSupersession = 38,
    /// Rule 6 (H1): a member that is not settled still confirms a node's store.
    UnsettledConfirms = 39,
    /// Rule 6 (B2571): no re-check when elected/promoted above record epoch + 1.
    NoRecheckAfterUnseenActive = 40,
    /// Rule 6 (RECLOSS): an empty store is lost only while the record exists.
    LostOnlyWithRecord = 41,
    /// Rule 2/6 (F5): a removed member stops counting at once (no confirm-by time).
    RemovedConfirmsAtOnce = 42,
    /// Rule 2 (F5): only the node writing the removal keeps the confirm-by time.
    ConfirmByActiveOnly = 43,
    /// Rule 2 (F6, C14): previous lease time and MCLT count in no wait.
    NoPreviousLease = 44,
    /// Rule 6 (finding 3): a start does not clear the checked flag.
    CheckedSurvivesStart = 45,
    /// Rule 6 (finding 3): a re-check does not clear the checked flag.
    CheckedSurvivesRecheck = 46,
    /// Rule 2 (seed 12423): a version carries no heads of the writer.
    NoHeadsInRecord = 47,
    /// Rule 2: the record carries no MCLT*w* or Lhw windows.
    NoWindowsInRecord = 48,
}

#[cfg(feature = "sim-mutations")]
impl SimMutation {
    /// Bit mask for this mutation inside [`SimMut`].
    #[inline]
    pub const fn bit(self) -> u64 {
        1u64 << (self as u8)
    }
}

/// Active mutation set passed into the pure rule functions.
///
/// Zero-sized in all non-simulator builds (`not(feature = "sim-mutations")`).
#[cfg(feature = "sim-mutations")]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct SimMut(u64);

/// Active mutation set passed into the pure rule functions (zero-sized in production builds).
#[cfg(not(feature = "sim-mutations"))]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct SimMut;

impl SimMut {
    /// No mutations enabled (production behaviour).
    #[cfg(feature = "sim-mutations")]
    pub const NONE: Self = Self(0);

    /// No mutations enabled (production behaviour).
    #[cfg(not(feature = "sim-mutations"))]
    pub const NONE: Self = Self;

    /// Enables one mutation.
    #[cfg(feature = "sim-mutations")]
    #[must_use]
    #[inline]
    pub const fn with(self, m: SimMutation) -> Self {
        Self(self.0 | m.bit())
    }

    /// Returns a mutation set containing only `m`.
    #[cfg(feature = "sim-mutations")]
    #[must_use]
    #[inline]
    pub const fn of(m: SimMutation) -> Self {
        Self(m.bit())
    }

    /// Whether `m` is enabled in this set.
    #[cfg(feature = "sim-mutations")]
    #[must_use]
    #[inline]
    pub const fn has(self, m: SimMutation) -> bool {
        (self.0 & m.bit()) != 0
    }

    /// Raw bitmask representation.
    #[cfg(feature = "sim-mutations")]
    #[must_use]
    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Constructs from raw bitmask.
    #[cfg(feature = "sim-mutations")]
    #[must_use]
    #[inline]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }
}

/// Evaluates whether mutation `$m` is active on `$mu`.
///
/// Always expands to `false` when `feature = "sim-mutations"` is off so production binaries carry
/// zero mutation branches.
#[cfg(feature = "sim-mutations")]
#[macro_export]
macro_rules! dhcp_mutated {
    ($mu:expr, $m:ident) => {
        $mu.has($crate::rules::sim_mut::SimMutation::$m)
    };
}

/// Evaluates whether mutation `$m` is active on `$mu` (always `false` in production builds).
#[cfg(not(feature = "sim-mutations"))]
#[macro_export]
macro_rules! dhcp_mutated {
    ($mu:expr, $m:ident) => {{
        let _ = $mu;
        false
    }};
}
