// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903, OPS-004 (T43.1) — the update helper's core against a local fake release server
//! whose indexes and assets are signed with a throwaway key, a fake `systemctl` and a test
//! clock. Every test runs in its own directory, which stands for `/` (its owner standing for
//! root), so the suite runs as any user.

mod boundary;
mod children;
mod closure;
mod config;
mod fakes;
mod index;
mod install;
mod probation;
mod recovery;
mod restart;
mod review;
mod review2;
mod review3;
mod selfupdate;
mod setup;
mod setup_review;
// REQ: OPS-903 (ADR-1125 point 18c) — the ids the root tests drop to, shared with
// `tests/update_helper_children.rs`.
#[path = "../../tests/support/test_ids.rs"]
mod test_ids;
