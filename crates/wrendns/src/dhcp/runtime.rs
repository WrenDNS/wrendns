// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905, CLU-004 (T51.3 stage 2, ADR-1132) - the DHCP runtime lifecycle.
//!
//! Starts the DHCP OS thread ONLY when `[dhcp] enabled` is true and this node is eligible,
//! reconciles on configuration reload or primary role change (as `cmdb::runtime`), and stops
//! cleanly at shutdown. With DHCP off, no thread starts and no socket opens.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use arc_swap::ArcSwap;
use wrendns_config::{Config, DhcpConfig};
use wrendns_dhcp::control::Command;

use crate::discovery::gate::Me;
use crate::discovery::runtime::Own;

use super::ThreadMsg;
use super::observe::ObservationSnapshot;
use super::thread::{self, Feeds, LeaseSnapshot, ThreadArgs, ThreadHandle};

/// Whether this node is eligible to run the DHCP thread for `cfg`.
///
/// Ephemeral resolver pods and witnesses are never eligible. When `eligible_nodes` is empty, a
/// standalone node or the cluster primary runs it; when non-empty, only a named node runs it.
pub(crate) fn is_eligible(cfg: &DhcpConfig, me: Me<'_>) -> bool {
    if me.ephemeral || me.witness {
        return false;
    }
    if cfg.eligible_nodes.is_empty() {
        return me.primary;
    }
    cfg.eligible_nodes
        .iter()
        .any(|n| n.as_str() == me.node_id || (!me.name.is_empty() && n.as_str() == me.name))
}

struct Running {
    handle: ThreadHandle,
    section: DhcpConfig,
    data_dir: PathBuf,
    privacy_level: u8,
}

/// Process-wide DHCP runtime controller.
pub(crate) struct Runtime {
    running: Mutex<Option<Running>>,
    observations: Arc<ArcSwap<ObservationSnapshot>>,
    leases: Arc<ArcSwap<LeaseSnapshot>>,
    generation: AtomicU64,
    applied: Mutex<u64>,
    #[cfg(test)]
    commit_thread: Arc<Mutex<Option<String>>>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("dhcp::Runtime")
    }
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            running: Mutex::new(None),
            observations: Arc::new(ArcSwap::from_pointee(ObservationSnapshot::default())),
            leases: Arc::new(ArcSwap::from_pointee(LeaseSnapshot::default())),
            generation: AtomicU64::new(0),
            applied: Mutex::new(0),
            #[cfg(test)]
            commit_thread: Arc::new(Mutex::new(None)),
        }
    }
}

/// The process's single DHCP runtime.
pub(crate) fn global() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(Runtime::default)
}

impl Runtime {
    /// Allocates the next reconcile generation so out-of-order reloads cannot resurrect a stopped thread.
    pub(crate) fn next_generation(&self) -> u64 {
        self.generation
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    /// Reconciles the DHCP thread against `cfg` and this node's role.
    pub(crate) fn reconcile(
        &self,
        generation: u64,
        cfg: &Config,
        data_dir: &Path,
        own: &Own,
        feeds: Feeds,
    ) {
        let mut applied = self.applied.lock().unwrap_or_else(PoisonError::into_inner);
        if generation < *applied {
            return;
        }
        *applied = generation;

        let me = own.me();
        let want = cfg.dhcp.enabled && is_eligible(&cfg.dhcp, me);
        let level = cfg.telemetry.qlog.privacy_level;
        let mut slot = self.running.lock().unwrap_or_else(PoisonError::into_inner);

        if !want {
            stop_inner(slot.take());
            return;
        }

        let unchanged = slot.as_ref().is_some_and(|r| {
            r.section == cfg.dhcp && r.data_dir == data_dir && r.privacy_level == level
        });
        if unchanged {
            return;
        }

        // Config or privacy level changed: stop the previous thread cleanly before spawning.
        stop_inner(slot.take());

        let node_name = if !me.name.is_empty() {
            me.name.to_owned()
        } else if !me.node_id.is_empty() {
            me.node_id.to_owned()
        } else {
            "this-node".to_owned()
        };

        let args = ThreadArgs {
            cfg: cfg.dhcp.clone(),
            data_dir: data_dir.to_owned(),
            privacy_level: level,
            node_name,
            feeds,
            observations: Arc::clone(&self.observations),
            leases: Arc::clone(&self.leases),
            #[cfg(test)]
            commit_thread: Arc::clone(&self.commit_thread),
        };
        match thread::spawn(args) {
            Ok(handle) => {
                *slot = Some(Running {
                    handle,
                    section: cfg.dhcp.clone(),
                    data_dir: data_dir.to_owned(),
                    privacy_level: level,
                });
            }
            Err(e) => {
                tracing::error!(error = %e, "DHCP thread spawn failed; DNS is unaffected");
            }
        }
    }

    /// Stops the DHCP thread if running and waits for it to exit cleanly.
    pub(crate) fn stop(&self) {
        let mut slot = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        stop_inner(slot.take());
    }

    /// Whether the DHCP thread is currently running.
    #[allow(dead_code)] // used by tests and diagnostics
    pub(crate) fn is_running(&self) -> bool {
        self.running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Latest observation snapshot for the read API (S2-G).
    #[allow(dead_code)] // read by stage 2 API routes (S2-G)
    pub(crate) fn observations(&self) -> Arc<ObservationSnapshot> {
        self.observations.load_full()
    }

    /// Latest lease snapshot (rows + host names + node label) for the read API (S2-G).
    #[allow(dead_code)] // read by stage 2 API routes (S2-G)
    pub(crate) fn leases(&self) -> Arc<LeaseSnapshot> {
        self.leases.load_full()
    }

    /// Sends a control command to the DHCP thread (used in stage 3).
    #[allow(dead_code)]
    pub(crate) fn send_command(&self, cmd: Command) -> bool {
        let slot = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        slot.as_ref()
            .is_some_and(|r| r.handle.tx.blocking_send(ThreadMsg::Command(cmd)).is_ok())
    }

    /// Name of the OS thread that performed the last DHCP store commit (tests only).
    #[cfg(test)]
    pub(crate) fn last_commit_thread(&self) -> Option<String> {
        self.commit_thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

fn stop_inner(running: Option<Running>) {
    if let Some(r) = running {
        let _ = r.handle.tx.blocking_send(ThreadMsg::Command(Command::Stop));
        let _ = r.handle.join.join();
    }
}
