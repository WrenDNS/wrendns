// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-921 (T36.16a; spec/14 §4.6; ADR-1175) — the cluster signing key's public half at the
//! cloud: what the linking request carries, the statements of a rotation, and which of them go to
//! the broker.
//!
//! The private half is only used here to sign a statement; it is never stored, logged or sent.

use std::sync::Arc;

use base64::Engine as _;
use tracing::{debug, info};
use wrendns_api::auth::Actor;
use wrendns_cluster::net::Cluster;
use wrendns_cluster::node::Identity as ClusterIdentity;
use wrendns_cluster::{pki, sync as signing};
use wrendns_tunnel::cloud::{
    CLUSTER_KEY_DOMAIN, ClusterKeySigned, KeyStatement, MAX_KEY_STATEMENTS, signing_input,
};

use super::binding::{CloudState, StoredKeyStatement};
use super::identity::{Fingerprint, ed25519_spki};
use super::runtime::{decode_hex_8, decode_hex_16};
use super::sync::{self, CommitMeta};
use crate::http::Sources;

/// `ClusterKeyResult.result`: the key is the pin.
pub(crate) const KEY_PINNED: &str = "key_pinned";
/// It waits for a tenant admin to confirm its fingerprint.
pub(crate) const KEY_PENDING: &str = "key_pending";
/// It was not accepted from this sender, or did not verify.
pub(crate) const KEY_REFUSED: &str = "key_refused";

/// `ClusterKeyResult.reason`: the register shows no majority behind this primary yet.
pub(crate) const NOT_PRIMARY: &str = "not_primary";

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// The cluster signing key's public half (DER `SubjectPublicKeyInfo`): that of the first CA of the
/// bundle, the one that signs now. Every member has it.
pub(crate) fn signing_spki(cluster: &ClusterIdentity) -> Option<Vec<u8>> {
    let ca = pki::certs_of(&cluster.ca_pem).into_iter().next()?;
    signing::ca_public_key(&ca).ok().map(|p| ed25519_spki(&p))
}

/// The tenant and the cluster that a statement names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Owner {
    pub tenant_id: [u8; 16],
    pub cluster_id: [u8; 8],
}

impl Owner {
    pub(crate) fn of(state: &CloudState, cluster_id: &str) -> Option<Self> {
        Some(Self {
            tenant_id: decode_hex_16(&state.binding.tenant_id)?,
            cluster_id: decode_hex_8(cluster_id)?,
        })
    }
}

/// A statement that `new_pem` is the cluster signing key, in place of `old_pem`: signed by both, or
/// by the new one alone in a first statement.
pub(crate) fn statement(
    owner: &Owner,
    old_pem: Option<&str>,
    new_pem: &str,
    issued: u64,
) -> Result<KeyStatement, String> {
    let spki = |pem: &str| signing::public_of(pem).map(|p| ed25519_spki(&p));
    let old_hash = old_pem.map(spki).transpose()?.map(|s| sha256(&s));
    let signed = ClusterKeySigned {
        tenant_id: owner.tenant_id.to_vec(),
        cluster_id: owner.cluster_id.to_vec(),
        new_spki: spki(new_pem)?,
        old_spki_sha256: old_hash.unwrap_or_default(),
        issued,
    }
    .to_bytes();
    let input = signing_input(CLUSTER_KEY_DOMAIN, &signed);
    Ok(KeyStatement {
        sig: signing::sign_bytes(&input, new_pem)?,
        old_sig: old_pem
            .map(|pem| signing::sign_bytes(&input, pem))
            .transpose()?
            .unwrap_or_default(),
        signed,
    })
}

/// REQ: CLD-922 — a signature of `input` by the cluster signing key `pem`, and the SHA-256 of its public
/// half.
pub(crate) fn sign(pem: &str, input: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let spki = signing::public_of(pem).map(|p| ed25519_spki(&p))?;
    Ok((signing::sign_bytes(input, pem)?, sha256(&spki)))
}

fn sha256(b: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, b)
        .as_ref()
        .to_vec()
}

fn store(s: &KeyStatement) -> StoredKeyStatement {
    StoredKeyStatement {
        signed: b64().encode(&s.signed),
        sig: b64().encode(&s.sig),
        old_sig: b64().encode(&s.old_sig),
    }
}

/// A stored statement as it goes out, with what it says; `None` if it is not one.
pub(crate) fn decode(s: &StoredKeyStatement) -> Option<(KeyStatement, ClusterKeySigned)> {
    let part = |t: &str| b64().decode(t).ok();
    let m = KeyStatement {
        signed: part(&s.signed)?,
        sig: part(&s.sig)?,
        old_sig: part(&s.old_sig)?,
    };
    if m.signed.len() > 512 || m.sig.len() != 64 || m.old_sig.len() != 64 {
        return None;
    }
    let said = ClusterKeySigned::from_own(&m.signed)?;
    Some((m, said))
}

/// Adds the statement of the rotation from `old_pem` to `new_pem` to `state`, unless it is there
/// already for this tenant. At most the last [`MAX_KEY_STATEMENTS`] stay.
fn add_statement(
    state: &CloudState,
    owner: &Owner,
    old_pem: &str,
    new_pem: &str,
    now: u64,
) -> Result<Option<CloudState>, String> {
    let made = statement(owner, Some(old_pem), new_pem, now)?;
    let said = ClusterKeySigned::from_own(&made.signed).ok_or("malformed statement")?;
    let same = |s: &StoredKeyStatement| {
        decode(s).is_some_and(|(_, d)| ClusterKeySigned { issued: now, ..d } == said)
    };
    if state.key_statements.iter().any(same) {
        return Ok(None);
    }
    let mut next = state.clone();
    next.key_statements.push(store(&made));
    let extra = next.key_statements.len().saturating_sub(MAX_KEY_STATEMENTS);
    next.key_statements.drain(..extra);
    Ok(Some(next))
}

/// REQ: CLD-921 (spec/14 §4.6 "Rotation") — called by the rotation while the primary holds both keys
/// ([`wrendns_cluster::rotation::step_with`]): makes the statement and keeps it in the cloud state,
/// before the old key is set aside. It writes to this node's disk only; the members get it with
/// the next push of the state. A cluster that is not linked makes none, and an error never holds
/// the rotation: the next step tries again while both keys are here.
pub(crate) fn keep_statement(src: &Sources, cluster: &Cluster, old_pem: &str, new_pem: &str) {
    let kept = (|| {
        let id = sync::identity_of(src, cluster)?;
        // Not linked: nothing to do, and nothing to say in the log.
        if !id.has_binding() {
            return Ok(false);
        }
        let epoch = sync::write_epoch(cluster, true).map_err(|e| sync::not_primary_msg(e, true))?;
        let cluster_id = cluster.identity.meta.cluster_id.as_str();
        let now = src.cloud.now_unix();
        let meta = CommitMeta {
            actor: Actor::system("cloud"),
            action: "cloud.signing_key_statement",
            detail: serde_json::Value::Null,
            allow_emergency: true,
        };
        sync::commit_local(src, cluster, epoch, &meta, |cur| {
            let Some(cur) = cur.filter(|c| c.unlink.is_none()) else {
                return Ok(None);
            };
            let owner = Owner::of(cur, cluster_id).ok_or("malformed owner")?;
            add_statement(cur, &owner, old_pem, new_pem, now)
        })
        .map(|(_, changed)| changed)
    })();
    match kept {
        Ok(true) => info!("cloud: kept the statement of the cluster signing key's rotation"),
        Ok(false) => {}
        Err(why) => debug!("cloud: no statement of the signing key's rotation yet: {why}"),
    }
}

/// What goes into `ClusterKey` for the key that signs now: the kept statements up to the one that
/// names it, or a first statement when no kept one does. A rotation's new key is named only once
/// it signs: before that, a moved pin would refuse the old key's view.
pub(crate) fn statements_for(
    state: &CloudState,
    owner: &Owner,
    signer_pem: &str,
    now: u64,
) -> Result<Vec<KeyStatement>, String> {
    let signer = signing::public_of(signer_pem).map(|p| ed25519_spki(&p))?;
    let kept: Vec<_> = state.key_statements.iter().filter_map(decode).collect();
    match kept.iter().rposition(|(_, said)| said.new_spki == signer) {
        Some(last) => Ok(kept.into_iter().take(last + 1).map(|(m, _)| m).collect()),
        None => Ok(vec![statement(owner, None, signer_pem, now)?]),
    }
}

/// Whether the cloud's latest answer names `signer` as the pin.
pub(crate) fn is_pinned(state: &CloudState, signer: Fingerprint) -> bool {
    state
        .cluster_key
        .as_ref()
        .is_some_and(|k| k.pinned.as_deref() == Some(signer.to_hex().as_str()))
}

/// The panel's word for the key that signs now: `pinned`, `pending`, `waiting` (the cloud does not
/// see enough members yet), `refused`, or `unknown` while the cloud has not answered for it.
pub(crate) fn state_word(state: &CloudState, signer: Fingerprint) -> &'static str {
    if is_pinned(state, signer) {
        return "pinned";
    }
    let said = state.cluster_key.as_ref();
    match said.map(|k| (k.result.as_str(), k.reason.as_deref())) {
        Some((KEY_PENDING, _)) => "pending",
        Some((KEY_REFUSED, Some(NOT_PRIMARY))) => "waiting",
        Some((KEY_REFUSED, _)) => "refused",
        _ => "unknown",
    }
}

/// What [`due`] found: the key that signs now, its statements, and whether the stored answer says
/// that the cloud holds it already.
#[derive(Debug)]
pub(crate) struct Due {
    pub(crate) key: Fingerprint,
    pub(crate) statements: Vec<KeyStatement>,
    pub(crate) pinned: bool,
}

/// What the primary has to tell the cloud, read from its disk; `None` when the cluster is
/// unlinking.
pub(crate) fn due(src: &Arc<Sources>, cluster: &Cluster, now: u64) -> Result<Option<Due>, String> {
    due_while(src, cluster, now, || ())
}

/// [`due`], with what happens between its two reads.
pub(super) fn due_while(
    src: &Arc<Sources>,
    cluster: &Cluster,
    now: u64,
    between: impl FnOnce(),
) -> Result<Option<Due>, String> {
    // The key first. A rotation keeps its statement before the new key signs, so a state that is read later
    // leads to this key. The other way round a new key could go without its chain, as a stranger's.
    let (id, key) = cluster.identity.reload_with_key();
    between();
    let Some(file) = sync::identity_of(src, cluster)?
        .load_binding()
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let state = file.state;
    if state.unlink.is_some() {
        return Ok(None);
    }
    let signer = Fingerprint::of_spki(&signing_spki(&id).ok_or("no cluster signing key")?);
    let owner = Owner::of(&state, &id.meta.cluster_id).ok_or("malformed owner")?;
    Ok(Some(Due {
        key: signer,
        statements: statements_for(&state, &owner, &key?, now)?,
        pinned: is_pinned(&state, signer),
    }))
}
