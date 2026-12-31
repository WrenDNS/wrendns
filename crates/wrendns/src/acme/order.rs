// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-903, CLD-919 (T36.10d; ADR-1082, ADR-1085, ADR-1232) - one order at the certificate authority:
//! the account, the order, the proof by DNS-01, the request, and the chain; and the revocation of a
//! certificate.
//!
//! - **The transport** is the node's own HTTPS client: the public roots, a time limit and a size
//!   limit for each answer, no redirect. The authority's answers say where the next request goes: to
//!   the directory's own origin, or over HTTPS to a public host, and nowhere else.
//! - **The proof** is written and removed through the DNS-provider engine only (ownership, limits,
//!   audit). The name servers of the zone are asked for it, never this node's own data, before the
//!   authority is told to look. It is removed whatever the outcome. When the provider's entry allows
//!   no more writes for now, the order waits ([`PACE`]) and goes on.
//! - **Only the issuer** ([`super::issuer`]) writes a proof, tells the authority to look, sends the
//!   request and takes a proof away: a node that lost its lease on the way stops where it is.
//! - **The request** is for a key made here, or is a companion's own (API-918): that one is sent
//!   unchanged, and no key is made. An order can also stop once the names are proved ([`Finish`]).
//! - **The caller's say** ([`Guard`]): it is asked before the proof is announced and again
//!   immediately before the request is sent, and it gets the chain as soon as the authority gave it.
//!   Once the request is out, a failure does not mean that nothing was signed: the caller is told the
//!   order's address first, and can read it later ([`late_chain`]).
//! - **Nothing here stores or installs anything:** the caller judges the chain first.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use instant_acme::{
    Account, AuthorizationStatus, BodyWrapper, BytesResponse, CertificateIdentifier, ChallengeType,
    Error, HttpClient, Identifier, Key, NewOrder, OrderStatus, RetryPolicy, RevocationReason,
    RevocationRequest,
};
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use wrendns_config::certificate::Challenge;
use wrendns_filter::fetch::{Client, Resolve};
use wrendns_proto::rtype;

use super::csr::Csr;
use crate::authoritative::{ServerReport, is_public};
use crate::dns_provider::engine::{EngineError, Outcome, Who, engine};
use crate::dns_provider::{ProviderErrorKind, RecordSet, RecordType};
use crate::http::Sources;

/// The longest one call to the authority may take, and the most of its answer that is read.
const CALL: Duration = Duration::from_secs(30);
const MAX_ANSWER: u64 = 1024 * 1024;
/// The longest the authority may take to look at the proof, and then to sign.
const JUDGE: Duration = Duration::from_mins(5);
/// How long the zone's name servers have to show the proof, and how often they are asked.
const SPREAD: Duration = Duration::from_mins(10);
const ASK_EVERY: Duration = Duration::from_secs(10);
/// How long an order lets the DNS provider's own limits hold it up while it writes its proofs, and
/// again while it takes them away: ten names at one write a minute fit.
const PACE: Duration = Duration::from_mins(15);
/// The TTL of a proof.
const TTL: u32 = 60;
/// The most of the authority's words that are shown.
const MAX_WORDS: usize = 300;

/// The node's HTTPS client under the protocol crate.
struct Transport {
    /// The authority's directory: its origin is what the node was told to use.
    directory: http::Uri,
    own: Client,
    /// For any other host: it connects to public addresses only.
    other: Client,
}

/// A resolver that knows public addresses only.
pub(super) struct PublicOnly(pub(super) Arc<dyn Resolve>);

impl Resolve for PublicOnly {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
        Box::pin(async move {
            let mut all = self.0.resolve(host).await?;
            all.retain(|ip| is_public(*ip));
            if all.is_empty() {
                return Err(format!("{host} has no public address"));
            }
            Ok(all)
        })
    }
}

/// Whether `uri`, which the authority's answer named, is at another origin than `directory`. An error
/// when the node does not call it at all.
pub(super) fn elsewhere(directory: &http::Uri, uri: &http::Uri) -> Result<bool, String> {
    let port = |u: &http::Uri| {
        u.port_u16().unwrap_or(if u.scheme_str() == Some("http") {
            80
        } else {
            443
        })
    };
    let host = uri
        .host()
        .ok_or("the authority named an address without a host")?;
    if uri.scheme() == directory.scheme()
        && (directory.host()).is_some_and(|h| h.eq_ignore_ascii_case(host))
        && port(uri) == port(directory)
    {
        return Ok(false);
    }
    if uri.scheme_str() != Some("https") {
        return Err(format!(
            "the authority named an address at {host} that is not HTTPS"
        ));
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<IpAddr>().is_ok_and(|ip| !is_public(ip)) {
        return Err(format!(
            "the authority named {host}, which is not a public address"
        ));
    }
    Ok(true)
}

impl HttpClient for Transport {
    fn request(
        &self,
        req: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, Error>> + Send>> {
        let client = elsewhere(&self.directory, req.uri())
            .map(|other| if other { &self.other } else { &self.own }.clone());
        Box::pin(async move {
            let client = client.map_err(|e| Error::Other(e.into()))?;
            let (parts, body) = req.into_parts();
            let body = body.collect().await.map_err(|e| Error::Other(e.into()))?;
            let req = http::Request::from_parts(parts, body.to_bytes().to_vec());
            let call = tokio::time::timeout(CALL, client.request(req, MAX_ANSWER));
            let answer = call
                .await
                .map_err(|_| Error::Str("no answer in time"))?
                .map_err(|e| Error::Other(e.message.into()))?;
            Ok(BytesResponse::from(
                answer.map(|b| Full::new(Bytes::from(b))),
            ))
        })
    }
}

/// Why an order did not give a certificate, in words an admin can use. Never a key.
pub(super) type Fault = String;

fn words(e: &Error) -> Fault {
    let text: String = e
        .to_string()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_WORDS)
        .collect();
    format!("Let's Encrypt: {text}")
}

/// The account at the authority `directory` that `key` (PKCS#8, DER) belongs to; made on first use.
pub(super) async fn account(directory: &str, key: &[u8]) -> Result<Account, Fault> {
    let resolver = crate::node_resolver::shared();
    let http = Transport {
        directory: (directory.parse()).map_err(|_| "the authority's address is not a URL")?,
        own: Client::new(Arc::clone(&resolver), &[])?,
        other: Client::new(Arc::new(PublicOnly(resolver)), &[])?,
    };
    let der = PrivatePkcs8KeyDer::from(key.to_vec());
    let signer = Key::from_pkcs8_der(der.clone_key()).map_err(|e| words(&e))?;
    Account::builder_with_http(Box::new(http))
        .create_from_key((signer, PrivateKeyDer::Pkcs8(der)), directory.to_owned())
        .await
        .map(|(a, _)| a)
        .map_err(|e| words(&e))
}

/// A new account key, PKCS#8 DER.
pub(super) fn account_key() -> Result<Vec<u8>, Fault> {
    let (_, der) = Key::generate_pkcs8().map_err(|e| words(&e))?;
    Ok(der.secret_pkcs8_der().to_vec())
}

/// When the authority wants the certificate `leaf` renewed (Unix seconds, from and to), when it says.
pub(super) async fn renewal_window(account: &Account, leaf: &[u8]) -> Option<(i64, i64)> {
    let der = CertificateDer::from(leaf.to_vec());
    let id = CertificateIdentifier::try_from(&der).ok()?;
    let (info, _) = account.renewal_info(&id).await.ok()?;
    let w = info.suggested_window;
    Some((w.start.unix_timestamp(), w.end.unix_timestamp()))
}

/// REQ: API-918 - why a certificate is revoked (RFC 5280 section 5.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Why {
    /// Somebody else may have the key.
    KeyCompromise,
    /// A certificate for a newer key took its place.
    Superseded,
    /// It is not wanted any more.
    Cessation,
}

/// A certificate that the authority did not revoke.
#[derive(Debug)]
pub(super) enum Unrevoked {
    /// This account may not: it did not order it and has not proved the names
    /// ([`Finish::ProofOnly`]).
    NotAllowed(Fault),
    Failed(Fault),
}

/// Revokes the certificate `leaf` (DER) with the account that asks. One that is revoked already is
/// done. Only the issuer asks.
pub(super) async fn revoke(
    src: &Sources,
    account: &Account,
    leaf: &[u8],
    why: Why,
) -> Result<(), Unrevoked> {
    super::issuer(src).map_err(Unrevoked::Failed)?;
    let certificate = CertificateDer::from(leaf.to_vec());
    let reason = match why {
        Why::KeyCompromise => RevocationReason::KeyCompromise,
        Why::Superseded => RevocationReason::Superseded,
        Why::Cessation => RevocationReason::CessationOfOperation,
    };
    let asked = account
        .revoke(&RevocationRequest {
            certificate: &certificate,
            reason: Some(reason),
        })
        .await;
    match asked {
        Ok(()) => Ok(()),
        Err(e) if is_problem(&e, &["alreadyRevoked"]) => Ok(()),
        Err(e) if is_problem(&e, &["unauthorized"]) => Err(Unrevoked::NotAllowed(words(&e))),
        Err(e) => Err(Unrevoked::Failed(words(&e))),
    }
}

/// Whether the authority's answer is one of the ACME errors `types`.
fn is_problem(e: &Error, types: &[&str]) -> bool {
    matches!(e, Error::Api(p) if p.r#type.as_deref().is_some_and(|t| {
        types.contains(&t.trim_start_matches("urn:ietf:params:acme:error:"))
    }))
}

/// A proof to write: the record and every value it needs (a wildcard and its base share one).
type Proofs = BTreeMap<String, (Challenge, Vec<String>)>;

/// REQ: API-918 - what follows the proof.
#[derive(Clone, Copy)]
pub(super) enum Finish<'a> {
    /// A new key and a request for it, both made here.
    NewKey,
    /// A companion's request, sent unchanged. The order's names are exactly its name.
    Theirs(&'a Csr),
    /// Nothing: the account is to have proved the names, as a revocation by another account needs.
    ProofOnly,
}

/// Where an order asks its caller whether it may go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    /// Before each write of a proof.
    Write,
    /// Before the authority is told to look at a proof.
    Announce,
    /// Immediately before the request is sent: after it, the authority signs.
    Send,
}

/// REQ: API-918, CLD-903 - the caller's say in a running order, which takes minutes. Only an issuer
/// orders at all ([`super::issuer`]), which is looked at besides this.
pub(super) trait Guard: Send + Sync {
    /// Whether what is ordered is still wanted, or why not.
    fn check(&self, step: Step) -> Result<(), Fault>;

    /// The request goes out now, for the order at the address `order`. From here on the certificate
    /// may be signed, also when [`Order::run`] then fails and [`Guard::signed`] was never called:
    /// [`late_chain`] reads it. When the caller can't keep the address, the request isn't sent: a
    /// certificate that nobody knows of could never be revoked.
    fn sent(&self, order: &str) -> Result<(), Fault>;

    /// The authority signed: its chain, before anything else is done, the proof's clean-up included.
    fn signed(&self, chain: &str);
}

/// REQ: API-918 - what became of an order whose request was sent.
#[derive(Debug)]
pub(super) enum Late {
    /// It was signed: the chain (PEM).
    Signed(String),
    /// The authority is still at it: ask again later.
    Pending,
    /// The request did not arrive or was not taken: nothing was signed.
    Nothing,
}

/// Reads the order at `order` ([`Guard::sent`]) with the account that made it.
pub(super) async fn late_chain(account: &Account, order: &str) -> Result<Late, Fault> {
    let mut order = (account.order(order.to_owned()).await).map_err(|e| words(&e))?;
    match order.state().status {
        OrderStatus::Valid | OrderStatus::Processing => {}
        _ => return Ok(Late::Nothing),
    }
    let chain = order.certificate().await.map_err(|e| words(&e))?;
    Ok(chain.map_or(Late::Pending, Late::Signed))
}

/// The certificate an order replaces.
#[derive(Clone, Copy)]
pub(super) struct Old<'a> {
    pub(super) leaf: &'a [u8],
    /// The account that ordered it, when that was noted: with another one it is not named, because
    /// the authority would refuse the order.
    pub(super) by: Option<&'a str>,
}

/// What an order needs from the node.
pub(super) struct Order<'a> {
    pub(super) src: &'a Arc<Sources>,
    pub(super) account: &'a Account,
    pub(super) names: &'a [String],
    /// The certificate this one replaces: the authority does not count such an order.
    pub(super) replaces: Option<Old<'a>>,
    pub(super) finish: Finish<'a>,
    pub(super) guard: &'a dyn Guard,
    pub(super) who: Who,
    /// Where the proof of a domain goes.
    pub(super) place: &'a (dyn Fn(&str) -> Option<Challenge> + Send + Sync),
}

/// What an order gave; the chain (PEM) as the authority has it.
pub(super) enum Got {
    /// With the key that was made for it.
    Own { chain: String, key: Box<KeyPair> },
    /// For the key of the request that was given.
    Theirs { chain: String },
    /// The names are proved, and nothing was asked for.
    Proved,
}

impl Order<'_> {
    /// Orders the certificate. The proofs are taken away again on every path. `again` counts a second
    /// request for an order, or says why there may be none.
    pub(super) async fn run(
        &self,
        again: &mut (dyn FnMut() -> Result<(), Fault> + Send),
    ) -> Result<Got, Fault> {
        if let Finish::Theirs(csr) = self.finish
            && self.names != [csr.name()]
        {
            return Err("the request is for another name than the order".into());
        }
        let ids: Vec<Identifier> = self.names.iter().cloned().map(Identifier::Dns).collect();
        let old = (self.replaces)
            .filter(|o| o.by.is_none_or(|by| by == self.account.id()))
            .map(|o| CertificateDer::from(o.leaf.to_vec()));
        let mut new = NewOrder::new(&ids);
        if let Some(id) = old
            .as_ref()
            .and_then(|l| CertificateIdentifier::try_from(l).ok())
        {
            new = new.replaces(id);
        }
        let mut order = match self.account.new_order(&new).await {
            // The authority has no ARI: nothing was sent yet.
            Err(Error::Unsupported(_)) if old.is_some() => {
                self.account.new_order(&NewOrder::new(&ids)).await
            }
            // It refuses the naming of the old certificate, not the order. After any other error (a
            // limit, an answer that was lost) a second request could be one too many.
            Err(e) if old.is_some() && refuses_the_old(&e) => {
                again()?;
                self.account.new_order(&NewOrder::new(&ids)).await
            }
            r => r,
        }
        .map_err(|e| words(&e))?;
        let proofs = self.proofs(&mut order).await?;
        let mut written = Vec::new();
        let r = self.prove_and_sign(&mut order, &proofs, &mut written).await;
        let end = tokio::time::Instant::now() + PACE;
        for ch in &written {
            remove(self.src, &self.who, ch, end).await;
        }
        r
    }

    /// The proofs the authority asks for.
    async fn proofs(&self, order: &mut instant_acme::Order) -> Result<Proofs, Fault> {
        let mut out = Proofs::new();
        let mut all = order.authorizations();
        while let Some(a) = all.next().await {
            let mut a = a.map_err(|e| words(&e))?;
            if a.status == AuthorizationStatus::Valid {
                continue;
            }
            let c = a
                .challenge(ChallengeType::Dns01)
                .ok_or("Let's Encrypt offered no proof by DNS")?;
            let domain = match c.identifier().identifier {
                Identifier::Dns(d) => d.trim_start_matches("*.").to_ascii_lowercase(),
                _ => return Err("Let's Encrypt asked about something that is no name".into()),
            };
            // Only what was asked for: an answer that names something else writes nothing.
            if !(self.names.iter()).any(|n| n.trim_start_matches("*.") == domain) {
                return Err(format!(
                    "Let's Encrypt asked about `{domain}`, which was not ordered"
                ));
            }
            let place = (self.place)(&domain).ok_or("the DNS provider of the entry is gone")?;
            let value = c.key_authorization().dns_value();
            let e = out
                .entry(place.record.clone())
                .or_insert_with(|| (place, Vec::new()));
            e.1.push(value);
        }
        Ok(out)
    }

    async fn prove_and_sign(
        &self,
        order: &mut instant_acme::Order,
        proofs: &Proofs,
        written: &mut Vec<Challenge>,
    ) -> Result<Got, Fault> {
        let end = tokio::time::Instant::now() + PACE;
        for (place, values) in proofs.values() {
            // Noted first: a write whose answer is lost is taken away too.
            written.push(place.clone());
            self.write(place, values, end).await?;
        }
        for (place, values) in proofs.values() {
            self.wait_for(place, values).await?;
        }
        let mut all = order.authorizations();
        while let Some(a) = all.next().await {
            let mut a = a.map_err(|e| words(&e))?;
            if a.status == AuthorizationStatus::Valid {
                continue;
            }
            // Writing and waiting took minutes: another node may order by now.
            self.may(Step::Announce)?;
            let mut c = a
                .challenge(ChallengeType::Dns01)
                .ok_or("Let's Encrypt offered no proof by DNS")?;
            c.set_ready().await.map_err(|e| words(&e))?;
        }
        let patience = RetryPolicy::new()
            .initial_delay(Duration::from_secs(if cfg!(test) { 0 } else { 2 }))
            .timeout(if cfg!(test) { CALL / 10 } else { JUDGE });
        match order.poll_ready(&patience).await {
            Ok(OrderStatus::Ready) => {}
            Ok(_) => return Err(self.refusal(order).await),
            Err(e) => return Err(words(&e)),
        }
        let (csr, key) = match self.finish {
            Finish::ProofOnly => return Ok(Got::Proved),
            Finish::Theirs(csr) => (csr.der().to_vec(), None),
            Finish::NewKey => {
                let (csr, key) = self.new_request()?;
                (csr, Some(key))
            }
        };
        // REQ: API-918 - the last look: after the request the authority signs.
        self.may(Step::Send)?;
        self.guard.sent(order.url())?;
        order.finalize_csr(&csr).await.map_err(|e| words(&e))?;
        let chain = order
            .poll_certificate(&patience)
            .await
            .map_err(|e| words(&e))?;
        self.guard.signed(&chain);
        Ok(match key {
            Some(key) => Got::Own {
                chain,
                key: Box::new(key),
            },
            None => Got::Theirs { chain },
        })
    }

    /// Whether the order goes on at `step`. The caller is asked first: a node that orders no more is no
    /// failure of the order, and the caller has to know that.
    fn may(&self, step: Step) -> Result<(), Fault> {
        self.guard.check(step)?;
        super::issuer(self.src)
    }

    /// A new key, and the request for it.
    fn new_request(&self) -> Result<(Vec<u8>, KeyPair), Fault> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|_| "the certificate's key could not be made")?;
        let mut params = CertificateParams::new(self.names.to_vec())
            .map_err(|e| format!("the request could not be made: {e}"))?;
        params.distinguished_name = DistinguishedName::new();
        let csr = params
            .serialize_request(&key)
            .map_err(|e| format!("the request could not be made: {e}"))?;
        Ok((csr.der().to_vec(), key))
    }

    /// Why the authority did not accept the proof.
    async fn refusal(&self, order: &mut instant_acme::Order) -> Fault {
        let mut all = order.authorizations();
        while let Some(a) = all.next().await {
            let Ok(mut a) = a else { continue };
            if let Ok(s) = a.refresh().await
                && let Some(p) = s.challenges.iter().find_map(|c| c.error.as_ref())
            {
                return words(&Error::Api(p.clone()));
            }
        }
        "Let's Encrypt did not accept the proof".to_owned()
    }

    async fn write(
        &self,
        place: &Challenge,
        values: &[String],
        end: tokio::time::Instant,
    ) -> Result<(), Fault> {
        let mut values = values.to_vec();
        values.sort();
        let want = RecordSet {
            name: place.record.clone(),
            rtype: RecordType::Txt,
            ttl: TTL,
            values,
        };
        let (cfg, h, auth) = provider(self.src, place)?;
        let ensure = || async {
            // Looked at again after each wait: only the node that orders writes.
            self.may(Step::Write).map_err(EngineError::Refused)?;
            engine().ensure(&auth, &cfg, &h, &self.who, &want).await
        };
        let mut r = paced(end, ensure).await;
        // REQ: API-918 - the write may have been made though its answer was lost, and the ledger then still
        // has the trial's value: the same value again brings it up to date, so that the proof can be
        // taken away. Only a companion's order has a trial before it.
        if !matches!(self.finish, Finish::NewKey)
            && matches!(&r, Err(EngineError::Provider(e)) if matches!(
                e.kind,
                ProviderErrorKind::Unavailable | ProviderErrorKind::Timeout
            ))
        {
            r = paced(end, ensure).await;
        }
        match r {
            Ok(Outcome::DryRun(_)) => Err(format!(
                "the DNS provider `{}` is in dry run, so the proof was not written: test it first (Settings, DNS providers)",
                cfg.name
            )),
            Ok(_) => Ok(()),
            Err(e) => Err(told(&e)),
        }
    }

    /// Waits until every name server of the zone shows `values`.
    async fn wait_for(&self, place: &Challenge, values: &[String]) -> Result<(), Fault> {
        let end = tokio::time::Instant::now() + if cfg!(test) { CALL / 30 } else { SPREAD };
        loop {
            let why = match self.shown(place, values).await {
                Ok(()) => return Ok(()),
                Err(why) => why,
            };
            if tokio::time::Instant::now() >= end {
                return Err(format!(
                    "the proof `{}` is not at the name servers: {why}",
                    place.record
                ));
            }
            tokio::time::sleep(if cfg!(test) { CALL / 300 } else { ASK_EVERY }).await;
        }
    }

    async fn shown(&self, place: &Challenge, values: &[String]) -> Result<(), String> {
        #[cfg(test)]
        if let Some(r) = super::fake_ca::shown(place, values) {
            return r;
        }
        let (up, limits) =
            crate::dns_provider_ops::lookup(self.src, &place.provider).map_err(|p| p.detail)?;
        let reports = crate::authoritative::ask_all(
            up.as_ref(),
            &place.zone,
            &place.record,
            rtype::TXT,
            &limits,
        )
        .await
        .map_err(|e| e.to_string())?;
        judge(&reports, &place.record, values)
    }
}

/// `call`, made again when the engine says to come back later, as long as that is before `end`.
async fn paced<F>(
    end: tokio::time::Instant,
    mut call: impl FnMut() -> F + Send,
) -> Result<Outcome, EngineError>
where
    F: Future<Output = Result<Outcome, EngineError>> + Send,
{
    loop {
        let r = call().await;
        let Err(EngineError::Limited { retry_after, .. } | EngineError::Backoff(retry_after)) = &r
        else {
            return r;
        };
        // A little more: the engine counts by its own clock.
        let wait = *retry_after + Duration::from_millis(500);
        if tokio::time::Instant::now() + wait > end {
            return r;
        }
        tracing::debug!(
            seconds = wait.as_secs(),
            "a certificate's proof waits for the DNS provider's limit"
        );
        rest(wait).await;
    }
}

/// Takes a proof away. A failure is in the provider's own health and audit entry; the next order
/// for the name replaces what stayed. A node that no longer orders leaves it: the authority gives
/// one account the same order again, so the new issuer's proof can be this very value, and its
/// clean-up takes it away.
async fn remove(
    src: &Arc<Sources>,
    who: &Who,
    place: &Challenge,
    end: tokio::time::Instant,
) -> bool {
    let Ok((cfg, h, auth)) = provider(src, place) else {
        return false;
    };
    for wait in [0, 5, 60] {
        tokio::time::sleep(Duration::from_secs(if cfg!(test) { 0 } else { wait })).await;
        let r = paced(end, || async {
            super::issuer(src).map_err(EngineError::Refused)?;
            engine()
                .delete(&auth, &cfg, &h, who, &place.record, RecordType::Txt)
                .await
        })
        .await;
        match r {
            Ok(_) => return true,
            Err(e) => {
                tracing::warn!(record = %place.record, "a certificate's proof could not be taken away: {e}");
                // The limit frees no place in time, or this node orders no more: asking again
                // would not help.
                if matches!(e, EngineError::Limited { .. } | EngineError::Backoff(_))
                    || super::issuer(src).is_err()
                {
                    return false;
                }
            }
        }
    }
    false
}

/// REQ: API-918 - takes a trial's value away when no proof took its place; a record that is gone costs no
/// write. `true` when nothing of ours is there any more.
pub(super) async fn take_away(src: &Arc<Sources>, who: &Who, place: &Challenge) -> bool {
    remove(src, who, place, tokio::time::Instant::now() + PACE).await
}

#[allow(clippy::type_complexity)] // the three things every call of the engine needs
fn provider(
    src: &Sources,
    place: &Challenge,
) -> Result<
    (
        wrendns_config::DnsProviderConfig,
        crate::dns_provider::registry::Handle,
        Arc<wrendns_api::auth::Auth>,
    ),
    Fault,
> {
    let cfg = crate::dns_provider_ops::find(src, &place.provider).map_err(|p| p.detail)?;
    let h = crate::dns_provider_ops::handle(src, &cfg).map_err(|p| p.detail)?;
    let auth = src.auth.get().cloned().ok_or("the node is starting")?;
    Ok((cfg, h, auth))
}

/// Waits for the DNS provider's limit. In a test the engine's clock moves instead.
async fn rest(wait: Duration) {
    #[cfg(test)]
    {
        engine().advance(wait);
        tokio::task::yield_now().await;
    }
    #[cfg(not(test))]
    tokio::time::sleep(wait).await;
}

/// Whether the authority refused the certificate that an order says it replaces (RFC 9773 section 5):
/// it was replaced already, or its identifier is not one the authority can read.
fn refuses_the_old(e: &Error) -> bool {
    is_problem(e, &["alreadyReplaced", "malformed"])
}

/// Whether every name server shows every value: a server counts when one of its addresses does and
/// none answers without them.
pub(super) fn judge(
    reports: &[ServerReport],
    record: &str,
    values: &[String],
) -> Result<(), String> {
    let mut by: BTreeMap<&str, (bool, bool)> = BTreeMap::new();
    for r in reports {
        let v = by.entry(r.server.as_str()).or_default();
        if let Ok(reply) = &r.outcome {
            let got = reply.txts(record);
            if reply.aa && values.iter().all(|w| got.contains(w)) {
                v.0 = true;
            } else {
                v.1 = true;
            }
        }
    }
    let missing: Vec<&str> = by
        .iter()
        .filter(|(_, (good, wrong))| !good || *wrong)
        .map(|(s, _)| *s)
        .collect();
    if by.is_empty() {
        return Err("no name server could be asked".into());
    }
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!("{} do not show it", missing.join(", ")))
}

/// An engine's error in the words the panel shows.
fn told(e: &EngineError) -> Fault {
    e.to_string()
}
