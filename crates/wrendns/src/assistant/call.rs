// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904 (T59.2; ADR-1149 decision 2; design sections 6.6, 9 and 12) - one model call
//! with its money: the conversation budget checked at the requested model's price, the worst
//! case reserved at the price table's ceiling from the primary's ledgers (or this node's local
//! allowance when the primary is unreachable), the call, and its settlement. 429 and 529 are
//! retried twice after `retry-after`, each retry reserving again; nothing else is retried. The
//! month's and the day's reservation reads the input twice and writes the output twice (a refusal
//! fallback bills its own passes, [`price::INPUT_PASSES`] and [`price::OUTPUT_PASSES`]), a
//! failure after the request was sent or a cancelled call settles from observed partial usage
//! when reported and otherwise keeps the whole reservation (it may have been billed).

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;

use super::client::{ApiKey, CallError, Client, Message};
use super::ledger::{Allowance, Caps, Ledger, Refusal};
use super::price::{self, Cost};
use super::sse;

pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Retries after the first attempt (design section 12).
pub(crate) const RETRIES: u32 = 2;
/// The longest `retry-after` the node waits; a longer one is cut to this.
pub(crate) const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);
/// The wait when a 429 or 529 names none.
pub(crate) const DEFAULT_RETRY_AFTER: Duration = Duration::from_secs(2);

/// The node's books: the primary's ledgers (when this node is the primary or reaches it) and
/// this node's local allowance (design section 6.6).
#[derive(Debug, Default)]
pub(crate) struct Books {
    pub ledger: Ledger,
    pub allowance: Allowance,
    /// False while the primary cannot be reached: spending goes to the local allowance.
    pub primary_unreachable: bool,
}

/// Which book a reservation came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Book {
    Ledger(u64),
    Allowance(u64),
}

impl Books {
    fn reserve(
        &mut self,
        now: i64,
        person: &str,
        amount: u64,
        caps: Caps,
    ) -> Result<Book, Refusal> {
        if self.primary_unreachable {
            self.allowance
                .reserve(now, person, amount, caps)
                .map(Book::Allowance)
        } else {
            self.ledger
                .reserve(now, person, amount, caps)
                .map(Book::Ledger)
        }
    }

    fn settle(&mut self, now: i64, b: Book, cost: Option<u64>) -> u64 {
        match b {
            Book::Ledger(id) => self.ledger.settle(now, id, cost),
            Book::Allowance(id) => self.allowance.settle(now, id, cost),
        }
    }

    fn release(&mut self, b: Book) {
        match b {
            Book::Ledger(id) => self.ledger.release(id),
            Book::Allowance(id) => self.allowance.release(id),
        }
    }
}

/// Why a reservation could not be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReserveError {
    Refused(Refusal),
    UpgradeRequired,
    Unavailable(String),
}

/// Storage and cluster transport for reserving, settling, and releasing assistant call budgets.
pub(crate) trait BookKeeper: Sync {
    type Ticket: Send + 'static;

    fn reserve<'a>(
        &'a self,
        now: i64,
        person: &'a str,
        amount: u64,
        caps: Caps,
    ) -> BoxFuture<'a, Result<Self::Ticket, ReserveError>>;

    fn settle(&self, now: i64, ticket: Self::Ticket, cost: Option<u64>) -> BoxFuture<'_, u64>;

    fn release(&self, ticket: Self::Ticket) -> BoxFuture<'_, ()>;

    /// Synchronous best-effort settlement used when a call future is dropped mid-flight.
    fn settle_on_drop(&self, now: i64, ticket: Self::Ticket, cost: Option<u64>);
}

impl BookKeeper for Mutex<Books> {
    type Ticket = Book;

    fn reserve<'a>(
        &'a self,
        now: i64,
        person: &'a str,
        amount: u64,
        caps: Caps,
    ) -> BoxFuture<'a, Result<Self::Ticket, ReserveError>> {
        let res = lock(self)
            .reserve(now, person, amount, caps)
            .map_err(ReserveError::Refused);
        Box::pin(std::future::ready(res))
    }

    fn settle(&self, now: i64, ticket: Self::Ticket, cost: Option<u64>) -> BoxFuture<'_, u64> {
        let charged = lock(self).settle(now, ticket, cost);
        Box::pin(std::future::ready(charged))
    }

    fn release(&self, ticket: Self::Ticket) -> BoxFuture<'_, ()> {
        lock(self).release(ticket);
        Box::pin(std::future::ready(()))
    }

    fn settle_on_drop(&self, now: i64, ticket: Self::Ticket, cost: Option<u64>) {
        lock(self).settle(now, ticket, cost);
    }
}

/// One call to make.
#[derive(Debug, Clone)]
pub(crate) struct Plan {
    /// The person the call is charged to (their user ID).
    pub person: String,
    /// The requested model's id.
    pub model: String,
    pub max_tokens: u64,
    /// The request body (JSON).
    pub body: Bytes,
    /// What this conversation has spent and may spend, in nano-dollars.
    pub conversation_spent: u64,
    pub conversation_budget: u64,
    pub caps: Caps,
    /// The turn's deadline (design section 10.4: 5 minutes).
    pub deadline: Instant,
}

/// Why a call produced no message.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Failure {
    /// Refused before anything was sent: which cap, and its numbers.
    Refused(Refusal),
    /// The API or the connection failed (after any retries). `charged` is what the books kept:
    /// the whole reservation for a cut stream, nothing for a refused request.
    Call { error: CallError, charged: u64 },
}

/// A complete response and what it cost.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Done {
    pub message: Message,
    pub cost: Cost,
    pub attempts: u32,
}

/// Sentinel stored in `observed` before the stream reports any usage.
const UNOBSERVED: u64 = u64::MAX;

/// REQ: AGT-904 (design section 9, #367) - an open reservation that is closed whatever happens:
/// settled or released by the call, or, when the call's future is dropped (the person pressed Stop,
/// the browser went away), settled from the usage observed so far if the stream reported any, else
/// at the whole reservation (the request may have been sent and billed). Without it a cancelled call
/// would hold its reservation until the node restarts.
struct Held<'a, B: BookKeeper> {
    books: &'a B,
    ticket: Option<B::Ticket>,
    now: &'a (dyn Fn() -> i64 + Send + Sync),
    observed: &'a std::sync::atomic::AtomicU64,
}

impl<B: BookKeeper> Held<'_, B> {
    async fn settle(mut self, cost: Option<u64>) -> u64 {
        match self.ticket.take() {
            Some(t) => self.books.settle((self.now)(), t, cost).await,
            None => 0,
        }
    }

    async fn release(mut self) {
        if let Some(t) = self.ticket.take() {
            self.books.release(t).await;
        }
    }
}

impl<B: BookKeeper> Drop for Held<'_, B> {
    fn drop(&mut self) {
        if let Some(t) = self.ticket.take() {
            let seen = self.observed.load(std::sync::atomic::Ordering::Acquire);
            let cost = (seen != UNOBSERVED).then_some(seen);
            self.books.settle_on_drop((self.now)(), t, cost);
        }
    }
}

/// Makes one call against any [`BookKeeper`]: checks, reserves, sends, settles; retries 429 and
/// 529.
pub(crate) async fn call_with<B: BookKeeper>(
    client: &Client,
    key: &ApiKey,
    books: &B,
    plan: &Plan,
    now: &(dyn Fn() -> i64 + Send + Sync),
    on_event: &mut (dyn FnMut(&sse::Event) + Send),
) -> Result<Done, Failure> {
    call_with_retry(client, key, books, plan, now, on_event, &mut |_, _, _| {}).await
}

/// Same as [`call_with`], notifying `on_retry(status, attempt, wait)` before sleeping on each
/// retried 429 or 529 response (design §12 row 5).
pub(crate) async fn call_with_retry<B: BookKeeper>(
    client: &Client,
    key: &ApiKey,
    books: &B,
    plan: &Plan,
    now: &(dyn Fn() -> i64 + Send + Sync),
    on_event: &mut (dyn FnMut(&sse::Event) + Send),
    on_retry: &mut (dyn FnMut(u16, u32, Duration) + Send),
) -> Result<Done, Failure> {
    let est = price::estimate_tokens(plan.body.len());
    // The conversation budget, at the requested model's price (design section 9, T59.1).
    let own = price::worst_case(est, plan.max_tokens, &price::price_of(&plan.model).0);
    if plan.conversation_spent.saturating_add(own) > plan.conversation_budget {
        return Err(Failure::Refused(Refusal::Conversation {
            cap: plan.conversation_budget,
            used: plan.conversation_spent,
        }));
    }
    // The month and the day, at the ceiling: a fallback may answer from a dearer model, and a
    // refusal mid-output bills output on both attempts (`price::reservation`).
    let worst = price::reservation(est, plan.max_tokens);
    let mut attempt = 0;
    loop {
        attempt += 1;
        let ticket = books
            .reserve(now(), &plan.person, worst, plan.caps)
            .await
            .map_err(|e| match e {
                ReserveError::Refused(r) => Failure::Refused(r),
                ReserveError::UpgradeRequired => Failure::Call {
                    error: CallError::Connect(
                        "the primary node must be upgraded to reserve assistant budget".to_owned(),
                    ),
                    charged: 0,
                },
                ReserveError::Unavailable(msg) => Failure::Call {
                    error: CallError::Connect(msg),
                    charged: 0,
                },
            })?;
        let observed = std::sync::atomic::AtomicU64::new(UNOBSERVED);
        let held = Held {
            books,
            ticket: Some(ticket),
            now,
            observed: &observed,
        };
        match client
            .send(
                key,
                plan.body.clone(),
                plan.deadline,
                Some(&observed),
                on_event,
            )
            .await
        {
            Ok(message) => {
                let cost =
                    price::response_cost(&message.model, &message.usage, &message.iterations);
                held.settle(Some(cost.nanos)).await;
                return Ok(Done {
                    message,
                    cost,
                    attempts: attempt,
                });
            }
            Err(e) if e.retryable() && attempt <= RETRIES => {
                held.release().await;
                let (status, wait) = match &e {
                    CallError::Status {
                        status,
                        retry_after,
                        ..
                    } => (
                        *status,
                        retry_after
                            .unwrap_or(DEFAULT_RETRY_AFTER)
                            .min(MAX_RETRY_AFTER),
                    ),
                    _ => (0, DEFAULT_RETRY_AFTER),
                };
                if Instant::now() + wait >= plan.deadline {
                    return Err(Failure::Call {
                        error: e,
                        charged: 0,
                    });
                }
                on_retry(status, attempt, wait);
                tokio::time::sleep(wait).await;
            }
            Err(e) => {
                let charged = if e.maybe_billed() {
                    let cost = e
                        .partial()
                        .filter(|m| m.has_usage())
                        .map(|m| price::response_cost(&m.model, &m.usage, &m.iterations).nanos);
                    held.settle(cost).await
                } else {
                    held.release().await;
                    0
                };
                return Err(Failure::Call { error: e, charged });
            }
        }
    }
}

/// Makes one call against in-memory [`Books`]: checks, reserves, sends, settles; retries 429 and
/// 529.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn call(
    client: &Client,
    key: &ApiKey,
    books: &Mutex<Books>,
    plan: &Plan,
    now: &(dyn Fn() -> i64 + Send + Sync),
    on_event: &mut (dyn FnMut(&sse::Event) + Send),
) -> Result<Done, Failure> {
    call_with(client, key, books, plan, now, on_event).await
}

fn lock(m: &Mutex<Books>) -> std::sync::MutexGuard<'_, Books> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
