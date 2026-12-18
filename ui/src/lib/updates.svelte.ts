// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-910, API-901 (T43.7; ADR-1124 point 20, design 8.4) — the parts of updates from the UI
// that the main bundle carries: the status read (`GET /api/v1/updates`), who may act, each node's
// state in words for the Cluster page's Update column, the manual step for a node that is not
// updated from here, and the switch that opens the update dialog. The dialog, the progress and
// failure views and the OIDC return page are one lazy chunk (`components/update/`), loaded at the
// first click on Update (or on the return from the identity provider).
import type { Component } from 'svelte';
import { api, type S } from './api';
import { loadTopics } from './help';
import { navigate, route } from './router.svelte';

export const updates = $state({
  overview: null as S['UpdateOverview'] | null,
  error: null as unknown,
  /** The rollout the start answered with (REQ: API-910, #339), until the overview carries it. */
  started: null as S['UpdateRolloutInfo'] | null,
  startedAt: 0,
});

/** How long the start answer stands in for a status that does not carry the rollout yet. */
const STARTED_GRACE_MS = 120_000;

/**
 * REQ: API-910 (#339) - whether the start answer no longer stands in for the status: the status
 * carries that rollout or a newer one, every node it lists runs the rollout's target (it finished
 * between two reads and the status dropped it), or the grace has passed.
 */
function standInDone(o: S['UpdateOverview'] | null, s: S['UpdateRolloutInfo'], now: number): boolean {
  if (now - updates.startedAt > STARTED_GRACE_MS) return true;
  const carried = o?.rollout;
  if (carried && (carried.id === s.id || carried.startedUnixSeconds > s.startedUnixSeconds)) return true;
  return !!o && o.nodes.length > 0 && o.nodes.every((n) => n.version === s.targetVersion);
}

/** The rollout the progress view shows: the status's, or while it lags the one just started. */
export function shownRollout(o: S['UpdateOverview'] | null): S['UpdateRolloutInfo'] | null {
  const s = updates.started;
  if (s && !standInDone(o, s, Date.now())) {
    const carried = o?.rollout;
    // An older (finished) rollout in the status does not mask the one just started.
    if (!carried || carried.startedUnixSeconds <= s.startedUnixSeconds) return s;
  }
  return o?.rollout ?? null;
}

/** Reads the status (viewers and up); a failure keeps the last answer. */
export async function refreshUpdates(): Promise<void> {
  try {
    updates.overview = await api.updates();
    updates.error = null;
  } catch (e) {
    updates.error = e;
  }
  if (updates.started && standInDone(updates.overview, updates.started, Date.now())) {
    updates.started = null;
  }
}

/**
 * REQ: API-910 (#339) - a replica's start is forwarded to the primary, and the rollout reaches the
 * replica's status with the next heartbeat. The start answer is the rollout, so the progress view
 * shows it at once rather than "No update is under way" for those seconds.
 */
export function noteStarted(r: S['UpdateRolloutInfo']): void {
  updates.started = r;
  updates.startedAt = Date.now();
}

/** Which view of the update chunk is open. */
export type UpdateView = 'plan' | 'progress' | 'return';

export const updateFlow = $state({
  open: false,
  view: 'plan' as UpdateView,
  /** A rollout stopped with `index_moved`: the plan view starts the newer build. */
  newer: false,
});

let chunk: Promise<{ default: Component }> | undefined;

/** The update chunk, imported once (a failed import is tried again on the next click). */
export function loadUpdateFlow(): Promise<{ default: Component }> {
  chunk ??= import('./components/update/UpdateFlow.svelte').catch((e) => {
    chunk = undefined;
    throw e;
  });
  return chunk;
}

/**
 * REQ: API-910 (T43.7; design 8.1 steps 4 and 5, ADR-1125 point 25a) — the OIDC return's outcome, as
 * the entry node put it in the address (`#/cluster?update=done|code|failed&op&node&code&reason&proof`).
 * The main bundle takes it out of the address and the history entry at once (`history.replaceState`),
 * on any route and before the page or the update chunk loads, so the code wait's handle does not stay
 * in the address bar when the chunk fails to load, the sign-in page shows, or another page opens. It
 * is kept here, in memory only, for the return page. Only the known values are kept: the outcome and
 * the operation are one of three words; `node` is free text the page shows only when it names a
 * member the update status lists.
 */
export type UpdateReturn = {
  outcome: 'done' | 'code' | 'failed';
  op: 'start' | 'retry' | 'skip';
  node: string;
  code: string;
  reason: string;
  proof: string;
};
const RETURN_KEYS = ['update', 'op', 'node', 'code', 'reason', 'proof'];
const OUTCOMES = ['done', 'code', 'failed'] as const;
const OPS = ['start', 'retry', 'skip'] as const;
const pick = <T extends string>(v: string | null, of: readonly T[], or: T | null): T | null => (of as readonly string[]).includes(v ?? '') ? (v as T) : or;

export const updateReturn = $state({ value: null as UpdateReturn | null });

/** Takes the return's parameters out of the address (any route), keeping a Cluster-page outcome in memory. */
export function takeUpdateReturn(): void {
  const p = route.params;
  if (!p.has('update') && !p.has('proof')) return;
  const outcome = pick(p.get('update'), OUTCOMES, null);
  if (outcome && route.path === '/cluster') {
    updateReturn.value = {
      outcome,
      op: pick(p.get('op'), OPS, 'start') ?? 'start',
      node: (p.get('node') ?? '').slice(0, 128),
      code: (p.get('code') ?? '').slice(0, 64),
      reason: (p.get('reason') ?? '').slice(0, 64),
      proof: outcome === 'code' ? (p.get('proof') ?? '').slice(0, 256) : '',
    };
  }
  const rest: Record<string, string> = {};
  for (const [k, v] of p) if (!RETURN_KEYS.includes(k)) rest[k] = v;
  navigate(route.path, rest, true);
}

let watching = false;

/** Called once by the app at start: takes the return out of the address now and on every later address change. */
export function watchUpdateReturn(): void {
  takeUpdateReturn();
  if (watching) return;
  watching = true;
  window.addEventListener('hashchange', takeUpdateReturn);
}

export function openUpdate(view: UpdateView, newer = false) {
  updateFlow.view = view;
  updateFlow.newer = newer;
  updateFlow.open = true;
}

export function closeUpdate() {
  updateFlow.open = false;
  void refreshUpdates();
}

/** A rollout that still asks for attention: under way, paused or stopped. */
export function activeRollout(o: S['UpdateOverview'] | null): S['UpdateRolloutInfo'] | null {
  const r = o?.rollout;
  return r && (r.state === 'running' || r.state === 'paused' || r.state === 'stopped') ? r : null;
}

/** The members that do not run the available version yet. */
export function behind(o: S['UpdateOverview'] | null): S['UpdateNodeInfo'][] {
  const v = o?.available?.version;
  return o && v ? o.nodes.filter((n) => n.version !== v) : [];
}

/** A member this page could update: native, its helper present, no switch off, behind the target. */
export function updatable(n: S['UpdateNodeInfo'], target: string): boolean {
  return n.installType === 'native' && n.helper === 'present' && n.offBy.length === 0 && n.version !== target;
}

/** Whether an Update button is offered: an update exists and at least one member can take it from here. */
export function canOffer(o: S['UpdateOverview'] | null): boolean {
  const v = o?.available?.version;
  return !!o && !!v && o.nodes.some((n) => updatable(n, v));
}

/** One member's step of a rollout, in words (design 8.4: waiting, downloading, checking, restarting, starting, baking, ...). */
export function stepWord(st: S['UpdateStepInfo'], n: S['UpdateNodeInfo'] | undefined, nowS: number): string {
  const job = n?.job?.state;
  switch (st.state) {
    case 'waiting':
      return 'waiting';
    case 'handing_over':
      return 'handing over its primary role';
    case 'ordered':
    case 'installing':
      if (job === 'downloading') return 'downloading';
      if (job === 'verifying') return 'checking';
      if (job === 'installing') return 'restarting';
      if (job === 'waiting_ready') return 'starting';
      return st.state === 'ordered' ? 'ordered to update' : 'installing';
    case 'baking': {
      const left = bakeLeft(st, nowS);
      return left === null ? 'baking' : `baking, ${clock(left)} left`;
    }
    case 'committing':
      return 'keeping the new version';
    case 'restoring':
      return 'restoring the previous version';
    case 'updated':
      return 'updated';
    case 'failed':
      return 'failed';
    case 'restored':
      return 'restored';
    case 'restore_failed':
      return 'restore failed';
    case 'timed_out':
      return 'timed out';
    case 'cancelled':
      return 'cancelled';
    case 'skipped':
      return 'skipped';
    default:
      return st.state.replaceAll('_', ' ');
  }
}

/** The tone of a step's badge. */
export function stepTone(state: string): '' | 'ok' | 'warn' | 'bad' {
  if (state === 'updated') return 'ok';
  if (state === 'failed' || state === 'restore_failed' || state === 'timed_out') return 'bad';
  if (state === 'restored' || state === 'skipped' || state === 'restoring' || state === 'cancelled') return 'warn';
  return '';
}

/** Seconds left of a step's bake (null when it is not baking or the start is not known). */
export function bakeLeft(st: S['UpdateStepInfo'], nowS: number, bakeSecs?: number): number | null {
  const from = st.bakeFromUnixSeconds;
  if (st.state !== 'baking' || !from) return null;
  const total = bakeSecs ?? updates.overview?.rollout?.bakeSecs ?? 0;
  return Math.max(0, from + total - nowS);
}

export const clock = (s: number) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`;

/**
 * REQ: API-910, NFR-008 (T43.7; ADR-1125 point 25) — the update views' sentences (the manual steps, the
 * codes, the refusals) are the help glossary's `update-codes` topic, fetched from the node with the
 * glossary and outside the UI's size budget, so the main bundle and the update chunk carry only keys.
 */
const words = $state({ map: null as Map<string, string> | null });
let asked: Promise<void> | undefined;

export function loadUpdateWords(): void {
  asked ??= loadTopics()
    .then((m) => {
      words.map = new Map((m.get('update-codes')?.items ?? []).map((i) => [i.name, i.line]));
    })
    .catch(() => {
      asked = undefined;
    });
}

/** The words for `key` with `{name}` filled from `vars`: empty while the glossary loads, the key in words if it has none. */
export function say(key: string, vars: Record<string, string> = {}): string {
  loadUpdateWords();
  if (!words.map) return '';
  const line = words.map.get(key);
  if (line === undefined) return key.replace(/^\w+:/, '').replaceAll('_', ' ');
  return line.replace(/\{(\w+)\}/g, (_, k: string) => vars[k] ?? '');
}

/** Whether the glossary has words for `key` (false while it loads). */
export function known(key: string): boolean {
  loadUpdateWords();
  return !!words.map?.has(key);
}

/** A clause as a sentence: a capital first letter and a full stop. */
export const sentence = (s: string) => (s ? `${s[0].toUpperCase()}${s.slice(1)}${/[.!?]$/.test(s) ? '' : '.'}` : '');

/**
 * REQ: OPS-903 (design 7.2, 8.4; the node's own wording, `update_node::how`) — the step for a member
 * that is not updated from here, with the command for the copy box. The one-time command keeps
 * `--channel edge` on edge: a node that still needs it may run a build from before `self-update`
 * followed the running build's channel (ADR-1124 point 23).
 */
export function howFor(n: Pick<S['UpdateNodeInfo'], 'installType' | 'helper' | 'offBy' | 'channel'>): { text: string; cmd: string } {
  const edge = n.channel === 'edge';
  const byhand = `sudo wrendns self-update${edge ? ' --channel edge' : ''} --restart`;
  let cmd = byhand;
  let key = `how_${n.helper === 'absent' || n.helper === 'units_outdated' || n.helper === 'off' ? n.helper : 'present'}`;
  if (n.installType === 'helm') {
    key = 'how_helm';
    cmd = `helm upgrade <release> oci://ghcr.io/nbacheller/charts/wrendns${edge ? ' --devel' : ''}`;
  } else if (n.installType === 'container') {
    key = 'how_container';
    cmd = 'docker compose pull && docker compose up -d';
  } else if (!n.installType) {
    key = 'how_older';
  } else if (n.helper === 'unreachable') {
    key = 'how_unreachable';
    cmd = 'sudo systemctl restart wrendns-update.socket wrendns-update-job.socket';
  } else if (n.helper === 'off' && n.offBy.some((x) => x !== 'ui')) {
    key = 'how_locked';
  }
  return { text: say(key, { cmd, byhand, tag: edge ? 'edge' : 'latest or the new version' }), cmd };
}

/** REQ: CLU-902 (ADR-1124 points 13, 15) — why a rollout paused or stopped, in words. */
export const rolloutReason = (code: string | undefined) => (code ? say(code) : '');

/** A member's state in the Update column when no rollout covers it: the short word, and whether it needs a step by hand. */
export function nodeWord(n: S['UpdateNodeInfo'], target: string | undefined): { word: string; tone: '' | 'ok' | 'warn' | 'bad'; manual: boolean } {
  if (!target || n.version === target) return { word: 'up to date', tone: 'ok', manual: false };
  if (n.installType === 'container') return { word: 'container: update by hand', tone: '', manual: true };
  if (n.installType === 'helm') return { word: 'Helm: upgrade the chart', tone: '', manual: true };
  if (!n.installType) return { word: 'older build: update by hand once', tone: 'warn', manual: true };
  if (n.helper === 'absent') return { word: 'needs the one-time step', tone: 'warn', manual: true };
  if (n.helper === 'unreachable') return { word: 'helper not answering', tone: 'bad', manual: true };
  if (n.helper === 'units_outdated') return { word: 'helper units outdated', tone: 'warn', manual: true };
  if (n.helper === 'off' || n.offBy.length) {
    return { word: n.offBy.some((s) => s !== 'ui') ? 'locked off by root' : 'turned off here', tone: 'warn', manual: true };
  }
  if (!n.connected) return { word: 'offline', tone: 'warn', manual: false };
  if (n.maintenance) return { word: 'in maintenance', tone: 'warn', manual: false };
  return { word: `${target} available`, tone: 'warn', manual: false };
}
