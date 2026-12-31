<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-917, API-906 (ADR-1237, T31.34) — Settings → Companions: the companions that set their own DNS
  // names. First what an administrator does (approve one, and what waits for a decision), then the list.
  // The password that another node than the primary asks for is kept in `keep`, in this page's memory only.
  import { onDestroy } from 'svelte';
  import { ApiError, api, type PasswordKept, type S } from '../api';
  import { findingName, needsYou, READS, stateOf, type LinkDraft } from '../companion-names';
  import { ago, dateTime } from '../format';
  import { poll } from '../poll';
  import { session } from '../session.svelte';
  import { uiData } from '../ui-data.svelte';
  import CompanionDiscovery from './CompanionDiscovery.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import GrantCertificate from './GrantCertificate.svelte';
  import HelpButton from './HelpButton.svelte';
  import NameApproval from './NameApproval.svelte';
  import SignInAgain from './SignInAgain.svelte';

  let { onLink, onCheckName }: { onLink: (d: LinkDraft) => void; onCheckName: (at: { id: string; host: string }) => void } = $props();
  /** REQ: API-918 - the menu entries, read when a companion with a certificate has one. */
  let entries = $state<S['CompanionEntry'][]>([]);

  const words = $derived(uiData.companionNames);
  type Grant = S['NameGrantInfo'];
  let list = $state<S['NameGrantList'] | null>(null);
  let win = $state<S['NameGrantWindow'] | null>(null);
  let error = $state<unknown>(null);
  let loadError = $state<unknown>(null);
  let busy = $state(false);
  let done = $state('');
  /** The grant (or an unreadable one's ID) whose removal is asked about. */
  let removing = $state<string | null>(null);

  const keep: PasswordKept = {};
  onDestroy(() => (keep.password = undefined));
  $effect(() => {
    if (!session.user) keep.password = undefined;
  });

  let reads = 0;
  async function load() {
    const mine = ++reads;
    try {
      const l = await api.nameGrants();
      if (mine !== reads) return; // an older answer than a change that was made since
      list = l;
      win = l.window?.open ? l.window : null;
      loadError = null;
      if (l.grants.some((g) => g.companion && g.certificate?.allowed)) entries = (await api.companions().catch(() => null))?.companions ?? [];
    } catch (e) {
      if (mine === reads) loadError = e;
    }
  }
  const quick = $derived(!!win);
  $effect(() => poll(load, quick ? 5_000 : 30_000));

  // A change needs a sign-in of the last 10 minutes: sign in again here, and it goes on.
  let again = $state<(() => Promise<void>) | null>(null);
  async function guard(f: () => Promise<void>) {
    again = null;
    try {
      await f();
    } catch (e) {
      if (e instanceof ApiError && e.code === 'reauth_required') again = f;
      else error = e;
    }
  }
  function signedInAgain(password: string) {
    const f = again;
    again = null;
    // On another node than the primary the change asks for the same password: not twice.
    if (list?.passwordNeeded) keep.password = password;
    error = null;
    if (f) void guard(f);
  }

  const act = (f: () => Promise<unknown>, said = '') =>
    guard(async () => {
      busy = true;
      error = null;
      done = '';
      try {
        await f();
        if (said) done = said;
        await load();
      } finally {
        busy = false;
      }
    });

  const open = () => act(async () => (win = await api.nameWindow({}, keep)));
  const patch = (g: Grant, body: Partial<S['NameGrantPatch']>, said: string) => act(() => api.patchNames(g.id, body, keep), said);
  /** What can be changed of a companion with a box. */
  const settings = (g: Grant): { id: string; label: string; on: boolean; set: (on: boolean) => Partial<S['NameGrantPatch']> }[] => {
    const now = g.reads ?? [];
    return [
      ...READS.map((r) => ({
        id: `read-${r.id}`,
        label: `Read ${r.label}`,
        on: now.includes(r.id),
        set: (on: boolean) => ({ reads: on ? [...now, r.id] : now.filter((x) => x !== r.id) }),
      })),
      // Without service names there is nothing to find. One that is on can still be turned off.
      ...(g.names.length > 1 || g.findable
        ? [{ id: 'findable', label: 'Can be found on the network', on: !!g.findable, set: (findable: boolean) => ({ findable }) }]
        : []),
      { id: 'ask-first', label: 'Ask me first when its address changes', on: g.askFirst, set: (askFirst) => ({ askFirst }) },
    ];
  };
  /** A waiting pair against the one that the grant has: each address, changed or not. */
  const twoOf = (w: NonNullable<Grant['waiting']>) => {
    const to = w.addresses.join(', ');
    const from = w.callsFrom !== w.callsFromBefore;
    const at = to !== w.addressBefore;
    const who = w.callsFromDeviceName ? ` (${w.callsFromDeviceName})` : '';
    const there = w.deviceName ? ` (${w.deviceName})` : '';
    return {
      title: from && at ? 'Both of its addresses changed:' : from ? 'It calls from another address:' : at ? 'It is reached at another address:' : 'Check the address where it is reached:',
      text: `calls from ${w.callsFrom}${who}${from ? `, not ${w.callsFromBefore}` : ' as before'}; reached at ${to}${there}${at ? `, not ${w.addressBefore}` : ' as before'}`,
    };
  };
  type Notice = { id: string; title: string; text?: string; do?: [string, () => unknown][] };
  /** What an administrator has to know of a companion, and can do about it. */
  const noticesOf = (g: Grant): Notice[] => {
    const out: Notice[] = [];
    const w = g.waiting;
    if (w) {
      const two = w.callsFromBefore && w.addressBefore ? twoOf(w) : null;
      out.push({
        id: 'waiting',
        title: two?.title ?? 'A new address waits for you:',
        text: `${two?.text ?? `${w.addresses.join(', ')}${w.mac ? `, MAC ${w.mac}` : ''}`}, since ${ago(unix(w.at))}. ${(g.state === 'address_lost' ? words.waitingStopped : words.waiting) ?? ''}`,
        do: [
          ['Accept the new address', () => decide(g, true)],
          ['Refuse it', () => decide(g, false)],
        ],
      });
    }
    if (g.conflict) out.push({ id: 'conflict', title: 'Two copies use the same key:', text: `${g.conflict.first} and ${g.conflict.other}. ${words.conflict ?? ''}` });
    const seen: Notice['do'] = [['I have seen this', () => patch(g, { seen: true }, 'Marked as seen.')]];
    (g.findings ?? []).forEach((f, i, all) =>
      out.push({ id: `finding-${i}`, title: `${findingName(f.kind)} (${dateTime(unix(f.at))}):`, text: f.text, do: i === all.length - 1 ? seen : [] }),
    );
    if (g.ends) out.push({ id: 'ends', title: 'Its names end', text: `${dateTime(unix(g.ends))} if it stays silent.` });
    return out;
  };
  const factsOf = (g: Grant) => [
    ['Names', g.names.join(', ')],
    ['Address', (g.records?.addresses.join(', ') || 'none') + (g.mac ? ` (MAC ${g.mac})` : '')],
    ...(g.callsFrom ? [['Calls from', g.callsFrom]] : []),
    ['Last heard', g.lastHeard ? ago(unix(g.lastHeard)) : 'not known here'],
    ['Reads', READS.filter((r) => g.reads?.includes(r.id)).map((r) => r.short).join(', ') || 'nothing'],
    ['Approved', `${dateTime(unix(g.approved))} by ${g.approvedBy}`],
    ['Key', g.key + (g.newKeyWanted ? ' (a new one is asked for with its next call)' : '')],
  ];
  const decide = (g: Grant, accept: boolean) =>
    act(() => api.decideNameAddress(g.id, { addresses: g.waiting?.addresses ?? [], callsFrom: g.waiting?.callsFrom, accept }, keep), accept ? 'The new address is answered.' : 'The old address stays.');
  const confirm = (ids: string[]) => act(() => api.confirmNames(ids, keep), ids.length === 1 ? 'Confirmed.' : `${ids.length} companions are confirmed.`);
  /** REQ: API-918 - *Also revoke*, not ticked at first. */
  let alsoRevoke = $state(false);
  const revocable = (id: string) => list?.grants.find((g) => g.id === id)?.certificate;
  const askToRemove = (id: string) => ((removing = id), (alsoRevoke = false));
  const remove = (id: string) =>
    act(async () => {
      const c = revocable(id);
      // Made before the removal.
      if (alsoRevoke && c?.name) await api.revokeCompanionCertificate(c.name, keep);
      await api.removeNames(id);
      removing = null;
    }, 'Removed. Its names are free again.');

  function approved(g: Grant, link: LinkDraft | null, checkByName: boolean) {
    done = `${g.displayName} is approved. It sets its names with its next call.${g.certificate?.allowed ? ' Its certificate is ordered when it sends its request.' : ''}`;
    if (link) onLink(link);
    // REQ: API-918 - the same app as a menu entry: the entry's check by name follows the approval.
    if (checkByName) onCheckName({ id: g.id, host: g.certificate?.name ?? g.names[0] });
  }

  const unix = (s?: string | null) => (s ? Date.parse(s) / 1000 : 0);
  const held = $derived((list?.grants ?? []).filter((g) => g.onHold).map((g) => g.id));
  const grants = $derived([...(list?.grants ?? [])].sort((a, b) => Number(needsYou(b)) - Number(needsYou(a)) || a.displayName.localeCompare(b.displayName)));
</script>

{#snippet askRemove(id: string, name: string)}
  <div class="notice warn small" role="alert" data-testid="names-remove-ask">
    <p>Take the names away from <strong><bdi>{name}</bdi></strong>? They stop answering at once, and it has to be approved again.</p>
    {#if revocable(id)?.revocable}
      <label class="check-line"><input type="checkbox" bind:checked={alsoRevoke} data-testid="names-remove-revoke" /> <span>Also revoke its certificate. {words.cert?.revoke}</span></label>
    {/if}
    <div class="row">
      <button class="danger small" disabled={busy} onclick={() => remove(id)} data-testid="names-remove-go">Remove</button>
      <button class="small" disabled={busy} onclick={() => (removing = null)}>Keep</button>
    </div>
  </div>
{/snippet}

<section class="card" data-testid="names-card">
  <div class="row">
    <h3>DNS names that companions set <HelpButton id="companion-names" /></h3>
    {#if !win}
      <button class="primary small" disabled={busy || !list || !!list.blocked} onclick={open} data-testid="names-open">Approve a companion</button>
    {/if}
  </div>
  <p class="muted small">{words.intro}</p>
  {#if !win || loadError}<ErrorNote error={loadError ?? error} />{/if}
  <div role="status">{#if done}<div class="notice ok small" data-testid="names-done">{done}</div>{/if}</div>

  {#if again}
    <SignInAgain testId="names-reauth" passwordTestId="names-reauth-password" codeTestId="names-reauth-code" onDone={signedInAgain} onCancel={() => (again = null)} />
  {/if}

  {#if list?.blocked}
    <div class="notice warn small" data-testid="names-blocked">
      <strong>No companion can be approved now:</strong> {list.blockedDetail}.
      {#if list.blocked === 'no_zone'}<a href="#/local-dns">Set the domain for device names</a>{/if}
    </div>
  {/if}
  {#if list && !list.window && list.blocked !== 'no_zone'}
    <p class="muted small">{words.noPrimary}</p>
  {/if}

  {#if win}
    <NameApproval window={win} {keep} {busy} {error} {act} onApproved={approved} onChanged={(w) => (win = w.open ? w : null)} />
  {/if}

  {#if held.length}
    <div class="notice warn" data-testid="names-held">
      <strong>Confirm the companions of the backup.</strong>
      <p class="small">{words.held}</p>
      <!-- REQ: API-918 (design companion-certificates, section 3) - a restore drops the right to a certificate. -->
      {#if list?.grants.some((g) => g.onHold && g.certificate)}<p class="small" data-testid="names-held-cert">{words.cert?.held}</p>{/if}
      <button class="small" disabled={busy} onclick={() => confirm(held)} data-testid="names-confirm-all">Confirm all {held.length}</button>
    </div>
  {/if}

  {#each list?.unreadable ?? [] as id (id)}
    <div class="notice bad small" data-testid={`names-unreadable-${id}`}>
      <strong>The companion <code>{id}</code> can't be read.</strong> {words.unreadable}
      <button class="small" disabled={busy} onclick={() => askToRemove(id)} aria-label={`Remove ${id}`}>Remove</button>
      {#if removing === id}{@render askRemove(id, id)}{/if}
    </div>
  {/each}

  {#if list?.discovery}<CompanionDiscovery discovery={list.discovery} />{/if}

  {#if !list}
    {#if !loadError}<p class="muted small">Reading the companions…</p>{/if}
  {:else if grants.length === 0}
    <p class="empty" data-testid="names-empty">No companion sets its own names yet.</p>
  {:else}
    <ul class="plain grants">
      {#each grants as g (g.id)}
        {@const s = stateOf(g)}
        <li class="grant" data-testid={`names-row-${g.id}`}>
          <div class="row">
            <strong><bdi>{g.displayName}</bdi></strong>
            <span class="muted small mono">({g.id})</span>
            <span class="badge {s.tone}" data-testid="names-state">{s.word}</span>
          </div>
          <p class="small muted">{words.states?.[s.key]}</p>

          {#each noticesOf(g) as n (n.id)}
            <div class="notice warn small" data-testid={`names-${n.id}`}>
              <strong>{n.title}</strong> {n.text}
              <div class="row">
                {#each n.do ?? [] as [label, f] (label)}<button class="small" disabled={busy} onclick={f}>{label}</button>{/each}
              </div>
            </div>
          {/each}

          {#if g.certificate}
            <GrantCertificate {g} entry={g.companion ? entries.find((e) => e.id === g.id) : undefined} {keep} {busy} {act} {onCheckName} />
          {/if}

          <dl class="sys small" data-testid="names-facts">
            {#each factsOf(g) as [k, v] (k)}<dt>{k}</dt><dd>{v}</dd>{/each}
          </dl>

          <details class="small">
            <summary data-testid="names-may">What <bdi>{g.displayName}</bdi> may do</summary>
            <fieldset class="boxes" disabled={busy}>
              {#each settings(g) as r (r.id)}
                <label>
                  <input
                    type="checkbox"
                    checked={r.on}
                    onchange={(e) => {
                      const on = e.currentTarget.checked;
                      // The box shows what is stored: it changes when the change was made.
                      e.currentTarget.checked = !on;
                      void patch(g, r.set(on), 'Saved.');
                    }}
                    data-testid={`names-${r.id}`}
                  />
                  <span>{r.label}</span>
                </label>
              {/each}
            </fieldset>
          </details>
          <div class="row">
            {#if g.onHold}
              <button class="small" disabled={busy} onclick={() => confirm([g.id])} aria-label={`Confirm ${g.displayName}`} data-testid="names-confirm">Confirm</button>
            {/if}
            <button
              class="small"
              disabled={busy || g.newKeyWanted}
              onclick={() => patch(g, { newKey: true }, 'It makes a new key with its next call.')}
              aria-label={`New key for ${g.displayName}`}
              data-testid="names-new-key">New key</button
            >
            <button class="small" disabled={busy} onclick={() => askToRemove(g.id)} aria-label={`Remove the names of ${g.displayName}`} data-testid="names-remove">Remove</button>
          </div>
          {#if removing === g.id}{@render askRemove(g.id, g.displayName)}{/if}
        </li>
      {/each}
    </ul>
  {/if}
</section>

<style>
  .plain {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  .grants {
    display: grid;
    gap: var(--space-3);
  }
  .grant {
    display: grid;
    gap: var(--space-2);
    padding-top: var(--space-3);
    border-top: 1px solid var(--border);
    overflow-wrap: anywhere;
  }
</style>
