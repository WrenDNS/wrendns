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
  import { session, signedIn } from '../session.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';
  import NameApproval from './NameApproval.svelte';
  import ProofFields from './ProofFields.svelte';

  let { onLink }: { onLink: (d: LinkDraft) => void } = $props();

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
    } catch (e) {
      if (mine === reads) loadError = e;
    }
  }
  const quick = $derived(!!win);
  $effect(() => poll(load, quick ? 5_000 : 30_000));

  // A change needs a sign-in of the last 10 minutes: sign in again here, and it goes on.
  let again = $state<(() => Promise<void>) | null>(null);
  let password = $state('');
  let totp = $state('');
  let needTotp = $state(false);
  async function guard(f: () => Promise<void>) {
    again = null;
    try {
      await f();
    } catch (e) {
      if (e instanceof ApiError && e.code === 'reauth_required') again = f;
      else error = e;
    }
  }
  async function signInAgain(e: SubmitEvent) {
    e.preventDefault();
    const user = session.user?.username;
    const f = again;
    if (!user || !f) return;
    busy = true;
    error = null;
    try {
      signedIn(await api.login({ username: user, password, totp: totp || undefined }));
      // On another node than the primary the change asks for the same password: not twice.
      if (list?.passwordNeeded) keep.password = password;
      password = totp = '';
      needTotp = false;
      busy = false;
      await guard(f);
    } catch (x) {
      if (x instanceof ApiError && x.code === 'totp_required') needTotp = true;
      else error = x;
    } finally {
      busy = false;
    }
  }

  const act = (f: () => Promise<unknown>, said = '') =>
    guard(async () => {
      busy = true;
      error = null;
      done = '';
      try {
        await f();
        done = said;
        await load();
      } finally {
        busy = false;
      }
    });

  const open = () => act(async () => (win = await api.nameWindow({}, keep)));
  const patch = (g: Grant, body: Partial<S['NameGrantPatch']>, said: string) => act(() => api.patchNames(g.id, body, keep), said);
  const setRead = (g: Grant, id: string, on: boolean) =>
    patch(
      g,
      { reads: on ? [...(g.reads ?? []), id] : (g.reads ?? []).filter((r) => r !== id) },
      `${g.displayName} ${on ? 'may read this now' : 'may not read this any more'}.`,
    );
  const decide = (g: Grant, accept: boolean) =>
    act(() => api.decideNameAddress(g.id, { addresses: g.waiting?.addresses ?? [], accept }, keep), accept ? 'The new address is answered.' : 'The old address stays.');
  const confirm = (ids: string[]) => act(() => api.confirmNames(ids, keep), ids.length === 1 ? 'Confirmed.' : `${ids.length} companions are confirmed.`);
  const remove = (id: string) =>
    act(async () => {
      await api.removeNames(id);
      removing = null;
    }, 'Removed. Its names are free again.');

  function approved(g: Grant, link: LinkDraft | null) {
    done = `${g.displayName} is approved. It sets its names with its next call.`;
    void load();
    if (link) onLink(link);
  }

  const unix = (s?: string | null) => (s ? Date.parse(s) / 1000 : 0);
  const held = $derived((list?.grants ?? []).filter((g) => g.onHold));
  const grants = $derived([...(list?.grants ?? [])].sort((a, b) => Number(needsYou(b)) - Number(needsYou(a)) || a.displayName.localeCompare(b.displayName)));
</script>

{#snippet askRemove(id: string, name: string)}
  <div class="notice warn small" role="alert" data-testid={`names-remove-ask-${id}`}>
    <p>Take the names away from <strong><bdi>{name}</bdi></strong>? They stop answering at once, and it has to be approved again.</p>
    <div class="row">
      <button class="danger small" disabled={busy} onclick={() => remove(id)} data-testid={`names-remove-go-${id}`}>Remove</button>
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
  <p class="muted small">
    An app with an address of its own can set its DNS name itself, and set it again when its address changes. You approve it once with a code. It needs no
    API token.
  </p>
  <ErrorNote error={loadError ?? error} />
  <p class="sr-only" role="status">{done}</p>
  {#if done}<div class="notice ok small" data-testid="names-done">{done}</div>{/if}

  {#if again}
    <form class="notice warn" onsubmit={signInAgain} data-testid="names-reauth">
      <strong>Confirm it's you.</strong> This needs a sign-in from the last 10 minutes.
      <ProofFields bind:password bind:totp showCode={needTotp} passwordTestId="names-reauth-password" codeTestId="names-reauth-code" />
      <div class="row">
        <button class="primary" disabled={busy || !password} data-testid="names-reauth-go">Sign in again and go on</button>
        <button type="button" onclick={() => ((again = null), (password = totp = ''))}>Cancel</button>
      </div>
      <p class="muted small">Do you sign in with single sign-on? Sign out, sign in again, and try once more.</p>
    </form>
  {/if}

  {#if list?.blocked === 'no_zone'}
    <div class="notice warn small" data-testid="names-no-zone">
      The names go into your home's domain, and none is set. <a href="#/local-dns">Set the domain for device names</a> first, for example
      <code>home.example.net</code>.
    </div>
  {:else if list?.blocked}
    <div class="notice warn small" data-testid="names-blocked">No companion can be approved now: {list.blockedDetail ?? list.blocked}.</div>
  {/if}
  {#if list && !list.window && list.blocked !== 'no_zone'}
    <p class="muted small">The primary doesn't answer, so when each companion was heard last isn't known here.</p>
  {/if}

  {#if win}
    <NameApproval window={win} {keep} {guard} onApproved={approved} onChanged={(w) => ((reads += 1), (win = w?.open ? w : null), void load())} />
  {/if}

  {#if held.length}
    <div class="notice warn" data-testid="names-held">
      <strong>Confirm the companions of the backup.</strong>
      <p class="small">
        WrenDNS was restored. One that you removed after the backup was made can be among them. Their names are answered, and they can change and read nothing
        until you confirm them. Remove those that you don't want.
      </p>
      <ul class="plain small">
        {#each held as g (g.id)}
          <li class="row">
            <span><bdi>{g.displayName}</bdi> <span class="mono muted">{g.names[0] ?? g.label}</span></span>
            <button class="small" disabled={busy} onclick={() => confirm([g.id])} aria-label={`Confirm ${g.displayName}`} data-testid={`names-confirm-${g.id}`}>Confirm</button>
            <button class="link small" disabled={busy} onclick={() => (removing = g.id)} aria-label={`Remove ${g.displayName}`}>Remove</button>
            {#if removing === g.id}{@render askRemove(g.id, g.displayName)}{/if}
          </li>
        {/each}
      </ul>
      {#if held.length > 1}
        <button disabled={busy} onclick={() => confirm(held.map((g) => g.id))} data-testid="names-confirm-all">Confirm all {held.length}</button>
      {/if}
    </div>
  {/if}

  {#each list?.unreadable ?? [] as id (id)}
    <div class="notice bad small" data-testid={`names-unreadable-${id}`}>
      What is stored of the companion <code>{id}</code> can't be read. Its last names are still answered, and it can't change them. Remove it and approve it
      again.
      <button class="small" disabled={busy} onclick={() => (removing = id)} aria-label={`Remove ${id}`}>Remove</button>
      {#if removing === id}{@render askRemove(id, id)}{/if}
    </div>
  {/each}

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
            <span class="badge {s.tone}" data-testid={`names-state-${g.id}`}>{s.word}</span>
          </div>
          <p class="small muted">{s.text}</p>

          {#if g.waiting}
            <div class="notice warn small" data-testid={`names-waiting-${g.id}`}>
              <strong>A new address waits for you:</strong>
              <code>{g.waiting.addresses.join(', ')}</code>{#if g.waiting.mac}, MAC <code>{g.waiting.mac}</code>{/if}, since {ago(unix(g.waiting.at))}. The old
              one is answered until you accept it.
              <div class="row">
                <button class="small" disabled={busy} onclick={() => decide(g, true)} data-testid={`names-accept-${g.id}`}>Accept the new address</button>
                <button class="small" disabled={busy} onclick={() => decide(g, false)} data-testid={`names-reject-${g.id}`}>Refuse it</button>
              </div>
            </div>
          {/if}
          {#if g.conflict}
            <div class="notice warn small" data-testid={`names-conflict-${g.id}`}>
              <strong>Two copies use the same key:</strong> at <code>{g.conflict.first}</code> and <code>{g.conflict.other}</code>. The names stay with the
              first. Give each copy its own data volume. If you don't know the second one, remove the companion and approve it again.
            </div>
          {/if}
          {#if g.findings?.length}
            <div class="notice warn small" data-testid={`names-findings-${g.id}`}>
              <ul>
                {#each g.findings as f (`${f.kind}${f.at}`)}
                  <li><strong>{findingName(f.kind)}</strong> ({dateTime(unix(f.at))}): {f.text}.</li>
                {/each}
              </ul>
              <button class="small" disabled={busy} onclick={() => patch(g, { seen: true }, 'Marked as seen.')} data-testid={`names-seen-${g.id}`}>I have seen this</button>
            </div>
          {/if}
          {#if g.ends}<p class="notice warn small">Its names end {dateTime(unix(g.ends))} if it stays silent.</p>{/if}

          <dl class="facts small">
            <dt>Names</dt>
            <dd class="mono">{#each g.names as n (n)}<div>{n}</div>{:else}<span class="muted">none: no domain is set</span>{/each}</dd>
            <dt>Address</dt>
            <dd class="mono">{g.records?.addresses.join(', ') || 'none'}{#if g.mac}{' '}<span class="muted">(MAC {g.mac})</span>{/if}</dd>
            <dt>Last heard</dt>
            <dd data-testid={`names-heard-${g.id}`}>{g.lastHeard ? ago(unix(g.lastHeard)) : 'not known here'}</dd>
            <dt>Approved</dt>
            <dd>{dateTime(unix(g.approved))} by {g.approvedBy}</dd>
            <dt>Reads</dt>
            <dd data-testid={`names-reads-${g.id}`}>{READS.filter((r) => g.reads?.includes(r.id)).map((r) => r.short).join(', ') || 'nothing'}</dd>
            <dt>Key</dt>
            <dd class="mono">{g.key}{#if g.newKeyWanted}{' '}<span class="muted">(a new one is asked for with its next call)</span>{/if}</dd>
          </dl>

          <details class="small">
            <summary data-testid={`names-may-${g.id}`}>What <bdi>{g.displayName}</bdi> may do</summary>
            <fieldset class="boxes" disabled={busy}>
              {#each READS as r (r.id)}
                <label>
                  <input
                    type="checkbox"
                    checked={g.reads?.includes(r.id) ?? false}
                    onchange={(e) => {
                      const on = e.currentTarget.checked;
                      // The box shows what is stored: it changes when the change was made.
                      e.currentTarget.checked = !on;
                      void setRead(g, r.id, on);
                    }}
                    data-testid={`names-read-${g.id}-${r.id}`}
                  />
                  Read: {r.label}
                </label>
              {/each}
              <label>
                <input
                  type="checkbox"
                  checked={g.askFirst}
                  onchange={(e) => {
                    const on = e.currentTarget.checked;
                    e.currentTarget.checked = !on;
                    void patch(g, { askFirst: on }, on ? 'A new address waits for you from now on.' : 'A new address counts at once from now on.');
                  }}
                  data-testid={`names-ask-first-${g.id}`}
                />
                Ask me first when its address changes
              </label>
            </fieldset>
          </details>
          <div class="row">
            <button
              class="small"
              disabled={busy || g.newKeyWanted}
              onclick={() => patch(g, { newKey: true }, `${g.displayName} makes a new key with its next call.`)}
              aria-label={`New key for ${g.displayName}`}
              data-testid={`names-new-key-${g.id}`}>New key</button
            >
            <button class="small" disabled={busy} onclick={() => (removing = g.id)} aria-label={`Remove the names of ${g.displayName}`} data-testid={`names-remove-${g.id}`}>Remove</button>
          </div>
          {#if removing === g.id && !g.onHold}{@render askRemove(g.id, g.displayName)}{/if}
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
  .grant p {
    margin: 0;
  }
  .facts {
    display: grid;
    grid-template-columns: max-content minmax(0, 1fr);
    gap: var(--space-1) var(--space-3);
    margin: 0;
  }
  .facts dd {
    margin: 0;
  }
  .boxes {
    display: grid;
    gap: var(--space-1);
    border: 0;
  }
</style>
