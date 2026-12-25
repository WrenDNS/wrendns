<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: CLD-922 (T36.16b; spec/14 §6.4, ADR-1176, ADR-1191) — Settings → WrenDNS Cloud → Policy sync: what leaves the
  // house in plain words, the exact view that would be sent, and the switch. Whatever lets more leave
  // goes through the preview first, and the agreement names its fingerprint; less leaving asks nothing.
  import { api, ApiError, type S } from '../api';
  import { can, session, signedIn } from '../session.svelte';
  import { bytes } from '../format';
  import { poll } from '../poll';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  const admin = $derived(can('admin'));
  let status = $state<S['CloudSyncStatus'] | null>(null);
  let error = $state<unknown>(null);
  let notice = $state('');
  let busy = $state(false);
  /** The preview on the page, and the change that it is for (`null`: only looked at). */
  let shown = $state<{ view: S['CloudSyncPreview']; change: { enabled?: boolean; lists?: string[] } | null } | null>(null);
  let read = $state(false);
  /** The change that waits for a new sign-in. */
  let waiting = $state<{ b: S['CloudSyncRequest']; said: string } | null>(null);
  let password = $state('');
  let totp = $state('');
  let needTotp = $state(false);

  const LIST: Record<string, [string, string]> = {
    public: ['goes: from a public address', 'info'],
    ticked: ['goes: you allowed it', 'warn'],
    private: ['stays home', 'ok'],
    unavailable: ['stays home: no text of it here yet', ''],
  };
  const LEFT: Record<string, string> = {
    address_match: 'names a device by an address or a network',
    private_address: 'has a private address',
    internal_name: 'has a name of your own network',
    list_not_shared: 'needs a list that stays home',
    list_unavailable: 'needs a list that this node has no text of',
    client_name_rule: 'has rules for a device by name, which the cloud cannot apply',
  };
  /** The same codes for a list itself. */
  const OF_LIST: Record<string, string> = {
    list_not_shared: 'stays home because it is not public',
    list_unavailable: 'has no text on this node yet',
  };
  const KIND: Record<string, string> = { group: 'group setting', rule: 'quick rule', rewrite: 'rewrite', schedule: 'schedule', list: 'list' };
  const left = (o: S['CloudSyncOmitted']) =>
    `${o.count} × ${KIND[o.kind] ?? o.kind} that ${(o.kind === 'list' && OF_LIST[o.code]) || (LEFT[o.code] ?? o.code)}${o.groups.length ? ` (groups: ${o.groups.join(', ')})` : ''}`;

  const load = () => api.cloudSync().then((s) => (status = s), (e) => (error = e));
  $effect(() => poll(load, 15_000));

  async function run(f: () => Promise<unknown>) {
    busy = true;
    error = null;
    notice = '';
    try {
      await f();
    } catch (e) {
      error = e;
      // Nobody agrees to a policy that is not the one on the page any more.
      if (e instanceof ApiError && e.code === 'preview_stale') shown = waiting = null;
    } finally {
      busy = false;
    }
  }
  const look = (change: { enabled?: boolean; lists?: string[] } | null) =>
    run(async () => {
      shown = { view: await api.cloudSyncPreview({ lists: change?.lists ?? null }), change };
      read = false;
    });
  const put = (b: S['CloudSyncRequest'], said: string) =>
    run(async () => {
      try {
        status = await api.cloudSyncUpdate(b);
      } catch (e) {
        if (!(e instanceof ApiError) || e.code !== 'reauth_required') throw e;
        waiting = { b, said };
        return;
      }
      waiting = null;
      shown = null;
      notice = said;
    });
  /** A fresh session, and then the change that waited for it. */
  const signInAgain = () =>
    run(async () => {
      const w = waiting;
      if (!session.user || !w) return;
      try {
        signedIn(await api.login({ username: session.user.username, password, totp: totp || undefined }));
      } catch (e) {
        if (!(e instanceof ApiError) || e.code !== 'totp_required') throw e;
        needTotp = true;
        return;
      }
      password = totp = '';
      needTotp = false;
      await put(w.b, w.said);
    });
  const tick = (name: string, on: boolean) => {
    const lists = (status?.ticked ?? []).filter((l) => l !== name);
    if (on) return look({ lists: [...lists, name] });
    return put({ lists }, `${name} stays home now.`);
  };
</script>

<section class="card" data-testid="cloud-sync">
  <div class="row spread">
    <h2>Policy sync <HelpButton id="cloud-sync" /></h2>
    {#if status}<span class="badge {status.enabled ? 'warn' : ''}" data-testid="cloud-sync-badge">{status.enabled ? 'On' : 'Off'}</span>{/if}
  </div>
  <p>With the sync on, WrenDNS Cloud holds a copy of your filtering policy, so that your devices away from home are filtered in the same way while your home cannot be reached. DNS at home never depends on it.</p>
  <ErrorNote {error} />
  {#if notice}<p class="notice ok" role="status" data-testid="cloud-sync-notice">{notice}</p>{/if}

  <div class="grid two my3 small">
    <div data-testid="cloud-sync-sent">
      <h3>What leaves the house</h3>
      <ul>
        <li>Your groups, schedules and lists <b>with the names that you gave them</b> (also when that is a person's name), and rewrites to public addresses.</li>
        <li>Your quick rules, with the domain names in them. Notes and authors stay.</li>
        <li><b>The whole text</b> of each filter list that your policy uses, but not where it comes from.</li>
        <li>For each device with a key: an ID, its groups, its DoT labels, and a fingerprint of each DoH key.</li>
        <li>The version, time zone and privacy level of this node.</li>
      </ul>
      <h3>What the cloud does with it</h3>
      <ul data-testid="cloud-sync-does">
        <li>While your home cannot be reached, it answers these devices itself, so it sees the names they ask for. It keeps no log of them.</li>
        <li>What it reports to your node waits there encrypted for your home, in memory only, for 24 hours at most.</li>
        <li>It counts for each device key and day how many queries it answered, blocked and refused, and keeps that for 30 days. Only the owner and admins see it. At privacy level 2 and above it counts nothing and deletes the old counts.</li>
        <li>When you turn the sync off, it deletes the copy. Encrypted backups can hold it for up to 35 more days.</li>
      </ul>
    </div>
    <div data-testid="cloud-sync-kept">
      <h3>What stays home</h3>
      <ul>
        <li>Names and addresses of your devices, and who they belong to.</li>
        <li>Local records, zones, routes, upstreams, networks and locations.</li>
        <li>Users, passwords, tokens and every DoH key itself.</li>
        <li>Lists that are not public, unless you allow one below. When an allowed list gets another address, file or typed rules, it stays home again.</li>
        <li>A pause of blocking: away from home, blocking goes on.</li>
      </ul>
      <p data-testid="cloud-sync-off-text">With the sync off, none of this is sent. A linked cluster then sends only its public signing key, and the ID and DoT label of each device key.</p>
    </div>
  </div>

  {#if status}
    {#if status.problem}<p class="notice warn" data-testid="cloud-sync-problem">No copy can be made: {status.problem}.</p>{/if}
    {#if status.lists.length}
      <h3>Lists that your policy uses</h3>
      <div class="table-wrap my2">
        <table class="compact" data-testid="cloud-sync-lists">
          <thead><tr><th>List</th><th>With the sync on</th><th>Size</th><th></th></tr></thead>
          <tbody>
            {#each status.lists as l (l.name)}
              {@const allowed = status.ticked.includes(l.name)}
              <tr>
                <td>{l.name}</td>
                <td><span class="badge {LIST[l.state]?.[1] ?? ''}">{LIST[l.state]?.[0] ?? l.state}</span></td>
                <td class="small">{l.bytes == null ? '' : bytes(l.bytes)}</td>
                <td>
                  {#if admin && !status.listsByFile && (allowed || l.state === 'private')}
                    <button type="button" class="link small" disabled={busy} onclick={() => tick(l.name, !allowed)} aria-label={`${allowed ? 'Keep' : 'Allow'} ${l.name}${allowed ? ' home' : ''}`}>{allowed ? 'Keep it home' : 'Allow…'}</button>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    {#if status.omitted.length}
      <div class="notice warn small" data-testid="cloud-sync-omitted">
        <b>Away from home, these do not apply.</b> A device can be blocked less there than at home:
        <ul>{#each status.omitted as o (o.kind + o.code)}<li>{left(o)}</li>{/each}</ul>
      </div>
    {/if}

    {#if admin}
      <div class="row my3">
        <button type="button" disabled={busy} onclick={() => look(null)} data-testid="cloud-sync-look">Show exactly what is sent</button>
        {#if status.enabledByFile}
          <span class="small muted">The switch is set by a configuration file.</span>
        {:else if status.enabled}
          <button type="button" disabled={busy} onclick={() => put({ enabled: false }, 'The policy sync is off.')} data-testid="cloud-sync-off">Turn off</button>
        {:else}
          <button type="button" class="primary" disabled={busy || !status.linked} onclick={() => look({ enabled: true })} data-testid="cloud-sync-on">Turn on…</button>
          {#if !status.linked}<span class="small muted">Link the cluster first.</span>{/if}
        {/if}
      </div>
    {:else}
      <p class="muted small">Only an admin can see the exact copy and change this.</p>
    {/if}
  {/if}

  {#if shown}
    {@const v = shown.view}
    <div class="notice" data-testid="cloud-sync-preview">
      <h3>{shown.change ? 'This is what will be sent' : 'This is what is sent with the sync on'}</h3>
      <p class="small">{v.entries.length} entries ({bytes(v.bytes)}), {v.lists.length} lists ({bytes(v.listBytes)} of text), {v.devices.length} devices with a key. Version {v.nodeVersion}, time zone {v.timezone}, privacy level {v.privacyLevel}{v.safeSearch.length ? `, safe search for ${v.safeSearch.join(', ')}` : ''}.</p>
      {#each v.entries as e (e.kind + e.name)}
        <details><summary class="small">{e.kind}: <b>{e.name}</b></summary><pre class="small mono">{JSON.stringify(e.body, null, 2)}</pre></details>
      {/each}
      {#each v.lists as l (l.name)}
        <div class="small">list: <b>{l.name}</b>, {l.kind}, {bytes(l.bytes)}, SHA-256 <code class="mono break-all">{l.sha256}</code></div>
      {/each}
      {#each v.devices as d (d.deviceId)}
        <div class="small">device: <code class="mono break-all">{d.deviceId}</code>{#if v.staysHome.deviceNames[d.deviceId]} <span class="badge" data-testid="cloud-sync-local-name">{v.staysHome.deviceNames[d.deviceId]} (this name stays home)</span>{/if}, groups {d.groups.join(', ') || 'default'}, {d.dotLabels} DoT labels, {d.dohKeys} DoH keys</div>
      {/each}
      {#if shown.change}
        {@const c = shown.change}
        <label class="switch small my2"><input type="checkbox" bind:checked={read} data-testid="cloud-sync-read" />{c.enabled ? 'I have read this. Send it to WrenDNS Cloud, now and after each change of the policy.' : 'I have read this. The text of the list may leave the house, word for word.'}</label>
        <div class="row">
          <button type="button" class="primary" disabled={busy || !read} onclick={() => put({ ...c, preview: v.fingerprint }, c.enabled ? 'The policy sync is on.' : 'The list is allowed.')} data-testid="cloud-sync-agree">{c.enabled ? 'Turn the sync on' : 'Allow the list'}</button>
          <button type="button" disabled={busy} onclick={() => (shown = waiting = null)}>Cancel</button>
        </div>
        {#if waiting}
          <form class="notice warn my2" data-testid="cloud-sync-reauth" onsubmit={(ev) => { ev.preventDefault(); void signInAgain(); }}>
            <p>This needs a sign-in from the last 10 minutes.</p>
            <label class="field">Your password <input type="password" autocomplete="current-password" bind:value={password} /></label>
            {#if needTotp}<label class="field">Code of your second factor <input inputmode="numeric" autocomplete="one-time-code" bind:value={totp} /></label>{/if}
            <button type="submit" class="primary" disabled={busy || !password}>Sign in and go on</button>
          </form>
        {/if}
      {:else}
        <button type="button" onclick={() => (shown = null)}>Close</button>
      {/if}
    </div>
  {/if}
</section>
