<script lang="ts">
  // REQ: API-010 — a device anywhere in the UI (top clients, query log, live tail): a menu with
  // "Name this device…", "Add to group…", and "Show queries". Naming stores a device through
  // the API; names are resolved when read, so the new name shows on past queries too.
  import { api, ApiError, type S } from '../api';
  import { href } from '../router.svelte';
  import { can, canPerm, isCustomRole, permReason } from '../session.svelte';
  import Drawer from './Drawer.svelte';
  import HelpButton from './HelpButton.svelte';
  import ChangePreview from './ChangePreview.svelte';
  import Icon from './Icon.svelte';
  import Picker from './Picker.svelte';
  import { groupFromText, loadWorkloads, podAt, workloadOf } from '../workloads.svelte';
  import { routerKey, routerLabel } from '../router-name';
  import { isHashed } from '../icons/map';
  import { labelOf, loadLocations, locationFromNetworks, locs } from '../locations.svelte';

  let {
    ip,
    name = null,
    onchanged,
    display,
  }: {
    ip: string;
    name?: string | null;
    onchanged?: (name: string) => void;
    /** What to show in place of the name (a pod's workload for its full pod name); the name is still the device's. */
    display?: string;
  } = $props();

  let open = $state(false);
  let editing = $state<'name' | 'groups' | 'workload' | null>(null);
  let root = $state<HTMLElement | undefined>();

  // REQ: FLT-017 — a Kubernetes workload (by its key, a pod address, or its name): its glyph,
  // its name, and the pod on hover; Kubernetes names it, and "Add to group…" writes a rule.
  $effect(() => {
    void loadWorkloads();
  });
  const workload = $derived(workloadOf(ip) ?? workloadOf(name));
  const pod = $derived(podAt(ip));
  const label = $derived(workload ? (name ?? workload.name) : (name ?? ip));
  const tip = $derived(
    workload
      ? `Kubernetes workload ${workload.name}${pod ? ` (pod ${pod}, ${ip})` : workload.pods.length ? ` (pods: ${workload.pods.map((p) => p.name).join(', ')})` : ''}`
      : name
        ? `${name} (${ip})`
        : ip,
  );
  let wGroup = $state('');
  let preview = $state<S['ConfigChange'] | null>(null);

  // Form state, loaded when the drawer opens.
  let existing = $state<S['ClientInfo'] | null>(null);
  let groups = $state<S['GroupInfo'][]>([]);
  let newName = $state('');
  let chosen = $state<string[]>([]);
  // REQ: OBS-025 — what it looks like (pre-fills the name, pre-selects a suggested group) and
  // what it was set to be ('' = let WrenDNS guess).
  let identity = $state<S['DeviceIdentity'] | null>(null);
  let kind = $state('');
  // REQ: DSC-910, DSC-914 (T36.10c) — the location the device is pinned to ('' = the one its address gives it).
  let location = $state('');
  // REQ: DSC-919 (T31.10a) — the person the device belongs to. Sent only when changed ('' removes it);
  // at privacy level 1 the stored one is hashed, so the field starts empty and only a typed owner replaces it.
  let owner = $state('');
  let ownerWas = $state('');
  // REQ: FLT-006, OPS-008 (T24.9, T51.5, ADR-973) — the name the router or DHCP lease gave this
  // address, as a label, and whether the device is also recognized by it (`hostname:` key).
  let routerName = $state<string | null>(null);
  let routerSource = $state<string>('router');
  let routerMatch = $state(false);
  const article = (p: string) => (/^[aeiou]/i.test(p) ? 'an' : 'a');
  const kinds = ['phone', 'tablet', 'laptop', 'desktop', 'tv', 'streaming', 'speaker', 'console', 'camera', 'doorbell', 'plug', 'bulb', 'thermostat', 'hub', 'vacuum', 'printer', 'nas', 'network', 'appliance', 'wearable', 'car', 'other', 'unknown'];
  let busy = $state(false);
  // The form appears only once its data is in, so a slow load can't wipe what was typed.
  let loading = $state(false);
  let error = $state('');
  let done = $state('');

  const canEdit = $derived(can('operator'));
  const custom = $derived(isCustomRole());
  // REQ: API-004 (T36.3 AC 5) — custom role permissions on device/workload menu items.
  const canWriteClient = $derived(canEdit || canPerm('clients', 'create') || canPerm('clients', 'update'));
  const canWriteK8s = $derived(canEdit || canPerm('kubernetes', 'create') || canPerm('kubernetes', 'update'));
  const clientWriteReason = $derived(custom && !canWriteClient ? permReason('clients', 'create', 'devices') : null);
  const k8sWriteReason = $derived(custom && !canWriteK8s ? permReason('kubernetes', 'update', 'workloads') : null);

  function close() {
    open = false;
  }

  function outside(e: MouseEvent) {
    if (open && root && !root.contains(e.target as Node)) open = false;
  }

  function key(e: KeyboardEvent) {
    if (e.key === 'Escape') open = false;
  }

  /** REQ: FLT-017 — "Add to group…" for a workload: its groups, then a dry run, then a rule. */
  async function editWorkload() {
    open = false;
    editing = 'workload';
    error = '';
    done = '';
    preview = null;
    loading = true;
    try {
      groups = (await api.groups()).items;
      wGroup = workload?.group ?? '';
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  async function previewWorkload() {
    if (!workload || !wGroup) return;
    busy = true;
    error = '';
    try {
      preview = await api.putWorkloadGroup(workload.name, wGroup, true);
    } catch (e) {
      error = e instanceof ApiError && e.hint ? `${e.message} ${e.hint}` : e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function saveWorkload(ev: SubmitEvent) {
    ev.preventDefault();
    if (!workload || !wGroup) return;
    busy = true;
    error = '';
    try {
      await api.putWorkloadGroup(workload.name, wGroup);
      done = `Saved. ${workload.name}'s next query uses ${wGroup}.`;
      void loadWorkloads(true);
      onchanged?.(workload.name);
    } catch (e) {
      error = e instanceof ApiError && e.hint ? `${e.message} ${e.hint}` : e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function edit(mode: 'name' | 'groups') {
    open = false;
    editing = mode;
    error = '';
    done = '';
    loading = true;
    try {
      // REQ: API-010 (T8.6) — suggest the name the device gave DHCP, the router, or mDNS.
      const [c, g, leases, id] = await Promise.all([
        api.clients(),
        api.groups(),
        api.dhcpLeases().catch(() => null),
        api.identity(ip).catch(() => null),
      ]);
      groups = g.items;
      existing = c.items.find((x) => x.match.includes(ip)) ?? null;
      identity = id;
      // A live row's clear name first: an offline row's address may have been reused since, and a
      // privacy-level-1 hashed lease name (`h<16hex>`) is never prefilled as a device name or matcher.
      const clearName = (l: S['DhcpLease']) => (l.hostname && !isHashed(l.hostname) ? l.hostname : null);
      const leaseMatch =
        leases?.items.find((l) => l.ip === ip && !l.offline && clearName(l)) ??
        leases?.items.find((l) => l.ip === ip && clearName(l));
      const suggested = leaseMatch ? clearName(leaseMatch) ?? undefined : undefined;
      const clearPropName = name && !isHashed(name) ? name : undefined;
      // A guess only pre-fills the form (owner, 2026-10-09): it never becomes a name by itself.
      const guess = id?.available && id.level !== 'unknown' ? (id.product ?? undefined) : undefined;
      newName = existing?.name ?? clearPropName ?? suggested ?? guess ?? '';
      const label = suggested ? routerLabel(suggested) : '';
      routerName = label || null;
      routerSource = leaseMatch?.source ?? 'router';
      routerMatch = !!label && !!existing?.match.some((m) => m.toLowerCase() === routerKey(label));
      chosen = existing ? [...existing.groups] : ['default'];
      if (mode === 'groups' && id?.suggestedGroup && !chosen.includes(id.suggestedGroup)) {
        chosen = [id.suggestedGroup, ...chosen.filter((x) => x !== 'default')];
      }
      kind = existing?.kind ?? '';
      await loadLocations();
      location = existing?.locationPinned ? (existing.location ?? '') : '';
      ownerWas = existing?.ownerHidden ? '' : (existing?.owner ?? '');
      owner = ownerWas;
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  /** REQ: OBS-024 — the device change as a dry run, replayed over the query log. */
  /** The device's match keys: its address (or its existing keys), with its router-name key set or not. */
  function matchKeys(): string[] {
    const base = existing ? [...existing.match] : [ip];
    if (!routerName) return base;
    const key = routerKey(routerName);
    const kept = base.filter((m) => m.toLowerCase() !== key);
    return routerMatch ? [...kept, key] : kept;
  }

  /** The device's location pin as the form holds it ('' removes it); the write replaces the whole entry, so it is always sent. */
  function pin(): string | undefined {
    // Without the list the control is hidden, so an existing pin is kept as it is.
    return (locs.items.length ? location : existing?.locationPinned ? existing.location : '') || undefined;
  }

  /** The owner to send: absent unless the field changed (absent keeps the stored one; '' removes it). */
  function ownerChange(): string | undefined {
    const o = owner.trim();
    if (o === ownerWas.trim()) return undefined;
    if (existing?.ownerHidden && !o) return undefined;
    return o;
  }

  async function simulateChange(): Promise<S['Simulation'] | null | undefined> {
    const n = newName.trim();
    const r = await api.putClient(
      existing?.name ?? n,
      { name: n, match: matchKeys(), groups: chosen.length ? chosen : ['default'], location: pin() },
      true,
      'true',
    );
    return r.simulation;
  }

  async function save(ev: SubmitEvent) {
    ev.preventDefault();
    const n = newName.trim();
    if (!n) {
      error = 'Give the device a name.';
      return;
    }
    busy = true;
    error = '';
    try {
      const target = existing?.name ?? n;
      const r = await api.putClient(target, {
        name: n,
        match: matchKeys(),
        groups: chosen.length ? chosen : ['default'],
        kind: kind || undefined,
        location: pin(),
        owner: ownerChange(),
      });
      done =
        r.recentQueries > 0
          ? `Saved. ${r.recentQueries} recent queries now show “${n}”.`
          : `Saved. Queries from ${ip} now show “${n}”.`;
      onchanged?.(n);
    } catch (e) {
      error = e instanceof ApiError && e.hint ? `${e.message} ${e.hint}` : e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }
</script>

<svelte:window onclick={outside} onkeydown={key} />

<span class="chip" bind:this={root}>
  <button
    class="link chip-button"
    title={tip}
    aria-haspopup="menu"
    aria-expanded={open}
    data-testid={workload ? 'workload-chip' : undefined}
    onclick={(e) => {
      e.stopPropagation();
      open = !open;
    }}
    >{#if workload}<span class="glyph" aria-label="Kubernetes workload"><Icon name="workload" size={14} /></span>{/if}{display ?? label}</button
  >
  {#if open}
    <span class="menu" role="menu" aria-label={`Device ${ip}`}>
      {#if (canEdit || custom) && workload}
        <button role="menuitem" disabled title="Kubernetes names workloads">Name this device… <span class="muted small">(named by Kubernetes)</span></button>
        <button role="menuitem" disabled={!canWriteK8s} title={k8sWriteReason ?? undefined} onclick={editWorkload}>Add to group…</button>
      {:else if canEdit || custom}
        <button role="menuitem" disabled={!canWriteClient} title={clientWriteReason ?? undefined} onclick={() => edit('name')}>Name this device…</button>
        <button role="menuitem" disabled={!canWriteClient} title={clientWriteReason ?? undefined} onclick={() => edit('groups')}>Add to group…</button>
      {/if}
      <a role="menuitem" href={href('/queries', { client: workload ? workload.name : ip })} onclick={close}>Show queries</a>
    </span>
  {/if}
</span>

{#if editing === 'workload' && workload}
  <Drawer title="Put the workload in a group" onclose={() => (editing = null)}>
    {#if loading}
      <p class="muted" role="status" aria-live="polite">Loading…</p>
    {:else}
      <form class="stack" onsubmit={saveWorkload} data-testid="workload-group-form">
        <p class="muted small">
          <b>{workload.name}</b> is a Kubernetes workload: its name comes from Kubernetes.
          {#if workload.group}Its group is {workload.group} now (set by its {groupFromText[workload.groupFrom] ?? workload.groupFrom}).{:else}It has no
            group of its own now: its network's group applies.{/if} This adds a rule for exactly this workload; a <code>wrendns.com/group</code> label on its pods or namespace still
          wins, and is the way to do it from Git.<HelpButton id="kubernetes-workloads" />
        </p>
        <div>
          Group
          <Picker label="Group" testid="workload-group" multiple={false} placeholder="Choose a group" hint="Type to search the groups."
            items={groups.map((g) => ({ value: g.name, label: g.name, kind: 'groups' }))} selected={wGroup ? [wGroup] : []} onchange={(n) => { wGroup = n[0] ?? ''; preview = null; }} />
        </div>
        {#if preview}
          <div class="notice" data-testid="workload-dry-run">
            <p class="impact">{preview.impact}</p>
            {#if preview.keepInGit}<pre class="small">{preview.keepInGit}</pre>{/if}
          </div>
        {/if}
        {#if error}<p class="notice bad" role="alert">{error}</p>{/if}
        {#if done}<p class="notice ok" role="status">{done}</p>{/if}
        <div class="row">
          {#if !preview}
            <button type="button" class="primary" disabled={busy || !wGroup} onclick={previewWorkload}>{busy ? 'Checking…' : 'Preview'}</button>
          {:else}
            <button type="submit" class="primary" disabled={busy || !!done}>{busy ? 'Saving…' : 'Save'}</button>
          {/if}
          <button type="button" onclick={() => (editing = null)}>Close</button>
        </div>
      </form>
    {/if}
  </Drawer>
{:else if editing === 'name' || editing === 'groups'}
  <Drawer title={editing === 'name' ? 'Name this device' : 'Add to a group'} onclose={() => (editing = null)}>
    {#if loading}
      <p class="muted" role="status" aria-live="polite">Loading…</p>
    {:else if existing && existing.source === 'file'}
      <p class="notice">
        <b>{existing.name}</b> is defined in the configuration file, so it's changed there, not here.
      </p>
      <!-- REQ: DSC-919 (T42.1) — before a rename in the file: without an `id` line it makes a new device. -->
      {#if existing.id && existing.idFromNodeMap}
        <p class="notice warn" data-testid="file-rename-new-device">
          Renaming it in the file makes a new device with a new ID. To keep its ID <code>{existing.id}</code>, add
          <code>id = "{existing.id}"</code> to its <code>[[client]]</code> entry first.<HelpButton id="device-id" />
        </p>
      {:else if existing.id}
        <p class="muted small" data-testid="file-device-id">Its ID <code>{existing.id}</code> is in the file and stays when it is renamed there.</p>
      {/if}
    {:else}
      <form class="stack" onsubmit={save}>
        <p class="muted small">
          Queries from <code>{ip}</code> will show this name everywhere, including past ones. The device is
          recognized by {existing ? existing.match.join(', ') : ip}.
        </p>
        <label>
          Name
          <input name="device-name" bind:value={newName} placeholder="Living room TV" maxlength="64" required />
        </label>
        <HelpButton id="device-name" />
        <!-- REQ: DSC-919 (T42.1) — a rename keeps the device's ID; said before it is saved. -->
        {#if existing?.id && newName.trim() && newName.trim() !== existing.name}
          <p class="notice" data-testid="rename-keeps-id">
            Renaming keeps its device ID <code>{existing.id}</code>: anything that finds this device by its ID still finds it.<HelpButton id="device-id" />
          </p>
        {/if}
        {#if identity?.available && identity.level !== 'unknown' && identity.product && identity.source !== 'override'}
          <p class="muted small" data-testid="identity-suggestion">
            Looks like {article(identity.product)} {identity.product} ({identity.level}).
            {#if identity.suggestedGroup}The {identity.suggestedGroup} group asks for this kind of device.{/if}
          </p>
        {/if}
        <label>
          What it is
          <select bind:value={kind} aria-label="What it is">
            <option value="">Let WrenDNS guess</option>
            {#each kinds as k (k)}<option value={k}>{k === 'unknown' ? 'unknown (stop guessing)' : k}</option>{/each}
          </select>
        </label>
        <label>
          Owner<HelpButton id="device-owner" />
          <input
            name="device-owner"
            bind:value={owner}
            maxlength="128"
            placeholder={existing?.ownerHidden ? 'Hidden at this privacy level: type to replace' : 'Who it belongs to (optional)'}
          />
        </label>
        {#if locs.items.length}
          <label>
            Location<HelpButton id="location-pin" />
            <select bind:value={location} aria-label="Location" data-testid="device-location">
              <option value="">From its address{locationFromNetworks(ip) ? ` (${locationFromNetworks(ip)?.label})` : ' (none)'}</option>
              {#each locs.items as l (l.slug)}<option value={l.slug}>{labelOf(l)}</option>{/each}
            </select>
          </label>
        {/if}
        {#if routerName}
          <label class="check" data-testid="router-name-match">
            <input type="checkbox" bind:checked={routerMatch} /> Also recognize it by its {routerSource === 'dhcp' ? 'DHCP' : 'router'} name (<code>{routerName}</code>)
          </label>
          <p class="muted small">{routerSource === 'dhcp' ? 'The DHCP lease gave it that name.' : 'The router gave it that name.'} A device keeps its name when it gets a new address.</p>
        {/if}
        <fieldset>
          <legend>Groups <span class="muted small">(first one's settings apply)</span><HelpButton id="device-groups" /></legend>
          <Picker label="Groups" items={groups.map((g) => ({ value: g.name, label: g.name, kind: 'groups' }))} bind:selected={chosen} maxChips={5} />
        </fieldset>
        {#if newName.trim()}
          <ChangePreview
            highlight="blocked"
            device={newName.trim()}
            name="any site"
            sentence={`Queries from ${ip} will show “${newName.trim()}”, past ones included, and get the lists of ${chosen.length ? chosen.join(', ') : 'default'}.`}
            simulate={simulateChange}
          />
        {/if}
        {#if error}<p class="notice bad" role="alert">{error}</p>{/if}
        {#if done}<p class="notice ok" role="status">{done}</p>{/if}
        <div class="row">
          <button type="submit" class="primary" disabled={busy}>{busy ? 'Saving…' : 'Save'}</button>
          <button type="button" onclick={() => (editing = null)}>Close</button>
        </div>
      </form>
    {/if}
  </Drawer>
{/if}

<style>
  .impact {
    margin: 0;
  }
  .chip {
    position: relative;
    display: inline-block;
  }
  .chip-button {
    font: inherit;
    padding: 0;
  }
  .glyph {
    display: inline-flex;
    vertical-align: -2px;
    margin-right: var(--space-1);
    color: var(--accent);
  }
  .menu button:disabled {
    color: var(--muted);
    cursor: default;
  }
  .menu {
    position: absolute;
    z-index: 15;
    top: 100%;
    left: 0;
    margin-top: var(--space-1);
    display: flex;
    flex-direction: column;
    min-width: 180px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    box-shadow: var(--shadow-float);
    padding: var(--space-1);
  }
  .menu button,
  .menu a {
    text-align: left;
    padding: var(--space-2) var(--space-3);
    border: 0;
    background: none;
    color: var(--text);
    font: inherit;
    border-radius: var(--radius-sm);
    cursor: pointer;
    white-space: nowrap;
  }
  .menu button:hover,
  .menu a:hover,
  .menu button:focus-visible,
  .menu a:focus-visible {
    background: var(--brand-sky-soft);
  }
  .stack {
    display: grid;
    gap: 12px;
  }
  fieldset {
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 8px 12px;
  }
  .check {
    display: flex;
    gap: 8px;
    align-items: center;
    font-weight: normal;
  }
</style>
