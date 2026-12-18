<script lang="ts">
  // REQ: FLT-005 (T6.12, ADR-067) — make a quick rule: allow or block a domain for a device,
  // a group, or everyone, for a while or for good. Used in the query log's "Why?" drawer
  // (prefilled from the query) and on the Quick rules page.
  // REQ: FLT-005 (T20.1, ADR-162) — with `rule`, it edits that rule in place: the form starts
  // from the rule, saves under its ID (the rule keeps who made it and when), and the end time
  // stays as it was unless a new duration is picked. Pass a snapshot, not the live row: a list
  // that reloads must not reset what the person is typing.
  import { api, type S } from '../api';
  import { endsAt } from '../format';
  import ErrorNote from './ErrorNote.svelte';
  import Picker from './Picker.svelte';
  import MatchPreview from './MatchPreview.svelte';
  import { canPerm } from '../session.svelte';
  import SimulationCard from './SimulationCard.svelte';
  import { isRouterKey, routerKey, routerLabel, routerLabelOf } from '../router-name';
  import { isHashed } from '../icons/map';

  let {
    domain = '',
    device = '',
    group = '',
    rule,
    onsaved,
    oncancel,
  }: {
    domain?: string;
    device?: string;
    group?: string;
    rule?: S['RuleInfo'];
    onsaved?: (message: string) => void;
    oncancel?: () => void;
  } = $props();

  // One datalist per form: the page can hold the new-rule form and an edit form together.
  const listId = `quick-devices-${Math.random().toString(36).slice(2, 8)}`;
  // The preview reads the query log: only for a person who may.
  const previewId = `${listId}-preview`;
  const canPreview = $derived(canPerm('querylog', 'read'));

  let action = $state<'allow' | 'block'>('allow');
  let name = $state('');
  // REQ: FLT-005 (T58.3, ADR-1148 point 4) — what the domain matches.
  let match = $state<'subdomains' | 'exact' | 'regex'>('subdomains');
  let scope = $state<'device' | 'group' | 'everyone'>('device');
  let who = $state('');
  let whichGroup = $state('');
  let duration = $state('60');
  let note = $state('');
  let saving = $state(false);
  let error = $state<unknown>(null);
  let saved = $state('');
  let groups = $state<S['GroupInfo'][]>([]);
  let devices = $state<S['ClientInfo'][]>([]);
  // REQ: FLT-006 (T24.9, ADR-973) — a device by the name its router gave it (`hostname:<label>`).
  let by = $state<'name' | 'router'>('name');
  let routerNames = $state<string[]>([]);

  $effect(() => {
    if (rule) {
      action = rule.action === 'block' ? 'block' : 'allow';
      name = rule.domain;
      match = rule.match === 'exact' || rule.match === 'regex' ? rule.match : 'subdomains';
      const first = rule.devices[0] ?? '';
      by = isRouterKey(first) ? 'router' : 'name';
      who = isRouterKey(first) ? routerLabelOf(first) : first;
      whichGroup = rule.groups[0] ?? '';
      scope = rule.devices.length ? 'device' : rule.groups.length ? 'group' : 'everyone';
      note = rule.note ?? '';
      duration = rule.expires && (rule.expiresInSeconds ?? 0) > 0 ? 'keep' : 'always';
      return;
    }
    name = domain;
    by = isRouterKey(device) ? 'router' : 'name';
    who = isRouterKey(device) ? routerLabelOf(device) : device;
    whichGroup = group;
    scope = device ? 'device' : group ? 'group' : 'everyone';
  });
  $effect(() => {
    api.groups().then((g) => (groups = g.items)).catch(() => {});
    api.clients().then((c) => (devices = c.items)).catch(() => {});
    api
      .dhcpLeases()
      .then(
        (l) =>
          (routerNames = [
            ...new Set(
              l.items
                .map((x) => x.hostname ?? '')
                .filter((h) => h && !isHashed(h))
                .map(routerLabel),
            ),
          ].filter(Boolean)),
      )
      .catch(() => {});
  });

  const durations = [
    { v: '30', l: '30 minutes' },
    { v: '60', l: '1 hour' },
    { v: '120', l: '2 hours' },
    { v: 'today', l: 'Until midnight' },
    { v: '1440', l: '1 day' },
    { v: 'always', l: 'Until removed' },
  ];
  /** An edit can keep the end time the rule has (a new duration counts from now). */
  const options = $derived(
    rule?.expires && (rule.expiresInSeconds ?? 0) > 0
      ? [{ v: 'keep', l: `Keep the current end (${endsAt(rule.expires)})` }, ...durations]
      : durations,
  );

  /** Minutes until local midnight (at least 1). */
  function untilMidnight(): number {
    const now = new Date();
    const end = new Date(now);
    end.setHours(24, 0, 0, 0);
    return Math.max(1, Math.round((end.getTime() - now.getTime()) / 60000));
  }

  function ruleBody(): S['RuleInput'] {
    const open = duration === 'always' || duration === 'keep';
    const forMinutes = open ? undefined : duration === 'today' ? untilMidnight() : Number(duration);
    return {
      action,
      domain: name.trim(),
      match: match === 'subdomains' ? undefined : match,
      devices: scope === 'device' ? [by === 'router' ? routerKey(who) : who.trim()] : [],
      groups: scope === 'group' ? [whichGroup] : [],
      expires: duration === 'keep' ? rule?.expires : undefined,
      forMinutes,
      note: note.trim() || undefined,
    };
  }

  /** REQ: OBS-024 — the rule as a dry run, replayed over the query log (nothing is saved). */
  async function simulateRule(): Promise<S['Simulation'] | null | undefined> {
    // An edit is simulated under its own ID, so it replaces the rule instead of joining it.
    const c = await api.putRule(rule?.id ?? `r-sim-${Date.now().toString(36)}`, ruleBody(), true, 'true');
    return c.simulation;
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    saving = true;
    error = null;
    saved = '';
    const body = ruleBody();
    const id = rule?.id ?? `r-${Date.now().toString(36)}`;
    try {
      const c = await api.putRule(id, body);
      saved = c.impact ?? 'Saved.';
      onsaved?.(saved);
    } catch (err) {
      error = err;
    } finally {
      saving = false;
    }
  }
</script>

<form class="quick" onsubmit={save} data-testid={rule ? 'quick-rule-edit-form' : 'quick-rule-form'}>
  <div class="row">
    <span class="seg" role="group" aria-label="Action">
      <button type="button" aria-pressed={action === 'allow'} onclick={() => (action = 'allow')}>Allow</button>
      <button type="button" aria-pressed={action === 'block'} onclick={() => (action = 'block')}>Block</button>
    </span>
    <select aria-label="Match" bind:value={match}>
      <option value="subdomains">name and subdomains</option>
      <option value="exact">this name only</option>
      <option value="regex">regular expression</option>
    </select>
    <input class="grow mono" aria-label={match === 'regex' ? 'Regular expression' : 'Domain'}
      aria-describedby={match === 'regex' && canPreview ? previewId : undefined}
      placeholder={match === 'regex' ? '^([a-z0-9-]+\\.)*events\\.data\\.microsoft\\.com$' : 'game.example.com'} bind:value={name} required />
  </div>
  <div class="row">
    <label class="small">For
      <select bind:value={scope} aria-label="Applies to">
        <option value="device">a device</option>
        <option value="group">a group</option>
        <option value="everyone">everyone</option>
      </select>
    </label>
    {#if scope === 'device'}
      <select aria-label="Device by" bind:value={by}>
        <option value="name">name or IP</option>
        <option value="router">router name</option>
      </select>
      {#if by === 'router'}
        <input aria-label="Router name" list={listId} placeholder="kitchen-tablet" bind:value={who} required />
        <datalist id={listId}>{#each routerNames as n (n)}<option value={n}></option>{/each}</datalist>
      {:else}
        <input aria-label="Device" list={listId} placeholder="device name or IP" bind:value={who} required />
        <datalist id={listId}>{#each devices as d (d.name)}<option value={d.name}></option>{/each}</datalist>
      {/if}
    {:else if scope === 'group'}
      <Picker label="Group" testid="quick-group" multiple={false} placeholder="Choose a group" hint="Type to search the groups."
        items={groups.map((g) => ({ value: g.name, label: g.name, kind: 'groups' }))} selected={whichGroup ? [whichGroup] : []} onchange={(n) => (whichGroup = n[0] ?? '')} />
    {/if}
    <label class="small">for
      <select aria-label="Duration" bind:value={duration}>
        {#each options as d (d.v)}<option value={d.v}>{d.l}</option>{/each}
      </select>
    </label>
  </div>
  <div class="row">
    <input class="grow" aria-label="Note" placeholder="Note (optional), e.g. Mom's game" bind:value={note} />
    <button class="primary" disabled={saving || !name.trim() || (scope === 'group' && !whichGroup)}>{saving ? 'Saving…' : rule ? 'Save changes' : 'Save rule'}</button>
    {#if rule}<button type="button" class="link" onclick={oncancel}>Cancel</button>{/if}
  </div>
  <p class="muted small">
    {#if match === 'regex'}Matched against the whole name; at most 256 characters, no backreferences or look-around.
    {:else if match === 'exact'}Only this name.
    {:else}Includes subdomains.{/if} Decides before any list. Devices may keep an old answer for a few minutes.{#if rule} Saving keeps who made the
    rule and when.{/if}
  </p>
  <ErrorNote {error} />
  {#if saved && !rule}<div class="notice ok small" data-testid="quick-rule-saved">{saved}</div>{/if}
  {#if match === 'regex' && name.trim() && canPreview}<MatchPreview id={previewId} entries={[{ kind: match, pattern: name }]} />{/if}
  {#if name.trim() && (scope !== 'device' || who.trim())}<SimulationCard run={simulateRule} />{/if}
</form>

<style>
  .quick {
    display: grid;
    gap: 10px;
  }
  .row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  .grow {
    flex: 1 1 200px;
  }
  label {
    display: inline-flex;
    gap: 6px;
    align-items: center;
  }
</style>
