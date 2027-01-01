<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-906, API-902 (T31.20; ADR-1121) — Settings → Companions card: lists registered
  // companions with health, certificate expiry, and managed DNS status; discovers candidate
  // manifests; registers new companions via the cluster-wide `companions` guarded row; disables
  // via non-weakening PATCH; removes via DELETE with P3 `keepRecord` choice. Zero `<style>` to
  // stay inside the ADR-1020 bundle budget.
  import { tick } from 'svelte';
  import { api, ApiError, type S } from '../api';
  import { nameCheckOf, type LinkDraft } from '../companion-names';
  import { uiData } from '../ui-data.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import GuardedChange from './GuardedChange.svelte';
  import HelpButton from './HelpButton.svelte';
  import CompanionNodeFacts from './CompanionNodeFacts.svelte';
  import CompanionEdgeFacts from './CompanionEdgeFacts.svelte';

  // REQ: API-917 (ADR-1237 point 5) — a menu entry for a companion that was just approved: the form of a new link,
  // filled in. The entry still takes the preview and the confirmation of every companion.
  let {
    draftLink = null,
    onDraftTaken = undefined,
    nameCheck = null,
    onNameCheckDone = undefined,
  }: {
    draftLink?: LinkDraft | null;
    onDraftTaken?: () => void;
    /** REQ: API-918 - the entry that is to be checked by the approved name, as the companion's page asks. */
    nameCheck?: { id: string; host: string } | null;
    onNameCheckDone?: () => void;
  } = $props();
  let addForm = $state<HTMLElement>();

  let list = $state<S['CompanionsList'] | null>(null);
  let origins = $state<S['CompanionOriginsStatus'] | null>(null);
  let error = $state<unknown>(null);
  let adding = $state(false);
  let removing = $state<S['CompanionEntry'] | null>(null);
  // The state of the list that the removal was chosen from (ADR-1253).
  let removeVersion = $state<string | null>(null);
  let reissuing = $state<S['CompanionEntry'] | null>(null);
  let keepRecord = $state(false);
  let busy = $state(false);
  let pairingBundle = $state<S['CompanionPairingBundle'] | null>(null);
  let rotatedNote = $state('');

  // Add / Discover draft state
  let upstream = $state('');
  let addressText = $state('');
  let id = $state('');
  let label = $state('');
  let section = $state<'Companions' | 'Monitor' | 'Devices' | 'Filtering & DNS' | 'System'>('Companions');
  let icon = $state('inventory');
  let minRole = $state<'viewer' | 'operator' | 'admin'>('viewer');
  let recordMode = $state<'managed' | 'own'>('managed');
  let tlsPin = $state('webpki');
  let pages = $state<S['CompanionPageInfo'][]>([{ id: 'home', label: 'Overview', path: '/' }]);
  let product = $state('');
  let allowRelay = $state(false);
  let allowBlockWrite = $state(false);
  // REQ: API-906 (issue #555, ADR-1236) — only a link: no pairing, scopes, claims, pages or relay go with it.
  let asLink = $state(false);
  let fromApproval = $state(false);
  const LINK_OFFER: Record<string, string> = {
    no_manifest: 'This app has no companion manifest.',
    no_sign_in: 'This app has a companion manifest, and not the pages for the sign-in through WrenDNS.',
    manifest: 'This app asks to be added as a link.',
  };
  const REASONS: Record<string, string> = {
    pairing_needed: 'needs pairing',
    http_error: 'its address answers with a server error',
    bad_answer: 'its address does not answer like a web server',
  };
  const why = (r: string) => REASONS[r] ?? r;
  /** The fixed icon names that the node accepts (`ALLOWED_ICONS`). */
  const ICONS =
    'analyze anomalies bell book cache clients cluster cmdb dashboard explain film flow groups heatmap inbox inventory lists map names networks queries router rules search settings traffic upstreams wall workload world wrench'.split(' ');
  let adoptExisting = $state(false);
  let blocksFor = $state<string | null>(null);
  let blocksList = $state<S['CompanionBlocksList'] | null>(null);
  let blocksBusy = $state(false);
  let discovery = $state<S['CompanionDiscovery'] | null>(null);
  let discoverBusy = $state(false);
  // REQ: DSC-918 (T31.24) — the CMDB preset: the registry entry `cmdb` in section Devices with its four scopes.
  let cmdbPreset = $state(false);
  const CMDB_SCOPES = ['companion:self', 'cmdb:observe', 'cmdb:writeback', 'ops:cmdb_export', 'cmdb:alert'];
  let fromPort = $state(false);
  // REQ: API-918 - the grants say which entries wait for their certificate.
  let grants = $state<S['NameGrantInfo'][]>([]);
  let checkBox = $state<HTMLElement>();
  const checked = $derived(nameCheck ? list?.companions.find((x) => x.id === nameCheck.id) : undefined);
  const checkState = $derived(checked && nameCheck ? nameCheckOf(checked, nameCheck.host) : null);
  // The list is read again, so the change starts from what the nodes hold now.
  $effect(() => {
    if (!nameCheck) return;
    void refreshList().then(() => tick()).then(() => checkBox?.focus());
  });
  const byNameValue = $derived({
    companion: (list?.companions ?? []).map((x) => {
      const item = toConfigItem(x);
      return x.id === checked?.id ? { ...item, tls_pin: [...item.tls_pin, 'webpki'] } : item;
    }),
  });
  const certOf = (id: string) => grants.find((g) => g.id === id)?.certificate;
  const awaitsCert = (c: S['CompanionEntry']) => {
    const cert = certOf(c.id);
    // Only in place of a TLS error: an app that is off or at a wrong address says so.
    return c.reason === 'tls_error' && !!cert?.allowed && !cert.fetched && c.enabled !== false && c.state !== 'available' && (c.tlsPin ?? ['webpki']).every((p) => p === 'webpki');
  };
  // REQ: API-906 (T31.21) — the cluster's licence state, read with the cloud status, for the licence lines.
  let cloud = $state<S['CloudStatus'] | null>(null);
  // Loading and failed are tracked apart: a failed read shows "could not read", never "reading…" forever.
  let cloudFailed = $state(false);

  // Edit (T31.20): ordinary fields save through PATCH; a field the guarded row judges goes through the
  // guarded change, and a red mark shows where it widens (the node decides at the preview).
  type Item = ReturnType<typeof toConfigItem>;
  let editing = $state<S['CompanionEntry'] | null>(null);
  // REQ: API-906 (ADR-1253) - the state of the list that the open form was made from, and what is said
  // when the node refused a change because the list had changed.
  let editVersion = $state<string | null>(null);
  let staleNote = $state('');
  let ed = $state({ addr: '', pin: '', pg: '', dns: false, blockWrite: false, days: '', up: '' } as Record<string, any>);
  const ROLES = ['viewer', 'operator', 'admin'];
  const SECTIONS = ['Companions', 'Monitor', 'Devices', 'Filtering & DNS', 'System'];
  const words = (t: string) => t.split(/[\s,]+/).filter(Boolean);
  const same = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));
  const gained = (a: string[], b: string[]) => a.some((x) => !b.includes(x));

  // The old pin goes when the chain was fetched and the entry works.
  const oldPin = $derived.by(() => {
    if (!editing || editing.state !== 'available' || !certOf(editing.id)?.fetched) return false;
    const pins = words(ed.pin);
    return pins.includes('webpki') && pins.length > 1;
  });

  // The list is read again first, so the form starts from what the nodes hold now, not from a page
  // that has sat open.
  async function startEdit(id: string, enable = false) {
    try {
      list = await api.companions();
      const c = list.companions.find((x) => x.id === id);
      if (c) openEdit(c, enable);
    } catch (e) {
      error = e;
    }
  }
  // The values that the edit form holds for an entry.
  function formOf(c: S['CompanionEntry']): Record<string, any> {
    const o = toConfigItem(c);
    return {
      ...o,
      addr: o.address.join(', '),
      pin: o.tls_pin.join(', '),
      pg: o.pages.map((p) => `${p.id} | ${p.label} | ${p.path}`).join('\n'),
      dns: o.scopes.includes('dns:queries:read'),
      blockWrite: o.scopes.includes('block:write'),
      days: o.cert_warn_days ?? '',
    };
  }
  function openEdit(c: S['CompanionEntry'], enable = false) {
    editing = c;
    editVersion = list?.version ?? null;
    staleNote = '';
    ed = formOf(c);
    if (enable) ed.enabled = true;
  }
  // The fields that a person can change, as the form names them.
  const FIELDS: Record<string, string> = {
    label: 'Label',
    section: 'Section',
    icon: 'Icon',
    days: 'Cert warn (days)',
    link: 'Only a link',
    pg: 'Pages',
    upstream: 'Upstream',
    addr: 'Address(es)',
    pin: 'TLS pin',
    record: 'DNS record',
    min_role: 'Min role',
    claims: 'Claims',
    dns: 'Token reads the query log',
    blockWrite: 'Allow adding DNS block rules',
    allow_relay: 'Allow through WrenDNS Cloud relay',
    enabled: 'Enabled',
  };
  // REQ: API-906 (ADR-1253) - moves the open form from the entry it was made from to the entry as it is
  // now. A value that was not changed here takes the new one, also one that has no control, so that the
  // next save sets nothing back. Gives the fields that were changed both here and elsewhere.
  function rebase(was: S['CompanionEntry'], now: S['CompanionEntry']): string[] {
    const before = formOf(was);
    const after = formOf(now);
    const text = (k: string, v: any) =>
      JSON.stringify(k === 'link' ? !!v : k === 'days' ? String(v).trim() : k === 'claims' ? [...v].sort() : v);
    const both: string[] = [];
    for (const k of new Set([...Object.keys(ed), ...Object.keys(after)])) {
      const [mine, old, theirs] = [text(k, ed[k]), text(k, before[k]), text(k, after[k])];
      if (mine === old) {
        if (k in after) ed[k] = after[k];
        else delete ed[k];
      } else if (theirs !== old && theirs !== mine) both.push(FIELDS[k] ?? k);
    }
    return both;
  }
  // A link that becomes a full companion starts with the defaults of a new one.
  function setEditLink(on: boolean) {
    ed.link = on;
    if (!on && editing?.link) {
      ed.claims = ['name'];
      ed.pg = 'home | Overview | /';
    }
  }
  const draft = $derived.by((): Item | null => {
    if (!editing) return null;
    if (ed.link) {
      return linkItem({
        id: ed.id,
        upstream: ed.upstream.trim(),
        address: words(ed.addr),
        record: ed.record,
        tls_pin: words(ed.pin),
        label: ed.label.trim(),
        icon: ed.icon.trim(),
        section: ed.section,
        min_role: ed.min_role,
        enabled: ed.enabled,
        ...(String(ed.days).trim() ? { cert_warn_days: Number(ed.days) } : {}),
      });
    }
    const scopes = ed.scopes.filter((x: string) => x !== 'dns:queries:read' && x !== 'block:write');
    if (!scopes.includes('companion:self')) scopes.unshift('companion:self');
    if (ed.dns) scopes.push('dns:queries:read');
    if (ed.blockWrite) scopes.push('block:write');
    const n: Record<string, unknown> = {
      ...ed,
      label: ed.label.trim(),
      icon: ed.icon.trim(),
      upstream: ed.upstream.trim(),
      address: words(ed.addr),
      tls_pin: words(ed.pin),
      scopes,
      pages: ed.pg
        .split('\n')
        .map((l: string) => l.split('|').map((x) => x.trim()))
        .filter((p: string[]) => p.length === 3 && p[0])
        .map(([id, label, path]: string[]) => ({ id, label, path })),
    };
    for (const k of ['addr', 'pin', 'pg', 'dns', 'blockWrite', 'days', 'link']) delete n[k];
    if (String(ed.days).trim()) n.cert_warn_days = Number(ed.days);
    else delete n.cert_warn_days;
    return n as Item;
  });
  const daysBad = $derived(String(ed.days).trim() !== '' && !(Number(ed.days) >= 1 && Number(ed.days) <= 60 && Number.isInteger(Number(ed.days))));
  const marks = $derived.by(() => {
    const o = editing && toConfigItem(editing);
    const n = draft;
    if (!o || !n) return {} as Record<string, boolean>;
    return {
      link: !!n.link !== !!o.link,
      upstream: n.upstream !== o.upstream,
      address: !same(n.address, o.address),
      tls_pin: !same(n.tls_pin, o.tls_pin),
      record: n.record !== o.record,
      min_role: ROLES.indexOf(n.min_role) < ROLES.indexOf(o.min_role),
      claims: gained(n.claims, o.claims),
      scopes: gained(n.scopes, o.scopes),
      allow_relay: n.allow_relay && !o.allow_relay,
      enabled: n.enabled && !o.enabled,
    };
  });
  // Raising the role, dropping a claim or scope and disabling are not widening, but they are the guarded row's.
  const guardedEdit = $derived.by(() => {
    const o = editing && toConfigItem(editing);
    const n = draft;
    return (
      !!o &&
      !!n &&
      (Object.values(marks).some(Boolean) ||
        n.min_role !== o.min_role ||
        !same(n.claims, o.claims) ||
        !same(n.scopes, o.scopes) ||
        n.allow_relay !== o.allow_relay ||
        n.enabled !== o.enabled)
    );
  });

  async function saveOrdinary() {
    if (!editing || !draft) return;
    busy = true;
    try {
      await api.patchCompanion(
        editing.id,
        {
          label: draft.label,
          section: draft.section,
          icon: draft.icon,
          pages: draft.pages,
          certWarnDays: draft.cert_warn_days ?? null,
        },
        editVersion,
      );
      editing = null;
      load();
    } catch (e) {
      if (!listChanged(e)) error = e;
    } finally {
      busy = false;
    }
  }

  async function refreshList() {
    // REQ: API-918 - admins only; without it the list says what the entries do.
    void api
      .nameGrants()
      .then((r) => (grants = r.grants))
      .catch(() => (grants = []));
    try {
      const res = await api.companions();
      list = res;
      error = null;
      window.dispatchEvent(new CustomEvent('wrendns:companions-changed'));
    } catch (e) {
      error = e;
    }
  }

  const same_entry = (a: S['CompanionEntry'], b: S['CompanionEntry']) => JSON.stringify(toConfigItem(a)) === JSON.stringify(toConfigItem(b));
  // The edited entry was removed while its form was open: saving would register it again.
  const editGone = $derived(!!editing && !!list && !list.companions.some((c) => c.id === editing?.id));

  // REQ: API-906 (ADR-1253) - the node refused a change because the list had changed: it is read again,
  // what differs is said, what was typed stays, and the rest of the open form takes the new values.
  function listChanged(e: unknown): boolean {
    if (!(e instanceof ApiError) || e.code !== 'companion_list_changed') return false;
    void loadAgain();
    return true;
  }

  async function loadAgain() {
    const before = list?.companions ?? [];
    await refreshList();
    const now = list?.companions ?? [];
    const names = (what: string, l: S['CompanionEntry'][]) => (l.length ? ` ${what}: ${l.map((c) => c.label).join(', ')}.` : '');
    const found = (c: S['CompanionEntry'], l: S['CompanionEntry'][]) => l.find((x) => x.id === c.id);
    // The open form is compared with the entry as it is now, so its marks show what differs.
    let both: string[] = [];
    const current = editing && now.find((c) => c.id === editing?.id);
    if (editing && current) {
      both = rebase(editing, current);
      editing = current;
      editVersion = list?.version ?? null;
    }
    removeVersion = list?.version ?? null;
    staleNote =
      'The list has changed. It was loaded again, and nothing was saved.' +
      names('Removed', before.filter((c) => !found(c, now))) +
      names('Added', now.filter((c) => !found(c, before))) +
      names(
        'Changed',
        now.filter((c) => {
          const was = found(c, before);
          return !!was && !same_entry(was, c);
        }),
      ) +
      (both.length ? ` Changed both by you and elsewhere (the form keeps your value): ${both.join(', ')}.` : '') +
      ' What you typed is still there: check it and try again.';
  }

  // A list that was read again for another reason leaves the open form good while its entry is the same.
  $effect(() => {
    const current = editing && list?.companions.find((c) => c.id === editing?.id);
    if (editing && current && same_entry(current, editing)) editVersion = list?.version ?? null;
  });

  function load() {
    void refreshList();
    api
      .companionOrigins()
      .then((res) => (origins = res))
      .catch(() => (origins = null));
    api
      .cloudStatus()
      .then((res) => {
        cloud = res;
        cloudFailed = false;
      })
      .catch(() => {
        cloud = null;
        cloudFailed = true;
      });
  }
  $effect(load);

  // REQ: API-906 (T31.21) — the licence line for a companion that names a product: the cluster's
  // linked state and the verified entitlement for that product, as the cloud status reports them.
  function licenceFor(product: string): string {
    if (cloudFailed) return 'Licence: could not read the cluster licence';
    if (!cloud) return 'Licence: reading the cluster licence…';
    if (!cloud.linked) return `Licence: ${product} needs a linked WrenDNS Cloud cluster; it stays off until then`;
    const e = cloud.platform?.entitlements?.find((x) => x.product === product);
    if (!e) return `Licence: no entitlement for ${product} on this cluster`;
    return `Licence: ${e.state}${e.daysLeft != null ? ` (${e.daysLeft} d left)` : ''}, ${e.edition} edition`;
  }

  function usePreset() {
    cmdbPreset = true;
    id = 'cmdb';
    label = 'CMDB';
    section = 'Devices';
    icon = 'cmdb';
    product = '';
  }

  const parsedAddresses = $derived(
    addressText
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean),
  );

  // What a link sends for the settings that it can't have.
  function linkItem<T extends object>(base: T) {
    return {
      ...base,
      link: true,
      pages: [],
      claims: [],
      scopes: [],
      allow_relay: false,
      header_timeout_s: 30,
      blocked_paths: [],
      request_headers: [],
    };
  }

  function toConfigItem(c: S['CompanionEntry']) {
    return {
      ...(c.link ? { link: true } : {}),
      id: c.id,
      upstream: c.upstream ?? c.origin,
      address: c.address ?? [],
      record: c.record ?? 'managed',
      tls_pin: c.tlsPin ?? ['webpki'],
      label: c.label,
      icon: c.icon,
      section: c.section,
      pages: c.pages,
      min_role: c.minRole ?? 'viewer',
      claims: c.claims ?? ['name'],
      scopes: c.scopes ?? ['companion:self'],
      allow_relay: c.allowRelay ?? false,
      header_timeout_s: c.headerTimeoutS ?? 30,
      blocked_paths: c.blockedPaths ?? [],
      request_headers: c.requestHeaders ?? [],
      ...(c.certWarnDays != null ? { cert_warn_days: c.certWarnDays } : {}),
      ...(c.product ? { product: c.product } : {}),
      // REQ: API-920 — kept, so that no other change sets it back.
      ...(c.nodeFacts && c.nodeFacts !== 'automatic' ? { node_facts: c.nodeFacts } : {}),
      // REQ: API-921 — the same.
      ...(c.edgeFacts && c.edgeFacts !== 'automatic' ? { edge_facts: c.edgeFacts } : {}),
      enabled: c.enabled ?? true,
    };
  }

  const guardedValue = $derived.by(() => {
    const existing = (list?.companions ?? []).map(toConfigItem).filter((c) => c.id !== id.trim());
    const pins = tlsPin.split(/[\s,]+/).filter(Boolean);
    if (asLink) {
      const link = linkItem({
        id: id.trim(),
        upstream: upstream.trim(),
        address: parsedAddresses,
        record: recordMode,
        tls_pin: pins,
        label: label.trim(),
        icon,
        section,
        min_role: minRole,
        enabled: true,
      });
      return { companion: [...existing, link] };
    }
    const draft = {
      id: id.trim(),
      upstream: upstream.trim(),
      address: parsedAddresses,
      record: recordMode,
      tls_pin: pins,
      label: label.trim(),
      icon,
      section,
      pages,
      min_role: minRole,
      claims: allowRelay ? ['name', 'address'] : ['name'],
      // The four CMDB scopes are for the registry entry `cmdb` only (the node refuses them elsewhere).
      scopes: [
        ...(cmdbPreset && id.trim() === 'cmdb' ? CMDB_SCOPES : ['companion:self']),
        ...(allowBlockWrite ? ['block:write'] : []),
      ],
      allow_relay: allowRelay,
      ...(product.trim() ? { product: product.trim() } : {}),
      enabled: true,
    };
    return { companion: [...existing, draft] };
  });

  const guardedOptions = $derived.by(() => {
    const options = {
      ...(adoptExisting && discovery?.proposedName ? { adoptRecords: [discovery.proposedName] } : {}),
      ...(list?.version ? { listVersion: list.version } : {}),
    };
    return Object.keys(options).length ? options : null;
  });

  async function discover() {
    discoverBusy = true;
    error = null;
    try {
      const res = await api.discoverCompanion({
        upstream: upstream.trim(),
        address: parsedAddresses,
      });
      discovery = res;
      if (res.manifest) {
        if (!id.trim()) id = res.manifest.id;
        if (!label.trim()) label = res.manifest.name.slice(0, 32);
        if (res.manifest.pages.length) pages = res.manifest.pages;
        if (res.manifest.iconHint) icon = res.manifest.iconHint;
        if (
          res.manifest.sectionHint &&
          ['Monitor', 'Devices', 'Filtering & DNS', 'System', 'Companions'].includes(res.manifest.sectionHint)
        ) {
          section = res.manifest.sectionHint as typeof section;
        }
        if (res.manifest.product) product = res.manifest.product;
      }
      if (res.tls) {
        if (res.tls.verifiedByName) tlsPin = 'webpki';
        else if (res.tls.caSpkiSha256) tlsPin = `ca_spki:${res.tls.caSpkiSha256}`;
      }
      adoptExisting = Boolean(res.nameHolder?.adoptable);
    } catch (e) {
      error = e;
    } finally {
      discoverBusy = false;
    }
  }

  async function disable(c: S['CompanionEntry']) {
    busy = true;
    error = null;
    try {
      await api.patchCompanion(c.id, { enabled: false }, list?.version);
      load();
    } catch (e) {
      if (!listChanged(e)) error = e;
    } finally {
      busy = false;
    }
  }

  async function confirmRemove() {
    if (!removing) return;
    busy = true;
    error = null;
    try {
      await api.deleteCompanion(removing.id, keepRecord, removeVersion);
      if (blocksFor === removing.id) {
        blocksFor = null;
        blocksList = null;
      }
      removing = null;
      keepRecord = false;
      load();
    } catch (e) {
      if (!listChanged(e)) error = e;
    } finally {
      busy = false;
    }
  }

  async function openBlocks(companionId: string) {
    blocksFor = companionId;
    blocksList = null;
    blocksBusy = true;
    error = null;
    try {
      blocksList = await api.companionBlocks(companionId);
    } catch (e) {
      error = e;
    } finally {
      blocksBusy = false;
    }
  }

  async function removeOneBlock(companionId: string, entry: string) {
    blocksBusy = true;
    error = null;
    try {
      await api.deleteCompanionBlock(companionId, entry);
      blocksList = await api.companionBlocks(companionId);
      await refreshList();
    } catch (e) {
      error = e;
    } finally {
      blocksBusy = false;
    }
  }

  async function removeAllBlocks(companionId: string) {
    blocksBusy = true;
    error = null;
    try {
      await api.deleteAllCompanionBlocks(companionId);
      if (blocksFor === companionId) {
        blocksList = await api.companionBlocks(companionId);
      }
      await refreshList();
    } catch (e) {
      error = e;
    } finally {
      blocksBusy = false;
    }
  }

  function resetAdd() {
    adding = false;
    discovery = null;
    upstream = addressText = id = label = product = '';
    cmdbPreset = false;
    allowBlockWrite = false;
    asLink = false;
    fromApproval = false;
    recordMode = 'managed';
    adoptExisting = false;
    icon = 'inventory';
    pages = [{ id: 'home', label: 'Overview', path: '/' }];
  }

  $effect(() => {
    const d = draftLink;
    if (!d) return;
    resetAdd();
    adding = asLink = true;
    id = d.id;
    label = d.label.slice(0, 32);
    upstream = d.upstream;
    addressText = d.address;
    // The companion sets its DNS name itself.
    recordMode = 'own';
    fromApproval = true;
    fromPort = !!d.port;
    onDraftTaken?.();
    void tick().then(() => {
      addForm?.scrollIntoView({ block: 'start' });
      addForm?.focus();
    });
  });

  function requestPairing(c: S['CompanionEntry']) {
    if (c.paired && (c.state === 'available' || c.state === 'degraded') && c.reason !== 'pairing_needed') {
      reissuing = c;
      return;
    }
    void issuePairing(c);
  }

  async function issuePairing(c: S['CompanionEntry']) {
    busy = true;
    error = null;
    rotatedNote = '';
    reissuing = null;
    // A bundle from before must not stand beside the error of this one.
    pairingBundle = null;
    try {
      pairingBundle = await api.issueCompanionToken(c.id);
      await refreshList();
      // The other nodes get the token within seconds: look then which ones have it.
      setTimeout(load, 5000);
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }

  async function rotateKeys() {
    busy = true;
    error = null;
    try {
      const res = await api.rotateCompanionKeys();
      const cur = res.keys.find((k) => k.node === res.node && k.status === 'current');
      rotatedNote = `Signing key rotated on ${res.node}${cur ? ` (${cur.kid.slice(0, 12)}…)` : ''}. Previous key stays valid for 24 h.`;
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }

  function downloadBundle() {
    if (!pairingBundle) return;
    const blob = new Blob([JSON.stringify(pairingBundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `wrendns-pairing-${pairingBundle.companion_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }
</script>

<section class="card" data-testid="companions-card">
  <div class="row">
    <h3>Companion pages <HelpButton id="companions" /></h3>
    <button class="small" disabled={busy} onclick={rotateKeys} data-testid="companion-rotate-keys">
      Rotate signing key
    </button>
    <button class="primary small" onclick={() => (adding = !adding)} data-testid="companion-add-btn">
      {adding ? 'Close form' : 'Add companion'}
    </button>
  </div>
  <p class="muted small">{uiData.companionNames.registered}</p>
  <ErrorNote {error} />
  {#if staleNote}
    <p class="notice small" role="alert" data-testid="companion-list-changed">
      {staleNote}
      <button class="link small" onclick={() => (staleNote = '')}>Dismiss</button>
    </p>
  {/if}
  {#if nameCheck && checked}
    <div class="notice" tabindex="-1" bind:this={checkBox} data-testid="companion-name-check">
      <strong>Check {checked.label} by its name, <code>{nameCheck.host}</code></strong>
      {#if checkState === 'offer'}
        <p class="small">{uiData.companionNames.cert?.byName}</p>
        <GuardedChange
          id="companions"
          label="Change companion"
          startLabel="Review change"
          value={byNameValue}
          options={list?.version ? { listVersion: list.version } : null}
          onRefused={listChanged}
          onDone={() => {
            onNameCheckDone?.();
            load();
          }}
        />
        <p class="small muted">{uiData.companionNames.cert?.file} <code>tls_pin = {JSON.stringify([...(checked.tlsPin ?? []), 'webpki'])}</code></p>
      {:else}
        <p class="small" data-testid="companion-name-check-state">
          {checkState === 'done' ? 'It is checked by its name already.' : checkState === 'full' ? uiData.companionNames.cert?.pinsFull : uiData.companionNames.cert?.otherAddress}
        </p>
      {/if}
      <div class="row"><button class="small" onclick={() => onNameCheckDone?.()} data-testid="companion-name-check-close">Close</button></div>
    </div>
  {/if}
  {#if origins && window.location.protocol === 'https:' && (!origins.consoleOrigins.some((o) => o.origin === window.location.origin) || !origins.consoleOrigins.some((o) => o.resolves))}
    <div class="notice warn small" role="region" data-testid="companion-origins-warn">
      {#if !origins.consoleOrigins.some((o) => o.origin === window.location.origin)}
        This console address (<code>{window.location.origin}</code>) is not in the companion shell origins (wildcard certificate SANs are excluded). Companions may refuse to be framed or point sign-in elsewhere.
      {:else}
        None of the companion shell origins currently resolves from this node.
      {/if}
      <a href="#/settings?tab=system">Set <code>[api] public_url</code> in Settings → System</a>.
    </div>
  {/if}
  {#if rotatedNote}
    <div class="notice ok small" data-testid="companion-key-rotated">{rotatedNote}</div>
  {/if}
  {#if pairingBundle}
    {@const grantedScopes = list?.companions.find((x) => x.id === pairingBundle?.companion_id)?.scopes ?? ['companion:self']}
    <div class="notice ok" data-testid="companion-pairing-bundle">
      <strong>Pairing bundle for {pairingBundle.label} — shown once; store as a secret on the companion.</strong>
      <p class="small">
        Frame origins:
        {#if pairingBundle.frame_origins.length > 0}
          <code>{pairingBundle.frame_origins.join(', ')}</code>
        {:else}
          none (set <code>[api] public_url</code> on this node)
        {/if}
      </p>
      <p class="small" data-testid="companion-pairing-scopes">
        Scopes: <code>{grantedScopes.join(', ')}</code>
        {#if grantedScopes.includes('block:write')}
          <span class="badge bad">can add DNS block rules</span>
        {/if}
      </p>
      <div class="row">
        <button class="small" onclick={() => navigator.clipboard?.writeText(JSON.stringify(pairingBundle, null, 2))}>Copy JSON</button>
        <button class="small" onclick={downloadBundle}>Download JSON</button>
        <button class="link small" onclick={() => (pairingBundle = null)}>Done</button>
      </div>
      <pre class="mono small">{JSON.stringify(pairingBundle, null, 2)}</pre>
    </div>
  {/if}

  {#if reissuing}
    <div class="notice warn" role="region" data-testid="companion-reissue-confirm">
      <p>
        Issue a new pairing bundle for <strong>{reissuing.label}</strong>? Its current token will stop working immediately until the new bundle is imported on the companion.
      </p>
      {#if origins?.frameOrigins[reissuing.id]}
        <p class="small">
          Frame origins:
          {#if origins.frameOrigins[reissuing.id].length > 0}
            <code>{origins.frameOrigins[reissuing.id].join(', ')}</code>
          {:else}
            none (set <code>[api] public_url</code> in <a href="#/settings?tab=system">Settings → System</a>)
          {/if}
        </p>
      {/if}
      <div class="row">
        <button class="danger small" disabled={busy} onclick={() => reissuing && issuePairing(reissuing)} data-testid="companion-reissue-go">
          Issue new bundle
        </button>
        <button class="small" disabled={busy} onclick={() => (reissuing = null)}>Cancel</button>
      </div>
    </div>
  {/if}

  {#if removing}
    <div class="notice warn" role="region" data-testid="companion-remove-confirm">
      <p>
        {#if removing.managedName}
          <strong>{removing.managedName}</strong> will stop answering. {removing.label}'s own clients may use this name.
        {:else}
          Remove companion <strong>{removing.label}</strong>?
        {/if}
      </p>
      {#if removing.managedName}
        <label class="small">
          <input type="checkbox" bind:checked={keepRecord} data-testid="companion-keep-record" />
          Keep the name as an ordinary local DNS record
        </label>
      {/if}
      <div class="row">
        <button class="danger small" disabled={busy} onclick={confirmRemove} data-testid="companion-remove-go">
          Remove {removing.label}
        </button>
        <button class="small" disabled={busy} onclick={() => ((removing = null), (keepRecord = false))}>Cancel</button>
      </div>
    </div>
  {/if}

  {#snippet mark(k: string)}{#if marks[k]}<span class="badge bad" data-testid="weak-mark">weakens</span>{/if}{/snippet}
  {#if editing && draft}
    <div class="notice" data-testid="companion-edit-form">
      <strong>Edit {editing.label}</strong>
      <div class="row">
        <label class="small">Label <input bind:value={ed.label} data-testid="companion-edit-label" /></label>
        <label class="small">
          Section
          <select bind:value={ed.section}>
            {#each SECTIONS as sec (sec)}<option>{sec}</option>{/each}
          </select>
        </label>
        <label class="small">
          Icon
          <select bind:value={ed.icon} data-testid="companion-edit-icon">{#each ICONS as i (i)}<option>{i}</option>{/each}</select>
        </label>
        <label class="small">Cert warn (days) <input bind:value={ed.days} placeholder="default" />{#if daysBad}<span class="badge bad">1 to 60</span>{/if}</label>
      </div>
      <label class="small">
        <input type="checkbox" checked={!!ed.link} onchange={(e) => setEditLink(e.currentTarget.checked)} data-testid="companion-edit-link" />
        Only a link, which opens in a new tab <HelpButton id="companion-links" />
        {@render mark('link')}
      </label>
      {#if marks.link}
        <p class="notice warn small" data-testid="companion-edit-link-note">
          {#if ed.link}
            {editing.label} loses its pairing at once: its token stops working on every node for good, and its DNS block entries are removed.
          {:else}
            {editing.label} becomes a full companion without a pairing. Make a pairing bundle after this change and import it there.
          {/if}
        </p>
      {/if}
      {#if !ed.link}
        <label class="small">Pages (id | label | /path)<textarea rows="3" bind:value={ed.pg}></textarea></label>
      {/if}
      <div class="row">
        <label class="small">Upstream {@render mark('upstream')}<input bind:value={ed.upstream} /></label>
        <label class="small">Address(es) {@render mark('address')}<input bind:value={ed.addr} data-testid="companion-edit-address" /></label>
        <label class="small">TLS pin {@render mark('tls_pin')}<input bind:value={ed.pin} /></label>
        {#if oldPin}<button class="small" onclick={() => (ed.pin = 'webpki')} data-testid="companion-remove-old-pin">Remove the old pin</button>{/if}
        <label class="small">
          DNS record {@render mark('record')}
          <select bind:value={ed.record}><option>managed</option><option>own</option></select>
        </label>
        <label class="small">
          Min role {@render mark('min_role')}
          <select bind:value={ed.min_role}>{#each ROLES as r (r)}<option>{r}</option>{/each}</select>
        </label>
      </div>
      <div class="row small">
        {#if !ed.link}
          {#each ['name', 'email', 'address'] as cl (cl)}
            <label>
              <input
                type="checkbox"
                checked={ed.claims.includes(cl)}
                onchange={(e) => (ed.claims = e.currentTarget.checked ? [...ed.claims, cl] : ed.claims.filter((x: string) => x !== cl))}
              />
              Claim: {cl}
            </label>
          {/each}
          {@render mark('claims')}
          <label><input type="checkbox" bind:checked={ed.dns} data-testid="companion-edit-dns" /> Token reads the query log</label>
          <label><input type="checkbox" bind:checked={ed.blockWrite} data-testid="companion-edit-block-write" /> Allow adding DNS block rules (block:write) <HelpButton id="companion-blocks" /></label>
          {@render mark('scopes')}
          <label><input type="checkbox" bind:checked={ed.allow_relay} /> Allow through WrenDNS Cloud relay</label>
          {@render mark('allow_relay')}
        {/if}
        <label><input type="checkbox" bind:checked={ed.enabled} /> Enabled</label>
        {@render mark('enabled')}
      </div>
      {#if editGone}
        <p class="small" role="alert" data-testid="companion-edit-gone">
          {editing.label} was removed in the meantime. This form keeps what you typed, but it can't save it. To register it again, use <strong>Add companion</strong>.
        </p>
      {/if}
      <div class="row">
        {#if editGone}
          <span></span>
        {:else if guardedEdit}
          <GuardedChange
            id="companions"
            label="Change companion"
            startLabel="Review change"
            disabled={daysBad || !draft.label.trim()}
            value={{ companion: [...(list?.companions ?? []).filter((x) => x.id !== editing?.id).map(toConfigItem), draft] }}
            options={editVersion ? { listVersion: editVersion } : null}
            onRefused={listChanged}
            onDone={() => {
              editing = null;
              load();
            }}
          />
        {:else}
          <button class="primary small" disabled={busy || daysBad || !draft.label.trim()} onclick={saveOrdinary} data-testid="companion-edit-save">Save</button>
        {/if}
        <button class="small" disabled={busy} onclick={() => (editing = null)}>Cancel</button>
      </div>
    </div>
  {/if}

  {#if adding}
    <div class="notice" tabindex="-1" bind:this={addForm} data-testid="companion-add-form">
      {#if fromApproval}
        <p class="small" data-testid="companion-from-approval">
          <strong>The companion is approved. This is its menu entry.</strong> {fromPort ? uiData.companionNames.cert?.fromApprovalPort : uiData.companionNames.fromApproval}
        </p>
      {/if}
      <p class="small">{uiData.companionNames.register}</p>
      <div class="row">
        <label class="small">
          Upstream URL
          <input bind:value={upstream} placeholder="https://xdr.home.example.net" data-testid="companion-upstream" />
        </label>
        <label class="small">
          Address(es)
          <input bind:value={addressText} placeholder="192.0.2.20" data-testid="companion-address" />
        </label>
        <button class="small" disabled={discoverBusy || !upstream.trim()} onclick={discover} data-testid="companion-discover">
          {discoverBusy ? 'Discovering…' : 'Discover'}
        </button>
      </div>

      {#if discovery}
        <div class="small" data-testid="companion-discovery-result">
          <p>
            HTTP {discovery.status}{#if discovery.location} → <code>{discovery.location}</code>{/if}.
            {#if discovery.manifest}
              Found <strong>{discovery.manifest.name}</strong> ({discovery.manifest.version}, {discovery.manifest.publisher},
              {discovery.manifest.pages.length} page{discovery.manifest.pages.length === 1 ? '' : 's'}).
            {/if}
            {#if discovery.manifest?.product}
              <span class="muted" data-testid="companion-discovery-licence">{licenceFor(discovery.manifest.product)}</span>
              <HelpButton id="companion-licences" />
            {/if}
          </p>
          {#if discovery.tls}
            <p class="muted">
              Certificate: {discovery.tls.verifiedByName ? 'verified by WebPKI' : 'custom/untrusted CA'} · issuer {discovery.tls.issuer} ·
              {discovery.tls.daysLeft} d left · leaf SPKI <code>{discovery.tls.leafSpkiSha256.slice(0, 16)}…</code>
            </p>
          {/if}
          {#if discovery.manifestErrors?.length}
            <p class="muted">Manifest warnings: {discovery.manifestErrors.join('; ')}</p>
          {/if}
          {#if discovery.linkHint && !asLink}
            <p class="notice" data-testid="companion-link-offer">
              {LINK_OFFER[discovery.linkHint] ?? ''} You can add it as a link: it opens in a new tab with its own sign-in.
              <button class="small" onclick={() => (asLink = true)} data-testid="companion-add-as-link">Add as a link</button>
            </p>
          {/if}
          {#if discovery.nameHolder}
            <p class="notice warn">
              Name <code>{discovery.proposedName}</code> is held by {discovery.nameHolder.kind}: {discovery.nameHolder.detail}.
              {#if discovery.nameHolder.adoptable}
                <label>
                  <input type="checkbox" bind:checked={adoptExisting} data-testid="companion-adopt-record" />
                  Use the existing record
                </label>
              {/if}
            </p>
          {/if}
        </div>
      {/if}

      <label class="small">
        <input type="checkbox" bind:checked={asLink} data-testid="companion-link" />
        Only a link, which opens in a new tab: no pairing, no sign-in through WrenDNS <HelpButton id="companion-links" />
      </label>
      <div class="row">
        <label class="small">ID <input bind:value={id} placeholder="xdr" data-testid="companion-id" /></label>
        <label class="small">Label <input bind:value={label} placeholder="XDR" data-testid="companion-label" /></label>
        <label class="small">
          Section
          <select bind:value={section} data-testid="companion-section">{#each SECTIONS as sec (sec)}<option>{sec}</option>{/each}</select>
        </label>
        <label class="small">
          Icon
          <select bind:value={icon} data-testid="companion-icon">{#each ICONS as i (i)}<option>{i}</option>{/each}</select>
        </label>
        <label class="small">
          Min role
          <select bind:value={minRole}>{#each ROLES as r (r)}<option>{r}</option>{/each}</select>
        </label>
        <label class="small">
          DNS record
          <select bind:value={recordMode}><option>managed</option><option>own</option></select>
        </label>
        <label class="small">TLS pin <input bind:value={tlsPin} placeholder="webpki" /></label>
        {#if !asLink}
          <label class="small">
            Product ID (licensed companions only)
            <input bind:value={product} placeholder="none" data-testid="companion-product" />
          </label>
          <label class="small">
            <input type="checkbox" bind:checked={allowRelay} data-testid="companion-allow-relay" />
            Allow through WrenDNS Cloud relay
          </label>
          <label class="small">
            <input type="checkbox" bind:checked={allowBlockWrite} data-testid="companion-block-write" />
            Allow adding DNS block rules (block:write) <HelpButton id="companion-blocks" />
          </label>
        {/if}
      </div>
      {#if !asLink}
        <div class="row">
          <button class="small" onclick={usePreset} data-testid="companion-preset-cmdb">Use the CMDB preset</button>
          <!-- Shown only while the id is `cmdb`: once the id changes, the save sends the default scopes, not the CMDB ones. -->
          {#if cmdbPreset && id.trim() === 'cmdb'}
            <span class="small muted" data-testid="companion-preset-note">
              {uiData.companionNames.cmdbPreset}
            </span>
          {/if}
        </div>
      {/if}

      <GuardedChange
        id="companions"
        label="Register companion"
        startLabel="Review registration"
        value={guardedValue}
        options={guardedOptions}
        onRefused={listChanged}
        disabled={!list || !id.trim() || !upstream.trim() || !label.trim()}
        onDone={() => {
          resetAdd();
          load();
        }}
      />
    </div>
  {/if}

  {#if !list}
    <p class="muted small">Reading companions…</p>
  {:else if list.companions.length === 0}
    <p class="empty" data-testid="companions-empty">
      No companions registered yet. Use <strong>Add companion</strong> to register one.
    </p>
  {:else}
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Companion</th><th>Upstream & DNS</th><th>State</th><th>Open</th><th></th></tr>
        </thead>
        <tbody>
          {#each list.companions as c (c.id)}
            <tr data-testid={`companion-row-${c.id}`}>
              <td>
                <strong>{c.label}</strong> <span class="muted small mono">({c.id})</span>
                <div class="muted small">
                  {c.section} · {c.minRole ?? 'viewer'}+{#if c.product} · product <code>{c.product}</code>{/if}
                  {#if c.link} · <span class="badge" data-testid={`companion-is-link-${c.id}`}>link</span>{/if}
                  {#if c.scopes?.includes('block:write')} · <span class="badge bad">block:write</span>{/if}
                </div>
                {#if (c.activeBlocks ?? 0) > 0}
                  <div class="notice warn small" data-testid={`companion-active-blocks-banner-${c.id}`}>
                    {c.activeBlocks} active block {c.activeBlocks === 1 ? 'entry' : 'entries'} from {c.label}
                    <HelpButton id="companion-blocks" />
                    <button class="link small" disabled={blocksBusy} onclick={() => openBlocks(c.id)} data-testid={`companion-view-blocks-${c.id}`}>
                      View blocks
                    </button>
                    <button class="link small" disabled={blocksBusy} onclick={() => removeAllBlocks(c.id)} data-testid={`companion-remove-all-blocks-${c.id}`}>
                      Remove all
                    </button>
                  </div>
                {/if}
                {#if c.nodeFacts}
                  <CompanionNodeFacts {c} items={(list?.companions ?? []).map(toConfigItem)} version={list?.version} onRefused={listChanged} onDone={load} />
                {/if}
                {#if c.edgeFacts}
                  <CompanionEdgeFacts {c} items={(list?.companions ?? []).map(toConfigItem)} version={list?.version} onRefused={listChanged} onDone={load} />
                {/if}
              </td>
              <td class="small">
                <div class="mono">{c.upstream ?? c.origin}</div>
                {#if c.managedName}
                  <div class="muted">Managed DNS: <code>{c.managedName}</code> ({(c.address ?? []).join(', ')})</div>
                {/if}
                {#if c.product}
                  <div class="muted" data-testid={`companion-licence-${c.id}`}>
                    {licenceFor(c.product)} <HelpButton id="companion-licences" />
                  </div>
                {/if}
                {#if c.cert}
                  <div class="muted">Cert: {c.cert.daysLeft} d left{#if c.cert.warn} (renew soon){/if}</div>
                {/if}
              </td>
              <td class="small">
                {#if awaitsCert(c)}
                  <span class="badge warn" data-testid={`companion-awaits-cert-${c.id}`}>waits for its certificate</span>
                  <div class="muted">{uiData.companionNames.cert?.waitsCert}</div>
                {:else}
                  <span class="badge">{c.enabled === false ? 'disabled' : c.state}</span>
                  {#if c.reason}<div class="muted">{why(c.reason)}</div>{/if}
                {/if}
                {#if origins?.tokenMissing?.[c.id]?.length}
                  <!-- REQ: API-906 (issue #558) — a member that was asked and doesn't hold the current token. -->
                  <div class="notice warn small" data-testid={`companion-token-missing-${c.id}`}>
                    Not on every node: {origins.tokenMissing[c.id].join(', ')} {origins.tokenMissing[c.id].length === 1 ? 'does' : 'do'} not have
                    this companion's token yet. If this stays for more than a minute, make a new pairing bundle and import it on the companion.
                  </div>
                {/if}
                {#if c.skewSeconds != null && Math.abs(c.skewSeconds) > 30}
                  <div class="muted">Clock skew: {c.skewSeconds} s</div>
                {/if}
                {#each c.nodes ?? [] as n (n.node)}
                  <div class="muted" data-testid={`companion-node-${c.id}-${n.node}`}>
                    {n.node}: {n.state}{#if n.reason} ({why(n.reason)}){/if}
                  </div>
                {/each}
              </td>
              <td class="small mono">{c.open}</td>
              <td class="num nowrap">
                {#if c.scopes?.includes('block:write') || (c.activeBlocks ?? 0) > 0}
                  <button class="link small" disabled={blocksBusy} onclick={() => openBlocks(c.id)} data-testid={`companion-blocks-btn-${c.id}`}>
                    Blocks
                  </button>
                {/if}
                {#if !c.link}
                  <button class="link small" disabled={busy} onclick={() => requestPairing(c)} data-testid={`companion-token-${c.id}`}>
                    Pairing bundle
                  </button>
                {/if}
                <button class="link small" disabled={busy} onclick={() => startEdit(c.id)} data-testid={`companion-edit-${c.id}`}>
                  Edit
                </button>
                {#if c.enabled !== false}
                  <button class="link small" disabled={busy} onclick={() => disable(c)} data-testid={`companion-disable-${c.id}`}>
                    Disable
                  </button>
                {:else}
                  <button class="link small" disabled={busy} onclick={() => startEdit(c.id, true)} data-testid={`companion-enable-${c.id}`}>
                    Enable
                  </button>
                {/if}
                <button
                  class="link small"
                  disabled={busy}
                  onclick={() => ((removing = c), (removeVersion = list?.version ?? null), (keepRecord = false))}
                  data-testid={`companion-remove-${c.id}`}
                >
                  Remove
                </button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if blocksFor}
    <div class="notice" data-testid="companion-blocks-panel">
      <div class="row">
        <strong>Active block entries for <code>{blocksFor}</code> <HelpButton id="companion-blocks" /></strong>
        {#if blocksList && blocksList.blocks.length > 0}
          <button class="danger small" disabled={blocksBusy} onclick={() => blocksFor && removeAllBlocks(blocksFor)} data-testid="companion-blocks-remove-all">
            Remove all
          </button>
        {/if}
        <button class="small" disabled={blocksBusy} onclick={() => ((blocksFor = null), (blocksList = null))}>
          Close
        </button>
      </div>
      {#if !blocksList}
        <p class="muted small">Reading block entries…</p>
      {:else if blocksList.blocks.length === 0}
        <p class="muted small" data-testid="companion-blocks-empty">No active block entries (limit {blocksList.limit}).</p>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Entry</th><th>Domain</th><th>Reason</th><th>Targets</th><th>Expires</th><th></th></tr>
            </thead>
            <tbody>
              {#each blocksList.blocks as b (b.id)}
                <tr data-testid={`companion-block-row-${b.entry}`}>
                  <td class="mono small">{b.entry}</td>
                  <td class="mono small">{b.domain}</td>
                  <td class="small">{b.reason}</td>
                  <td class="small">{[...(b.devices ?? []), ...(b.groups ?? [])].join(', ') || 'Everyone'}</td>
                  <td class="small">{Math.max(1, Math.ceil(b.expiresInSeconds / 60))} min <span class="muted mono">({b.expires})</span></td>
                  <td class="num nowrap">
                    <button class="link small" disabled={blocksBusy} onclick={() => blocksFor && removeOneBlock(blocksFor, b.entry)} data-testid={`companion-block-remove-${b.entry}`}>
                      Remove
                    </button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>
  {/if}
</section>
