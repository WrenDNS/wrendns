<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-906, API-902 (T31.20; ADR-1121) — Settings → Companions card: lists registered
  // companions with health, certificate expiry, and managed DNS status; discovers candidate
  // manifests; registers new companions via the cluster-wide `companions` guarded row; disables
  // via non-weakening PATCH; removes via DELETE with P3 `keepRecord` choice. Zero `<style>` to
  // stay inside the ADR-1020 bundle budget.
  import { api, type S } from '../api';
  import ErrorNote from './ErrorNote.svelte';
  import GuardedChange from './GuardedChange.svelte';
  import HelpButton from './HelpButton.svelte';
  import CompanionBlocks from './CompanionBlocks.svelte';

  let list = $state<S['CompanionsList'] | null>(null);
  let error = $state<unknown>(null);
  let adding = $state(false);
  let removing = $state<S['CompanionEntry'] | null>(null);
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
  // REQ: API-912 — off unless the administrator ticks it; never in a default grant.
  let allowBlock = $state(false);
  let adoptExisting = $state(false);
  let discovery = $state<S['CompanionDiscovery'] | null>(null);
  let discoverBusy = $state(false);

  function load() {
    api
      .companions()
      .then((res) => {
        list = res;
        error = null;
        window.dispatchEvent(new CustomEvent('wrendns:companions-changed'));
      })
      .catch((e) => (error = e));
  }
  $effect(load);

  const parsedAddresses = $derived(
    addressText
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean),
  );

  function toConfigItem(c: S['CompanionEntry']) {
    return {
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
      ...(c.certWarnDays != null ? { cert_warn_days: c.certWarnDays } : {}),
      ...(c.product ? { product: c.product } : {}),
      enabled: c.enabled ?? true,
    };
  }

  const guardedValue = $derived.by(() => {
    const existing = (list?.companions ?? []).map(toConfigItem).filter((c) => c.id !== id.trim());
    const draft = {
      id: id.trim(),
      upstream: upstream.trim(),
      address: parsedAddresses,
      record: recordMode,
      tls_pin: tlsPin
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean),
      label: label.trim(),
      icon,
      section,
      pages,
      min_role: minRole,
      claims: allowRelay ? ['name', 'address'] : ['name'],
      scopes: allowBlock ? ['companion:self', 'block:write'] : ['companion:self'],
      allow_relay: allowRelay,
      ...(product.trim() ? { product: product.trim() } : {}),
      enabled: true,
    };
    return { companion: [...existing, draft] };
  });

  const guardedOptions = $derived(
    adoptExisting && discovery?.proposedName ? { adoptRecords: [discovery.proposedName] } : null,
  );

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
      await api.patchCompanion(c.id, { enabled: false });
      load();
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }

  async function confirmRemove() {
    if (!removing) return;
    busy = true;
    error = null;
    try {
      await api.deleteCompanion(removing.id, keepRecord);
      removing = null;
      keepRecord = false;
      load();
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }

  function resetAdd() {
    adding = false;
    discovery = null;
    upstream = addressText = id = label = product = '';
    adoptExisting = false;
    pages = [{ id: 'home', label: 'Overview', path: '/' }];
  }

  async function issuePairing(c: S['CompanionEntry']) {
    busy = true;
    error = null;
    rotatedNote = '';
    try {
      pairingBundle = await api.issueCompanionToken(c.id);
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
  <p class="muted small">
    Registered companions appear in the navigation and open under their own trusted HTTPS hostname. DNS never waits on a companion.
  </p>
  <ErrorNote {error} />
  {#if rotatedNote}
    <div class="notice ok small" data-testid="companion-key-rotated">{rotatedNote}</div>
  {/if}
  {#if pairingBundle}
    <div class="notice ok" data-testid="companion-pairing-bundle">
      <strong>Pairing bundle for {pairingBundle.label} — shown once; store as a secret on the companion.</strong>
      <div class="row">
        <button class="small" onclick={() => navigator.clipboard?.writeText(JSON.stringify(pairingBundle, null, 2))}>Copy JSON</button>
        <button class="small" onclick={downloadBundle}>Download JSON</button>
        <button class="link small" onclick={() => (pairingBundle = null)}>Done</button>
      </div>
      <pre class="mono small">{JSON.stringify(pairingBundle, null, 2)}</pre>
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

  {#if adding}
    <div class="notice" data-testid="companion-add-form">
      <p class="small">
        Enter the companion's HTTPS address and IP address, run <strong>Discover</strong> to read its manifest and certificate,
        then review and confirm the cluster-wide guarded change.
      </p>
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

      <div class="row">
        <label class="small">ID <input bind:value={id} placeholder="xdr" data-testid="companion-id" /></label>
        <label class="small">Label <input bind:value={label} placeholder="XDR" data-testid="companion-label" /></label>
        <label class="small">
          Section
          <select bind:value={section}>
            <option value="Companions">Companions</option>
            <option value="Monitor">Monitor</option>
            <option value="Devices">Devices</option>
            <option value="Filtering & DNS">Filtering & DNS</option>
            <option value="System">System</option>
          </select>
        </label>
        <label class="small">
          Min role
          <select bind:value={minRole}>
            <option value="viewer">viewer</option>
            <option value="operator">operator</option>
            <option value="admin">admin</option>
          </select>
        </label>
        <label class="small">
          DNS record
          <select bind:value={recordMode}>
            <option value="managed">managed</option>
            <option value="own">own</option>
          </select>
        </label>
        <label class="small">TLS pin <input bind:value={tlsPin} placeholder="webpki" /></label>
        <label class="small">
          <input type="checkbox" bind:checked={allowRelay} data-testid="companion-allow-relay" />
          Allow through WrenDNS Cloud relay
        </label>
        <label class="small">
          <input type="checkbox" bind:checked={allowBlock} data-testid="companion-allow-block" />
          Let it block names (block:write)
        </label>
      </div>
      {#if allowBlock}
        <p class="notice warn small" data-testid="companion-block-warning">
          Warning: this companion will be able to block names for every device on your network, for up to 30 days at a
          time, without asking you. Its entries are listed here and you can remove them at any time.
          <HelpButton id="companion-blocks" />
        </p>
      {/if}
      <div class="row">
      </div>

      <GuardedChange
        id="companions"
        label="Register companion"
        startLabel="Review registration"
        value={guardedValue}
        options={guardedOptions}
        disabled={!id.trim() || !upstream.trim() || !label.trim()}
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
                <div class="muted small">{c.section} · {c.minRole ?? 'viewer'}+{#if c.product} · product <code>{c.product}</code>{/if}</div>
              </td>
              <td class="small">
                <div class="mono">{c.upstream ?? c.origin}</div>
                {#if c.managedName}
                  <div class="muted">Managed DNS: <code>{c.managedName}</code> ({(c.address ?? []).join(', ')})</div>
                {/if}
                {#if c.cert}
                  <div class="muted">Cert: {c.cert.daysLeft} d left{#if c.cert.warn} (renew soon){/if}</div>
                {/if}
              </td>
              <td class="small">
                <span class="badge">{c.enabled === false ? 'disabled' : c.state}</span>
                {#if c.reason}<div class="muted">{c.reason}</div>{/if}
                {#if (c.scopes ?? []).includes('block:write')}
                  <div class="muted" data-testid={`companion-scope-block-${c.id}`}>Can block names (block:write)</div>
                {/if}
                {#if c.skewSeconds != null && Math.abs(c.skewSeconds) > 30}
                  <div class="muted">Clock skew: {c.skewSeconds} s</div>
                {/if}
              </td>
              <td class="small mono">{c.open}</td>
              <td class="num nowrap">
                <button class="link small" disabled={busy} onclick={() => issuePairing(c)} data-testid={`companion-token-${c.id}`}>
                  Pairing bundle
                </button>
                {#if c.enabled !== false}
                  <button class="link small" disabled={busy} onclick={() => disable(c)} data-testid={`companion-disable-${c.id}`}>
                    Disable
                  </button>
                {/if}
                <button
                  class="link small"
                  disabled={busy}
                  onclick={() => ((removing = c), (keepRecord = false))}
                  data-testid={`companion-remove-${c.id}`}
                >
                  Remove
                </button>
              </td>
            </tr>
            {#if (c.scopes ?? []).includes('block:write')}
              <tr><td colspan="5"><CompanionBlocks id={c.id} label={c.label} /></td></tr>
            {/if}
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</section>
