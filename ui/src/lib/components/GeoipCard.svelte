<script lang="ts">
  // REQ: OBS-902, NFR-001 (T26.4, ADR-959) - the GeoIP database the world view places answers with,
  // as a card in Settings -> Query handling. Everyone who can see the map sees its status; only an
  // admin turns it on, sets the source, fetches now or deletes it. Nothing is downloaded until the
  // toggle is on, and the database is never bundled: each node that serves the console fetches its
  // own copy, once a day at most, in the background.
  // REQ: OBS-902, NFR-001, API-901 (T26.9) - every download goes to disk: Check asks for the size and
  // shows it with the free space before anything is written, Download takes it, and the limits
  // (largest file, reserve, keeping the old file, folder, write rate) are fields of the card.
  import { api, ApiError, type S } from '../api';
  import { can } from '../session.svelte';
  import { poll } from '../poll';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';
  import AllowOwnFetch from './AllowOwnFetch.svelte';
  import { route, navigate } from '../router.svelte';
  import { HOME_COUNTRY_LINK } from '../home-link';
  import { STATE_WORDS, errorWord, when, size, percent, EDITIONS } from '../geoip';
  import { ensureUiData } from '../ui-data.svelte';
  import GeoipEdition from './GeoipEdition.svelte';
  import SecretField from './SecretField.svelte';

  type Status = S['GeoipStatus'];
  type Provider = 'dbip_lite' | 'maxmind' | 'url' | 'file';
  type EditionStrings = { country?: string | null; city?: string | null; network_owner?: string | null };
  type Geo = {
    enabled?: boolean;
    provider?: Provider;
    source_url?: string | null;
    sha256?: string | null;
    home_country?: string | null;
    account_id?: string | null;
    license_key_ref?: string | null;
    maxmind_editions?: EditionStrings;
    url?: EditionStrings;
    path?: EditionStrings;
    attribution?: string | null;
    max_size?: string | number;
    min_free?: string | number | null;
    keep_previous?: string;
    dir?: string | null;
    write_rate?: string | number;
    // REQ: OBS-902 (T26.10) - which databases this node keeps; left out of `[map]` while it is the default.
    databases?: { country?: boolean; city?: boolean; network_owner?: boolean };
  };

  // REQ: OBS-902, OBS-901 — `onsaved` tells the page the `[map]` entry changed, so the Network
  // map card beside this one (T26.6) re-reads it instead of saving a stale copy over `geoip`.
  let { onsaved }: { onsaved?: () => void } = $props();
  $effect(() => { ensureUiData(); });
  let status = $state<Status | null>(null);
  let map = $state<Record<string, unknown> | null>(null);
  // Set once the first read has finished, whether or not it worked.
  let loaded = $state(false);
  let error = $state<unknown>(null);
  let notice = $state('');
  let busy = $state(false);
  const isAdmin = $derived(can('admin'));

  const geoOf = (m: Record<string, unknown> | null): Geo => ((m?.geoip as Geo | undefined) ?? {});
  const current = $derived(geoOf(map));

  async function load() {
    try {
      status = await api.geoip();
      error = null;
    } catch (e) {
      // A resolver pod keeps no database: the card says so instead of showing an error.
      if (e instanceof ApiError && e.status === 404) status = null;
      else error = e;
    }
    try {
      map = ((await api.geoipSettings()).definition as Record<string, unknown> | null) ?? {};
    } catch {
      // Shown through the status call's error, if it fails too.
    }
    loaded = true;
  }
  // Every 10 s, every 3 s while a download runs or is about to.
  const downloading = $derived(status?.state === 'downloading');
  const gotBytes = $derived(status?.downloadedBytes ?? 0);
  const ofBytes = $derived(status?.downloadTotalBytes ?? 0);
  const waiting = $derived(downloading || (status?.enabled === true && status.state === 'missing'));
  $effect(() => poll(load, waiting ? 3_000 : 10_000));

  // ---- the form (admin)
  let enabled = $state(false);
  let provider = $state<Provider>('dbip_lite');
  let url = $state('');
  let sha = $state('');
  let home = $state('');
  let accountId = $state('');
  let licenseKeyRef = $state<string | undefined>(undefined);
  let keyDirty = $state(false);
  let mmCountry = $state('');
  let mmCity = $state('');
  let mmOwner = $state('');
  let urlCountry = $state('');
  let urlCity = $state('');
  let urlOwner = $state('');
  let pathCountry = $state('');
  let pathCity = $state('');
  let pathOwner = $state('');
  let attributionInput = $state('');
  // REQ: OBS-902 (T26.9) - the limits, as text ("2GiB"); an empty reserve and folder mean the defaults.
  let maxSize = $state('2GiB');
  let minFree = $state('');
  let keepPrev = $state('auto');
  let dirPath = $state('');
  let writeRate = $state('8MiB');
  // REQ: OBS-902 (T26.10) - the three switches: the country file is on by default.
  let dbCountry = $state(true);
  let dbCity = $state(false);
  let dbOwner = $state(false);
  let dirty = $state(false);
  let seeded = $state(false);
  let uploading = $state(false);
  let uploadLoaded = $state(0);
  let uploadTotal = $state(0);
  let uploadInput = $state<HTMLInputElement>();
  // Seed the form from what is in effect, once, and again after a save or when nothing is being edited.
  $effect(() => {
    if (map && (!seeded || (!dirty && !keyDirty))) {
      enabled = current.enabled === true;
      provider = current.provider ?? 'dbip_lite';
      url = current.source_url ?? '';
      sha = current.sha256 ?? '';
      home = current.home_country ?? '';
      accountId = current.account_id ?? '';
      licenseKeyRef = current.license_key_ref ?? undefined;
      mmCountry = current.maxmind_editions?.country ?? '';
      mmCity = current.maxmind_editions?.city ?? '';
      mmOwner = current.maxmind_editions?.network_owner ?? '';
      urlCountry = current.url?.country ?? '';
      urlCity = current.url?.city ?? '';
      urlOwner = current.url?.network_owner ?? '';
      pathCountry = current.path?.country ?? '';
      pathCity = current.path?.city ?? '';
      pathOwner = current.path?.network_owner ?? '';
      attributionInput = current.attribution ?? '';
      maxSize = String(current.max_size ?? '2GiB');
      minFree = current.min_free == null ? '' : String(current.min_free);
      keepPrev = current.keep_previous ?? 'auto';
      dirPath = current.dir ?? '';
      writeRate = String(current.write_rate ?? '8MiB');
      dbCountry = current.databases?.country ?? true;
      dbCity = current.databases?.city ?? false;
      dbOwner = current.databases?.network_owner ?? false;
      seeded = true;
    }
  });
  const touch = () => (dirty = true);

  // REQ: OBS-902 - the World view's "Set your home country" link ends here: the field is brought into
  // view and focused, and the card is marked for a few seconds (no animation under reduced motion).
  // The `focus` mark is taken off the address after use, so a reload does not repeat it.
  let homeInput = $state<HTMLInputElement>();
  let marked = $state(false);
  let markTimer: ReturnType<typeof setTimeout> | undefined;
  // Clears the timer when the card goes away; a separate effect, so the focus effect's re-runs do not clear it.
  $effect(() => () => clearTimeout(markTimer));
  $effect(() => {
    if (route.params.get('focus') !== HOME_COUNTRY_LINK.focus) return;
    if (homeInput && seeded) {
      const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
      homeInput.scrollIntoView({ block: 'center', behavior: reduce ? 'auto' : 'smooth' });
      homeInput.focus({ preventScroll: true });
      marked = true;
      clearTimeout(markTimer);
      markTimer = setTimeout(() => (marked = false), 4000);
    } else if (!loaded || (isAdmin && seeded)) {
      return; // the field is not in yet: wait for the card to load
    }
    // Taken off the address once used, or when there is no field to bring into view (not an admin,
    // or [map] could not be read), so a reload does not repeat it and the page does not keep asking.
    const rest = Object.fromEntries([...route.params].filter(([k]) => k !== 'focus'));
    navigate(route.path, rest, true);
  });

  function packEditions(c: string, ci: string, o: string): EditionStrings | undefined {
    const out: EditionStrings = {};
    if (c.trim()) out.country = c.trim();
    if (ci.trim()) out.city = ci.trim();
    if (o.trim()) out.network_owner = o.trim();
    return Object.keys(out).length > 0 ? out : undefined;
  }

  async function save() {
    if (!map) return;
    busy = true;
    notice = '';
    try {
      // The rest of `[map]` is re-read first: the Network map card may have changed the thresholds
      // since the last poll, and this write must not put the old ones back.
      const fresh = ((await api.geoipSettings()).definition as Record<string, unknown> | null) ?? {};
      // Start from what is in effect, so a field this form does not show is kept as it is.
      const geoip: Geo = { ...geoOf(fresh), enabled };
      const setOrDrop = (key: 'source_url' | 'sha256' | 'home_country' | 'min_free' | 'dir' | 'account_id' | 'license_key_ref' | 'attribution', v: string) => {
        if (v) geoip[key] = v;
        else delete geoip[key];
      };
      // Leave default provider unset so N-1 clusters without `geoip_providers` stay happy.
      if (provider === 'dbip_lite') delete geoip.provider;
      else geoip.provider = provider;
      if (provider === 'dbip_lite') {
        setOrDrop('source_url', url.trim());
        setOrDrop('sha256', sha.trim().toLowerCase());
        delete geoip.account_id;
        delete geoip.license_key_ref;
        delete geoip.maxmind_editions;
        delete geoip.url;
        delete geoip.path;
      } else if (provider === 'maxmind') {
        delete geoip.source_url;
        delete geoip.sha256;
        delete geoip.url;
        delete geoip.path;
        setOrDrop('account_id', accountId.trim());
        setOrDrop('license_key_ref', licenseKeyRef?.trim() ?? '');
        const mm = packEditions(mmCountry, mmCity, mmOwner);
        if (mm) geoip.maxmind_editions = mm;
        else delete geoip.maxmind_editions;
      } else if (provider === 'url') {
        delete geoip.source_url;
        delete geoip.account_id;
        delete geoip.license_key_ref;
        delete geoip.maxmind_editions;
        delete geoip.path;
        setOrDrop('sha256', sha.trim().toLowerCase());
        const urls = packEditions(urlCountry, urlCity, urlOwner);
        if (urls) geoip.url = urls;
        else delete geoip.url;
      } else {
        delete geoip.source_url;
        delete geoip.sha256;
        delete geoip.account_id;
        delete geoip.license_key_ref;
        delete geoip.maxmind_editions;
        delete geoip.url;
        const paths = packEditions(pathCountry, pathCity, pathOwner);
        if (paths) geoip.path = paths;
        else delete geoip.path;
      }
      setOrDrop('attribution', attributionInput.trim());
      setOrDrop('home_country', home.trim().toUpperCase());
      setOrDrop('min_free', minFree.trim());
      setOrDrop('dir', dirPath.trim());
      if (maxSize.trim()) geoip.max_size = maxSize.trim();
      if (writeRate.trim()) geoip.write_rate = writeRate.trim();
      geoip.keep_previous = keepPrev;
      geoip.databases = { country: dbCountry, city: dbCity, network_owner: dbOwner };
      await api.putGeoipSettings({ ...fresh, geoip });
      dirty = false;
      checked = null;
      onsaved?.();
      notice = !enabled
        ? 'Saved. Nothing is fetched while this is off.'
        : provider === 'file'
          ? 'Saved. This node reads the placed files in the background.'
          : 'Saved. This node starts fetching the database in the background.';
      error = null;
      await load();
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }

  async function onUploadFile(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    uploading = true;
    uploadLoaded = 0;
    uploadTotal = file.size;
    notice = '';
    try {
      status = await api.geoipUpload('country', file, (loaded, total) => {
        uploadLoaded = loaded;
        uploadTotal = total;
      });
      checked = null;
      error = null;
      notice = `Uploaded and verified ${file.name}.`;
      await load();
    } catch (err) {
      error = err;
    } finally {
      uploading = false;
    }
  }

  // REQ: OBS-902, API-901 (T26.9) - Check: the size the source announces and the space the install
  // needs, before anything is written. Download is offered once a check says the install can go ahead.
  let checked = $state<S['GeoipCheck'] | null>(null);
  let checking = $state(false);
  async function check() {
    checking = true;
    notice = '';
    try {
      checked = await api.geoipCheck();
      error = null;
    } catch (e) {
      error = e;
    } finally {
      checking = false;
    }
  }

  async function updateNow() {
    busy = true;
    notice = '';
    try {
      status = await api.geoipUpdate();
      error = null;
      notice = 'Downloading now. The state below follows it.';
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }

  let confirmDelete = $state(false);
  async function remove() {
    busy = true;
    notice = '';
    try {
      status = await api.geoipDelete();
      confirmDelete = false;
      error = null;
      notice = 'Deleted. The world view says the database is missing until an admin presses Download.';
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }

  const editionOf = (id: 'city' | 'network_owner') => status?.editions?.find((e) => e.edition === id);
  const KEEP_WORDS: Record<string, string> = { auto: 'keep it up to 256 MiB', always: 'always keep it', never: 'never keep it' };
  const PROVIDER_WORDS: Record<Provider, string> = { dbip_lite: 'DB-IP Lite', maxmind: 'MaxMind', url: 'Custom URL', file: 'Local file' };
</script>

<section class="card geoip" class:marked data-testid="geoip-card" aria-label="GeoIP database">
  <div class="card-head">
    <h2>GeoIP database<HelpButton id="geoip" /></h2>
  </div>
  <p class="small">
    The world view places answers with a GeoIP database. None is bundled with WrenDNS: each is downloaded only after an admin turns it on,
    by each node that serves the console, in the background and at most once a day. The country file (about 5 MB) is the default; the city
    and the network owner files (DB-IP's, in the MaxMind format) are chosen below.
  </p>
  <ErrorNote {error} />
  {#if notice}<p class="notice small" role="status" data-testid="geoip-notice">{notice}</p>{/if}

  {#if status}
    <dl class="sys" data-testid="geoip-status" data-state={status.state}>
      <dt>State</dt>
      <dd data-testid="geoip-state">{STATE_WORDS[status.state] ?? status.state}</dd>
      {#if status.sourceMonth}<dt>Source month</dt><dd data-testid="geoip-month">{status.sourceMonth}{status.old ? ' (old: more than 90 days)' : ''}</dd>{/if}
      {#if status.updatedAt}<dt>Built here</dt><dd data-testid="geoip-updated">{when(status.updatedAt)}</dd>{/if}
      {#if status.sizeBytes > 0}<dt>On disk</dt><dd data-testid="geoip-size">{size(status.sizeBytes)}, {status.rows.toLocaleString()} rows</dd>{/if}
      {#if status.state === 'downloading' && ofBytes > 0}
        <dt>Downloaded</dt>
        <dd data-testid="geoip-progress">{size(gotBytes)} of {size(ofBytes)} ({percent(gotBytes, ofBytes)}%)</dd>
      {/if}
      {#if status.enabled}
        <dt>Free space</dt>
        <dd data-testid="geoip-free">{status.freeChecked && status.freeBytes != null ? `${size(status.freeBytes)} on the volume of the database` : 'not checked on this system'}</dd>
      {/if}
      {#if status.nextCheckAt && status.enabled}<dt>Next check</dt><dd data-testid="geoip-next">{when(status.nextCheckAt)}</dd>{/if}
      {#if status.lastError === 'blocked_by_own_list' && status.blockedHost && status.blockedList}
        <!-- REQ: UPS-009, OBS-902 (T26.8) — the download's host is blocked by one of this node's own lists. -->
        <dt>Last error</dt>
        <dd class="warn-text" data-testid="geoip-error"><code>{status.lastError}</code>: <AllowOwnFetch host={status.blockedHost} list={status.blockedList} testid="geoip-own-block" /> The previous database, if there is one, is kept.</dd>
      {:else if status.lastError}
        <dt>Last error</dt>
        <dd class="warn-text" data-testid="geoip-error"><code>{status.lastError}</code>: {errorWord(status.lastError) ?? 'not accepted'}.{#if status.lastErrorDetail} <span data-testid="geoip-error-detail">{status.lastErrorDetail}.</span>{/if} The previous database, if there is one, is kept.</dd>
      {/if}
    </dl>
  {:else if !error}
    <p class="muted small" data-testid="geoip-none">This node keeps no GeoIP database (a resolver node never fetches one).</p>
  {/if}

  {#if checked}
    <!-- REQ: OBS-902, API-901 (T26.9) - what Check found: shown before anything is downloaded. -->
    <dl class="sys" data-testid="geoip-check" data-ok={checked.ok}>
      <dt>Download</dt>
      <dd data-testid="geoip-check-size">{checked.sizeBytes != null ? size(checked.sizeBytes) : 'the source does not say how long the file is'}{checked.url ? ` from ${checked.url}` : ''}</dd>
      {#if checked.needBytes != null}
        <dt>Needs</dt>
        <dd data-testid="geoip-check-need">{size(checked.needBytes)} free (the download, about {size(checked.inflatedEstimateBytes ?? 0)} unpacked, the old file if kept, and {size(checked.minFreeBytes ?? 0)} to keep free)</dd>
      {/if}
      <dt>Free</dt>
      <dd data-testid="geoip-check-free">{checked.freeChecked && checked.freeBytes != null ? size(checked.freeBytes) : 'not checked on this system'} in {checked.dir}{checked.dirWritable ? '' : ' (this node cannot write there)'}</dd>
      <dt>Largest file</dt>
      <dd>{size(checked.maxSizeBytes)}</dd>
      <dt>Verdict</dt>
      {#if checked.ok}
        <dd data-testid="geoip-check-verdict">The install can go ahead: press Download.</dd>
      {:else}
        <dd class="warn-text" data-testid="geoip-check-verdict"><code>{checked.code ?? 'failed'}</code>: {errorWord(checked.code) ?? 'the install would not be accepted'}.{#if checked.detail} {checked.detail}.{/if}</dd>
      {/if}
    </dl>
  {/if}

  {#if status}
    <!-- REQ: OBS-902 (T26.10) - the status of the city and network owner files, each with its own actions. -->
    <GeoipEdition edition="city" entry={editionOf('city')} {isAdmin} locked={dirty} onchange={load} />
    <GeoipEdition edition="network_owner" entry={editionOf('network_owner')} {isAdmin} locked={dirty} onchange={load} />
  {/if}

  {#if isAdmin && seeded}
    <!-- Without a database status (a resolver node keeps none, or it couldn't be read) only the home
         country is offered: it is [map] configuration, and the save keeps the rest as it is. -->
    <form class="geoform" onsubmit={(e) => { e.preventDefault(); void save(); }} aria-label="GeoIP settings">
      {#if status}
        <label class="check">
          <input type="checkbox" bind:checked={enabled} onchange={touch} data-testid="geoip-toggle" />
          Download the GeoIP databases chosen below
        </label>
        <!-- REQ: OBS-902 (T26.10) - which databases this node keeps: sizes and licence lines before anything is downloaded. -->
        <fieldset class="limits" data-testid="geoip-databases">
          <legend>Databases <HelpButton id="geoip-databases" /></legend>
          {#each EDITIONS as e (e.id)}
            <label class="check dbswitch">
              {#if e.id === 'country'}
                <input type="checkbox" bind:checked={dbCountry} onchange={touch} data-testid={e.switch} />
              {:else if e.id === 'city'}
                <input type="checkbox" bind:checked={dbCity} onchange={touch} data-testid={e.switch} />
              {:else}
                <input type="checkbox" bind:checked={dbOwner} onchange={touch} data-testid={e.switch} />
              {/if}
              <span>
                <strong>{e.title}</strong> <span class="muted small">({e.product}: {e.size})</span><br />
                <span class="small" data-testid={`${e.switch}-gives`}>{e.gives}.</span>
                <span class="muted small" data-testid={`${e.switch}-licence`}>{e.product} by DB-IP.com, CC BY 4.0.</span>
              </span>
            </label>
          {/each}
          <p class="muted small">The city file also answers the country, so the country file may be switched off when the city file is on. Each file is its own download, with its own check, status and delete.</p>
        </fieldset>
        <label>
          <span>Provider<HelpButton id="geoip-provider" /></span>
          <select bind:value={provider} onchange={touch} data-testid="geoip-provider">
            <option value="dbip_lite">DB-IP Lite (free monthly download)</option>
            <option value="maxmind">MaxMind (GeoLite / GeoIP2, account + licence key)</option>
            <option value="url">Custom HTTPS URLs (per edition)</option>
            <option value="file">Local files already placed on disk</option>
          </select>
        </label>
        {#if provider === 'dbip_lite'}
          <label>
            Source URL <span class="muted small">(optional; HTTPS only; the country file's CSV)</span>
            <input type="text" inputmode="url" bind:value={url} oninput={touch} placeholder="https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.csv.gz" data-testid="geoip-url" autocomplete="off" />
          </label>
          <label>
            Pinned SHA-256 <span class="muted small">(optional)</span>
            <input type="text" bind:value={sha} oninput={touch} placeholder="64 hexadecimal digits" data-testid="geoip-sha" autocomplete="off" spellcheck="false" />
          </label>
          <p class="muted small">
            The publisher's monthly file changes digest every month, so a pin is only useful with a fixed mirror URL whose content you control; with the
            default source leave it empty. Without a URL, this month's file is fetched, or last month's if it isn't published yet. The checks guard
            against a truncated or tampered file, they don't prove who made it.
          </p>
        {:else if provider === 'maxmind'}
          <fieldset class="limits" data-testid="geoip-maxmind-fields">
            <legend>MaxMind account</legend>
            <label>
              Account ID
              <input type="text" bind:value={accountId} oninput={touch} placeholder="123456" data-testid="geoip-account-id" autocomplete="off" spellcheck="false" />
            </label>
            <SecretField
              label="MaxMind licence key"
              testid="geoip-license-key"
              defaultName="geoip.maxmind.license-key"
              reference={licenseKeyRef}
              onreference={(name) => { licenseKeyRef = name; touch(); }}
              canSet={isAdmin}
              ondirty={(d) => (keyDirty = d)}
            />
            <label>
              Country edition ID <span class="muted small">(optional; default GeoLite2-Country)</span>
              <input type="text" bind:value={mmCountry} oninput={touch} placeholder="GeoLite2-Country" data-testid="geoip-mm-country" autocomplete="off" spellcheck="false" />
            </label>
            <label>
              City edition ID <span class="muted small">(optional; default GeoLite2-City)</span>
              <input type="text" bind:value={mmCity} oninput={touch} placeholder="GeoLite2-City" data-testid="geoip-mm-city" autocomplete="off" spellcheck="false" />
            </label>
            <label>
              Network owner edition ID <span class="muted small">(optional; default GeoLite2-ASN)</span>
              <input type="text" bind:value={mmOwner} oninput={touch} placeholder="GeoLite2-ASN" data-testid="geoip-mm-owner" autocomplete="off" spellcheck="false" />
            </label>
            <p class="muted small">
              MaxMind downloads use HTTP Basic Auth, verify the companion <code>.sha256</code>, and strip <code>Authorization</code> on cross-origin redirects.
              Old <code>.prev</code> copies are deleted automatically after 7 days regardless of the setting below.
            </p>
          </fieldset>
        {:else if provider === 'url'}
          <fieldset class="limits" data-testid="geoip-url-fields">
            <legend>Custom HTTPS URLs</legend>
            <label>
              Country URL <span class="muted small">(HTTPS only; .mmdb, .mmdb.gz or .tar.gz)</span>
              <input type="text" inputmode="url" bind:value={urlCountry} oninput={touch} placeholder="https://mirror.example.org/geoip/country.mmdb.gz" data-testid="geoip-url-country" autocomplete="off" />
            </label>
            <label>
              City URL <span class="muted small">(HTTPS only; .mmdb, .mmdb.gz or .tar.gz)</span>
              <input type="text" inputmode="url" bind:value={urlCity} oninput={touch} placeholder="https://mirror.example.org/geoip/city.mmdb.gz" data-testid="geoip-url-city" autocomplete="off" />
            </label>
            <label>
              Network owner URL <span class="muted small">(HTTPS only; .mmdb, .mmdb.gz or .tar.gz)</span>
              <input type="text" inputmode="url" bind:value={urlOwner} oninput={touch} placeholder="https://mirror.example.org/geoip/asn.mmdb.gz" data-testid="geoip-url-owner" autocomplete="off" />
            </label>
            <label>
              Pinned SHA-256 <span class="muted small">(optional)</span>
              <input type="text" bind:value={sha} oninput={touch} placeholder="64 hexadecimal digits" data-testid="geoip-sha" autocomplete="off" spellcheck="false" />
            </label>
          </fieldset>
        {:else}
          <fieldset class="limits" data-testid="geoip-file-fields">
            <legend>Placed files on disk</legend>
            <label>
              Country file path <span class="muted small">(absolute path; no ..)</span>
              <input type="text" bind:value={pathCountry} oninput={touch} placeholder="/srv/geoip/country.mmdb" data-testid="geoip-path-country" autocomplete="off" spellcheck="false" />
            </label>
            <label>
              City file path <span class="muted small">(absolute path; no ..)</span>
              <input type="text" bind:value={pathCity} oninput={touch} placeholder="/srv/geoip/city.mmdb" data-testid="geoip-path-city" autocomplete="off" spellcheck="false" />
            </label>
            <label>
              Network owner file path <span class="muted small">(absolute path; no ..)</span>
              <input type="text" bind:value={pathOwner} oninput={touch} placeholder="/srv/geoip/asn.mmdb" data-testid="geoip-path-owner" autocomplete="off" spellcheck="false" />
            </label>
            <p class="muted small">Each placed file is copied into the GeoIP folder through the same size, space and MMDB verification checks, so later in-place edits do not disturb the live copy.</p>
          </fieldset>
        {/if}
        {#if provider !== 'dbip_lite'}
          <label>
            Attribution <span class="muted small">(optional; plain text shown in the card and world view footer)</span>
            <input type="text" bind:value={attributionInput} oninput={touch} maxlength="256" placeholder={provider === 'maxmind' ? 'Default MaxMind GeoLite attribution' : 'Source attribution'} data-testid="geoip-attribution-input" autocomplete="off" />
          </label>
        {/if}
        <!-- REQ: OBS-902, NFR-001 (T26.9) - the limits of a download, each a setting under [map.geoip]. -->
        <fieldset class="limits" data-testid="geoip-limits">
          <legend>Limits <HelpButton id="geoip-limits" /></legend>
          <label>
            Largest file <span class="muted small">(16 MiB to 4 GiB)</span>
            <input type="text" bind:value={maxSize} oninput={touch} data-testid="geoip-max-size" autocomplete="off" spellcheck="false" />
            <span class="muted small">A file the source says is longer than this is refused before a byte is written.</span>
          </label>
          <label>
            Space to keep free <span class="muted small">(0 to 64 GiB; empty: the larger of 64 MiB and a tenth of the install)</span>
            <input type="text" bind:value={minFree} oninput={touch} placeholder="empty: scaled to the install" data-testid="geoip-min-free" autocomplete="off" spellcheck="false" />
            <span class="muted small">What must stay free on the volume after an install. The query log shares the volume.</span>
          </label>
          <label>
            Keep the old file
            <select bind:value={keepPrev} onchange={touch} data-testid="geoip-keep-previous">
              <option value="auto">Auto: up to 256 MiB</option>
              <option value="always">Always</option>
              <option value="never">Never</option>
            </select>
            <span class="muted small">The database in use stays as .prev while a new one is installed. It needs the space of both files.</span>
          </label>
          <label>
            Folder <span class="muted small">(an absolute path; empty: geoip in the data directory)</span>
            <input type="text" bind:value={dirPath} oninput={touch} placeholder="/var/lib/wrendns/geoip" data-testid="geoip-dir" autocomplete="off" spellcheck="false" />
            <span class="muted small">Where the database and its download are kept; a Pi can keep them on a USB disk. Check shows whether it can be written.</span>
          </label>
          <label>
            Write rate <span class="muted small">(1 MiB to 1 GiB, per second)</span>
            <input type="text" bind:value={writeRate} oninput={touch} data-testid="geoip-write-rate" autocomplete="off" spellcheck="false" />
            <span class="muted small">The most an install writes a second, so the disk and the page cache stay free for DNS.</span>
          </label>
        </fieldset>
      {/if}
      <label>
        Home country <span class="muted small">(optional: the World view starts its arcs here; two letters, for example NL)</span>
        <input type="text" bind:value={home} oninput={touch} bind:this={homeInput} maxlength="2" placeholder="NL" data-testid="geoip-home" autocomplete="off" />
      </label>
      <div class="row">
        <button type="submit" class="primary" disabled={busy || uploading || !dirty || keyDirty} data-testid="geoip-save">Save</button>
        {#if status}
          <button type="button" disabled={busy || checking || uploading || !status.enabled || status.state === 'off' || status.state === 'downloading' || dirty || keyDirty} onclick={check} data-testid="geoip-check-btn">Check size</button>
          <button type="button" disabled={busy || uploading || !status.enabled || status.state === 'off' || status.state === 'downloading' || !checked?.ok || dirty || keyDirty} onclick={updateNow} data-testid="geoip-update" title={checked?.ok ? '' : 'Check the size first'}>Download</button>
          <button type="button" disabled={busy || uploading || !status.enabled || status.state === 'off' || status.state === 'downloading'} onclick={() => uploadInput?.click()} data-testid="geoip-upload-btn">Upload file</button>
          <input type="file" accept=".mmdb,.gz,.tar.gz,.tgz" bind:this={uploadInput} onchange={onUploadFile} hidden data-testid="geoip-upload-input" />
          {#if uploading}
            <span class="small muted" data-testid="geoip-upload-progress">{size(uploadLoaded)} of {size(uploadTotal)} ({percent(uploadLoaded, uploadTotal)}%)</span>
          {/if}
          {#if !confirmDelete}
            <button type="button" disabled={busy || uploading || status.sizeBytes === 0 || status.state === 'downloading'} onclick={() => (confirmDelete = true)} data-testid="geoip-delete">Delete database</button>
          {:else}
            <span class="row" role="group" aria-label="Confirm deleting the database">
              <span class="small">Delete the database on this node? The world view stops placing answers until you fetch it again.</span>
              <button type="button" class="danger" disabled={busy} onclick={remove} data-testid="geoip-delete-confirm">Delete it</button>
              <button type="button" onclick={() => (confirmDelete = false)} data-testid="geoip-delete-cancel">Keep it</button>
            </span>
          {/if}
        {/if}
      </div>
    </form>
  {:else if status && !isAdmin}
    <p class="small" data-testid="geoip-readonly">
      {current.enabled ? 'On' : 'Off'}, provider: {PROVIDER_WORDS[current.provider ?? 'dbip_lite'] ?? 'DB-IP Lite'}, databases: {[(current.databases?.country ?? true) && 'country', current.databases?.city && 'city', current.databases?.network_owner && 'network owner'].filter(Boolean).join(', ') || 'none'}{current.source_url ? `, source ${current.source_url}` : ''}{current.home_country ? `, home country ${current.home_country}` : ''}.
      Only an admin changes this, fetches the database or deletes it.
    </p>
    <p class="small" data-testid="geoip-limits-readonly">
      Limits: largest file {current.max_size ?? '2GiB'}, space kept free {current.min_free ?? 'scaled to the install'}, old file: {KEEP_WORDS[current.keep_previous ?? 'auto'] ?? current.keep_previous},
      folder {current.dir ?? 'geoip in the data directory'}, write rate {current.write_rate ?? '8MiB'} a second.
    </p>
  {/if}
  <p class="small muted" data-testid="geoip-attribution">
    {#if !status?.attribution || status.attribution.includes('DB-IP.com')}
      IP geolocation by <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">DB-IP.com</a>, IP to Country Lite (and IP to City Lite and IP to ASN Lite when switched on), under
      <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener noreferrer">CC BY 4.0</a>.
    {:else if status.attribution.includes('https://www.maxmind.com')}
      This product includes GeoLite Data created by MaxMind, available from <a href="https://www.maxmind.com" target="_blank" rel="noopener noreferrer">https://www.maxmind.com</a>.
    {:else}
      {status.attribution}
    {/if}
  </p>
</section>

<style>
  .geoip {
    display: grid;
    gap: 10px;
    align-content: start;
  }
  .geoform {
    display: grid;
    gap: 10px;
  }
  .geoform label {
    display: grid;
    gap: 4px;
  }
  .geoform label.check {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .geoform label.dbswitch {
    align-items: flex-start;
  }
  .geoform input[type='text'] {
    max-width: 38rem;
  }
  .limits {
    display: grid;
    gap: 10px;
    border: 1px solid var(--border, currentColor);
    border-radius: 6px;
    padding: 10px 12px;
  }
  .limits legend {
    padding: 0 6px;
  }
  .sys {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 6px 16px;
    margin: 0;
  }
  .sys dt {
    color: var(--muted);
  }
  .sys dd {
    margin: 0;
    word-break: break-word;
  }
  .warn-text {
    color: var(--warn-strong);
  }
  .geoip.marked {
    box-shadow: 0 0 0 3px var(--focus);
  }
</style>
