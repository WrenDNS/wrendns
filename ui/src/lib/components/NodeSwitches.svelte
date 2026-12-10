<script lang="ts">
  // REQ: OPS-011, OPS-012 (T27.11, ADR-1006) — switches for this node on Settings → System, admins
  // only: "Keep support logs on disk" (`[support] persist_logs`) and "Check for new builds" (`[updates]
  // check`). Each is a node-managed setting, saved after a check, and applies after a restart.
  // REQ: API-910 (T43.4, ADR-1124 point 20, design 8.4) — "Allow updates from the web UI" (`[updates]
  // from_ui`, on by default): applies at once, is not a lock (the root update helper does not read
  // it), a file value is read-only, and turning it back on needs a sign-in from the last 10 minutes,
  // so a 403 `reauth_required` opens a password prompt and the change is sent again.
  // REQ: OPS-004 (ADR-1125 point 31) — "How often to look for a new build" (`[updates]
  // check_interval_secs`): a choice, empty for the channel's default; applies at once. In a cluster the
  // primary's value decides how fresh the release every node shows is.
  import { api, ApiError, type S } from '../api';
  import { can, session, signedIn } from '../session.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let node = $state('');
  let support = $state<S['NodeSection'] | null>(null);
  let updates = $state<S['NodeSection'] | null>(null);
  let error = $state<unknown>(null);
  let notice = $state('');
  let preview = $state<{ kind: 'support' | 'updates'; change: S['ConfigChange']; body: Record<string, unknown> } | null>(null);
  let busy = $state(false);
  // The recent-sign-in prompt for turning updates from the web UI back on.
  let reauth = $state(false);
  let password = $state('');
  let totp = $state('');
  let needTotp = $state(false);

  const admin = $derived(can('admin'));

  async function load() {
    try {
      const ns = await api.nodeSettings();
      node = ns.node;
      support = ns.sections.find((s) => s.section === 'support') ?? null;
      updates = ns.sections.find((s) => s.section === 'updates') ?? null;
      error = null;
    } catch (e) {
      error = e;
    }
  }
  $effect(() => {
    void load();
  });

  const path = (k: 'support' | 'updates') => (k === 'support' ? 'support-settings' : 'updates-settings');

  async function check(kind: 'support' | 'updates', body: Record<string, unknown>) {
    busy = true;
    notice = '';
    reauth = false;
    try {
      const change = await api.putEntry(path(kind), node, body, true);
      preview = { kind, change, body };
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }

  /** The `[updates]` body for a change of one of its fields, the others kept as they are (a field the
   *  files set is left out: the files' value stays; an interval left at the default is left out too). */
  function updatesBody(k: 'check' | 'from_ui' | 'check_interval_secs', v: boolean | number | null): Record<string, unknown> {
    const body: Record<string, unknown> = {};
    for (const f of ['check', 'from_ui'] as const) {
      if (f !== k && fileSet(updates, f)) continue;
      body[f] = f === k ? v : updates?.fields[f] !== false;
    }
    const secs = k === 'check_interval_secs' ? v : updates?.fields.check_interval_secs;
    if ((k === 'check_interval_secs' || !fileSet(updates, 'check_interval_secs')) && typeof secs === 'number') {
      body.check_interval_secs = secs;
    }
    return body;
  }

  /** The choices for the check interval, in seconds (empty: the channel's default). */
  const INTERVALS: [number, string][] = [
    [900, 'Every 15 minutes'],
    [3600, 'Every hour'],
    [21600, 'Every 6 hours'],
    [86400, 'Every 24 hours'],
    [604800, 'Every 7 days'],
  ];
  const intervalNow = $derived(typeof updates?.fields.check_interval_secs === 'number' ? (updates.fields.check_interval_secs as number) : null);
  const intervalOdd = $derived(intervalNow !== null && !INTERVALS.some(([n]) => n === intervalNow));

  async function apply() {
    const p = preview;
    if (!p) return;
    busy = true;
    error = null;
    try {
      await api.putEntry(path(p.kind), node, p.body, false);
      // `from_ui` and `check_interval_secs` apply at once; a change of `check` takes a restart.
      const onlySwitch =
        p.kind === 'updates' && (p.body.check === undefined || p.body.check === (updates?.fields.check !== false));
      notice = onlySwitch ? 'Saved. It applies at once.' : 'Saved. It takes effect when this node restarts.';
      preview = null;
      reauth = false;
      await load();
    } catch (e) {
      if (e instanceof ApiError && e.code === 'reauth_required' && p.kind === 'updates') {
        reauth = true;
      } else {
        error = e;
      }
    } finally {
      busy = false;
    }
  }

  /** Signs in again (a fresh session), then sends the change that was waiting. */
  async function signInAgain() {
    const user = session.user?.username;
    if (!user) return;
    busy = true;
    error = null;
    try {
      const r = await api.login({ username: user, password, totp: totp || undefined });
      signedIn(r);
      password = '';
      totp = '';
      needTotp = false;
      busy = false;
      await apply();
    } catch (e) {
      if (e instanceof ApiError && e.code === 'totp_required') {
        needTotp = true;
      } else {
        error = e;
      }
      busy = false;
    }
  }

  function cancel() {
    preview = null;
    reauth = false;
    password = '';
    totp = '';
    needTotp = false;
  }

  const fileSet = (s: S['NodeSection'] | null, k: string) => s?.setByFile.includes(k) ?? false;
</script>

<section class="card" data-testid="node-switches">
  <h2>This node's logs and updates<HelpButton id="support-logs" /></h2>
  <ErrorNote {error} />
  {#if notice}<p class="notice ok small" role="status">{notice}</p>{/if}
  {#if !admin}
    <p class="muted small">Admins change these switches.</p>
  {/if}
  {#if support}
    <label class="check">
      <input
        type="checkbox"
        role="switch"
        aria-label="Keep support logs on disk"
        data-testid="support-persist-logs"
        checked={support.fields.persist_logs === true}
        disabled={!admin || busy || fileSet(support, 'persist_logs')}
        onchange={(e) => check('support', { persist_logs: (e.currentTarget as HTMLInputElement).checked })}
      />
      Keep support logs on disk
      {#if fileSet(support, 'persist_logs')}<span class="muted small" data-testid="set-by-file">Set by the configuration file: change it there.</span>{/if}
      {#if support.pendingRestart}<span class="badge warn">pending restart</span>{/if}
    </label>
  {/if}
  {#if updates}
    <HelpButton id="update-check" />
    <label class="check">
      <input
        type="checkbox"
        role="switch"
        aria-label="Check for new builds"
        data-testid="updates-check"
        checked={updates.fields.check === true}
        disabled={!admin || busy || fileSet(updates, 'check')}
        onchange={(e) => check('updates', updatesBody('check', (e.currentTarget as HTMLInputElement).checked))}
      />
      Check for new builds
      {#if fileSet(updates, 'check')}<span class="muted small" data-testid="set-by-file">Set by the configuration file: change it there.</span>{/if}
      {#if updates.pendingRestart}<span class="badge warn">pending restart</span>{/if}
    </label>
    <div class="mt2" data-testid="updates-interval-row">
      <label class="small">
        How often to look for a new build
        <select
          aria-label="How often to look for a new build"
          data-testid="updates-interval"
          value={intervalNow === null ? '' : String(intervalNow)}
          disabled={!admin || busy || fileSet(updates, 'check_interval_secs') || updates.fields.check === false}
          onchange={(e) => {
            const v = (e.currentTarget as HTMLSelectElement).value;
            void check('updates', updatesBody('check_interval_secs', v === '' ? null : Number(v)));
          }}
        >
          <option value="">Default (1 hour on edge, 24 hours on stable)</option>
          {#if intervalOdd}<option value={String(intervalNow)}>Every {intervalNow} seconds</option>{/if}
          {#each INTERVALS as [n, label] (n)}<option value={String(n)}>{label}</option>{/each}
        </select>
      </label>
      <HelpButton id="update-check" />
      {#if fileSet(updates, 'check_interval_secs')}<span class="muted small" data-testid="updates-interval-file">Set by the configuration file (<code>[updates] check_interval_secs</code>): change it there.</span>{/if}
      <p class="muted small" data-testid="updates-interval-help">
        How often this node reads the signed release list. In a cluster, every node shows the primary's release, so
        the primary's setting decides how fresh it is; Check now and opening the update plan read it again at once.
      </p>
    </div>
    <div class="mt2" data-testid="updates-from-ui-row">
      <label class="check">
        <input
          type="checkbox"
          role="switch"
          aria-label="Allow updates from the web UI"
          data-testid="updates-from-ui"
          checked={updates.fields.from_ui !== false}
          disabled={!admin || busy || fileSet(updates, 'from_ui')}
          onchange={(e) => check('updates', updatesBody('from_ui', (e.currentTarget as HTMLInputElement).checked))}
        />
        Allow updates from the web UI
        {#if fileSet(updates, 'from_ui')}<span class="muted small" data-testid="updates-from-ui-file">Set by the configuration file (<code>[updates] from_ui</code>): change it there.</span>{/if}
      </label>
      <HelpButton id="update-from-ui" />
      <p class="muted small" data-testid="updates-from-ui-help">
        Hides the Update button for this node and makes it refuse the cluster's update order. It is not a lock: the
        update helper runs as root and does not read it. To lock updates from the UI on this node, set
        <code>[updates] from_ui = false</code> in <code>/etc/wrendns/wrendns.toml</code> or run
        <code>sudo wrendns update-helper disable</code>.
      </p>
    </div>
  {/if}
  {#if preview}
    <div class="preview" data-testid="node-switches-preview">
      <p><b>What this will do:</b> {preview.change.impact || 'Takes effect after a restart of this node.'}</p>
      {#each preview.change.warnings as w (w)}<p class="small warn-text">{w}</p>{/each}
      {#if reauth}
        <div class="notice warn" role="alert" data-testid="node-switches-reauth">
          <strong>Confirm it's you.</strong> Turning updates from the web UI back on needs a sign-in from the last 10
          minutes.
          <label class="small">Password for {session.user?.username}
            <input type="password" autocomplete="current-password" bind:value={password} aria-label="Your password" />
          </label>
          {#if needTotp}
            <label class="small">Authenticator code
              <input bind:value={totp} inputmode="numeric" autocomplete="one-time-code" aria-label="Authenticator code" />
            </label>
          {/if}
          <div class="row">
            <button class="primary" disabled={busy || !password} onclick={signInAgain} data-testid="node-switches-reauth-go">
              {busy ? 'Working…' : 'Sign in again and apply'}
            </button>
            <button type="button" onclick={cancel}>Cancel</button>
          </div>
          <div class="muted small">Signed in with a single sign-on provider? Sign out, sign in again, and retry.</div>
        </div>
      {:else}
        <div class="row">
          <button type="button" class="primary" disabled={busy} onclick={apply}>Apply</button>
          <button type="button" onclick={cancel}>Cancel</button>
        </div>
      {/if}
    </div>
  {/if}
</section>
