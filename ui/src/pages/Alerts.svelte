<script lang="ts">
  // REQ: OBS-010 (T9.6) — alerts in the UI: what fires now, how the last deliveries went, and
  // the destinations (with "Send test") and rules, edited like any other configuration.
  import { api, type S } from '../lib/api';
  import { dateTime } from '../lib/format';
  import { poll } from '../lib/poll';
  import { session } from '../lib/session.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import ConfigEditor, { type Field } from '../lib/components/ConfigEditor.svelte';
  import { secretNameFor } from '../lib/components/SecretField.svelte';
  import { alertConditions } from '../lib/alert-conditions';
  import { ensureUiData, patchFields, uiData } from '../lib/ui-data.svelte';
  $effect(() => { ensureUiData(); });

  let status = $state<S['AlertsStatus'] | null>(null);
  let destinations = $state<string[]>([]);
  let error = $state<unknown>(null);
  let closingCompanion = $state(false);
  const isAdmin = $derived(session.user?.role === 'admin');

  async function load() {
    try {
      const [s, d] = await Promise.all([api.alertsStatus(), api.configEntries('alert_destination')]);
      status = s;
      destinations = d.items.filter((e) => e.source !== 'hidden').map((e) => e.name);
      error = null;
    } catch (e) {
      error = e;
    }
  }
  async function closeCompanionAlerts() {
    closingCompanion = true;
    try {
      await api.closeAllCompanionAlerts();
      await load();
    } catch (e) {
      error = e;
    } finally {
      closingCompanion = false;
    }
  }
  $effect(() => poll(load, 15_000));

  const pushover = (v: Record<string, unknown>) => v.type === 'pushover';
  const pushoverKeys = new Set(['user_key_ref', 'device', 'priority_firing', 'priority_resolved', 'sound']);
  // REQ: API-014 (T23.2) — a destination holds a credential when a file gives it one or its
  // address carries a password: then only an admin changes where it goes.
  const holdsCredential = (d: Record<string, unknown>) =>
    Boolean(d.token_file || d.password_file || d.user_key_file || d.token_ref || d.password_ref || d.user_key_ref || /:\/\/[^/?#]*:[^/?#@]*@/.test(String(d.url ?? '')));
  // Static field metadata served from `/data/ui-data.json` (ADR-1020 amendment).
  const destinationFields = $derived<Field[]>(
    patchFields(
      uiData.pageFields.alertDestination,
      {
        type: { admin: (d, r) => holdsCredential(d) || r.length > 0 },
        url: { admin: holdsCredential },
        password_ref: { secretName: (e) => secretNameFor('alert', e, 'password') },
        token_ref: {
          visibleWhen: (v) => ['ntfy', 'gotify', 'pushover'].includes(String(v.type)) || !!(v.token_ref || v.token_file),
          secretName: (e) => secretNameFor('alert', e, 'token'),
        },
        user_key_ref: { secretName: (e) => secretNameFor('alert', e, 'user_key') },
        tls_ca: { admin: holdsCredential },
      },
      (f) => (pushoverKeys.has(f.key) ? { visibleWhen: pushover } : undefined),
    ),
  );
  // REQ: OBS-010 (T27.1) — every condition the server accepts; the list is checked against the enum.
  const thresholdConditions = [
    'servfail_rate',
    'disk_full',
    'cert_expiring',
    'primary_unreachable',
    'dns_slow',
    'interface_errors',
    'link_flapping',
    'infra_cpu',
    'infra_memory',
    'infra_temperature',
    'new_devices_burst',
    'dhcp_pool_full',
  ];
  const ruleFields = $derived<Field[]>(
    patchFields(uiData.pageFields.alertRule, {
      when: { options: alertConditions },
      to: { options: destinations },
      threshold: { visibleWhen: (v) => thresholdConditions.includes(String(v.when)) },
      quiet_after_hours: { showIf: (v) => v.when === 'device_quiet' },
    }),
  );
  const test = {
    label: 'Send test',
    run: async (name: string) => {
      const r = await api.alertTest(name);
      return r.ok ? { ok: true, text: 'sent. Check that it arrived.' } : { ok: false, text: r.error ?? 'not delivered' };
    },
  };
</script>

<div class="page">
  <h1>Alerts<HelpButton id="alerts" /></h1>
  <ErrorNote {error} />

  <section class="card" data-testid="alerts-now">
    <div class="row">
      <h2>Now</h2>
      {#if isAdmin && (status?.companionAlertsOpen ?? 0) > 0}
        <!-- REQ: DSC-926 (T31.15) — admin action to clear all open CMDB companion alerts silently. -->
        <button class="btn" data-testid="alerts-close-companion" disabled={closingCompanion} onclick={closeCompanionAlerts}>
          Close companion alerts ({status?.companionAlertsOpen ?? 0})
        </button>
      {/if}
    </div>
    {#if status && !status.evaluating}
      <p class="muted small">Rules are checked on the cluster's primary (or a node on its own); there's nothing to check here.</p>
    {:else if status && status.firing.length === 0}
      <p class="empty">Nothing is firing.</p>
    {:else if status}
      <div class="table-wrap">
        <table>
          <thead><tr><th>Rule</th><th>About</th><th>What</th></tr></thead>
          <tbody>
            {#each status.firing as f (f.rule + f.subject)}
              <tr><td><span class="badge bad">{f.rule}</span></td><td class="mono small">{f.subject}</td><td>{f.summary}</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    {#each status?.maintenance ?? [] as m (m.node)}
      <!-- REQ: OPS-010 — alerts about a node in maintenance are paused. -->
      <p class="small muted" data-testid="alerts-maintenance">
        Alerts for <strong>{m.node}</strong> are paused during maintenance until {dateTime(Date.parse(m.until) / 1000)} ({m.reason}).
      </p>
    {/each}
    {#if status?.deliveries.length}
      <h3 class="small muted">Last delivery per destination</h3>
      <div class="table-wrap">
        <table class="compact">
          <tbody>
            {#each status.deliveries as d (d.destination)}
              <tr>
                <td><strong>{d.destination}</strong></td>
                <td>{#if d.ok}<span class="badge ok">delivered</span>{:else}<span class="badge bad">failed</span>{/if}</td>
                <td class="small muted">{dateTime(d.unixSeconds)}</td>
                <td class="small">{d.error ?? ''}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </section>

  <ConfigEditor kind="alert_destination" path="alerts/destinations" title="Destinations" noun="destination"
    help="alerts" fields={destinationFields} rowAction={test} onchanged={load}
    summary={(d) => `${String(d.type ?? '')}: ${d.type === 'email' ? ((d.to as string[]) ?? []).join(', ') : String(d.url ?? '')}`} />
  <p class="small muted" data-testid="alert-conditions-help">Each rule watches one condition. <HelpButton id="alert-conditions" /> says what each one means and what its threshold is.</p>
  <p class="small muted" data-testid="cmdb-companion-alerts-help">CMDB companion alerts use this node's destinations through a <code>cmdb_companion</code> rule. <HelpButton id="cmdb-companion-alerts" /> explains limits and privacy rules.</p>
  <ConfigEditor kind="alert_rule" path="alerts/rules" title="Rules" noun="rule" help="alerts" fields={ruleFields}
    summary={(d) => `${String(d.when ?? '')} → ${((d.to as string[]) ?? []).join(', ')}${d.enabled === false ? ' (off)' : ''}`} />
</div>
