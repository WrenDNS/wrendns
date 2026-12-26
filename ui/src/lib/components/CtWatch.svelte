<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: CLD-929 (T36.7, ADR-1183) — the certificate watch: the admin's own key, and what the search found.
  import { api, type S } from '../api';
  import { can } from '../session.svelte';
  import { ago, dateTime } from '../format';
  import { poll } from '../poll';
  import ErrorNote from './ErrorNote.svelte';
  import SecretField from './SecretField.svelte';

  type Cert = S['CloudCtCertificate'];
  let watch = $state<S['CloudCtWatch'] | null>(null);
  let error = $state<unknown>(null);
  let busy = $state(false);

  const WHY: Record<string, string> = {
    member: 'Asked for by',
    removed_node: 'Asked for by the removed node',
    member_away: 'Waiting for',
    before_link: 'From before this home was linked. Whoever has its key can pose as this home until it ends.',
    resolver_expected: "Probably the cloud resolver's own.",
    unexplained: 'Nobody here asked for it. Whoever has its key can pose as your DNS site until it ends.',
    ui_name: "For the web UI's name, and nobody here asked for it. Remote sign-in is blocked.",
    other_names: 'Good for names that are not yours too. Remote sign-in is blocked.',
  };
  const TONE: Record<string, string> = { known: 'ok', warning: 'warn', severe: 'bad', alarm: 'bad' };
  const open = (c: Cert) => ['warning', 'severe', 'alarm'].includes(c.level) && c.acknowledgedAt == null;

  async function load() {
    try {
      watch = await api.cloudCtWatch();
      error = null;
    } catch (e) {
      error = e;
    }
  }
  $effect(() => poll(load, 30_000));

  async function ack(c: Cert) {
    busy = true;
    try {
      watch = await api.cloudCtAck([c.id]);
      error = null;
    } catch (e) {
      error = e;
    }
    busy = false;
  }
</script>

{#if watch?.state}
  <section class="card" data-testid="ct-watch">
    <div class="card-head">
      <h2>Certificate watch</h2>
      <span class="badge" class:ok={watch.state === 'on'} class:warn={watch.state === 'failing'} data-testid="ct-watch-state">{watch.state}</span>
    </div>
    <p class="muted small">Once an hour, this looks in the public certificate logs for certificates with your cloud names that your nodes did not ask for. It needs your own API key from SSLMate (Cert Spotter), which then sees your cloud names and your address. Without a key, nobody is asked.</p>
    <ErrorNote {error} />
    {#if watch.lastError}<div class="notice warn my2" role="status" data-testid="ct-watch-error">The last question failed: {watch.lastError}.{#if watch.lastAnswer} Last full answer {ago(watch.lastAnswer)}.{/if}</div>{/if}
    {#if can('admin')}
      <SecretField label="SSLMate API key" testid="ct-watch-key" reference="cloud.ct_search_key" onreference={() => {}} canSet onsaved={load} onremoved={load} />
      <p class="muted small" data-testid="ct-watch-terms">The key belongs to an account of your own with SSLMate, and you accept <a href="https://sslmate.com/policies/tos" target="_blank" rel="noreferrer">its terms</a> there. SSLMate may name its customers and their domain names in its advertising, unless you opt out by email to sslmate@sslmate.com. It can change or end the service at any time.</p>
    {/if}
    {#if watch.certificates.length}
      <div class="table-wrap my2">
        <table class="compact">
          <thead><tr><th>Certificate</th><th>Good until</th><th>Finding</th><th></th></tr></thead>
          <tbody>
            {#each watch.certificates as c (c.id)}
              <tr data-testid="ct-watch-row">
                <td class="small break-all">{c.names.join(', ')}<div class="muted mono">{c.certificateSha256}</div></td>
                <td class="small">{dateTime(c.notAfter)}</td>
                <td class="small"><span class="badge {open(c) || c.level === 'known' ? (TONE[c.level] ?? '') : ''}">{c.level}</span> {WHY[c.reason] ?? c.reason} {c.node ?? ''}{#if c.beforeRecord} It may be this home's own, from before WrenDNS kept a record.{/if}{#if c.acknowledgedAt != null}<div class="muted">Acknowledged by {c.acknowledgedBy}, {dateTime(c.acknowledgedAt)}</div>{/if}</td>
                <td>{#if can('admin') && open(c)}<button type="button" class="danger" disabled={busy} onclick={() => void ack(c)} data-testid="ct-watch-ack">Acknowledge</button>{/if}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else if watch.lastAnswer}<p class="small" data-testid="ct-watch-none">No certificate was found for your cloud names.</p>{/if}
  </section>
{/if}
