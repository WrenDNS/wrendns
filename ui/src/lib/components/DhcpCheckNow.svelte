<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-905, ADR-907 (T51.3 stage 3, ADR-1132) — admin-only "Check now" active DHCPDISCOVER
  // probe control (`POST /api/v1/dhcp/check`). Sends one DISCOVER from port 68 using this node's
  // probe MAC and reports any servers that answer.
  import { api, type S } from '../api';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let {
    enabled = false,
    onchecked = undefined,
  }: {
    enabled?: boolean;
    onchecked?: () => void;
  } = $props();

  let busy = $state(false);
  let error = $state<unknown>(null);
  let result = $state<S['DhcpCheckResponse'] | null>(null);

  async function runCheck() {
    busy = true;
    error = null;
    try {
      result = await api.dhcpCheckNow();
      onchecked?.();
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }
</script>

<article class="card dhcp-stack" data-testid="dhcp-check-now">
  <div class="card-head">
    <div>
      <h3>Check for another DHCP server<HelpButton id="dhcp-check-now" /></h3>
      <p class="muted small">
        Sends one DHCPDISCOVER from UDP port 68 with this node's probe MAC to find a silent server
        on the LAN.
      </p>
    </div>
    <button
      type="button"
      disabled={!enabled || busy}
      data-testid="dhcp-check-now-btn"
      onclick={runCheck}
    >
      {busy ? 'Checking…' : 'Check now'}
    </button>
  </div>

  <ErrorNote {error} />

  {#if result}
    <p class="notice {result.servers.length > 0 ? 'warn' : 'ok'} small" role="status" data-testid="dhcp-check-now-result">
      {#if result.servers.length > 0}
        DHCP server(s) answered: <strong class="mono">{result.servers.join(', ')}</strong>.
      {:else}
        No other DHCP server answered.
      {/if}
      Probe MAC: <span class="mono">{result.probeMac}</span>.
    </p>
  {/if}
</article>
