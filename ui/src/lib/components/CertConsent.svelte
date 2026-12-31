<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-918 (design companion-certificates, section 1) - the cluster's consent, asked once: the DNS provider that
  // proves the domain, and Let's Encrypt's terms. It is saved as the certificate entry `_companions`.
  import { uiData } from '../ui-data.svelte';

  let { providers, provider = $bindable(''), agreed = $bindable(false) }: { providers: string[]; provider?: string; agreed?: boolean } = $props();

  // Chosen already when only one covers the domain.
  $effect(() => {
    if (providers.length === 1) provider = providers[0];
  });
</script>

<div class="stack small" data-testid="cert-consent">
  <p class="muted">{uiData.companionNames.cert?.setUp}</p>
  <label>
    DNS provider
    <select bind:value={provider} data-testid="cert-consent-provider">
      {#if providers.length !== 1}<option value="">Choose one</option>{/if}
      {#each providers as p (p)}<option>{p}</option>{/each}
    </select>
  </label>
  <label class="check-line">
    <input type="checkbox" bind:checked={agreed} data-testid="cert-consent-terms" />
    <span>I agree to the <a href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer">Let's Encrypt subscriber agreement</a></span>
  </label>
</div>

<style>
  select {
    max-width: 100%;
  }
</style>
