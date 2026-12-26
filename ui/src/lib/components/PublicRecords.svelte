<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: DSC-915, DSC-917 (T36.10e, T36.10f) — a public name's records: where each one stands and why (`records`), or
  // what an admin's action did to each (`done`). Shared by dynamic DNS and the published names.
  import type { S } from '../api';

  let { records = [], done, testid, from = 'now' }: { records?: S['DynamicDnsRecord'][]; done?: S['DynamicDnsResult'] | null; testid: string; from?: string } = $props();
  const LABEL: Record<string, [string, string]> = {
    off: ['off', 'info'],
    waiting: ['waiting', 'info'],
    published: ['published', 'ok'],
    dry_run: ['dry run', 'warn'],
    refused: ['not published', 'warn'],
    confirm: ['needs an admin', 'warn'],
    no_read: ['no address', 'warn'],
    not_owned: ['needs an admin', 'warn'],
    failed: ['failed', 'bad'],
  };
</script>

{#if done}
  <ul class="notice small" role="status" data-testid={testid}>
    {#each done.records as c (c.recordType)}
      <li>{done.dryRun ? 'Dry run, nothing sent: ' : ''}{c.recordType} {c.action}{c.old?.length ? ` ${c.old.join(', ')}` : ''}{c.new?.length ? ` → ${c.new.join(', ')}` : ''}{c.reason ? `: ${c.reason}` : ''}</li>
    {/each}
  </ul>
{:else}
  <ul class="small" data-testid={testid}>
    {#each records as r (r.recordType)}
      {@const [text, tone] = LABEL[r.state] ?? [r.state, 'info']}
      <li>
        {r.recordType} <span class="badge {tone}">{text}</span>
        {#if r.publishedAddress}<span class="mono">{r.publishedAddress}</span>{#if r.publishedAt}, {new Date(r.publishedAt * 1000).toLocaleString()}{/if}{/if}
        {#if r.currentAddress && r.currentAddress !== r.publishedAddress}<span class="muted">{from} <span class="mono">{r.currentAddress}</span></span>{/if}
        {#if r.reason}<br /><span class="muted">{r.reason}</span>{/if}
      </li>
    {/each}
  </ul>
{/if}
