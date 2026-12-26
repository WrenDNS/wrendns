<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-016, OBS-025 (T23.13) — Clients → Device identification: `[identify] enabled` and
  // `max_clients` (admin-only, no agent scope); `signatures_file` stays file-only and read-only.
  import { api } from '../api';
  import { can } from '../session.svelte';
  import ConfigEditor, { type Field } from './ConfigEditor.svelte';
  import HelpButton from './HelpButton.svelte';

  let { onchanged }: { onchanged?: () => void } = $props();
  let sigFile = $state('');

  function loadMeta() {
    api
      .configEntries('identify')
      .then((r) => {
        const d = (r.items[0]?.definition ?? {}) as Record<string, unknown>;
        sigFile = typeof d.signatures_file === 'string' ? d.signatures_file : '';
      })
      .catch(() => {
        sigFile = '';
      });
  }
  $effect(() => {
    loadMeta();
  });

  const fields: Field[] = [
    {
      key: 'enabled',
      label: 'Identify devices',
      type: 'bool',
      initial: true,
      helpTopic: 'identify-settings',
      help: 'Guess what each device is from its MAC vendor, hostname, and domains. Off clears guesses at once; also stops at query-log privacy level 1 or higher.',
    },
    {
      key: 'max_clients',
      label: 'Devices tracked per node',
      type: 'number',
      placeholder: '1024',
      min: 1,
      max: 65536,
      helpTopic: 'identify-settings',
      help: '1 to 65,536 (default 1,024). Lowering trims the oldest seen devices on reload.',
    },
  ];

  const summary = (d: Record<string, unknown>) =>
    `${d.enabled === false ? 'off' : 'on'} · up to ${String(d.max_clients ?? 1024)} devices per node`;

  function changed() {
    loadMeta();
    onchanged?.();
  }
</script>

<div data-testid="identify-settings-card">
  <ConfigEditor
    kind="identify"
    path="identify-settings"
    singleton
    role="admin"
    title="Device identification"
    noun="device identification settings"
    {fields}
    {summary}
    help="identify-settings"
    onchanged={changed}
  />
  <p class="muted small" data-testid="identify-signatures-file">
    Signatures file (set in config file, read-only): <code>{sigFile || 'none (shipped catalog only)'}</code>
    <HelpButton id="identify-settings" />
  </p>
  {#if !can('admin')}
    <p class="muted small" data-testid="identify-settings-readonly">
      Read-only: only an admin can change device identification settings.
    </p>
  {/if}
</div>
