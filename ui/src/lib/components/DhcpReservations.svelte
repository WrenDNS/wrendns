<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: OPS-008, DSC-919 (T51.3 stage 1, ADR-1132) — DHCP reservations tab: lists MAC-to-IPv4
  // reservations, shows file-set entries as read-only, and lets admins create, edit or remove
  // API-managed reservations with a dry-run Check before Apply. Linking to a [[client]] by id
  // never changes the client's group or writes the CMDB.
  import { api, type S } from '../api';
  import Drawer from './Drawer.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  type ResEntry = S['DhcpReservationEntry'];
  type ClientOption = { id: string; name: string };

  let {
    items,
    admin,
    hasPools,
    onchanged,
  }: {
    items: ResEntry[];
    admin: boolean;
    hasPools: boolean;
    onchanged: () => Promise<void> | void;
  } = $props();

  let editing = $state<ResEntry | null>(null);
  let drawerOpen = $state(false);
  let mac = $state('');
  let ip = $state('');
  let hostname = $state('');
  let client = $state('');
  let note = $state('');
  let clients = $state<ClientOption[]>([]);

  let preview = $state<S['ConfigChange'] | null>(null);
  let previewedWith = $state<string | null>(null);
  let formError = $state<unknown>(null);
  let busy = $state(false);

  let confirmDelete = $state<string | null>(null);
  let deleteError = $state<unknown>(null);

  const snapshot = () => JSON.stringify([mac, ip, hostname, client, note]);
  const previewCurrent = $derived(preview !== null && previewedWith === snapshot());

  async function loadClients() {
    try {
      const res = await api.clients();
      clients = (res.items ?? [])
        .filter((c) => typeof c.id === 'string' && c.id.length > 0)
        .map((c) => ({ id: c.id as string, name: c.name }));
    } catch {
      clients = [];
    }
  }

  function openEditor(entry: ResEntry | null) {
    editing = entry;
    if (entry) {
      mac = entry.reservation.mac ?? '';
      ip = entry.reservation.ip;
      hostname = entry.reservation.hostname ?? '';
      client = entry.reservation.client ?? '';
      note = entry.reservation.note ?? '';
    } else {
      mac = '';
      ip = '';
      hostname = '';
      client = '';
      note = '';
    }
    preview = null;
    previewedWith = null;
    formError = null;
    drawerOpen = true;
    void loadClients();
  }

  function closeEditor() {
    drawerOpen = false;
    editing = null;
  }

  async function submit(dryRun: boolean) {
    const key = mac.trim();
    if (!key) {
      formError = new Error('Enter a MAC address (aa:bb:cc:dd:ee:ff).');
      return;
    }
    busy = true;
    formError = null;
    const checked = snapshot();
    try {
      const body: S['DhcpReservationBody'] = {
        mac: key,
        ip: ip.trim(),
        hostname: hostname.trim() || null,
        client: client.trim() || null,
        note: note.trim() || null,
      };
      const res = await api.putDhcpReservation(key, body, dryRun);
      if (dryRun) {
        preview = res;
        previewedWith = checked;
      } else {
        preview = null;
        previewedWith = null;
        await onchanged();
        closeEditor();
      }
    } catch (e) {
      if (dryRun) {
        preview = null;
        previewedWith = null;
      }
      formError = e;
    } finally {
      busy = false;
    }
  }

  async function remove(targetMac: string) {
    busy = true;
    deleteError = null;
    try {
      await api.deleteDhcpReservation(targetMac);
      confirmDelete = null;
      await onchanged();
    } catch (e) {
      deleteError = e;
    } finally {
      busy = false;
    }
  }
</script>

<section class="res-section" data-testid="dhcp-reservations-tab">
  <div class="bar">
    <div>
      <h2>Reservations<HelpButton id="dhcp-reservations" /></h2>
      <p class="muted small">
        Fixed IPv4 addresses by MAC. Linking a reservation to a client entry is for display only and never changes its filtering group.
      </p>
    </div>
    {#if admin}
      <button
        type="button"
        class="primary"
        data-testid="dhcp-add-reservation"
        disabled={!hasPools}
        title={hasPools ? 'Add a fixed address reservation' : 'Add a pool before adding reservations'}
        onclick={() => openEditor(null)}
      >
        Add reservation
      </button>
    {/if}
  </div>

  <ErrorNote error={deleteError} />

  {#if !hasPools && items.length === 0}
    <p class="muted small">Add at least one DHCP pool before creating reservations.</p>
  {:else if items.length === 0}
    <p class="muted small">No DHCP reservations configured yet.</p>
  {:else}
    <div class="table-wrap">
      <table data-testid="dhcp-reservations-table">
        <thead>
          <tr>
            <th>MAC</th>
            <th>Address</th>
            <th>Host name</th>
            <th>Linked client</th>
            <th>Note</th>
            <th>Source</th>
            {#if admin}
              <th>Actions</th>
            {/if}
          </tr>
        </thead>
        <tbody>
          {#each items as entry (entry.reservation.mac)}
            {@const m = entry.reservation.mac ?? ''}
            <tr data-testid="dhcp-reservation-row">
              <td class="mono small">{m}</td>
              <td class="mono small">{entry.reservation.ip}</td>
              <td class="mono small">{entry.reservation.hostname ?? '—'}</td>
              <td class="small">
                {#if entry.clientName}
                  {entry.clientName}
                {:else if entry.reservation.client}
                  <span class="mono">{entry.reservation.client}</span>
                {:else}
                  —
                {/if}
              </td>
              <td class="small">{entry.reservation.note ?? '—'}</td>
              <td class="small">
                {#if entry.setByFile}
                  <span class="badge" data-testid="dhcp-reservation-set-by-file">set by file</span>
                {:else}
                  API
                {/if}
              </td>
              {#if admin}
                <td class="row-actions">
                  {#if entry.setByFile}
                    <span class="muted small">Read-only</span>
                  {:else if confirmDelete === m}
                    <button
                      type="button"
                      class="danger"
                      disabled={busy}
                      onclick={() => void remove(m)}
                    >
                      Confirm delete
                    </button>
                    <button type="button" disabled={busy} onclick={() => (confirmDelete = null)}>
                      Cancel
                    </button>
                  {:else}
                    <button type="button" onclick={() => openEditor(entry)}>Edit</button>
                    <button type="button" onclick={() => (confirmDelete = m)}>Delete</button>
                  {/if}
                </td>
              {/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</section>

{#if drawerOpen}
  <Drawer
    title={editing ? `Edit reservation ${editing.reservation.mac ?? ''}` : 'Add DHCP reservation'}
    onclose={closeEditor}
  >
    <ErrorNote error={formError} />
    <form
      class="res-form"
      data-testid="dhcp-reservation-form"
      onsubmit={(e) => {
        e.preventDefault();
        void submit(true);
      }}
    >
      <label class="field">
        <span>MAC address</span>
        <input
          type="text"
          bind:value={mac}
          readonly={editing !== null}
          required
          placeholder="aa:bb:cc:dd:ee:01"
        />
      </label>
      <label class="field">
        <span>IPv4 address</span>
        <input type="text" bind:value={ip} required placeholder="192.0.2.50" />
      </label>
      <label class="field">
        <span>Host name (option 12, optional)</span>
        <input type="text" bind:value={hostname} placeholder="printer" />
      </label>
      <label class="field">
        <span>Linked client (optional)</span>
        <select bind:value={client}>
          <option value="">None</option>
          {#each clients as c (c.id)}
            <option value={c.id}>{c.name} ({c.id})</option>
          {/each}
          {#if client && !clients.some((c) => c.id === client)}
            <option value={client}>{client}</option>
          {/if}
        </select>
      </label>
      <label class="field">
        <span>Note (optional, up to 128 characters)</span>
        <input type="text" maxlength="128" bind:value={note} placeholder="Office printer" />
      </label>

      {#if preview}
        <div class="notice small" data-testid="dhcp-reservation-preview">
          <strong>Check passed.</strong>
          <div>{preview.impact}</div>
          {#if preview.warnings && preview.warnings.length > 0}
            <ul class="warn-list">
              {#each preview.warnings as w, i (i)}
                <li>{w}</li>
              {/each}
            </ul>
          {/if}
        </div>
      {/if}

      <div class="actions">
        <button type="submit" disabled={busy}>Check</button>
        <button
          type="button"
          class="primary"
          disabled={busy || !previewCurrent}
          onclick={() => void submit(false)}
        >
          Apply
        </button>
        <button type="button" disabled={busy} onclick={closeEditor}>Cancel</button>
      </div>
    </form>
  </Drawer>
{/if}

<style>
  .res-section {
    display: grid;
    gap: var(--space-3);
  }
  .bar {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--space-3);
    flex-wrap: wrap;
  }
  .bar h2 {
    margin: 0;
  }
  .bar p {
    margin: var(--space-1) 0 0;
  }
  .row-actions {
    display: flex;
    gap: var(--space-2);
    flex-wrap: wrap;
  }
  .res-form {
    display: grid;
    gap: var(--space-3);
  }
  .field {
    display: grid;
    gap: var(--space-1);
    font-size: var(--type-body-sm-size);
  }
  .field input,
  .field select {
    width: 100%;
  }
  .warn-list {
    margin: var(--space-2) 0 0;
    padding-left: var(--space-4);
  }
  .actions {
    display: flex;
    gap: var(--space-2);
    justify-content: flex-end;
    padding-top: var(--space-2);
    border-top: 1px solid var(--border);
  }
</style>
