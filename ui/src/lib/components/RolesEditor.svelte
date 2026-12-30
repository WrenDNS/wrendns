<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-004 (T36.3; ADR-1049 points 5, 6, 8) — manage custom RBAC roles (admin only).
  import { api, type S } from '../api';
  import { afterChange, mayBeApplied } from '../after-change';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let { rev = 0, onchanged }: { rev?: number; onchanged?: (roles: S['RoleInfo'][]) => void } = $props();

  const VERBS = ['read', 'create', 'update', 'remove'] as const;
  let items = $state<S['RoleInfo'][]>([]);
  let kinds = $state<S['RoleKindInfo'][]>([]);
  let error = $state<unknown>(null);
  let busy = $state(false);
  let armed = $state<string | null>(null);
  let editing = $state<{ isNew: boolean; name: string; description: string } | null>(null);
  let perms = $state<Set<string>>(new Set());

  const editableKinds = $derived(kinds.filter((k) => k.verbs.length > 0));
  const lockedKinds = $derived(kinds.filter((k) => k.verbs.length === 0));

  async function load() {
    try {
      const r = await api.roles();
      items = r.items;
      kinds = r.kinds;
      error = null;
      onchanged?.(r.items);
    } catch (e) {
      error = e;
    }
  }

  $effect(() => {
    void rev;
    void load();
  });

  function startAdd() {
    error = null;
    armed = null;
    editing = { isNew: true, name: '', description: '' };
    perms = new Set();
  }

  function startEdit(r: S['RoleInfo']) {
    error = null;
    armed = null;
    editing = { isNew: false, name: r.name, description: r.description };
    perms = new Set(r.permissions);
  }

  function copyPreset(name: 'viewer' | 'operator') {
    const p = items.find((r) => r.name === name);
    if (p) perms = new Set(p.permissions);
  }

  function toggle(p: string) {
    const next = new Set(perms);
    if (next.has(p)) next.delete(p);
    else next.add(p);
    perms = next;
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (!editing) return;
    busy = true;
    error = null;
    try {
      const permissions = [...perms].sort();
      const description = editing.description.trim();
      if (editing.isNew) {
        await api.createRole({ name: editing.name.trim().toLowerCase(), description, permissions });
      } else {
        await api.updateRole(editing.name, { description, permissions });
      }
      editing = null;
      await afterChange(load);
    } catch (err) {
      if (mayBeApplied(err)) await load();
      error = err;
    } finally {
      busy = false;
    }
  }

  async function remove(name: string) {
    if (armed !== name) {
      armed = name;
      return;
    }
    armed = null;
    busy = true;
    error = null;
    try {
      await api.deleteRole(name);
      if (editing?.name === name) editing = null;
      await afterChange(load);
    } catch (err) {
      if (mayBeApplied(err)) await load();
      error = err;
    } finally {
      busy = false;
    }
  }
</script>

<section class="card" data-testid="roles-editor">
  <div class="card-head">
    <h2>Roles<HelpButton id="custom-roles" /></h2>
    <button type="button" class="primary" onclick={startAdd} data-testid="role-add-btn">Add role</button>
  </div>
  <p class="muted small">
    Combine object-kind permissions into custom roles. Guarded and admin-only settings always require the built-in <code>admin</code> role.
  </p>
  <ErrorNote {error} />
  <div class="table-wrap">
    <table class="compact">
      <thead><tr><th>Role</th><th>Description</th><th class="num">Permissions</th><th class="num">Assigned</th><th></th></tr></thead>
      <tbody>
        {#each items as r (r.name)}
          {@const assigned = r.userCount + r.hostedSubjectCount}
          <tr data-testid={`role-row-${r.name}`}>
            <td><strong>{r.name}</strong>{#if r.builtin} <span class="badge">built-in</span>{/if}</td>
            <td class="small muted">{r.description}</td>
            <td class="num small">{r.permissions.length}</td>
            <td class="num small">{assigned}</td>
            <td class="num nowrap">
              {#if !r.builtin}
                <button type="button" class="link small" onclick={() => startEdit(r)} data-testid={`role-edit-${r.name}`}>Edit</button>
                <button type="button" class="link small danger" disabled={busy} onclick={() => remove(r.name)} data-testid={`role-delete-${r.name}`}>
                  {armed === r.name ? 'Really delete?' : 'Remove'}
                </button>
              {/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>

  {#if editing}
    <form class="stack role-form" onsubmit={save} data-testid="role-form">
      <h3>{editing.isNew ? 'Add custom role' : `Edit role: ${editing.name}`}</h3>
      <div class="row">
        <label class="field">Name
          <input
            class="mono"
            required
            maxlength="64"
            pattern={"[a-z][a-z0-9_\\-]{0,63}"}
            placeholder="record-editor"
            bind:value={editing.name}
            readonly={!editing.isNew}
            data-testid="role-name-input"
          />
        </label>
        <label class="field grow">Description
          <input maxlength="200" placeholder="What this role can do" bind:value={editing.description} data-testid="role-desc-input" />
        </label>
      </div>
      <div class="row small">
        <span class="muted">Copy from preset:</span>
        <button type="button" class="link small" onclick={() => copyPreset('viewer')} data-testid="role-copy-viewer">viewer</button>
        <button type="button" class="link small" onclick={() => copyPreset('operator')} data-testid="role-copy-operator">operator</button>
        <button type="button" class="link small" onclick={() => (perms = new Set())} data-testid="role-clear-perms">clear</button>
      </div>
      <div class="table-wrap perm-wrap">
        <table class="compact">
          <thead><tr><th>Resource</th><th class="c">Read</th><th class="c">Create</th><th class="c">Update</th><th class="c">Remove</th></tr></thead>
          <tbody>
            {#each editableKinds as k (k.kind)}
              <tr>
                <td title={k.description}>
                  <strong>{k.label}</strong> <code class="muted small">{k.kind}</code>
                  {#if k.adminOnly}<span class="badge">read-only</span>{/if}
                </td>
                {#each VERBS as v (v)}
                  {@const key = `${k.kind}:${v}`}
                  <td class="c">
                    {#if k.verbs.includes(v)}
                      <input type="checkbox" aria-label={`${k.kind} ${v}`} checked={perms.has(key)} onchange={() => toggle(key)} data-testid={`perm-${k.kind}-${v}`} />
                    {:else}
                      <span class="muted">–</span>
                    {/if}
                  </td>
                {/each}
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if lockedKinds.length}
        <p class="muted small">Always admin-only (cannot be granted to custom roles): {lockedKinds.map((k) => k.label).join(', ')}.</p>
      {/if}
      <div class="row">
        <button type="submit" class="primary" disabled={busy} data-testid="role-save-btn">{busy ? 'Saving…' : 'Save role'}</button>
        <button type="button" onclick={() => (editing = null)} data-testid="role-cancel-btn">Cancel</button>
      </div>
    </form>
  {/if}
</section>

<style>
  .role-form {
    margin-top: 14px;
    padding-top: 12px;
    border-top: 1px solid var(--border);
  }
  .grow {
    flex: 1;
  }
  .perm-wrap {
    max-height: 320px;
    overflow-y: auto;
  }
  .c {
    text-align: center;
  }
</style>
