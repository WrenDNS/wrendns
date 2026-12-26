<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-004, API-016, CLD-902 (T36.6) — Hosted sign-in approvals, role caps, node factors, and CT alerts.
  import { api, type S } from '../api';
  import { can, session } from '../session.svelte';
  import { dateTime } from '../format';
  import { poll } from '../poll';
  import { createHostedPasskey, hasWebAuthn } from '../webauthn';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let { allowRemoteAdmin = false, onRemoteAdminSave }: { allowRemoteAdmin?: boolean; onRemoteAdminSave?: (v: boolean) => Promise<void> } = $props();

  const isAdmin = $derived(can('admin'));
  const isHostedUser = $derived(session.user?.oidcProvider === 'wrendns-cloud');

  let data = $state<S['HostedAuthState'] | null>(null);
  let error = $state<unknown>(null);
  let notice = $state('');
  let busy = $state(false);
  let maxRole = $state<S['Role']>('operator');
  let remoteAdmin = $state(false);
  let dirty = $state(false);
  let seeded = false;

  let pendingRoles = $state<Record<string, string>>({});
  let roleNames = $state<string[]>(['viewer', 'operator', 'admin']);
  const roleChoices = (cur?: string) => (cur && !roleNames.includes(cur) ? [...roleNames, cur] : roleNames);
  let totpTarget = $state<string | null>(null);
  let totpSetup = $state<S['TotpSetup'] | null>(null);
  let totpCode = $state('');
  let pkTarget = $state<string | null>(null);
  let pkLabel = $state('Passkey');

  async function load() {
    if (!isAdmin) return;
    try {
      const [h, r] = await Promise.all([api.hostedAuth(), api.roles().catch(() => null)]);
      data = h;
      if (r) roleNames = r.items.map((x) => x.name);
      error = null;
    } catch (e) {
      error = e;
    }
  }

  $effect(() => {
    if (isAdmin) return poll(load, 10_000);
  });

  $effect(() => {
    if (!dirty && (data || seeded)) {
      if (data) maxRole = data.maxRole;
      remoteAdmin = allowRemoteAdmin;
      seeded = true;
    }
  });

  async function run(fn: () => Promise<string>, reload = true) {
    busy = true;
    error = null;
    notice = '';
    try {
      notice = await fn();
      if (reload && isAdmin) await load();
    } catch (e) {
      error = e;
    } finally {
      busy = false;
    }
  }

  const saveSettings = (e: SubmitEvent) => {
    e.preventDefault();
    void run(async () => {
      data = await api.hostedUpdateSettings({ maxRole });
      if (remoteAdmin !== allowRemoteAdmin && onRemoteAdminSave) await onRemoteAdminSave(remoteAdmin);
      dirty = false;
      return 'Hosted sign-in settings saved.';
    }, false);
  };

  const startTotp = (sub: string) =>
    void run(async () => {
      totpSetup = await api.hostedTotpSetup(sub || undefined);
      totpTarget = sub;
      totpCode = '';
      pkTarget = null;
      return '';
    }, false);

  const confirmTotp = (e: SubmitEvent) => {
    e.preventDefault();
    if (totpTarget === null) return;
    const sub = totpTarget;
    void run(async () => {
      await api.hostedTotpEnable(totpCode.trim(), sub || undefined);
      totpTarget = null;
      totpSetup = null;
      totpCode = '';
      return 'Node TOTP enrolled.';
    });
  };

  const registerPasskey = (e: SubmitEvent) => {
    e.preventDefault();
    if (pkTarget === null) return;
    const sub = pkTarget;
    void run(async () => {
      const opts = await api.hostedPasskeyBegin(sub || undefined);
      await api.hostedPasskeyFinish(await createHostedPasskey(opts, pkLabel), sub || undefined);
      pkTarget = null;
      return 'Node passkey enrolled.';
    });
  };
</script>

{#if isAdmin || isHostedUser}
  <section class="card" data-testid="hosted-auth-card">
    <div class="card-head">
      <h2>Hosted sign-in<HelpButton id="wrendns-cloud-hosted-signin" /></h2>
      {#if data}<span class="badge" class:bad={data.ctAlert.active} data-testid="hosted-status-badge">{data.ctAlert.active ? 'CT alert' : `Max role: ${data.maxRole}`}</span>{/if}
    </div>
    <p class="muted small">Cloud group claims are ignored. Subjects require LAN approval and a LAN-enrolled node factor for relayed sign-in.</p>
    <ErrorNote {error} />
    {#if notice}<div class="notice ok my2" role="status" data-testid="hosted-notice">{notice}</div>{/if}

    {#if isAdmin && data}
      {#if data.ctAlert.active}
        <div class="notice bad my2" role="alert" data-testid="hosted-ct-alert">
          <div>
            <strong>Certificate Transparency alert active.</strong> Relayed sign-in is blocked until acknowledged on the LAN.{#if data.ctAlert.reason} Reason: <code class="mono break-all">{data.ctAlert.reason}</code>.{/if}{#if data.ctAlert.sinceUnixSeconds != null} Raised {dateTime(data.ctAlert.sinceUnixSeconds)}.{/if}
          </div>
          {#if data.ctAlert.reason?.startsWith('certificate watch: ')}<div class="mt2">Acknowledge the certificate under Certificate watch.</div>
          {:else}<div class="row mt2"><button type="button" class="danger" disabled={busy} onclick={() => void run(async () => ((data = await api.hostedAckCtAlert()), 'CT alert acknowledged on LAN.'), false)} data-testid="hosted-ct-ack">Acknowledge on LAN</button></div>{/if}
        </div>
      {/if}

      <form class="stack my3" onsubmit={saveSettings} data-testid="hosted-settings-form">
        <h3>Hosted settings</h3>
        <div class="row-end">
          <label class="field">Maximum hosted role
            <select bind:value={maxRole} onchange={() => (dirty = true)} data-testid="hosted-max-role"><option>viewer</option><option>operator</option><option>admin</option></select>
          </label>
        </div>
        <label class="switch small"><input type="checkbox" role="switch" bind:checked={remoteAdmin} onchange={() => (dirty = true)} data-testid="hosted-remote-admin" />Allow admin routes over hosted cloud names</label>
        <p class="muted small">Off by default. Leave off unless admin routes are needed over hosted names without a verified custom domain.</p>
        <div><button type="submit" class="primary" disabled={busy || !dirty} data-testid="hosted-settings-save">Save hosted settings</button></div>
      </form>

      <h3 class="mt2">Pending approvals</h3>
      {#if !data.pending.length}
        <p class="muted small my2" data-testid="hosted-pending-empty">No pending hosted subjects.</p>
      {:else}
        <div class="table-wrap my2">
          <table class="compact" data-testid="hosted-pending-table">
            <thead><tr><th>Subject</th><th>Email</th><th>First seen</th><th>Role</th><th></th></tr></thead>
            <tbody>
              {#each data.pending as p (p.subject)}
                <tr data-testid="hosted-pending-row">
                  <td class="mono break-all">{p.subject}</td>
                  <td class="small"><div>{p.email || 'none'}</div><span class="badge warn" data-testid="hosted-unverified-label">{p.emailLabel || 'unverified, from the cloud'}</span></td>
                  <td class="small nowrap">{dateTime(p.firstSeenUnixSeconds)}{#if p.remote}<div class="muted mono">{p.remote}</div>{/if}</td>
                  <td>
                    <select aria-label={`Approve role for ${p.subject}`} value={pendingRoles[p.subject] ?? 'viewer'} onchange={(e) => (pendingRoles[p.subject] = e.currentTarget.value)} data-testid="hosted-pending-role-{p.subject}">
                      {#each roleChoices(pendingRoles[p.subject]) as r (r)}<option value={r}>{r}</option>{/each}
                    </select>
                  </td>
                  <td class="num nowrap">
                    <button type="button" class="primary" disabled={busy} onclick={() => { const role = pendingRoles[p.subject] ?? 'viewer'; void run(async () => (await api.hostedApprovePending(p.subject, role), `Approved ${p.subject} as ${role}.`)); }} data-testid="hosted-approve-{p.subject}">Approve</button>
                    <button type="button" class="danger ml2" disabled={busy} onclick={() => void run(async () => (await api.hostedRejectPending(p.subject), `Rejected ${p.subject}.`))} data-testid="hosted-reject-{p.subject}">Reject</button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}

      <h3 class="mt2">Approved subjects</h3>
      {#if !data.subjects.length}
        <p class="muted small my2" data-testid="hosted-subjects-empty">No approved hosted subjects.</p>
      {:else}
        <div class="table-wrap my2">
          <table class="compact" data-testid="hosted-subjects-table">
            <thead><tr><th>Subject</th><th>Role</th><th>Node factors</th><th></th></tr></thead>
            <tbody>
              {#each data.subjects as u (u.subject)}
                <tr data-testid="hosted-subject-row">
                  <td>
                    <code class="mono break-all">{u.subject}</code>
                    {#if u.email}<div class="small muted">{u.email} ({u.emailLabel ?? 'unverified, from the cloud'})</div>{/if}
                    {#if u.disabled}<span class="badge bad">disabled</span>{/if}
                  </td>
                  <td>
                    <select aria-label={`Role for ${u.subject}`} value={u.role} disabled={busy} onchange={(e) => { const role = e.currentTarget.value; void run(async () => (await api.hostedUpsertSubject(u.subject, { role }), `Updated ${u.subject} role to ${role}.`)); }} data-testid="hosted-role-{u.subject}">
                      {#each roleChoices(u.role) as r (r)}<option value={r}>{r}</option>{/each}
                    </select>
                    {#if u.effectiveRole !== u.role}<div class="small muted" data-testid="hosted-effective-{u.subject}">Effective: {u.effectiveRole}</div>{/if}
                  </td>
                  <td class="small">
                    <div class="row">
                      <span class="badge {u.hasNodeFactor ? 'ok' : 'warn'}" data-testid="hosted-factor-badge-{u.subject}">{u.hasNodeFactor ? 'ready' : 'LAN only'}</span>
                      {#if u.totpEnabled}
                        <span>TOTP on</span>
                        <button type="button" class="link small danger" disabled={busy} onclick={() => void run(async () => (await api.hostedTotpDisable(u.subject), `Removed TOTP for ${u.subject}.`))} data-testid="hosted-totp-remove-{u.subject}">Remove TOTP</button>
                      {:else}
                        <button type="button" class="link small" disabled={busy} onclick={() => startTotp(u.subject)} data-testid="hosted-totp-start-{u.subject}">Enroll TOTP</button>
                      {/if}
                      <button type="button" class="link small" disabled={busy || !hasWebAuthn} onclick={() => { pkTarget = u.subject; pkLabel = 'Passkey'; totpTarget = null; totpSetup = null; }} data-testid="hosted-pk-add-{u.subject}">Add passkey</button>
                    </div>
                    {#each u.passkeys as pk (pk.credentialId)}
                      <div class="small mono mt2" data-testid="hosted-pk-item-{pk.credentialId}">
                        {pk.label} ({pk.alg})
                        <button type="button" class="link small danger ml2" disabled={busy} onclick={() => void run(async () => (await api.hostedPasskeyDelete(u.subject, pk.credentialId), 'Passkey removed.'))} data-testid="hosted-pk-remove-{pk.credentialId}">Remove</button>
                      </div>
                    {/each}
                  </td>
                  <td class="num">
                    <button type="button" class="danger" disabled={busy} onclick={() => void run(async () => { await api.hostedDeleteSubject(u.subject); if (totpTarget === u.subject) totpTarget = totpSetup = null; if (pkTarget === u.subject) pkTarget = null; return `Removed ${u.subject}.`; })} data-testid="hosted-remove-{u.subject}">Remove</button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    {/if}

    {#if isHostedUser}
      <div class="my3" data-testid="hosted-self-factors">
        <h3>My node factors (LAN-only)</h3>
        <div class="row mt2">
          <button type="button" disabled={busy} onclick={() => startTotp('')} data-testid="hosted-self-totp-start">Start TOTP setup</button>
          <button type="button" disabled={busy || !hasWebAuthn} onclick={() => { pkTarget = ''; pkLabel = 'Passkey'; totpTarget = totpSetup = null; }} data-testid="hosted-self-pk-start">Add passkey</button>
          {#if !hasWebAuthn}<span class="muted small">WebAuthn unavailable.</span>{/if}
        </div>
      </div>
    {/if}

    {#if totpSetup && totpTarget !== null}
      <div class="notice my2" data-testid="hosted-totp-setup">
        <div><strong>Enroll node TOTP{totpTarget ? ` for ${totpTarget}` : ''}</strong></div>
        <div class="small mt2">Secret: <code class="mono break-all" data-testid="hosted-totp-secret">{totpSetup.secretBase32}</code> · <a href={totpSetup.otpauthUrl} data-testid="hosted-totp-uri">otpauth URI</a></div>
        <form class="row mt2" onsubmit={confirmTotp}>
          <input aria-label="6-digit TOTP code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern={"[0-9]{6}"} required placeholder="123456" bind:value={totpCode} data-testid="hosted-totp-code" />
          <button type="submit" class="primary" disabled={busy} data-testid="hosted-totp-confirm">Confirm</button>
          <button type="button" onclick={() => (totpTarget = totpSetup = null)} data-testid="hosted-totp-cancel">Cancel</button>
        </form>
      </div>
    {/if}

    {#if pkTarget !== null}
      <form class="notice my2" onsubmit={registerPasskey} data-testid="hosted-pk-setup">
        <div><strong>Register node passkey{pkTarget ? ` for ${pkTarget}` : ''}</strong></div>
        <div class="row mt2">
          <input aria-label="Passkey label" required maxlength="64" bind:value={pkLabel} placeholder="YubiKey 5" data-testid="hosted-pk-label" />
          <button type="submit" class="primary" disabled={busy || !hasWebAuthn} data-testid="hosted-pk-confirm">Register passkey</button>
          <button type="button" onclick={() => (pkTarget = null)} data-testid="hosted-pk-cancel">Cancel</button>
        </div>
      </form>
    {/if}
  </section>
{/if}
