<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-918, CLD-903 (design companion-certificates, sections 5, 6, 8 and 10) - the certificate of one companion on
  // its page: first what waits for the administrator, then one line, the box and what can be done now. Giving the right
  // is one click; what ends it or revokes a certificate is asked about first.
  import { api, type PasswordKept, type S } from '../api';
  import { blockedText, certificateWord, day, nameCheckOf } from '../companion-names';
  import { dateTime } from '../format';
  import { uiData } from '../ui-data.svelte';
  import CertConsent from './CertConsent.svelte';
  import CertDetail from './CertDetail.svelte';
  import HelpButton from './HelpButton.svelte';

  let {
    g,
    entry,
    keep,
    busy,
    act,
    onCheckName,
  }: {
    g: S['NameGrantInfo'];
    /** Its menu entry, when it has one. */
    entry: S['CompanionEntry'] | undefined;
    keep: PasswordKept;
    busy: boolean;
    act: (f: () => Promise<unknown>, said?: string) => Promise<void>;
    onCheckName: (at: { id: string; host: string }) => void;
  } = $props();

  const words = $derived(uiData.companionNames.cert);
  const c = $derived(g.certificate!);
  const line = $derived(certificateWord(c));
  const name = $derived(c.name ?? g.names[0] ?? '');
  const offer = $derived(c.offer);
  const needsConsent = $derived(!!offer && !offer.setUp && !offer.blocked && (!c.allowed || c.reason === 'not_set_up'));
  const check = $derived(c.allowed && entry ? nameCheckOf(entry, name) : 'done');
  const orders = $derived(c.allowed && (c.state === 'ready' || c.state === 'ordering' || (c.state === 'waiting' && !['not_set_up', 'name_changed', 'admin'].includes(c.reason ?? ''))));

  let provider = $state('');
  let agreed = $state(false);
  // Seen is what was ticked: a finding that comes later unticks the box.
  const findings = $derived(JSON.stringify((g.findings ?? []).map((f) => [f.kind, f.at])));
  let seenOf = $state('');
  const seen = $derived(seenOf === findings);
  // Two questions, two boxes: neither ticks the other.
  let revokeOld = $state(false);
  let revokeAlso = $state(false);
  let ask = $state<'off' | 'revoke' | null>(null);
  const ready = $derived(!busy && !offer?.blocked && (!needsConsent || (!!provider && agreed)) && (!g.findings?.length || seen));

  const consent = async () => {
    if (needsConsent) await api.putCertificate('_companions', { provider, agree_terms: agreed, enabled: true, staging: false });
  };
  const give = () =>
    act(async () => {
      await consent();
      // REQ: API-918 - refused while a finding is unseen, unless the same call says it was seen.
      await api.patchNames(g.id, { certificate: { allowed: true }, ...(g.findings?.length ? { seen: true } : {}) }, keep);
    }, 'It gets a certificate with its next request.');
  const todo = (action: S['NameGrantCertificateAction'], said: string) => act(() => api.certificateAction(g.id, action, keep), said);
  const revoke = () => api.revokeCompanionCertificate(name, keep);
  const takeAway = () =>
    act(async () => {
      // Also revoke is made before the right goes.
      if (revokeAlso) await revoke();
      await api.patchNames(g.id, { certificate: { allowed: false } }, keep);
      ask = null;
    }, 'The certificate is not renewed any more.');
  const newName = () =>
    act(async () => {
      const old = c.name;
      await api.certificateAction(g.id, { action: 'confirm_name', name: c.newName! }, keep);
      if (revokeOld && old) await api.revokeCompanionCertificate(old, keep);
    }, 'It is ordered for the new name.');
</script>

<div class="stack small" data-testid="names-certificate-part">
  {#if c.waitingKey}
    {@const k = c.waitingKey}
    <div class="notice warn" data-testid="names-cert-key">
      <strong>A new key for the certificate waits for you:</strong> from {k.address}, {dateTime(Date.parse(k.at) / 1000)}. {words?.newKey}
      <div class="row">
        <button class="small" disabled={busy} onclick={() => todo({ action: 'allow_key', key: k.key }, 'The new key is allowed.')} aria-label={`Allow the new key of ${g.displayName}`} data-testid="names-cert-allow">Allow</button>
        <button class="small" disabled={busy} onclick={() => todo({ action: 'refuse_key', key: k.key }, 'The new key is refused.')} aria-label={`Refuse the new key of ${g.displayName}`} data-testid="names-cert-refuse">Refuse</button>
      </div>
    </div>
  {/if}
  {#if c.newName}
    <div class="notice warn" data-testid="names-cert-newname">
      <strong>Your home's domain changed. Order it for <code>{c.newName}</code>?</strong> This name will be public for ever, in the certificate logs.
      {#if c.revocable}
        <label class="check-line"><input type="checkbox" bind:checked={revokeOld} data-testid="names-cert-revoke-old" /> <span>Revoke the certificate for the old name</span></label>
      {/if}
      <div class="row"><button class="small" disabled={busy} onclick={newName} aria-label={`Order for the new name of ${g.displayName}`} data-testid="names-cert-newname-go">Order for the new name</button></div>
    </div>
  {/if}
  {#if c.detail && c.allowed}
    <div class="notice warn" data-testid="names-cert-detail">
      <CertDetail detail={c.detail} />
      {#if c.nextTry}<p>Tried again on {dateTime(Date.parse(c.nextTry) / 1000)}.</p>{/if}
    </div>
  {/if}
  {#if c.notFetched}<div class="notice warn" data-testid="names-cert-not-fetched">{words?.notFetched}</div>{/if}

  <p>
    <strong>Certificate</strong> <span class="badge {line.tone}" data-testid="names-cert-state">{line.word}</span>
    {#if c.notAfter && c.state !== 'ready'}<span class="muted">The one in use is valid until {day(c.notAfter)}.</span>{/if}
    <HelpButton id="companion-certificates" />
  </p>
  {#if !c.allowed}
    <p><strong>This companion can use a certificate.</strong> {words?.box} For <code>{offer?.name ?? name}</code>. This name will be public for ever, in the certificate logs.</p>
    {#if offer?.blocked}
      <p class="notice warn" data-testid="names-cert-blocked">
        {blockedText(offer, words)}
        {#if offer.blocked === 'no_provider'}<a href="#/settings?tab=dns-providers">Add one under Settings, DNS providers</a>.{/if}
      </p>
    {:else}
      {#if g.findings?.length}
        <div class="notice warn" data-testid="names-cert-findings">
          {words?.findings}
          <label class="check-line"><input type="checkbox" checked={seen} onchange={(e) => (seenOf = e.currentTarget.checked ? findings : '')} data-testid="names-cert-seen" /> <span>I have seen them</span></label>
        </div>
      {/if}
      {#if needsConsent}<CertConsent providers={offer?.providers ?? []} bind:provider bind:agreed />{/if}
    {/if}
  {:else if needsConsent}
    <CertConsent providers={offer?.providers ?? []} bind:provider bind:agreed />
    <div class="row">
      <button class="small" disabled={!ready} onclick={() => act(consent, 'Saved.')} aria-label={`Set it up for ${g.displayName}`} data-testid="names-cert-setup">Set it up</button>
    </div>
  {/if}

  <label class="check-line">
    <input
      type="checkbox"
      checked={c.allowed}
      disabled={busy || (!c.allowed && !ready)}
      onchange={(e) => {
        const on = e.currentTarget.checked;
        // The box shows what is stored: it changes when the change was made.
        e.currentTarget.checked = !on;
        if (on) void give();
        else {
          revokeAlso = false;
          ask = 'off';
        }
      }}
      aria-label={`Give it a certificate that browsers trust: ${g.displayName}`}
      data-testid="names-cert-box"
    />
    <span>Give it a certificate that browsers trust</span>
  </label>

  {#if ask === 'off'}
    <div class="notice warn" role="alert" data-testid="names-cert-off-ask">
      <p>Take the certificate away from <strong><bdi>{g.displayName}</bdi></strong>? {words?.takeAway}</p>
      {#if c.revocable}
        <label class="check-line"><input type="checkbox" bind:checked={revokeAlso} data-testid="names-cert-also-revoke" /> <span>Also revoke. {words?.revoke}</span></label>
      {/if}
      <div class="row">
        <button class="danger small" disabled={busy} onclick={takeAway} data-testid="names-cert-off-go">Take it away</button>
        <button class="small" disabled={busy} onclick={() => (ask = null)}>Keep</button>
      </div>
    </div>
  {:else if ask === 'revoke'}
    <div class="notice warn" role="alert" data-testid="names-cert-revoke-ask">
      <p>Revoke the certificate for <code>{name}</code>? {words?.revokeNow} {words?.revokeNewKey} {words?.revoke}{#if c.reason === 'restored'} {words?.restored}{/if}</p>
      <div class="row">
        <button
          class="danger small"
          disabled={busy}
          onclick={() =>
            act(async () => {
              await revoke();
              ask = null;
            }, 'It is being revoked.')}
          data-testid="names-cert-revoke-go">Revoke</button
        >
        <button class="small" disabled={busy} onclick={() => (ask = null)}>Keep</button>
      </div>
    </div>
  {/if}

  {#if check === 'other_address'}<p class="muted" data-testid="names-cert-other-address">{words?.otherAddress}</p>{/if}
  {#if check === 'full'}<p class="muted" data-testid="names-cert-pins-full">{words?.pinsFull}</p>{/if}
  <div class="row">
    {#if orders}
      <button class="small" disabled={busy || c.state === 'ordering'} onclick={() => todo({ action: 'order' }, 'It is ordered now.')} aria-label={c.state === 'ordering' ? `Being ordered for ${g.displayName}` : `Order now for ${g.displayName}`}
        data-testid="names-cert-order"
        >{c.state === 'ordering' ? 'Being ordered' : 'Order now'}</button
      >
    {/if}
    {#if check === 'offer'}
      <button class="small" disabled={busy} onclick={() => onCheckName({ id: g.id, host: name })} aria-label={`Check it by its name: ${g.displayName}`} data-testid="names-cert-check">Check it by its name</button>
    {/if}
    {#if c.revocable && !c.beingRevoked && ask !== 'revoke'}
      <button class="small" disabled={busy} onclick={() => (ask = 'revoke')} aria-label={`Revoke the certificate of ${g.displayName}`} data-testid="names-cert-revoke">Revoke</button>
    {/if}
  </div>
</div>
