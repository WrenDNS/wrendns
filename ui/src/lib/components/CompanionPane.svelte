<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: API-906, API-005 (T31.22; ADR-1121 points 5, 6, 10, 11) — Companion pane host under A:
  // uncoverable strip, sandboxed same-site HTTPS iframe (no allow-popups-to-escape-sandbox),
  // per-doc_id postMessage state machine (`wrendns.companion/1`), 10 s hello timeout, ticket
  // handoff, reauth (1/min), step-up dialog outside the frame (30 s cooldown), navigated mirroring,
  // open_tab / open_node, theme forwarding, expiring & signed_out notices, and new-tab fallbacks.
  // Zero `<style>` to stay inside the ADR-1020 UI bundle budget.
  import { untrack } from 'svelte';
  import { api, ApiError, type S } from '../api';
  import {
    buildEmbedUrl,
    buildLaunchUrl,
    buildPassFrameUrl,
    companionShellHash,
    companionsState,
    consumeRouteFrom,
    formatCompanionRel,
    handoffFailedWords,
    homeShellLabel,
    mapTicketError,
    readCompanionTheme,
    sanitizeCompanionRoute,
    ticketRefusedWords,
    type CompanionRoute,
    type TicketRefusedCode,
  } from '../companions.svelte';
  import { navigate } from '../router.svelte';
  import { cmdbBuiltinHref } from '../cmdb-target';
  import { session } from '../session.svelte';
  import { watchTheme } from '../theme';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';

  let {
    companion,
    nodeName = '',
    homeDomain = null,
    targetRoute,
  }: {
    companion: S['CompanionEntry'];
    nodeName?: string;
    homeDomain?: string | null;
    targetRoute: CompanionRoute;
  } = $props();

  const REQUEST_ID_RE = /^[A-Za-z0-9_-]{1,32}$/;
  const DEVICE_ID_RE = /^(ci|dev)_[0-9a-f]{32}$/;
  const MAX_MSG_BYTES = 8192;

  type DocState = {
    firstSeen: number;
    initialized: boolean;
    ticketRequested: boolean;
    docKind: 'embed' | 'app';
  };

  type StepUpPrompt = {
    docId: string;
    requestId: string;
    nonce: string;
    reason: string;
    action?: string;
    requireSecondFactor: boolean;
  };

  let iframeEl = $state<HTMLIFrameElement | null>(null);
  let reloadSeq = $state(0);
  let embedRoute = $state<CompanionRoute>({ path: '/', query: '', fragment: '' });
  let currentRoute = $state<CompanionRoute>({ path: '/', query: '', fragment: '' });
  let passPrefix = $state<string | null>(null);
  let frameError = $state<string | null>(null);
  let stripNote = $state<string | null>(null);
  let droppedCount = $state(0);

  // Step-up dialog state (rendered outside the frame, §7.14.6 P2).
  let stepUp = $state<StepUpPrompt | null>(null);
  let stepPassword = $state('');
  let stepOtp = $state('');
  let stepBusy = $state(false);
  let stepError = $state<unknown>(null);

  // Per-frame-element runtime state (non-reactive internals).
  let docs = new Map<string, DocState>();
  let activeDocId: string | null = null;
  let hasEverTalked = false;
  let initialRouteFrom: 'load' | 'menu' = 'load';
  let firstAppAfterEmbed = true;
  let lastSid: string | null = null;
  let lastReauthAt = 0;
  let lastStepUpAt = 0;
  let otherNodeHits: number[] = [];
  let helloTimer: ReturnType<typeof setTimeout> | null = null;
  let expiringTimer: ReturnType<typeof setTimeout> | null = null;
  let navTimer: ReturnType<typeof setTimeout> | null = null;
  let lastNavAt = 0;
  let pendingNav: { route: CompanionRoute; title: string } | null = null;
  let lastMirroredHash = '';
  let lastSentRouteKey = '';

  const companionHost = $derived.by(() => {
    try {
      return new URL(companion.origin).host;
    } catch {
      return companion.origin;
    }
  });
  const homeName = $derived(homeShellLabel(nodeName, homeDomain));
  const isPassMode = $derived(companion.open === 'pass');
  const isHttpsShell = $derived(typeof location !== 'undefined' && location.protocol === 'https:');
  const frameSrc = $derived.by(() => {
    void reloadSeq;
    const theme = readCompanionTheme().scheme;
    if (isPassMode) {
      if (!passPrefix) return '';
      return buildPassFrameUrl(passPrefix, embedRoute) ?? passPrefix;
    }
    return buildEmbedUrl(companion.origin, embedRoute, theme);
  });

  function postToFrame(msg: Record<string, unknown>) {
    const win = iframeEl?.contentWindow;
    if (!win) return;
    try {
      // Unwrap Svelte 5 `$state` proxies so structured clone never throws DataCloneError.
      // Stage 2 opaque pass-through frames use `targetOrigin "*"` and never receive secrets (§8.9).
      const targetOrigin = isPassMode ? '*' : companion.origin;
      win.postMessage($state.snapshot({ wrendns: 1, ...msg }), targetOrigin);
    } catch {
      // Frame detached or navigating.
    }
  }

  async function requestPassForFrame() {
    frameError = null;
    passPrefix = null;
    try {
      const ans = await api.issueCompanionPass(companion.id, readCompanionTheme().scheme);
      passPrefix = ans.prefix;
      scheduleExpiring(ans.maxExpires);
      startHelloTimer(Date.now());
    } catch (err) {
      if (err instanceof ApiError && err.code === 'companion_needs_https') {
        frameError = `Open WrenDNS over HTTPS to see ${companion.label} here.`;
      } else if (err instanceof ApiError && err.code === 'companion_not_relayed') {
        frameError = `${companion.label} is not available through WrenDNS Cloud.`;
      } else {
        const mapped = mapTicketError(err);
        handleRefusalUi(mapped.code, true);
      }
    }
  }

  function clearHelloTimer() {
    if (helloTimer !== null) {
      clearTimeout(helloTimer);
      helloTimer = null;
    }
  }

  function startHelloTimer(loadAt: number) {
    clearHelloTimer();
    // S2: a `hello` from a doc_id first seen up to 10 s before `load` cancels this timer.
    for (const d of docs.values()) {
      if (loadAt - d.firstSeen <= 10_000 && d.firstSeen <= loadAt) return;
    }
    helloTimer = setTimeout(() => {
      helloTimer = null;
      if (!hasEverTalked) {
        const reason = companion.reason ? ` (${companion.reason})` : '';
        frameError = `${companion.label} did not answer${reason}.`;
      } else {
        stripNote = `This page of ${companion.label} does not talk to WrenDNS.`;
      }
    }, 10_000);
  }

  function resetFrameState(route: CompanionRoute, from: 'load' | 'menu') {
    clearHelloTimer();
    if (expiringTimer !== null) {
      clearTimeout(expiringTimer);
      expiringTimer = null;
    }
    if (navTimer !== null) {
      clearTimeout(navTimer);
      navTimer = null;
    }
    docs = new Map();
    activeDocId = null;
    hasEverTalked = false;
    initialRouteFrom = from;
    firstAppAfterEmbed = true;
    frameError = null;
    stripNote = null;
    stepUp = null;
    const plainRoute: CompanionRoute = { path: route.path, query: route.query, fragment: route.fragment };
    embedRoute = plainRoute;
    currentRoute = plainRoute;
    lastSentRouteKey = formatCompanionRel(plainRoute);
    companionsState.activeId = companion.id;
    companionsState.activePath = plainRoute.path;
  }

  function scheduleExpiring(sessionExp: number) {
    if (expiringTimer !== null) {
      clearTimeout(expiringTimer);
      expiringTimer = null;
    }
    const nowS = Math.floor(Date.now() / 1000);
    const warnAt = sessionExp - 300;
    const delayMs = Math.max(0, (warnAt - nowS) * 1000);
    if (sessionExp <= nowS || delayMs > 86_400_000) return;
    expiringTimer = setTimeout(() => {
      expiringTimer = null;
      if (!activeDocId) return;
      const left = Math.max(0, sessionExp - Math.floor(Date.now() / 1000));
      postToFrame({ type: 'expiring', doc_id: activeDocId, seconds: left });
    }, delayMs);
  }

  async function mintTicketWithTimeout(body: S['CompanionTicketRequest']) {
    let timer: ReturnType<typeof setTimeout> | null = null;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        const err = new Error('ticket request timed out');
        err.name = 'TimeoutError';
        reject(err);
      }, 10_000);
    });
    try {
      return await Promise.race([api.issueCompanionTicket(companion.id, body), timeout]);
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
  }

  async function requestTicket(
    docId: string,
    requestId: string | null,
    body: S['CompanionTicketRequest'],
    isFirstLoad: boolean,
  ) {
    try {
      const ans = await mintTicketWithTimeout(body);
      lastSid = ans.sid;
      scheduleExpiring(ans.session_exp);
      postToFrame({ type: 'handoff', doc_id: docId, ticket: ans.ticket, request_id: requestId });
    } catch (err) {
      const mapped = mapTicketError(err);
      postToFrame({
        type: 'ticket_refused',
        doc_id: docId,
        request_id: requestId,
        code: mapped.code,
        ...(mapped.retry_after != null ? { retry_after: mapped.retry_after } : {}),
      });
      handleRefusalUi(mapped.code, isFirstLoad);
    }
  }

  function handleRefusalUi(code: TicketRefusedCode, isFirstLoad: boolean) {
    if (code === 'signed_out') {
      session.user = null;
      return;
    }
    if (code === 'rate_limited') return; // §7.14.8: document keeps state and retries once
    const words = ticketRefusedWords(code, companion.label);
    if (isFirstLoad) frameError = words;
    else stripNote = words;
  }

  function applyNavigated(route: CompanionRoute, title: string) {
    const plainRoute: CompanionRoute = { path: route.path, query: route.query, fragment: route.fragment };
    currentRoute = plainRoute;
    lastSentRouteKey = formatCompanionRel(plainRoute);
    companionsState.activeId = companion.id;
    companionsState.activePath = plainRoute.path;
    const nextHash = companionShellHash(companion.id, route);
    lastMirroredHash = nextHash;
    if (location.hash !== nextHash) {
      history.replaceState(null, '', nextHash);
    }
    const cleanTitle = title.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 80);
    document.title = cleanTitle
      ? `${companion.label}: ${cleanTitle} · WrenDNS`
      : `${companion.label} · WrenDNS`;
  }

  function queueNavigated(route: CompanionRoute, title: string) {
    const now = Date.now();
    if (now - lastNavAt >= 100) {
      lastNavAt = now;
      pendingNav = null;
      applyNavigated(route, title);
      return;
    }
    pendingNav = { route, title };
    if (navTimer === null) {
      navTimer = setTimeout(() => {
        navTimer = null;
        if (pendingNav) {
          lastNavAt = Date.now();
          const p = pendingNav;
          pendingNav = null;
          applyNavigated(p.route, p.title);
        }
      }, 100 - (now - lastNavAt));
    }
  }

  function handleOpenNode(routeName: unknown, paramsRaw: unknown) {
    const params =
      typeof paramsRaw === 'object' && paramsRaw !== null
        ? (paramsRaw as Record<string, unknown>)
        : {};
    const str = (k: string) => (typeof params[k] === 'string' && params[k].length <= 128 ? params[k] : undefined);
    if (routeName === 'queries') {
      navigate('/queries', {
        name: str('name'),
        client: str('client'),
        status: str('status'),
        type: str('type'),
        rcode: str('rcode'),
      });
      return true;
    }
    if (routeName === 'clients') {
      navigate('/clients', { q: str('q'), group: str('group') });
      return true;
    }
    if (routeName === 'device') {
      const id = str('id');
      if (!id || !DEVICE_ID_RE.test(id)) return false;
      navigate('/clients', { device: id });
      return true;
    }
    return false;
  }

  function onMessage(e: MessageEvent) {
    if (companion.open !== 'frame' && companion.open !== 'pass') return;
    if (!iframeEl?.contentWindow || e.source !== iframeEl.contentWindow) {
      // Only count companion-shaped messages from wrong sources; ignore unrelated browser extensions.
      if (typeof e.data === 'object' && e.data !== null && (e.data as { wrendns?: unknown }).wrendns === 1) {
        droppedCount += 1;
      }
      return;
    }
    const expectedOrigin = isPassMode ? 'null' : companion.origin;
    if (e.origin !== expectedOrigin) {
      droppedCount += 1;
      return;
    }
    if (typeof e.data !== 'object' || e.data === null || Array.isArray(e.data)) {
      droppedCount += 1;
      return;
    }
    let bytes = 0;
    try {
      bytes = new TextEncoder().encode(JSON.stringify(e.data)).length;
    } catch {
      droppedCount += 1;
      return;
    }
    if (bytes > MAX_MSG_BYTES) {
      droppedCount += 1;
      return;
    }
    const msg = e.data as Record<string, unknown>;
    if (msg.wrendns !== 1 || typeof msg.type !== 'string') {
      droppedCount += 1;
      return;
    }
    const docId =
      typeof msg.doc_id === 'string' && msg.doc_id.length > 0 && msg.doc_id.length <= 64
        ? msg.doc_id
        : isPassMode
          ? 'pass'
          : '';
    if (!docId) {
      droppedCount += 1;
      return;
    }

    if (msg.type === 'hello') {
      const contract = msg.contract;
      const docKind =
        msg.doc === 'embed' || msg.doc === 'app' ? msg.doc : isPassMode ? 'app' : null;
      if (typeof contract !== 'number' || !Number.isInteger(contract) || !docKind) {
        droppedCount += 1;
        return;
      }
      clearHelloTimer();
      if (contract < 1) {
        frameError = `${companion.label} needs a newer WrenDNS.`;
        return;
      }
      hasEverTalked = true;
      stripNote = null;
      activeDocId = docId;

      let state = docs.get(docId);
      if (!state) {
        state = { firstSeen: Date.now(), initialized: false, ticketRequested: false, docKind };
        docs.set(docId, state);
      }
      let routeFrom: 'load' | 'menu' | 'frame' = 'frame';
      if (docKind === 'embed') {
        routeFrom = initialRouteFrom;
      } else if (firstAppAfterEmbed) {
        routeFrom = initialRouteFrom;
        firstAppAfterEmbed = false;
      }
      state.initialized = true;
      postToFrame({
        type: 'init',
        doc_id: docId,
        contract: 1,
        companion: companion.id,
        label: companion.label,
        node: nodeName,
        via: isPassMode ? 'relay' : 'lan',
        route: currentRoute,
        route_from: routeFrom,
        theme: readCompanionTheme(),
        locale: navigator.language || 'en',
      });

      if (!isPassMode && docKind === 'embed' && typeof msg.nonce === 'string' && !state.ticketRequested) {
        state.ticketRequested = true;
        void requestTicket(docId, null, { nonce: msg.nonce, purpose: 'signin' }, true);
      }
      return;
    }

    // §7.14.8: accept no message other than `hello` from a doc_id not yet answered with `init`.
    const docState = docs.get(docId);
    if (!docState?.initialized) {
      droppedCount += 1;
      return;
    }

    switch (msg.type) {
      case 'navigated': {
        if (typeof msg.path !== 'string') {
          droppedCount += 1;
          return;
        }
        const route = sanitizeCompanionRoute(
          msg.path,
          typeof msg.query === 'string' ? msg.query : '',
          typeof msg.fragment === 'string' ? msg.fragment : '',
        );
        const title = typeof msg.title === 'string' ? msg.title : '';
        queueNavigated(route, title);
        return;
      }
      case 'handoff_failed': {
        const code = typeof msg.code === 'string' ? msg.code : 'internal';
        stripNote = handoffFailedWords(code, companion.label);
        return;
      }
      case 'reauth': {
        const now = Date.now();
        if (isPassMode) {
          // §8.14: detect round-robin proxy without session affinity (`pass_other_node` twice in 60 s).
          if (msg.reason === 'pass_other_node') {
            otherNodeHits = otherNodeHits.filter((t) => now - t < 60_000);
            otherNodeHits.push(now);
            if (otherNodeHits.length >= 2) {
              frameError = 'The proxy in front of WrenDNS must keep each browser on one node.';
              passPrefix = null;
              return;
            }
          }
          if (now - lastReauthAt < 60_000) return;
          lastReauthAt = now;
          resetFrameState(currentRoute, 'load');
          reloadSeq += 1;
          void requestPassForFrame();
          return;
        }
        const nonce = typeof msg.nonce === 'string' ? msg.nonce : '';
        const reqId = typeof msg.request_id === 'string' ? msg.request_id : '';
        if (!nonce || !REQUEST_ID_RE.test(reqId)) {
          droppedCount += 1;
          return;
        }
        if (now - lastReauthAt < 60_000) {
          const retryAfter = Math.max(1, Math.ceil((60_000 - (now - lastReauthAt)) / 1000));
          postToFrame({
            type: 'ticket_refused',
            doc_id: docId,
            request_id: reqId,
            code: 'rate_limited',
            retry_after: retryAfter,
          });
          return;
        }
        lastReauthAt = now;
        void requestTicket(docId, reqId, { nonce, purpose: 'signin' }, false);
        return;
      }
      case 'step_up': {
        const nonce = typeof msg.nonce === 'string' ? msg.nonce : '';
        const reqId = typeof msg.request_id === 'string' ? msg.request_id : isPassMode ? 'pass' : '';
        const reason = typeof msg.reason === 'string' ? msg.reason.trim() : '';
        const action = typeof msg.action === 'string' ? msg.action : undefined;
        const requireSecondFactor = msg.require_second_factor === true;
        if ((!isPassMode && !nonce) || !REQUEST_ID_RE.test(reqId) || !reason || reason.length > 64) {
          droppedCount += 1;
          return;
        }
        const now = Date.now();
        if (now - lastStepUpAt < 30_000) {
          const retryAfter = Math.max(1, Math.ceil((30_000 - (now - lastStepUpAt)) / 1000));
          postToFrame({
            type: 'ticket_refused',
            doc_id: docId,
            request_id: reqId,
            code: 'step_up_too_soon',
            retry_after: retryAfter,
          });
          stripNote = ticketRefusedWords('step_up_too_soon', companion.label);
          return;
        }
        stepPassword = '';
        stepOtp = '';
        stepError = null;
        stepUp = { docId, requestId: reqId, nonce, reason, action, requireSecondFactor };
        return;
      }
      case 'open_tab': {
        if (typeof msg.path !== 'string') {
          droppedCount += 1;
          return;
        }
        const r = sanitizeCompanionRoute(
          msg.path,
          typeof msg.query === 'string' ? msg.query : '',
          typeof msg.fragment === 'string' ? msg.fragment : '',
        );
        window.open(`${companion.origin}${formatCompanionRel(r)}`, '_blank', 'noopener,noreferrer');
        return;
      }
      case 'open_node': {
        if (!handleOpenNode(msg.route, msg.params)) {
          droppedCount += 1;
        }
        return;
      }
      default:
        droppedCount += 1;
    }
  }

  function onFrameLoad() {
    if ((companion.open === 'frame' || companion.open === 'pass') && !frameError) {
      startHelloTimer(Date.now());
    }
  }

  function reloadFrame() {
    resetFrameState(currentRoute, 'load');
    reloadSeq += 1;
    if (companion.open === 'pass') {
      void requestPassForFrame();
    } else if (companion.open === 'frame') {
      startHelloTimer(Date.now());
    }
  }

  function openInNewTab() {
    if (companion.open === 'pass') {
      // §8.3: pass-through "Open in new tab" opens the same shell route (never a pass URL).
      window.open(`${location.origin}/${companionShellHash(companion.id, currentRoute)}`, '_blank', 'noopener,noreferrer');
      return;
    }
    const url =
      companion.open === 'tab_signin'
        ? buildLaunchUrl(companion.origin, location.origin, currentRoute)
        : `${companion.origin}${formatCompanionRel(currentRoute)}`;
    window.open(url, '_blank', 'noopener,noreferrer');
  }

  async function submitStepUp(e: SubmitEvent) {
    e.preventDefault();
    const prompt = stepUp;
    if (!prompt) return;
    stepBusy = true;
    stepError = null;
    try {
      if (isPassMode) {
        const ans = await api.stepUpCompanionPass(companion.id, {
          reason: prompt.reason,
          requireSecondFactor: prompt.requireSecondFactor,
          reauth: {
            password: stepPassword,
            otp: stepOtp.trim() ? stepOtp.trim() : undefined,
          },
        });
        lastStepUpAt = Date.now();
        stepUp = null;
        stepPassword = '';
        stepOtp = '';
        postToFrame({ type: 'step_up_ok', doc_id: prompt.docId, auth_time: ans.authTime, amr: ans.amr });
        return;
      }
      const ans = await mintTicketWithTimeout({
        nonce: prompt.nonce,
        purpose: 'step_up',
        reason: prompt.reason,
        action: prompt.action,
        require_second_factor: prompt.requireSecondFactor,
        reauth: {
          password: stepPassword,
          otp: stepOtp.trim() ? stepOtp.trim() : undefined,
        },
      });
      lastSid = ans.sid;
      lastStepUpAt = Date.now();
      scheduleExpiring(ans.session_exp);
      stepUp = null;
      stepPassword = '';
      stepOtp = '';
      postToFrame({ type: 'handoff', doc_id: prompt.docId, ticket: ans.ticket, request_id: prompt.requestId });
    } catch (err) {
      if (err instanceof ApiError && err.code === 'step_up_failed') {
        // S5 step 4: wrong password/code stays inside the dialog to retry.
        stepError = err;
      } else {
        const mapped = mapTicketError(err);
        stepUp = null;
        postToFrame({
          type: 'ticket_refused',
          doc_id: prompt.docId,
          request_id: prompt.requestId,
          code: mapped.code,
          ...(mapped.retry_after != null ? { retry_after: mapped.retry_after } : {}),
        });
        handleRefusalUi(mapped.code, false);
      }
    } finally {
      stepBusy = false;
    }
  }

  function cancelStepUp() {
    if (!stepUp) return;
    const { docId, requestId } = stepUp;
    stepUp = null;
    stepPassword = '';
    stepOtp = '';
    stepError = null;
    postToFrame({ type: 'step_up_cancelled', doc_id: docId, request_id: requestId });
  }

  // REQ: API-906 — the mount effect depends on the companion's id and open mode only. The 60 s
  // `refreshCompanions` poll hands this pane an equal but new `companion` object; re-running the
  // effect on that reset `hasEverTalked` and restarted the hello timer without reloading the frame
  // (and, in pass mode, deleted and re-issued the pass), so a live frame turned into
  // "<label> did not answer." 10 s later. Primitive deriveds only change when the values do.
  const companionId = $derived(companion.id);
  const companionOpen = $derived(companion.open);

  // Mount lifecycle: initialize state for this companion, listen for messages & theme changes, and
  // hook node sign-out (`signed_out`).
  $effect(() => {
    const id = companionId;
    const open = companionOpen;
    // Everything else read while setting up (the `companion` prop, `companionsState`, frame
    // state) must not re-run this effect.
    return untrack(() => mountFrame(id, open));
  });

  function mountFrame(id: string, open: S['CompanionEntry']['open']): () => void {
    const initial = targetRoute;
    const from = consumeRouteFrom();
    resetFrameState(initial, from);
    if (open === 'pass') {
      otherNodeHits = [];
      void requestPassForFrame();
    } else if (open === 'frame') {
      startHelloTimer(Date.now());
    }
    const stopTheme = watchTheme(() => {
      if (activeDocId) {
        postToFrame({ type: 'theme', doc_id: activeDocId, ...readCompanionTheme() });
      }
    });
    companionsState.activeFrame = {
      id,
      sendSignedOut: () => {
        if (open === 'pass') {
          postToFrame({ type: 'signed_out', doc_id: activeDocId ?? 'pass' });
          void api.deleteCompanionPass(id);
        } else if (activeDocId && lastSid) {
          postToFrame({ type: 'signed_out', doc_id: activeDocId, sid: lastSid });
        }
      },
    };
    window.addEventListener('message', onMessage);
    return () => {
      window.removeEventListener('message', onMessage);
      if (open === 'pass') void api.deleteCompanionPass(id);
      stopTheme();
      clearHelloTimer();
      if (expiringTimer !== null) clearTimeout(expiringTimer);
      if (navTimer !== null) clearTimeout(navTimer);
      if (companionsState.activeFrame?.id === id) companionsState.activeFrame = null;
      if (companionsState.activeId === id) companionsState.activeId = null;
      document.title = 'WrenDNS';
    };
  }

  // External shell hash change to another route of the SAME companion sends `route` without reload!
  $effect(() => {
    const relKey = formatCompanionRel(targetRoute);
    if (relKey === lastSentRouteKey) return;
    if (location.hash === lastMirroredHash) return;
    const routeFrom = consumeRouteFrom();
    currentRoute = targetRoute;
    lastSentRouteKey = relKey;
    companionsState.activePath = targetRoute.path;
    if ((companion.open === 'frame' || companion.open === 'pass') && activeDocId) {
      postToFrame({
        type: 'route',
        doc_id: activeDocId,
        path: targetRoute.path,
        query: targetRoute.query,
        fragment: targetRoute.fragment,
        route_from: routeFrom,
      });
    }
  });
</script>

<section class="comp-pane" data-testid="companion-pane" data-dropped-messages={droppedCount}>
  <header class="card comp-strip" data-testid="companion-strip">
    <div class="row">
      <strong>{companion.label}</strong>
      <span class="muted small mono">
        {#if isPassMode}
          Companion, passed through by {nodeName || 'this node'}
        {:else}
          Companion at {companionHost}
        {/if}
      </span>
      <span class="badge" data-testid="companion-state">{companion.state}</span>
      {#if companion.reason}
        <span class="muted small">({companion.reason})</span>
      {/if}
      <span class="spacer"></span>
      {#if companion.open === 'frame' || companion.open === 'pass'}
        <button class="small" onclick={reloadFrame} data-testid="companion-reload">Reload</button>
      {/if}
      {#if companion.open !== 'home_only'}
        <button class="small" onclick={openInNewTab} data-testid="companion-open-tab">
          Open in new tab
        </button>
      {/if}
    </div>
    {#if stripNote}
      <div class="notice warn small mt2" role="status" data-testid="companion-strip-note">{stripNote}</div>
    {/if}
  </header>

  {#if companion.id === 'cmdb' && (companion.state !== 'available' || frameError)}
    <!-- REQ: DSC-918 (T31.24, owner decision 2026-12-18) — a CMDB companion that is down keeps the CMDB: the
         notice opens the built-in CMDB read-only (it offers no changes while the companion is registered). -->
    <div class="card notice warn" role="status" data-testid="cmdb-down-notice">
      <p>
        The CMDB companion is not answering{companion.state !== 'available' ? ` (${companion.state})` : ''}. It still owns the CMDB,
        so changes wait for it. The built-in CMDB opens read-only:
        <a href={cmdbBuiltinHref(null, true)} data-testid="cmdb-readonly-link">Open the built-in CMDB (read-only)</a>.
        <HelpButton id="cmdb-companion" />
      </p>
    </div>
  {/if}

  {#if companion.open === 'home_only'}
    <div class="card notice" data-testid="companion-home-only">
      <p><strong>Available at home.</strong></p>
      <p class="muted small">
        {companion.label} is reachable on your home network. Open WrenDNS at <code>{homeName}</code> to use it.
      </p>
    </div>
  {:else if companion.open === 'tab_signin' || companion.open === 'tab'}
    <div class="card notice" data-testid="companion-tab-fallback">
      <p>
        {#if companion.open === 'tab_signin'}
          Open WrenDNS at <code>{homeName}</code> to see {companion.label} here.
        {:else}
          Open WrenDNS at <code>{homeName}</code> over HTTPS to see {companion.label} here.
        {/if}
      </p>
      <p class="muted small">
        {#if companion.open === 'tab_signin'}
          Opening {companion.label} in a new tab signs you in with a one-time WrenDNS handoff.
        {:else}
          Plain-HTTP origins never mint companion sign-in tickets; opening {companion.label} uses its own sign-in.
        {/if}
      </p>
      <button class="primary mt2" onclick={openInNewTab} data-testid="companion-fallback-open">
        Open {companion.label} in a new tab
      </button>
    </div>
  {:else if frameError}
    <div class="card notice warn" role="alert" data-testid="companion-frame-error">
      <p>{frameError}</p>
      <div class="row mt2">
        <button class="primary small" onclick={reloadFrame} data-testid="companion-error-reload">Reload</button>
        <button class="small" onclick={openInNewTab}>Open in new tab</button>
      </div>
    </div>
  {:else if isPassMode && !frameSrc}
    <div class="card notice" data-testid="companion-pass-loading">
      <p class="muted small">Connecting to {companion.label}…</p>
    </div>
  {:else}
    <iframe
      bind:this={iframeEl}
      src={frameSrc}
      sandbox={isPassMode
        ? isHttpsShell
          ? 'allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads'
          : 'allow-scripts allow-forms allow-popups allow-downloads'
        : 'allow-scripts allow-same-origin allow-forms allow-popups allow-downloads'}
      allow="clipboard-write"
      referrerpolicy="no-referrer"
      title={companion.label}
      class="comp-frame"
      data-testid="companion-frame"
      onload={onFrameLoad}
    ></iframe>
  {/if}

  {#if stepUp}
    <div class="comp-modal-backdrop" role="presentation">
      <div
        class="card comp-modal"
        role="dialog"
        aria-modal="true"
        aria-label={`Confirm identity for ${companion.label}`}
        data-testid="companion-step-up-dialog"
      >
        <h3>Confirm it is you</h3>
        <p class="small">
          <strong>{companion.label} says:</strong> “{stepUp.reason}”
        </p>
        {#if stepUp.requireSecondFactor}
          <p class="muted small">This action requires your second factor.</p>
        {/if}
        <form class="stack mt2" onsubmit={submitStepUp}>
          <label class="field">
            Password
            <input
              type="password"
              autocomplete="current-password"
              required
              bind:value={stepPassword}
              data-testid="step-up-password"
            />
          </label>
          <label class="field">
            Authenticator code {stepUp.requireSecondFactor ? '(required)' : '(if enabled)'}
            <input
              inputmode="numeric"
              autocomplete="one-time-code"
              maxlength="6"
              required={stepUp.requireSecondFactor}
              bind:value={stepOtp}
              data-testid="step-up-otp"
            />
          </label>
          <ErrorNote error={stepError} />
          <div class="row">
            <button class="primary" type="submit" disabled={stepBusy} data-testid="step-up-confirm">
              {stepBusy ? 'Checking…' : 'Confirm'}
            </button>
            <button type="button" onclick={cancelStepUp} disabled={stepBusy} data-testid="step-up-cancel">
              Cancel
            </button>
          </div>
        </form>
      </div>
    </div>
  {/if}
</section>
