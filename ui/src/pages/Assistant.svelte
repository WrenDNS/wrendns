<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  // REQ: AGT-901, AGT-903, API-913 (T59.3; ADR-1149; design §§6, 7, 10.2, 10.4, 11) — lazy-loaded
  // troubleshooting Assistant page: conversations list, live SSE chat, expandable read lines,
  // question cards with the standing no-password line, verified finding cards, and "What was sent".
  import { api, assistantStreamFetch, type S } from '../lib/api';
  import { consumeSse, substitutePlaceholders } from '../lib/assistant-md';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import SafeMarkdown from '../lib/components/SafeMarkdown.svelte';

  type Summary = S['AssistantConversationSummary'];
  type Detail = S['AssistantConversationDetail'];
  type ChatItem = S['AssistantChatItem'];
  type QuestionView = S['AssistantQuestionView'];
  type FindingView = S['AssistantFindingView'];
  type ReadEntry = S['AssistantReadEntry'];
  type SentView = S['AssistantSentView'];

  let list = $state<S['AssistantConversationList'] | null>(null);
  let showAll = $state(false);
  let activeId = $state<string | null>(null);
  let detail = $state<Detail | null>(null);
  let loadError = $state<unknown>(null);
  let actionError = $state<unknown>(null);

  let creating = $state(false);
  let newModel = $state('claude-sonnet-5-5');
  let newEffort = $state('medium');
  let newPseudo = $state(true);

  let draft = $state('');
  let streaming = $state(false);
  let streamingText = $state('');
  let streamingThinking = $state('');
  let pendingReads = $state<{ toolUseId: string; tool: string; summary: string }[]>([]);
  let abortCtl = $state<AbortController | null>(null);

  let answerSelected = $state<string[]>([]);
  let answerText = $state('');

  let sentOpen = $state(false);
  let sentLoading = $state(false);
  let sentView = $state<SentView | null>(null);
  let sentError = $state<unknown>(null);

  const usd = (n: number | null | undefined) => (n == null ? '—' : `$${n.toFixed(n < 1 ? 4 : 2)}`);
  const fmtJson = (v: unknown) => {
    try {
      return JSON.stringify(v, null, 2);
    } catch {
      return String(v);
    }
  };
  const sub = (text: string) => substitutePlaceholders(text, detail?.placeholders ?? {});

  async function loadList(selectFirst = false) {
    try {
      const res = await api.assistantConversations(showAll);
      list = res;
      if (!creating) {
        newModel = res.defaultModel || 'claude-sonnet-5-5';
        newEffort = res.defaultEffort || 'medium';
        newPseudo = res.defaultPseudonymize;
      }
      loadError = null;
      if (selectFirst && !activeId && res.items.length > 0) {
        await openConv(res.items[0].id);
      } else if (activeId && !res.items.some((c) => c.id === activeId)) {
        activeId = null;
        detail = null;
        sentOpen = false;
        sentView = null;
      }
    } catch (e) {
      loadError = e;
    }
  }

  async function openConv(id: string) {
    stopStream();
    activeId = id;
    actionError = null;
    sentOpen = false;
    sentView = null;
    sentError = null;
    answerSelected = [];
    answerText = '';
    try {
      detail = await api.assistantConversation(id);
    } catch (e) {
      actionError = e;
      detail = null;
    }
  }

  $effect(() => {
    void loadList(true);
    return () => {
      abortCtl?.abort();
    };
  });

  async function toggleAll() {
    showAll = !showAll;
    await loadList(false);
  }

  function startNewForm() {
    creating = true;
    if (list) {
      newModel = list.defaultModel || 'claude-sonnet-5-5';
      newEffort = list.defaultEffort || 'medium';
      newPseudo = list.defaultPseudonymize;
    }
  }

  async function createConv(fromFinding?: string) {
    actionError = null;
    try {
      const created = await api.createAssistantConversation({
        model: newModel,
        effort: newEffort,
        pseudonymize: newPseudo,
        fromFinding: fromFinding ?? null,
      });
      creating = false;
      await loadList(false);
      await openConv(created.id);
    } catch (e) {
      actionError = e;
    }
  }

  async function removeConv(id: string) {
    actionError = null;
    try {
      await api.deleteAssistantConversation(id);
      if (activeId === id) {
        stopStream();
        activeId = null;
        detail = null;
        sentOpen = false;
        sentView = null;
      }
      await loadList(false);
    } catch (e) {
      actionError = e;
    }
  }

  function stopStream() {
    abortCtl?.abort();
    abortCtl = null;
    streaming = false;
    streamingText = '';
    streamingThinking = '';
    pendingReads = [];
  }

  function applyUsage(u: Record<string, unknown>) {
    if (!detail) return;
    if (typeof u.spentUsd === 'number') detail.summary.spentUsd = u.spentUsd;
    if (typeof u.budgetUsd === 'number') detail.summary.budgetUsd = u.budgetUsd;
    if (typeof u.traceCalls === 'number') detail.summary.traceCalls = u.traceCalls;
    if (u.placeholders && typeof u.placeholders === 'object' && !Array.isArray(u.placeholders)) {
      detail.placeholders = u.placeholders as Record<string, string>;
    }
  }

  function handleSseEvent(event: string, data: unknown) {
    if (!detail) return;
    const d = (data && typeof data === 'object' ? data : {}) as Record<string, unknown>;
    const at = Math.floor(Date.now() / 1000);
    if (event === 'text_delta' && typeof d.text === 'string') {
      streamingText += d.text;
    } else if (event === 'thinking_delta' && typeof d.text === 'string') {
      streamingThinking += d.text;
    } else if (event === 'assistant_item') {
      streamingText = '';
      streamingThinking = '';
      detail.items = [...detail.items, data as ChatItem];
    } else if (event === 'read_start' && typeof d.toolUseId === 'string') {
      pendingReads = [
        ...pendingReads,
        {
          toolUseId: d.toolUseId,
          tool: String(d.tool ?? ''),
          summary: String(d.summary ?? ''),
        },
      ];
    } else if (event === 'read_done') {
      const read = data as ReadEntry;
      pendingReads = pendingReads.filter((r) => r.toolUseId !== read.toolUseId);
      detail.items = [...detail.items, { kind: 'read', read, at }];
    } else if (event === 'finding') {
      detail.items = [...detail.items, { kind: 'finding', finding: data as FindingView, at }];
    } else if (event === 'question' && d.question) {
      const question = d.question as QuestionView;
      detail.pendingQuestion = question;
      detail.summary.hasPendingQuestion = true;
      if (typeof d.standingNoPasswordLine === 'string') {
        detail.standingNoPasswordLine = d.standingNoPasswordLine;
      }
      answerSelected = [];
      answerText = '';
      detail.items = [...detail.items, { kind: 'question', question, answered: false, at }];
    } else if (event === 'notice') {
      detail.items = [...detail.items, { kind: 'notice', level: String(d.level ?? 'info'), text: String(d.text ?? ''), at }];
    } else if (event === 'error') {
      if (d.canContinue === true) detail.canContinue = true;
      detail.items = [...detail.items, { kind: 'notice', level: 'warn', text: String(d.text ?? 'Model request failed.'), at }];
    } else if (event === 'usage') {
      applyUsage(d);
    } else if (event === 'done') {
      detail.canContinue = d.canContinue === true;
      if (typeof d.spentUsd === 'number') detail.summary.spentUsd = d.spentUsd;
      if (typeof d.traceCalls === 'number') detail.summary.traceCalls = d.traceCalls;
      streamingText = '';
      streamingThinking = '';
      pendingReads = [];
    }
  }

  async function runStream(path: string, body: unknown, optimisticUserText?: string) {
    if (!detail || streaming) return;
    actionError = null;
    const convId = detail.summary.id;
    const ctl = new AbortController();
    abortCtl = ctl;
    streaming = true;
    streamingText = '';
    streamingThinking = '';
    pendingReads = [];
    if (optimisticUserText) {
      detail.items = [...detail.items, { kind: 'user', text: optimisticUserText, at: Math.floor(Date.now() / 1000) }];
      detail.canContinue = false;
    }
    try {
      const res = await assistantStreamFetch(path, body, ctl.signal);
      await consumeSse(res, handleSseEvent);
      await loadList(false);
    } catch (e) {
      if (!ctl.signal.aborted) {
        actionError = e;
      }
    } finally {
      if (abortCtl === ctl) {
        abortCtl = null;
        streaming = false;
        streamingText = '';
        streamingThinking = '';
        pendingReads = [];
      }
    }
    if (activeId === convId && sentOpen) {
      await fetchSent(convId);
    }
  }

  async function sendMessage(e?: SubmitEvent) {
    e?.preventDefault();
    if (!detail || streaming) return;
    const text = draft.trim();
    if (!text) return;
    draft = '';
    await runStream(`/assistant/conversations/${encodeURIComponent(detail.summary.id)}/messages`, { text }, text);
  }

  async function continueTurn() {
    if (!detail || streaming) return;
    await runStream(`/assistant/conversations/${encodeURIComponent(detail.summary.id)}/messages`, { continueCut: true });
  }

  function toggleOption(q: QuestionView, label: string) {
    if (q.multiple) {
      answerSelected = answerSelected.includes(label)
        ? answerSelected.filter((l) => l !== label)
        : [...answerSelected, label];
    } else {
      answerSelected = [label];
    }
  }

  async function submitAnswer(q: QuestionView) {
    if (!detail || streaming) return;
    const selected = [...answerSelected];
    const text = answerText.trim();
    if (selected.length === 0 && !text) return;
    const summaryText = [...selected, ...(text ? [text] : [])].join(' — ');
    detail.pendingQuestion = undefined;
    detail.summary.hasPendingQuestion = false;
    detail.items = detail.items.map((it) =>
      it.kind === 'question' && it.question.toolUseId === q.toolUseId
        ? { ...it, answered: true, answer_summary: summaryText }
        : it,
    );
    answerSelected = [];
    answerText = '';
    await runStream(`/assistant/conversations/${encodeURIComponent(detail.summary.id)}/answers`, {
      toolUseId: q.toolUseId,
      selected,
      text: text || null,
    });
  }

  async function fetchSent(id: string) {
    sentLoading = true;
    sentError = null;
    try {
      sentView = await api.assistantSent(id);
    } catch (e) {
      sentError = e;
    } finally {
      sentLoading = false;
    }
  }

  async function toggleSent() {
    if (!detail) return;
    sentOpen = !sentOpen;
    if (sentOpen) await fetchSent(detail.summary.id);
  }

  function syncSummary(s: Summary) {
    return `${s.model} · ${usd(s.spentUsd)}`;
  }

  const canInteract = $derived(!!detail && !detail.summary.readOnly);
  const standingLine = $derived(
    detail?.standingNoPasswordLine ||
      list?.standingNoPasswordLine ||
      'Do not enter passwords, API keys, authenticator codes, or recovery codes here.',
  );
  const showComposer = $derived(canInteract && !detail?.pendingQuestion && (list?.canUse ?? true));
</script>

<div class="page">
  <div class="page-head">
    <div class="row">
      <h1>Assistant</h1>
      <HelpButton id="assistant" />
      <HelpButton id="assistant-privacy" />
    </div>
    <div class="row">
      {#if list?.canViewAll}
        <button class="btn" type="button" data-testid="assistant-all-toggle" aria-pressed={showAll} onclick={toggleAll}>
          {showAll ? 'My conversations' : 'All conversations'}
        </button>
      {/if}
      {#if list?.canUse}
        <button class="btn primary" type="button" data-testid="assistant-new" onclick={startNewForm}>
          New conversation
        </button>
      {/if}
    </div>
  </div>

  {#if loadError}
    <ErrorNote error={loadError} />
  {/if}
  {#if actionError}
    <ErrorNote error={actionError} />
  {/if}

  {#if list && list.unavailableReason}
    <div class="notice warn" role="status" data-testid="assistant-unavailable">
      <div>
        <strong>Assistant unavailable.</strong> {list.unavailableReason}
        {#if list.isAdmin}
          <a href="#/settings?tab=assistant">Open Settings → Assistant</a>
        {:else}
          Ask an administrator to configure and turn on the assistant.
        {/if}
      </div>
    </div>
  {/if}

  <div class="assistant-shell">
    <aside class="card assistant-side" aria-label="Conversations">
      {#if creating && list?.canUse}
        <form
          class="new-form"
          data-testid="assistant-create-form"
          onsubmit={(e) => {
            e.preventDefault();
            void createConv();
          }}
        >
          <h3>Start conversation</h3>
          <label class="field">
            <span class="small muted">Model</span>
            <select bind:value={newModel} data-testid="assistant-new-model">
              <option value="claude-sonnet-5-5">Claude Sonnet 5.5</option>
              <option value="claude-opus-5-5">Claude Opus 5.5</option>
            </select>
          </label>
          <label class="field">
            <span class="small muted">Effort</span>
            <select bind:value={newEffort} data-testid="assistant-new-effort">
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
            </select>
          </label>
          <label class="check">
            <input type="checkbox" bind:checked={newPseudo} data-testid="assistant-new-pseudo" />
            <span class="small">Replace device names and addresses with placeholders (set once for this conversation)</span>
          </label>
          <div class="row">
            <button class="btn primary" type="submit" data-testid="assistant-create-submit">Start</button>
            <button class="btn" type="button" onclick={() => (creating = false)}>Cancel</button>
          </div>
        </form>
      {/if}

      <div class="conv-list" data-testid="assistant-list">
        {#if list && list.items.length === 0}
          <p class="small muted">No conversations yet.</p>
        {:else if list}
          {#each list.items as conv (conv.id)}
            <div class="conv-row" class:active={activeId === conv.id}>
              <button type="button" class="conv-pick" data-testid={`assistant-conv-${conv.id}`} onclick={() => openConv(conv.id)}>
                <span class="conv-title">{conv.title}</span>
                <span class="small muted conv-meta">
                  {#if showAll}<span>{conv.username} · </span>{/if}{syncSummary(conv)}
                  {#if conv.readOnly}<span class="badge">Read-only</span>{/if}
                </span>
              </button>
              {#if !conv.readOnly || list.isAdmin}
                <button
                  type="button"
                  class="icon-btn small"
                  aria-label={`Delete conversation ${conv.title}`}
                  data-testid={`assistant-delete-${conv.id}`}
                  onclick={() => removeConv(conv.id)}
                >
                  ×
                </button>
              {/if}
            </div>
          {/each}
        {/if}
      </div>
    </aside>

    <section class="card assistant-main" aria-label="Conversation">
      {#if !detail}
        <p class="muted">Select a conversation or start a new one to troubleshoot DNS, filtering, upstream, or device issues using read-only checks.</p>
      {:else}
        {#if detail.summary.readOnly}
          <div class="notice" role="status" data-testid="assistant-readonly">
            Viewing {detail.summary.username}'s conversation read-only. Only the person who started a conversation can reply or answer questions.
          </div>
        {/if}

        <div class="timeline" data-testid="assistant-timeline">
          {#each detail.items as item}
            {#if item.kind === 'user'}
              <article class="msg msg-user" data-testid="assistant-msg-user">
                <div class="small muted">You</div>
                <p class="plain-text">{item.text}</p>
              </article>
            {:else if item.kind === 'assistantText'}
              <article class="msg msg-reply" data-testid="assistant-msg-reply">
                <div class="row small muted">
                  <span>Assistant · {item.model}</span>
                  {#if item.fallback_from}<span class="badge warn">Fallback from {item.fallback_from}</span>{/if}
                  {#if item.cut_off}<span class="badge warn">Cut off</span>{/if}
                  {#if item.refusal}<span class="badge warn">Declined</span>{/if}
                </div>
                {#if item.thinking}
                  <details class="small muted">
                    <summary>Notes</summary>
                    <pre class="json-box">{sub(item.thinking)}</pre>
                  </details>
                {/if}
                <SafeMarkdown text={item.text} placeholders={detail.placeholders} />
                {#if item.cut_off}
                  <p class="small muted">{sub(item.cut_off)}</p>
                {/if}
              </article>
            {:else if item.kind === 'read'}
              <details class="read-line" data-testid="assistant-read">
                <summary>
                  <span class="badge">{item.read.isError ? 'Error' : 'Read'}</span>
                  <span class="mono small">{sub(item.read.summary)}</span>
                  {#if item.read.truncated}<span class="badge warn">Truncated</span>{/if}
                </summary>
                <div class="read-body">
                  <div class="small muted">Arguments</div>
                  <pre class="json-box">{fmtJson(item.read.input)}</pre>
                  <div class="small muted">Result</div>
                  <pre class="json-box">{fmtJson(item.read.result)}</pre>
                </div>
              </details>
            {:else if item.kind === 'question'}
              <article class="card-inner" data-testid="assistant-question">
                <div class="row small muted">
                  <span class="badge">Question</span>
                  {#if item.answered}<span class="badge ok">Answered</span>{/if}
                </div>
                <p class="plain-text">{sub(item.question.question)}</p>
                {#if item.answered}
                  <p class="small muted">Your answer: {item.answer_summary ?? 'Submitted'}</p>
                {:else if detail.pendingQuestion?.toolUseId === item.question.toolUseId && !detail.summary.readOnly}
                  <div class="q-options">
                    {#each item.question.options as opt}
                      <label class="q-opt">
                        <input
                          type={item.question.multiple ? 'checkbox' : 'radio'}
                          name={`q-${item.question.toolUseId}`}
                          checked={answerSelected.includes(opt.label)}
                          onchange={() => toggleOption(item.question, opt.label)}
                        />
                        <span>
                          <strong>{sub(opt.label)}</strong>
                          {#if opt.description}<span class="small muted"> — {sub(opt.description)}</span>{/if}
                        </span>
                      </label>
                    {/each}
                  </div>
                  <label class="field">
                    <span class="small muted">Other detail (optional)</span>
                    <textarea
                      rows="2"
                      bind:value={answerText}
                      data-testid="assistant-question-free"
                      placeholder="Add context without entering credentials"
                    ></textarea>
                  </label>
                  <p class="small muted no-pw" data-testid="assistant-no-password-line">{standingLine}</p>
                  <div class="row">
                    <button
                      type="button"
                      class="btn primary"
                      data-testid="assistant-question-submit"
                      disabled={streaming || (answerSelected.length === 0 && !answerText.trim())}
                      onclick={() => submitAnswer(item.question)}
                    >
                      Submit answer
                    </button>
                  </div>
                {:else}
                  <ul class="small muted">
                    {#each item.question.options as opt}
                      <li><strong>{sub(opt.label)}</strong>{#if opt.description} — {sub(opt.description)}{/if}</li>
                    {/each}
                  </ul>
                  <p class="small muted no-pw" data-testid="assistant-no-password-line">{standingLine}</p>
                {/if}
              </article>
            {:else if item.kind === 'finding'}
              <article class="card-inner" data-testid="assistant-finding">
                <div class="row">
                  <span class="badge">{item.finding.confidence === 'likely' ? 'Likely cause' : item.finding.confidence === 'possible' ? 'Possible cause' : 'Unknown cause'}</span>
                  {#if item.finding.droppedEvidence > 0}
                    <span class="badge warn" data-testid="assistant-dropped-evidence">
                      {item.finding.droppedEvidence} cited item(s) dropped because no read returned them
                    </span>
                  {/if}
                </div>
                <p class="plain-text"><strong>{sub(item.finding.summary)}</strong></p>
                <p class="plain-text">{sub(item.finding.rootCause)}</p>
                {#if item.finding.evidence.length > 0}
                  <div class="evidence-list">
                    <div class="small muted">Verified evidence</div>
                    {#each item.finding.evidence as ev}
                      <details class="read-line" data-testid="assistant-evidence-item">
                        <summary class="small">
                          <span class="mono">{ev.tool}</span> · item <span class="mono">{ev.item}</span>
                        </summary>
                        <pre class="json-box">{fmtJson(ev.data)}</pre>
                      </details>
                    {/each}
                  </div>
                {/if}
                {#if item.finding.proposals.length > 0}
                  <div class="small">
                    <div class="muted">Suggested checks</div>
                    <ul>
                      {#each item.finding.proposals as prop}
                        <li>{sub(prop)}</li>
                      {/each}
                    </ul>
                  </div>
                {/if}
                {#if canInteract && list?.canUse}
                  <div class="row">
                    <button
                      type="button"
                      class="btn small"
                      data-testid="assistant-from-finding"
                      onclick={() => createConv(detail?.summary.id)}
                    >
                      New conversation from this finding
                    </button>
                  </div>
                {/if}
              </article>
            {:else if item.kind === 'notice'}
              <div class="notice" class:warn={item.level === 'warn'} role="status" data-testid="assistant-notice">
                {sub(item.text)}
              </div>
            {/if}
          {/each}

          {#each pendingReads as r (r.toolUseId)}
            <div class="read-line" data-testid="assistant-read-pending">
              <span class="badge">Reading</span>
              <span class="mono small">{sub(r.summary)}</span>
            </div>
          {/each}

          {#if streaming && (streamingText || streamingThinking)}
            <article class="msg msg-reply" data-testid="assistant-streaming">
              <div class="small muted">Assistant (writing)</div>
              {#if streamingThinking}
                <pre class="json-box small muted">{sub(streamingThinking)}</pre>
              {/if}
              {#if streamingText}
                <SafeMarkdown text={streamingText} placeholders={detail.placeholders} />
              {/if}
            </article>
          {/if}
        </div>

        {#if streaming}
          <div class="row">
            <button type="button" class="btn" data-testid="assistant-stop" onclick={stopStream}>Stop</button>
          </div>
        {:else if detail.canContinue && canInteract}
          <div class="row">
            <button type="button" class="btn primary" data-testid="assistant-continue" onclick={continueTurn}>Continue</button>
          </div>
        {/if}

        {#if showComposer}
          <form class="composer" onsubmit={sendMessage}>
            <textarea
              rows="3"
              bind:value={draft}
              disabled={streaming}
              data-testid="assistant-input"
              placeholder="Describe the DNS, filtering, or device problem"
            ></textarea>
            <div class="row composer-foot">
              <span class="small muted">{standingLine}</span>
              <button type="submit" class="btn primary" disabled={streaming || !draft.trim()} data-testid="assistant-send">
                Send
              </button>
            </div>
          </form>
        {/if}

        <footer class="assistant-footer small muted" data-testid="assistant-footer">
          <span>{detail.summary.model} · {detail.summary.effort} effort · placeholders {detail.summary.pseudonymize ? 'on' : 'off'}</span>
          <span>Conversation {usd(detail.summary.spentUsd)} of {usd(detail.summary.budgetUsd)} · Today {usd(detail.todaySpentUsd)}{detail.dailyBudgetUsd != null ? ` of ${usd(detail.dailyBudgetUsd)}` : ''} · Trace {detail.summary.traceCalls}/5</span>
          <button type="button" class="btn small" data-testid="assistant-sent-btn" onclick={toggleSent}>
            {sentOpen ? 'Hide what was sent' : 'What was sent'}
          </button>
        </footer>

        {#if sentOpen}
          <section class="card-inner" data-testid="assistant-sent-panel">
            <h3>What was sent</h3>
            {#if sentLoading}
              <p class="small muted">Loading call log.</p>
            {:else if sentError}
              <ErrorNote error={sentError} />
            {:else if sentView}
              <p class="small muted">
                Prefix hash <code class="mono">{sentView.prefixHash}</code> · Placeholders {sentView.pseudonymize ? 'on' : 'off'} · Total {usd(sentView.totalCostUsd)}
              </p>
              {#if sentView.calls.length === 0}
                <p class="small muted">No model calls yet.</p>
              {:else}
                {#each sentView.calls as c (c.callIndex)}
                  <details class="read-line" data-testid="assistant-sent-call">
                    <summary class="small">
                      Call {c.callIndex + 1} · {c.model} ({c.effort}) · {c.inputTokens} in / {c.outputTokens} out · {usd(c.costUsd)}
                      {#if c.stopReason}<span class="badge">{c.stopReason}</span>{/if}
                      {#if c.unknownModelPriced}<span class="badge warn">Priced at ceiling</span>{/if}
                    </summary>
                    <div class="read-body">
                      <div class="small muted">Messages sent (prefix hash {c.prefixHash})</div>
                      <pre class="json-box">{fmtJson(c.messages)}</pre>
                      <div class="small muted">Response</div>
                      <pre class="json-box">{fmtJson(c.response)}</pre>
                    </div>
                  </details>
                {/each}
              {/if}
            {/if}
          </section>
        {/if}
      {/if}
    </section>
  </div>
</div>

<style>
  .assistant-shell {
    display: grid;
    grid-template-columns: minmax(220px, 280px) minmax(0, 1fr);
    gap: var(--gap);
    align-items: start;
  }
  @media (max-width: 820px) {
    .assistant-shell {
      grid-template-columns: 1fr;
    }
  }
  .assistant-side {
    display: grid;
    gap: 12px;
  }
  .new-form {
    display: grid;
    gap: 8px;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border);
  }
  .field {
    display: grid;
    gap: 4px;
  }
  .check {
    display: flex;
    gap: 8px;
    align-items: flex-start;
  }
  .conv-list {
    display: grid;
    gap: 6px;
  }
  .conv-row {
    display: flex;
    align-items: center;
    gap: 4px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 4px;
  }
  .conv-row.active {
    background: var(--nav-current-bg);
    border-color: var(--accent);
  }
  .conv-pick {
    flex: 1;
    min-width: 0;
    background: transparent;
    border: 0;
    color: var(--text);
    text-align: left;
    cursor: pointer;
    display: grid;
    gap: 2px;
    padding: 4px;
  }
  .conv-title {
    font-weight: 500;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .conv-meta {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    align-items: center;
  }
  .assistant-main {
    display: grid;
    gap: 12px;
    min-width: 0;
  }
  .timeline {
    display: grid;
    gap: 10px;
  }
  .msg {
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 10px 12px;
    display: grid;
    gap: 6px;
  }
  .msg-user {
    background: var(--surface-2);
  }
  .plain-text {
    margin: 0;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
  .card-inner {
    border: 1px solid var(--border-strong);
    border-radius: var(--radius);
    padding: 12px;
    display: grid;
    gap: 8px;
    background: var(--surface);
  }
  .read-line {
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 6px 10px;
    background: var(--surface-2);
  }
  .read-line summary {
    cursor: pointer;
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    align-items: center;
  }
  .read-body {
    display: grid;
    gap: 6px;
    margin-top: 8px;
  }
  .json-box {
    margin: 0;
    max-height: 260px;
    overflow: auto;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 8px;
    font-family: var(--mono);
    font-size: var(--type-mono-size);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
  .q-options {
    display: grid;
    gap: 6px;
  }
  .q-opt {
    display: flex;
    gap: 8px;
    align-items: flex-start;
  }
  .no-pw {
    margin: 0;
  }
  .evidence-list {
    display: grid;
    gap: 6px;
  }
  .composer {
    display: grid;
    gap: 8px;
    border-top: 1px solid var(--border);
    padding-top: 10px;
  }
  .composer textarea,
  .card-inner textarea {
    width: 100%;
    font: inherit;
    color: var(--text);
    background: var(--surface);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius);
    padding: 8px;
    resize: vertical;
  }
  .composer-foot {
    justify-content: space-between;
  }
  .assistant-footer {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    justify-content: space-between;
    border-top: 1px solid var(--border);
    padding-top: 10px;
  }
</style>
