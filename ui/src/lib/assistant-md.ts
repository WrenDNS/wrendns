// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: AGT-901, AGT-903 (T59.3 AC7; ADR-1149; design §§7.3, 10.2, 10.4) — safe Markdown parser
// with post-parse placeholder substitution (never HTML, never images, autolinking off, fixed UI
// route allowlist only) and SSE frame consumer for the lazy Assistant page.

export type MdInline =
  | { kind: 'text'; text: string }
  | { kind: 'code'; text: string }
  | { kind: 'strong'; children: MdInline[] }
  | { kind: 'em'; children: MdInline[] }
  | { kind: 'link'; text: string; href: string };

export type MdBlock =
  | { kind: 'p'; inlines: MdInline[] }
  | { kind: 'heading'; level: 3 | 4; inlines: MdInline[] }
  | { kind: 'ul'; items: MdInline[][] }
  | { kind: 'ol'; items: MdInline[][] }
  | { kind: 'code'; text: string };

const PLACEHOLDER_RE = /\b(?:LOCAL_DOMAIN|DEVICE|ADDR|MAC|USER)_\d+\b/g;
const PLACEHOLDER_TEST_RE = /\b(?:LOCAL_DOMAIN|DEVICE|ADDR|MAC|USER)_\d+\b/;

const ALLOWED_UI_PATHS = new Set([
  '/',
  '/traffic',
  '/map',
  '/world',
  '/heatmap',
  '/flow',
  '/queries',
  '/analyze',
  '/explain',
  '/anomalies',
  '/assistant',
  '/clients',
  '/networks',
  '/dhcp',
  '/network-inventory',
  '/cmdb',
  '/locations',
  '/groups',
  '/routers',
  '/lists',
  '/rules',
  '/upstreams',
  '/local-dns',
  '/cluster',
  '/alerts',
  '/agent-changes',
  '/cache',
  '/settings',
]);

/** Single-pass placeholder substitution with own-property lookup (never double-substitutes). */
export function substitutePlaceholders(text: string, placeholders: Record<string, string>): string {
  if (!text) return '';
  return text.replace(PLACEHOLDER_RE, (m) =>
    Object.prototype.hasOwnProperty.call(placeholders, m) ? placeholders[m] : m,
  );
}

/** True only for a fixed allowlist of this UI's own hash routes with no placeholder or traversal. */
export function isAllowedUiRoute(url: string): boolean {
  if (!url.startsWith('#/')) return false;
  if (/[\s\u0000-\u001f\u007f\\]/.test(url)) return false;
  if (url.includes('..')) return false;
  if (PLACEHOLDER_TEST_RE.test(url)) return false;
  const path = url.slice(1).split('?', 1)[0];
  return ALLOWED_UI_PATHS.has(path);
}

function parseInlines(raw: string): MdInline[] {
  const out: MdInline[] = [];
  let i = 0;
  let buf = '';
  const flush = () => {
    if (buf) {
      out.push({ kind: 'text', text: buf });
      buf = '';
    }
  };

  while (i < raw.length) {
    const ch = raw[i];
    // Inline code span.
    if (ch === '`') {
      const end = raw.indexOf('`', i + 1);
      if (end > i + 1) {
        flush();
        out.push({ kind: 'code', text: raw.slice(i + 1, end) });
        i = end + 1;
        continue;
      }
    }
    // Markdown image: always keep as literal plain text (never <img>, never <a>).
    if (ch === '!' && raw[i + 1] === '[') {
      const closeBracket = raw.indexOf(']', i + 2);
      if (closeBracket !== -1 && raw[closeBracket + 1] === '(') {
        const closeParen = raw.indexOf(')', closeBracket + 2);
        if (closeParen !== -1) {
          buf += raw.slice(i, closeParen + 1);
          i = closeParen + 1;
          continue;
        }
      }
    }
    // Markdown link: live only for allowlisted in-app hash routes.
    if (ch === '[') {
      const closeBracket = raw.indexOf(']', i + 1);
      if (closeBracket !== -1 && raw[closeBracket + 1] === '(') {
        const closeParen = raw.indexOf(')', closeBracket + 2);
        if (closeParen !== -1) {
          const label = raw.slice(i + 1, closeBracket);
          const url = raw.slice(closeBracket + 2, closeParen).trim();
          flush();
          if (isAllowedUiRoute(url)) {
            out.push({ kind: 'link', text: label, href: url });
          } else {
            out.push({ kind: 'text', text: `${label} (${url})` });
          }
          i = closeParen + 1;
          continue;
        }
      }
    }
    // Strong emphasis (**...**).
    if (ch === '*' && raw[i + 1] === '*') {
      const end = raw.indexOf('**', i + 2);
      if (end > i + 2) {
        flush();
        out.push({ kind: 'strong', children: parseInlines(raw.slice(i + 2, end)) });
        i = end + 2;
        continue;
      }
    }
    // Emphasis (*...*).
    if (ch === '*' && raw[i + 1] !== '*') {
      const end = raw.indexOf('*', i + 1);
      if (end > i + 1) {
        flush();
        out.push({ kind: 'em', children: parseInlines(raw.slice(i + 1, end)) });
        i = end + 1;
        continue;
      }
    }
    buf += ch;
    i += 1;
  }
  flush();
  return out;
}

function subInlines(inlines: MdInline[], placeholders: Record<string, string>): MdInline[] {
  return inlines.map((tok): MdInline => {
    switch (tok.kind) {
      case 'text':
        return { kind: 'text', text: substitutePlaceholders(tok.text, placeholders) };
      case 'code':
        return { kind: 'code', text: substitutePlaceholders(tok.text, placeholders) };
      case 'link':
        return { kind: 'link', text: substitutePlaceholders(tok.text, placeholders), href: tok.href };
      case 'strong':
        return { kind: 'strong', children: subInlines(tok.children, placeholders) };
      case 'em':
        return { kind: 'em', children: subInlines(tok.children, placeholders) };
    }
  });
}

/**
 * Parses limited Markdown into structured blocks, then substitutes placeholders strictly on leaf
 * text nodes (never on hrefs and never re-parsed), so hostile device names can never become markup.
 */
export function parseSafeMarkdown(raw: string, placeholders: Record<string, string>): MdBlock[] {
  const lines = raw.replace(/\r\n?/g, '\n').split('\n');
  const blocks: MdBlock[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i += 1;
      continue;
    }
    // Fenced code block.
    if (/^\s*```/.test(line)) {
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !/^\s*```/.test(lines[i])) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1;
      blocks.push({ kind: 'code', text: substitutePlaceholders(codeLines.join('\n'), placeholders) });
      continue;
    }
    // Heading (capped to h4/h5 semantics inside chat).
    const h = /^(#{1,6})\s+(.*)$/.exec(line);
    if (h) {
      const level: 3 | 4 = h[1].length <= 2 ? 3 : 4;
      blocks.push({ kind: 'heading', level, inlines: subInlines(parseInlines(h[2]), placeholders) });
      i += 1;
      continue;
    }
    // Unordered list.
    if (/^\s*[-*]\s+/.test(line)) {
      const items: MdInline[][] = [];
      while (i < lines.length) {
        const m = /^\s*[-*]\s+(.*)$/.exec(lines[i]);
        if (!m) break;
        items.push(subInlines(parseInlines(m[1]), placeholders));
        i += 1;
      }
      blocks.push({ kind: 'ul', items });
      continue;
    }
    // Ordered list.
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: MdInline[][] = [];
      while (i < lines.length) {
        const m = /^\s*\d+\.\s+(.*)$/.exec(lines[i]);
        if (!m) break;
        items.push(subInlines(parseInlines(m[1]), placeholders));
        i += 1;
      }
      blocks.push({ kind: 'ol', items });
      continue;
    }
    // Paragraph.
    const para: string[] = [line];
    i += 1;
    while (
      i < lines.length &&
      lines[i].trim() !== '' &&
      !/^\s*```/.test(lines[i]) &&
      !/^#{1,6}\s+/.test(lines[i]) &&
      !/^\s*[-*]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i])
    ) {
      para.push(lines[i]);
      i += 1;
    }
    blocks.push({ kind: 'p', inlines: subInlines(parseInlines(para.join('\n')), placeholders) });
  }
  return blocks;
}

/** Reads an SSE `Response` stream and invokes `onEvent` for each non-ping event frame. */
export async function consumeSse(res: Response, onEvent: (event: string, data: unknown) => void): Promise<void> {
  if (!res.body) return;
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buf = '';
  const dispatch = (frame: string) => {
    let event = '';
    const dataLines: string[] = [];
    for (const line of frame.split('\n')) {
      if (line.startsWith('event:')) event = line.slice(6).trim();
      else if (line.startsWith('data:')) dataLines.push(line.slice(5).trimStart());
    }
    if (!event || event === 'ping') return;
    const raw = dataLines.join('\n');
    let parsed: unknown = raw;
    try {
      parsed = raw ? JSON.parse(raw) : null;
    } catch {
      parsed = raw;
    }
    onEvent(event, parsed);
  };
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true }).replace(/\r\n?/g, '\n');
      let sep: number;
      while ((sep = buf.indexOf('\n\n')) !== -1) {
        const frame = buf.slice(0, sep);
        buf = buf.slice(sep + 2);
        if (frame.trim()) dispatch(frame);
      }
    }
    buf += dec.decode().replace(/\r\n?/g, '\n');
    if (buf.trim()) dispatch(buf);
  } finally {
    reader.releaseLock();
  }
}
