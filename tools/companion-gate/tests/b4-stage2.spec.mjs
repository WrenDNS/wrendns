// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-906 (T31.26, T31.29; ADR-1121 point 18) — Stage 2 (B4) pass-through browser gate
// tests: BT3, BT4, BT30 (100 MiB blob), BT6, BT11, BT12, BT17, BT18, BT22 (<=4 in flight on S
// and through TCP relay R), BT27 (immutable asset reuse), and BT28 (SVG url(#id) under <base>).
//
// Records per-engine JSONL results to results/b4-<engine>.jsonl.

import { test, expect } from '@playwright/test';
import { appendFileSync, mkdirSync } from 'node:fs';

const CFG = () => JSON.parse(process.env.B4_CONFIG);
const O = () => CFG().origins;

async function readChecks(p) {
  return p.locator('li.check').evaluateAll((ls) =>
    ls.map((l) => ({
      id: l.dataset.id,
      value: JSON.parse(l.dataset.value),
      expected: l.dataset.expected ? JSON.parse(l.dataset.expected) : undefined,
      verdict: l.dataset.verdict,
      text: l.textContent,
    })),
  );
}

async function waitDone(p, timeout = 120_000) {
  await p.locator('#status[data-done="1"]').waitFor({ timeout });
}

function record(browser, info, originTag, checks) {
  mkdirSync('results', { recursive: true });
  appendFileSync(
    `results/b4-${info.project.name}.jsonl`,
    `${JSON.stringify({
      test: info.title,
      origin: originTag,
      engine: info.project.name,
      version: browser.version(),
      checks,
    })}\n`,
  );
  for (const c of checks) {
    if (c.verdict !== 'info') expect.soft(c.verdict, `${originTag} ${c.text}`).toBe('pass');
  }
}

async function runView(page, origin, view, extra = '') {
  await page.goto(`${origin}/?view=${encodeURIComponent(view)}${extra}`);
  await waitDone(page);
  return readChecks(page);
}

test('BT3 CORS null for module scripts, fonts, preflight, and Origin: null refusal on S, XS, R, H', async ({ context, browser }, info) => {
  for (const [tag, origin] of [['S', O().s], ['XS', O().xs], ['R', O().r], ['H', O().h]]) {
    const p = await context.newPage();
    const checks = await runView(p, origin, 'bt3');
    record(browser, info, tag, checks);
    await p.close();
  }
});

test('BT4 and BT30 attachment, blob, and 100 MiB blob download from opaque frame on S', async ({ page, browser }, info) => {
  const checks = await runView(page, O().s, 'bt4');
  const frame = page.frameLocator('iframe');

  // Attachment download
  const [dlAttach] = await Promise.all([
    page.waitForEvent('download'),
    frame.locator('#dl-attach').click(),
  ]);
  checks.push({
    id: 'bt4.attachment_download',
    value: dlAttach.suggestedFilename(),
    expected: 'small.txt',
    verdict: dlAttach.suggestedFilename() === 'small.txt' ? 'pass' : 'differs',
    text: `bt4: attachment filename ${dlAttach.suggestedFilename()}`,
  });

  // Small blob download
  const [dlBlob] = await Promise.all([
    page.waitForEvent('download'),
    frame.locator('#dl-blob').click(),
  ]);
  checks.push({
    id: 'bt4.blob_download',
    value: dlBlob.suggestedFilename(),
    expected: 'blob.txt',
    verdict: dlBlob.suggestedFilename() === 'blob.txt' ? 'pass' : 'differs',
    text: `bt4: blob filename ${dlBlob.suggestedFilename()}`,
  });
  record(browser, info, 'S', checks);

  // BT30: 100 MiB streaming blob download
  const c30 = await runView(page, O().s, 'bt30');
  const [dl100] = await Promise.all([
    page.waitForEvent('download'),
    page.frameLocator('iframe').locator('#dl-100m').click(),
  ]);
  c30.push({
    id: 'bt30.download_100m_triggered',
    value: dl100.suggestedFilename(),
    expected: '100m.bin',
    verdict: dl100.suggestedFilename() === '100m.bin' ? 'pass' : 'differs',
    text: `bt30: 100m filename ${dl100.suggestedFilename()}`,
  });
  record(browser, info, 'S', c30);
});

test('BT6 shell frame-src self and off-companion redirect refusal on S', async ({ page, browser }, info) => {
  const checks = await runView(page, O().s, 'bt6', `&evil=${encodeURIComponent(O().evil)}`);
  record(browser, info, 'S', checks);
});

test('BT11 clipboard write from opaque frame on S (measured per engine)', async ({ page, browser }, info) => {
  await page.goto(`${O().s}/?view=bt11`);
  await page.frameLocator('iframe').locator('#clip-btn').click();
  await waitDone(page);
  record(browser, info, 'S', await readChecks(page));
});

test('BT12 frame-ancestors exact shell origin: shell frames, foreign origin refused', async ({ context, browser }, info) => {
  const p = await context.newPage();
  await p.goto(`${O().s}/?view=bt3`);
  await waitDone(p);
  const prefix = await p.evaluate(() => window.__b4Prefix);
  const target = `${O().s}${prefix}?view=bt28`;

  // Check response CSP from inside browser so host mapping/proxy applies across all 3 engines.
  const csp = await p.evaluate(async (u) => (await fetch(u)).headers.get('content-security-policy') || '', target);
  const hasExact = csp.includes(`frame-ancestors ${O().s}`);

  // Foreign origin attempt to frame target: frame must NOT render the SVG element.
  const evilPage = await context.newPage();
  await evilPage.goto(`${O().evil}/?frame=${encodeURIComponent(target)}`);
  await evilPage.waitForTimeout(1000);
  const evilBody = await evilPage
    .frameLocator('#evil-frame')
    .locator('#r28')
    .count()
    .catch(() => 0);

  record(browser, info, 'S', [
    {
      id: 'bt12.frame_ancestors_exact_shell',
      value: hasExact,
      expected: true,
      verdict: hasExact ? 'pass' : 'differs',
      text: `bt12: CSP frame-ancestors exact=${hasExact}`,
    },
    {
      id: 'bt12.foreign_origin_cannot_frame',
      value: evilBody === 0,
      expected: true,
      verdict: evilBody === 0 ? 'pass' : 'differs',
      text: `bt12: foreign frame element count=${evilBody}`,
    },
  ]);
  await evilPage.close();
  await p.close();
});

test('BT17 dot segments and Location never leave prefix on S', async ({ page, browser }, info) => {
  record(browser, info, 'S', await runView(page, O().s, 'bt17'));
});

test('BT18 escaped about:blank popup origin and COOP opener isolation on S', async ({ page, context, browser }, info) => {
  await page.goto(`${O().s}/?view=bt18`);
  const popupPromise = context.waitForEvent('page', { timeout: 10_000 }).catch(() => null);
  await page.frameLocator('iframe').locator('#open-blank').click();
  const popup = await popupPromise;
  await waitDone(page);
  let popupInfo = { opened: false, origin: null, openerNull: null };
  if (popup) {
    popupInfo = await popup
      .evaluate(() => ({ opened: true, origin: location.origin, openerNull: window.opener === null }))
      .catch(() => ({ opened: true, origin: 'closed', openerNull: true }));
    await popup.close().catch(() => {});
  }
  const frameChecks = await readChecks(page);
  const openerIsolated = popupInfo.opened
    ? popupInfo.openerNull === true
    : frameChecks.some((c) => c.id === 'bt18.escaped_about_blank_origin' && c.value === 'no_window');
  record(browser, info, 'S', [
    {
      id: 'bt18.popup_origin',
      value: popupInfo.origin,
      verdict: 'info',
      text: `bt18: escaped about:blank popup origin=${JSON.stringify(popupInfo.origin)} opened=${popupInfo.opened}`,
    },
    {
      id: 'bt18.coop_opener_isolated',
      value: openerIsolated,
      expected: true,
      verdict: openerIsolated ? 'pass' : 'differs',
      text: `bt18: COOP opener isolated=${openerIsolated}`,
    },
  ]);
});

test('BT22 20 modules, 4 styles, 2 fonts, 10 images with <=4 in flight on S and R (relay)', async ({ context, browser }, info) => {
  for (const [tag, origin] of [['S', O().s], ['R', O().r]]) {
    const p = await context.newPage();
    const checks = await runView(p, origin, 'bt22');
    record(browser, info, tag, checks);
    await p.close();
  }
});

test('BT27 immutable asset reuse within one pass on S (recorded per engine)', async ({ page, browser }, info) => {
  record(browser, info, 'S', await runView(page, O().s, 'bt27'));
});

test('BT28 SVG url(#id) references under <base> in opaque frame on S', async ({ page, browser }, info) => {
  record(browser, info, 'S', await runView(page, O().s, 'bt28'));
});
