// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: API-005 — one way to open again the page that is already shown, so that it asks for its data anew.
import { expect, type Page } from '@playwright/test';

/**
 * Leaves the page shown now, waits until another one is there, then opens `to` (`/#/clients?tab=devices`).
 *
 * For a test that changed what the server answers and returns to the page already shown: the app keeps a
 * page, with its data, while the address names the same one. Two `goto`s in a row are not enough. They only
 * change the hash, and the app reads the address when it gets to the event: on a busy machine it handles
 * both changes at once, sees the address it had, and keeps the old data.
 */
export async function reopen(page: Page, to: string): Promise<void> {
  // The dashboard, or the query log for a test of the dashboard itself.
  const [away, title] = /^\/#\/(\?|$)/.test(to) ? ['/#/queries', 'Query log'] : ['/#/', 'Dashboard'];
  await page.goto(away);
  await expect(page.getByRole('main').getByRole('heading', { level: 1, name: title }), 'the page was left').toBeVisible();
  await page.goto(to);
}
