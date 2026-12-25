// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OPS-905, CLU-903, API-902 (T51.3 stage 3, ADR-1132, ADR-956) — browser tests for the
// guarded DHCP controls: switch-on preview refusal naming an overlapping UniFi network and
// successful switch-on, lease store restored action, early end of Wl listing seen addresses, and
// viewer role gating (viewers see no write controls).
import { expect, test, type Browser, type Page } from '@playwright/test';

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const VIEWER = { user: 'viewer1', pass: 'another long password' };

async function signedIn(
  browser: Browser,
  who: { user: string; pass: string },
  mock: (page: Page) => Promise<void>,
): Promise<Page> {
  const page = await browser.newPage();
  await mock(page);
  await page.goto('/#/dhcp');
  await page.getByLabel('Username', { exact: true }).fill(who.user);
  await page.getByLabel('Password', { exact: true }).fill(who.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByTestId('dhcp-page')).toBeVisible({ timeout: 30_000 });
  return page;
}

function mockBaseDhcp(
  page: Page,
  opts: { waitingWl?: boolean; serving?: boolean } = {},
) {
  return Promise.all([
    page.route('**/api/v1/dhcp/pools', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          enabled: true,
          eligibleNodes: [],
          switchesSetByFile: false,
          items: [
            {
              pool: {
                name: 'lan',
                network: '192.0.2.0/24',
                range_start: '192.0.2.100',
                range_end: '192.0.2.199',
                router: '192.0.2.1',
                lease_time_secs: 86400,
                mclt_secs: 900,
                listen_only_min_secs: 600,
              },
              source: 'api',
              setByFile: false,
            },
          ],
        }),
      });
    }),
    page.route('**/api/v1/dhcp/reservations', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ items: [] }),
      });
    }),
    page.route('**/api/v1/dhcp/leases', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ items: [] }),
      });
    }),
    page.route('**/api/v1/dhcp/status', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          enabled: true,
          privacyLevel: 0,
          pools: [
            {
              pool: 'lan',
              state: opts.serving ? 'serving' : 'listen_only',
              rangeStart: '192.0.2.100',
              rangeEnd: '192.0.2.199',
              active: 3,
              total: 100,
              activeNode: 'node-a',
              wait: opts.waitingWl
                ? {
                    kind: 'Wl',
                    cause: 'store restored',
                    endsInSecs: 86_000,
                    endsUnixSeconds: 1_900_000_000,
                  }
                : null,
              askedUnanswered: 2,
              renewedInWait: opts.waitingWl ? 4 : 0,
              serversSeen: [],
              conflicts: 1,
              listenOnlySecs: 700,
              heldBack: opts.serving ? null : 'unifi_overlap',
              unifiUnreadable: false,
            },
          ],
        }),
      });
    }),
    page.route('**/api/v1/dhcp/observations', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          privacyLevel: 0,
          rowsHidden: false,
          serversCount: 0,
          conflictsCount: 1,
          claimsCount: 1,
          serversSeen: [],
          conflicts: [
            {
              pool: 'lan',
              ip: '192.0.2.105',
              source: 'neighbour',
              mac: '02:00:00:00:00:55',
              lastSeenSecsAgo: 15,
            },
          ],
          claims: [
            {
              pool: 'lan',
              ip: '192.0.2.110',
              client: '02:00:00:00:00:60',
              kind: 'rebinding',
              lastSeenSecsAgo: 10,
            },
          ],
          wouldHaveDone: [],
          routerOverlaps: [
            {
              pool: 'lan',
              router: 'udm',
              network: 'Default',
              rangeStart: '192.0.2.100',
              rangeEnd: '192.0.2.250',
            },
          ],
          unifiUnreadable: false,
        }),
      });
    }),
  ]);
}

test.describe('ops_905 DHCP guarded controls', () => {
  test('ops_905 guarded switch-on preview refusal names UniFi network and succeeds when clear', async ({
    browser,
  }) => {
    let refusedOnce = true;
    const page = await signedIn(browser, ADMIN, async (p) => {
      await mockBaseDhcp(p);
      await p.route('**/api/v1/guarded/dhcp-serve/preview', async (route) => {
        if (refusedOnce) {
          refusedOnce = false;
          await route.fulfill({
            status: 400,
            contentType: 'application/problem+json',
            body: JSON.stringify({
              code: 'invalid_config',
              title: 'Invalid configuration',
              detail:
                'DHCP serving refused: pool `lan` overlaps UniFi router `udm` network `Default` DHCP range (192.0.2.100–192.0.2.250)',
            }),
          });
          return;
        }
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            previewId: 'pv-dhcp-serve-1',
            id: 'dhcp-serve',
            mode: 'immediate',
            nodes: ['node-a'],
            effect: 'Enables DHCPv4 serving on node-a for 1 pool(s). Single-node mode (section 1.1).',
            phrase: 'dhcp-serve on node-a',
            weakening: true,
            needsRecentSignIn: false,
            restartRequired: false,
            warnings: [
              'Pool addresses already seen during listen-only: 192.0.2.105, 192.0.2.110.',
              'Static devices must be outside the configured pool range.',
            ],
            checks: [{ name: 'unifi_overlap', ok: true, detail: 'No overlap.' }],
          }),
        });
      });
      await p.route('**/api/v1/guarded/dhcp-serve', async (route) => {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            status: 'applied',
            message: 'DHCPv4 serving enabled on node-a.',
          }),
        });
      });
    });
    try {
      const box = page.getByTestId('dhcp-switch-on');
      await expect(box).toBeVisible();
      // First press: preview refuses and names the overlapping UniFi network `Default`.
      await box.getByTestId('guarded-start-dhcp-serve').click();
      await expect(box).toContainText('Default');
      await expect(box).toContainText('192.0.2.100');

      // Second press (once overlap is cleared): preview shows seen addresses, static warning, phrase.
      await box.getByTestId('guarded-start-dhcp-serve').click();
      await expect(box.getByTestId('guarded-preview')).toBeVisible();
      await expect(box.getByTestId('guarded-preview')).toContainText('192.0.2.105');
      await expect(box.getByTestId('guarded-preview')).toContainText('Static devices');
      const phrase = (await box.getByTestId('guarded-phrase').innerText()).trim();
      await box.getByTestId('guarded-phrase-input').fill(phrase);
      await box.getByTestId('guarded-apply').click();
      await expect(box.getByTestId('guarded-result')).toContainText('DHCPv4 serving enabled');
    } finally {
      await page.context().close();
    }
  });

  // REQ: OPS-908, API-902 (T52.5) — "Check now" asks once per press, and the switch-on is guarded:
  // preview, typed phrase, then the card says that the node answers.
  test('ops_908 DHCPv6 answers: check now, then the guarded switch-on', async ({ browser }) => {
    let serving = false;
    let checks = 0;
    const page = await signedIn(browser, ADMIN, async (p) => {
      await mockBaseDhcp(p);
      await p.route('**/api/v1/dhcp/status', (route) =>
        route.fulfill({
          json: {
            enabled: false,
            privacyLevel: 0,
            pools: [],
            v6: {
              enabled: true,
              state: serving ? 'answering' : 'listen_only',
              serve: serving,
              answered: serving ? 3 : 0,
              unanswered: {},
              listenOnlySecs: 700,
              links: [{ name: 'eth0', listening: true, routerFlag: 'set', dns: ['fd00::53'] }],
              messages: {},
              serversSeenCount: 0,
              serversSeen: [],
            },
          },
        }),
      );
      await p.route('**/api/v1/dhcp/v6/check', (route) => {
        checks += 1;
        return route.fulfill({ json: { servers: [] } });
      });
      await p.route('**/api/v1/guarded/dhcp-v6-serve/preview', (route) =>
        route.fulfill({
          json: {
            previewId: 'pv-v6-1',
            id: 'dhcp-v6-serve',
            mode: 'immediate',
            nodes: ['node-a'],
            effect: 'node-a answers DHCPv6 information requests. Devices that ask get these DNS servers: eth0: fd00::53.',
            phrase: 'dhcp-v6-serve on node-a',
            weakening: true,
            needsRecentSignIn: false,
            restartRequired: false,
            warnings: [],
            checks: [],
          },
        }),
      );
      await p.route('**/api/v1/guarded/dhcp-v6-serve', (route) => {
        expect(route.request().postDataJSON()).toMatchObject({ value: { serve: true }, confirm: 'dhcp-v6-serve on node-a' });
        serving = true;
        return route.fulfill({ json: { status: 'applied', message: 'DHCPv6 answers on.' } });
      });
    });
    try {
      const card = page.getByTestId('dhcp-v6-card');
      await card.getByTestId('dhcp-v6-check').click();
      await expect(card.getByTestId('dhcp-v6-check-result')).toContainText('No other DHCPv6 server answered');
      expect(checks).toBe(1);
      await card.getByTestId('guarded-start-dhcp-v6-serve').click();
      await expect(card.getByTestId('guarded-preview')).toContainText('fd00::53');
      await card.getByTestId('guarded-phrase-input').fill('dhcp-v6-serve on node-a');
      await card.getByTestId('guarded-apply').click();
      await expect(card.getByTestId('dhcp-v6-state')).toHaveText('answering');
      await expect(card.getByTestId('dhcp-v6-answered')).toContainText('3 device questions answered');
      await expect(card.getByRole('button', { name: 'Switch DHCPv6 answers off' })).toBeVisible();
      expect(checks).toBe(1);
    } finally {
      await page.context().close();
    }
  });

  test('clu_903 lease store restored guarded action completes with typed phrase', async ({
    browser,
  }) => {
    const page = await signedIn(browser, ADMIN, async (p) => {
      await mockBaseDhcp(p);
      await p.route('**/api/v1/guarded/dhcp-store-restored/preview', async (route) => {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            previewId: 'pv-restored-1',
            id: 'dhcp-store-restored',
            mode: 'action',
            nodes: ['node-a'],
            effect: "Marks node-a's DHCP lease store as restored and starts Wl.",
            phrase: 'dhcp-store-restored on node-a',
            weakening: false,
            needsRecentSignIn: false,
            restartRequired: false,
            warnings: ['Use this after restoring a backup.'],
            checks: [],
          }),
        });
      });
      await p.route('**/api/v1/guarded/dhcp-store-restored', async (route) => {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            status: 'applied',
            message: 'Marked DHCP lease store restored on node-a; long safety wait (Wl) started.',
          }),
        });
      });
    });
    try {
      const box = page.getByTestId('dhcp-action-restored');
      await box.getByTestId('guarded-start-dhcp-store-restored').click();
      await expect(box.getByTestId('guarded-preview')).toBeVisible();
      const phrase = (await box.getByTestId('guarded-phrase').innerText()).trim();
      await box.getByTestId('guarded-phrase-input').fill(phrase);
      await box.getByTestId('guarded-apply').click();
      await expect(box.getByTestId('guarded-result')).toContainText('long safety wait (Wl) started');
    } finally {
      await page.context().close();
    }
  });

  test('clu_903 end of Wl guarded action lists seen and renewed addresses', async ({ browser }) => {
    const page = await signedIn(browser, ADMIN, async (p) => {
      await mockBaseDhcp(p, { waitingWl: true });
      await p.route('**/api/v1/guarded/dhcp-wait-end/preview', async (route) => {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            previewId: 'pv-wait-end-1',
            id: 'dhcp-wait-end',
            mode: 'action',
            nodes: ['node-a'],
            effect:
              'Ends the long safety wait (Wl) early on node-a for pool(s): lan. Addresses seen during wait: 192.0.2.105, 192.0.2.110. Clients renewed during wait: 4.',
            phrase: 'dhcp-wait-end on node-a',
            weakening: true,
            needsRecentSignIn: false,
            restartRequired: false,
            warnings: [
              'Confirming this action states that this node lease store was not restored from an older copy.',
            ],
            checks: [],
          }),
        });
      });
      await p.route('**/api/v1/guarded/dhcp-wait-end', async (route) => {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            status: 'applied',
            message: 'Ended DHCP long safety wait (Wl) early on node-a.',
          }),
        });
      });
    });
    try {
      const box = page.getByTestId('dhcp-action-wait-end');
      await expect(box).toBeVisible();
      await expect(box.getByTestId('dhcp-wait-renewed-total')).toHaveText('4');
      await expect(box.getByTestId('dhcp-wait-seen-addresses')).toContainText('192.0.2.105');
      await expect(box.getByTestId('dhcp-wait-seen-addresses')).toContainText('192.0.2.110');

      await box.getByTestId('guarded-start-dhcp-wait-end').click();
      await expect(box.getByTestId('guarded-preview')).toContainText('192.0.2.110');
      const phrase = (await box.getByTestId('guarded-phrase').innerText()).trim();
      await box.getByTestId('guarded-phrase-input').fill(phrase);
      await box.getByTestId('guarded-apply').click();
      await expect(box.getByTestId('guarded-result')).toContainText('Ended DHCP long safety wait');
    } finally {
      await page.context().close();
    }
  });

  test('ops_905 viewer sees no guarded write control on DHCP page', async ({ browser }) => {
    const page = await signedIn(browser, VIEWER, async (p) => {
      await mockBaseDhcp(p, { waitingWl: true });
    });
    try {
      await expect(page.getByTestId('dhcp-pool-card')).toHaveCount(1);
      await expect(page.getByTestId('dhcp-add-pool')).toHaveCount(0);
      await expect(page.getByTestId('dhcp-admin-controls')).toHaveCount(0);
      await expect(page.getByTestId('dhcp-switch-on')).toHaveCount(0);
      await expect(page.getByTestId('dhcp-check-now')).toHaveCount(0);
      await expect(page.getByTestId('dhcp-typed-actions')).toHaveCount(0);
    } finally {
      await page.context().close();
    }
  });
});
