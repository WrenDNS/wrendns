// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLU-903, CLU-010, OPS-905, API-901, API-902 (T51.6 stage 4; ADR-1132, ADR-155) —
// browser tests for the Cluster page DHCP column, serving record card, pending removal &
// confirm-by display, promote/remove DHCP impact lines, admin-only guarded actions
// (`dhcp-member-remove-statement`, `dhcp-record-new`), viewer gating, and help topics.
import { expect, test, type Browser, type Page } from '@playwright/test';

test.describe.configure({ mode: 'serial' });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const VIEWER = { user: 'dhcp-clu-vw', pass: 'viewer long password' };

function makeNode(
  nodeId: string,
  site: string,
  opts: {
    role?: string;
    thisNode?: boolean;
    up?: boolean;
    witness?: boolean;
    version?: string;
  } = {},
) {
  return {
    nodeId,
    site,
    role: opts.role ?? 'replica',
    thisNode: opts.thisNode ?? false,
    up: opts.up ?? true,
    eligible: !opts.witness,
    witness: opts.witness ?? false,
    ephemeral: false,
    link: opts.thisNode ? 'self' : 'direct',
    rttMs: opts.thisNode ? null : 2.1,
    lastSeenSecondsAgo: opts.up === false ? 900 : 0,
    configSeq: 12,
    configLag: 0,
    ready: opts.up !== false,
    qps: 42,
    servfailPercent: 0,
    upstreamP90Ms: 4.0,
    version: opts.version ?? '1.1.0',
    uptimeSeconds: 3600,
    restarts: 0,
  };
}

async function mockClusterPage(
  page: Page,
  opts: {
    thisIsReplica?: boolean;
    oldNode?: boolean;
    pendingRemoval?: boolean;
  } = {},
) {
  const nodes = [
    makeNode('node-primary-01', 'site-a', {
      role: 'primary',
      thisNode: !opts.thisIsReplica,
      up: !opts.thisIsReplica,
    }),
    makeNode('node-standby-02', 'site-b', {
      role: 'replica',
      thisNode: !!opts.thisIsReplica,
      up: true,
    }),
    makeNode('node-offline-03', 'site-c', {
      role: 'replica',
      up: false,
      version: opts.oldNode ? '1.0.0' : '1.1.0',
    }),
    makeNode('node-witness-04', 'site-w', {
      role: 'replica',
      witness: true,
      up: true,
    }),
  ];

  await page.route(
    (u) => u.pathname === '/api/v1/cluster',
    (route) =>
      route.fulfill({
        json: {
          enabled: true,
          clusterId: 'clu-dhcp-1',
          name: 'home',
          thisNode: opts.thisIsReplica ? 'node-standby-02' : 'node-primary-01',
          newestConfigSeq: 12,
          healthy: true,
          checks: [],
          events: [],
          conflicts: [],
          authority: 'primary',
          nodes,
          failover: {
            mode: opts.thisIsReplica ? 'manual' : 'auto',
            active: !opts.thisIsReplica,
            voters: 4,
            reachableVoters: 3,
            leaseHeld: !opts.thisIsReplica,
            leaseSecondsLeft: 14,
            votedEpoch: 3,
          },
        },
      }),
  );
  await page.route('**/api/v1/cluster/rollout', (route) =>
    route.fulfill({
      json: { fromPrimary: true, canaries: [], bakeSecs: 300, stable: '1.1.0', stage: 'none', nodes: [] },
    }),
  );
  await page.route('**/api/v1/cluster/versions', (route) =>
    route.fulfill({ json: { items: [], history: 20 } }),
  );
  await page.route('**/api/v1/cluster/compare*', (route) =>
    route.fulfill({ json: { window: '24h', findings: [], nodes: [] } }),
  );
  await page.route('**/api/v1/dhcp/cluster', (route) =>
    route.fulfill({
      json: {
        enabled: true,
        clustered: true,
        ownNodeId: opts.thisIsReplica ? 'node-standby-02' : 'node-primary-01',
        servingRefusedReason:
          'serving DHCP on a cluster with more than one eligible node is refused until T51.7 (replication is active)',
        oldNodes: opts.oldNode ? ['node-offline-03'] : [],
        record: {
          epoch: 3,
          version: 4,
          writer: 'node-primary-01',
          active: 'node-primary-01',
          set: ['node-standby-02', 'node-offline-03'],
          nonserving: [],
          removed: ['node-retired-09'],
          automatic: !opts.thisIsReplica,
          voters: ['node-primary-01', 'node-standby-02', 'node-witness-04'],
          mcltSecs: 900,
          leaseSecs: 86_400,
          pendingRemoval: opts.pendingRemoval
            ? {
                nodeId: 'node-offline-03',
                version: 5,
                waitingFor: ['node-offline-03'],
              }
            : null,
          confirmBy: [
            {
              nodeId: 'node-retired-09',
              endsInSecs: 7200,
              endsUnixSeconds: 1_900_000_000,
            },
          ],
        },
        nodes: [
          {
            nodeId: 'node-primary-01',
            site: 'site-a',
            role: 'active',
            hasRight: true,
            silent: false,
            checked: true,
            current: true,
            settled: true,
            wait: null,
            replicationLagMs: 0,
            removalWaitingAck: false,
            missingCapability: false,
            headsCount: 2,
          },
          {
            nodeId: 'node-standby-02',
            site: 'site-b',
            role: 'standby',
            hasRight: false,
            silent: true,
            checked: false,
            current: false,
            settled: true,
            wait: {
              kind: 'Wl',
              cause: 'older n1.00000001',
              endsInSecs: 86_000,
              endsUnixSeconds: 1_900_000_000,
            },
            replicationLagMs: 320,
            removalWaitingAck: false,
            missingCapability: false,
            headsCount: 1,
          },
          {
            nodeId: 'node-offline-03',
            site: 'site-c',
            role: 'standby',
            hasRight: false,
            silent: true,
            checked: false,
            current: false,
            settled: false,
            wait: null,
            replicationLagMs: 18_500,
            removalWaitingAck: !!opts.pendingRemoval,
            missingCapability: !!opts.oldNode,
            headsCount: 0,
          },
          {
            nodeId: 'node-witness-04',
            site: 'site-w',
            role: 'witness',
            hasRight: false,
            silent: true,
            checked: false,
            current: false,
            settled: false,
            wait: null,
            replicationLagMs: null,
            removalWaitingAck: false,
            missingCapability: false,
            headsCount: 0,
          },
        ],
        electAskRtt: {
          count: 42,
          errors: 0,
          lastMs: 2,
          maxMs: 7,
          avgMs: 3,
          leaseLapses: 0,
        },
      },
    }),
  );
}

async function openCluster(
  browser: Browser,
  who: { user: string; pass: string },
  mock: (page: Page) => Promise<void>,
): Promise<Page> {
  const page = await browser.newPage();
  await mock(page);
  await page.goto('/#/cluster');
  await page.getByLabel('Username', { exact: true }).fill(who.user);
  await page.getByLabel('Password', { exact: true }).fill(who.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByTestId('cluster-health')).toBeVisible({ timeout: 30_000 });
  return page;
}

test.describe('clu_903 Cluster DHCP replication UI', () => {
  test('clu_903 shows DHCP column, serving record, old-node alert, confirm-by, and guarded actions', async ({
    browser,
  }) => {
    let stmtApplied: unknown = null;
    let newRecApplied = false;

    const page = await openCluster(browser, ADMIN, async (p) => {
      await mockClusterPage(p, { oldNode: true, pendingRemoval: true });
      await p.route('**/api/v1/cluster/nodes/node-offline-03*', (route) =>
        route.fulfill({
          json: {
            nodeId: 'node-offline-03',
            site: 'site-c',
            up: false,
            eligible: true,
            witness: false,
            ephemeral: false,
            heldClusterKey: true,
            votersAfter: 3,
            automaticFailoverAfter: true,
            removed: false,
            notes: [
              'DHCP: this node is in the DHCP serving set and unreachable, so ordinary removal will be refused; remove it by statement (DHCP) first (starts Wl), then remove it from the cluster.',
            ],
          },
        }),
      );
      await p.route('**/api/v1/guarded/dhcp-member-remove-statement/preview', (route) =>
        route.fulfill({
          json: {
            previewId: 'pv-rm-stmt-1',
            id: 'dhcp-member-remove-statement',
            mode: 'action',
            nodes: ['node-primary-01'],
            effect: 'Removes `node-offline-03` from DHCP serving record by statement and starts Wl.',
            phrase: 'dhcp-member-remove-statement on node-primary-01',
            weakening: true,
            needsRecentSignIn: false,
            restartRequired: false,
            warnings: ['Only confirm if node-offline-03 is permanently powered off.'],
            checks: [],
          },
        }),
      );
      await p.route('**/api/v1/guarded/dhcp-member-remove-statement', async (route) => {
        stmtApplied = route.request().postDataJSON();
        await route.fulfill({
          json: {
            status: 'applied',
            message: 'Removed node-offline-03 from the DHCP serving set by statement; Wl started.',
          },
        });
      });
      await p.route('**/api/v1/guarded/dhcp-record-new/preview', (route) =>
        route.fulfill({
          json: {
            previewId: 'pv-new-rec-1',
            id: 'dhcp-record-new',
            mode: 'action',
            nodes: ['node-primary-01'],
            effect: 'Starts a brand-new DHCP serving record on node-primary-01 and starts Wl.',
            phrase: 'dhcp-record-new on node-primary-01',
            weakening: true,
            needsRecentSignIn: false,
            restartRequired: false,
            warnings: ['Verify no other node is serving DHCP under an older record.'],
            checks: [],
          },
        }),
      );
      await p.route('**/api/v1/guarded/dhcp-record-new', async (route) => {
        newRecApplied = true;
        await route.fulfill({
          json: {
            status: 'applied',
            message: 'Started a new DHCP serving record; Wl started.',
          },
        });
      });
    });

    try {
      // DHCP column renders per-member role, right, unchecked/behind, wait, lag, ack wait, upgrade badge, witness.
      const rowOf = (site: string) => page.getByTestId('cluster-node').filter({ hasText: site });
      await expect(rowOf('site-a').getByTestId('cluster-node-dhcp')).toContainText('active');
      await expect(rowOf('site-a').getByTestId('cluster-node-dhcp')).toContainText('right');
      await expect(rowOf('site-a').getByTestId('cluster-node-dhcp')).toContainText('checked');
      await expect(rowOf('site-b').getByTestId('cluster-node-dhcp')).toContainText('unchecked');
      await expect(rowOf('site-b').getByTestId('cluster-node-dhcp')).toContainText('behind');
      await expect(rowOf('site-b').getByTestId('cluster-node-dhcp')).toContainText('Wl: older');
      await expect(rowOf('site-c').getByTestId('cluster-node-dhcp')).toContainText('waiting removal ack');
      await expect(rowOf('site-c').getByTestId('cluster-node-dhcp')).toContainText('upgrade needed');
      await expect(rowOf('site-w').getByTestId('cluster-node-dhcp')).toContainText('votes only');

      // Serving record card displays version, old-node alert, refusal reason, pending removal, confirm-by, RTT.
      const card = page.getByTestId('cluster-dhcp-record');
      await expect(card).toContainText('epoch 3, v4');
      await expect(card.getByTestId('dhcp-old-nodes')).toContainText('site-c');
      await expect(card.getByTestId('dhcp-serving-refused')).toContainText('T51.7');
      await expect(card.getByTestId('dhcp-pending-removal')).toContainText('site-c (v5)');
      await expect(card.getByTestId('dhcp-confirm-by')).toContainText('node-retired-09');
      await expect(card).toContainText('avg 3 ms');
      await expect(card).toContainText('0 lapses');

      // Node removal dry-run preview shows the DHCP note and unreachable statement hint.
      await rowOf('site-c').getByTestId('node-remove-open').click();
      await expect(page.getByTestId('node-remove-preview')).toContainText('remove it by statement (DHCP)');
      await expect(page.getByTestId('node-remove-dhcp-statement-hint')).toBeVisible();
      await page.getByTestId('node-remove-form').getByRole('button', { name: 'Cancel' }).click();

      // Guarded removal-by-statement action requires >=10 char statement, previews, and submits phrase.
      const rmBox = card.getByTestId('dhcp-action-remove-statement');
      await rmBox.getByTestId('dhcp-stmt-node').selectOption('node-offline-03');
      await rmBox
        .getByTestId('dhcp-stmt-text')
        .fill('site-c is permanently powered off and will never serve DHCP again');
      await rmBox.getByTestId('guarded-start-dhcp-member-remove-statement').click();
      await expect(rmBox.getByTestId('guarded-preview')).toBeVisible();
      const phrase = (await rmBox.getByTestId('guarded-phrase').innerText()).trim();
      await rmBox.getByTestId('guarded-phrase-input').fill(phrase);
      await rmBox.getByTestId('guarded-apply').click();
      await expect(rmBox.getByTestId('guarded-result')).toContainText(
        'Removed node-offline-03 from the DHCP serving set',
      );
      expect(stmtApplied).toBeTruthy();

      // New-record button is disabled while old nodes exist (CLU-010); verify state.
      await expect(
        card.getByTestId('guarded-start-dhcp-record-new'),
      ).toBeDisabled();
      expect(newRecApplied).toBe(false);
    } finally {
      await page.context().close();
    }
  });

  test('clu_903 shows promote DHCP note, allows new record when upgraded, and hides actions from viewers', async ({
    browser,
  }) => {
    let newRecApplied = false;
    const adminPage = await openCluster(browser, ADMIN, async (p) => {
      await mockClusterPage(p, { thisIsReplica: true, oldNode: false });
      await p.route('**/api/v1/guarded/dhcp-record-new/preview', (route) =>
        route.fulfill({
          json: {
            previewId: 'pv-new-rec-2',
            id: 'dhcp-record-new',
            mode: 'action',
            nodes: ['node-standby-02'],
            effect: 'Starts a brand-new DHCP serving record on node-standby-02 and starts Wl.',
            phrase: 'dhcp-record-new on node-standby-02',
            weakening: true,
            needsRecentSignIn: false,
            restartRequired: false,
            warnings: ['Verify no other node is serving DHCP.'],
            checks: [],
          },
        }),
      );
      await p.route('**/api/v1/guarded/dhcp-record-new', async (route) => {
        newRecApplied = true;
        await route.fulfill({
          json: { status: 'applied', message: 'Started a new DHCP serving record; Wl started.' },
        });
      });
    });

    try {
      // Promote dialog includes DHCP promotion impact line.
      await adminPage.getByRole('button', { name: 'Promote this node…' }).click();
      await expect(adminPage.getByTestId('promote-dhcp-note')).toContainText('short safety wait (W)');

      // New serving record guarded action completes when no old nodes block it.
      const nrBox = adminPage.getByTestId('dhcp-action-new-record');
      await nrBox.getByTestId('guarded-start-dhcp-record-new').click();
      await expect(nrBox.getByTestId('guarded-preview')).toBeVisible();
      const phrase = (await nrBox.getByTestId('guarded-phrase').innerText()).trim();
      await nrBox.getByTestId('guarded-phrase-input').fill(phrase);
      await nrBox.getByTestId('guarded-apply').click();
      await expect(nrBox.getByTestId('guarded-result')).toContainText(
        'Started a new DHCP serving record',
      );
      expect(newRecApplied).toBe(true);
      // Create our own viewer user so this spec never relies on users from earlier specs.
      const csrf = (await (await adminPage.request.get('/api/v1/auth/status')).json()).csrfToken as string;
      const made = await adminPage.request.post('/api/v1/users', {
        headers: { 'x-csrf-token': csrf },
        data: { username: VIEWER.user, password: VIEWER.pass, role: 'viewer' },
      });
      expect([200, 201, 409]).toContain(made.status());
    } finally {
      await adminPage.context().close();
    }

    // Viewer role sees the serving record and DHCP column but NO admin guarded actions.
    const viewerPage = await openCluster(browser, VIEWER, async (p) => {
      await mockClusterPage(p);
    });
    try {
      await expect(viewerPage.getByTestId('cluster-dhcp-record')).toBeVisible();
      await expect(viewerPage.getByTestId('dhcp-cluster-actions')).toHaveCount(0);
    } finally {
      await viewerPage.context().close();
    }
  });
});
