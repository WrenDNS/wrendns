// REQ: API-016, OBS-010, OBS-006 (T23.11, ADR-903 §7, ADR-984) — Settings → Telemetry: event sinks and
// the OTLP export made in the UI and applied without a restart. Runs against the suite's own server
// (after 1-ui.spec.ts, which creates the admin): nothing listens at the addresses used, which is
// the point — a sink to a dead collector is stored, shown running and counted, and DNS is untouched.
import { expect, test, type Browser, type Page } from '@playwright/test';

const ADMIN = { user: 'admin', pass: 'correct horse battery' };

async function signIn(browser: Browser, user: { user: string; pass: string }): Promise<Page> {
  const page = await browser.newPage();
  await page.goto('/#/settings?tab=telemetry');
  await page.getByLabel('Username', { exact: true }).fill(user.user);
  await page.getByLabel('Password', { exact: true }).fill(user.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByTestId('telemetry-tab')).toBeVisible({ timeout: 30_000 });
  return page;
}

const csrfOf = async (page: Page) => (await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string;

test.describe('api_016 telemetry in the UI', () => {
  test.describe.configure({ mode: 'serial' });

  test('api_016 add a sink from the UI', async ({ browser }) => {
    const page = await signIn(browser, ADMIN);
    try {
      await page.getByRole('button', { name: 'Add sink' }).click();
      await page.getByRole('textbox', { name: 'Name', exact: true }).fill('e2e-loki');
      await page.getByRole('textbox', { name: 'URL', exact: true }).fill('http://127.0.0.1:9/ingest');
      // The token goes through SecretField: typed once, stored by name, never shown again.
      const token = page.getByTestId('secret-token_ref');
      await token.getByLabel('Token', { exact: true }).fill('sink-e2e-token-5521');
      await token.getByRole('button', { name: 'Save secret' }).click();
      await expect(token).toHaveAttribute('data-mode', 'set', { timeout: 10_000 });
      await expect(page.locator('body')).not.toContainText('sink-e2e-token-5521');
      await page.getByRole('button', { name: 'Check', exact: true }).click();
      await expect(page.getByTestId('entry-preview')).toContainText('without a restart');
      await page.getByRole('button', { name: 'Apply', exact: true }).click();
      const row = page.getByTestId('entry-row').filter({ hasText: 'e2e-loki' });
      await expect(row).toBeVisible({ timeout: 10_000 });
      await expect(row).toContainText('webhook: http://127.0.0.1:9/ingest');
      await expect(row).toContainText('token stored');
      // The node runs it without a restart, and the answer names the secret and carries no value.
      await expect
        .poll(async () => (await (await page.request.get('/api/v1/sinks')).json()).items.find((s: { name: string }) => s.name === 'e2e-loki')?.running, { timeout: 15_000 })
        .toBe(true);
      const list = await page.request.get('/api/v1/sinks');
      const text = await list.text();
      expect(text).toContain('sink.e2e-loki.token');
      expect(text).not.toContain('sink-e2e-token-5521');
      await expect(page.getByTestId('sink-state').filter({ hasText: 'e2e-loki' })).toContainText('running on this node', { timeout: 15_000 });
      // A file sink: a file name only, written under the node's data directory.
      await page.getByRole('button', { name: 'Add sink' }).click();
      await page.getByRole('textbox', { name: 'Name', exact: true }).fill('e2e-file');
      await page.getByRole('combobox', { name: 'Type', exact: true }).selectOption('file');
      await expect(page.getByRole('textbox', { name: 'URL', exact: true })).toHaveCount(0);
      await page.getByRole('textbox', { name: 'File name', exact: true }).fill('e2e-events.jsonl');
      await page.getByRole('button', { name: 'Check', exact: true }).click();
      await page.getByRole('button', { name: 'Apply', exact: true }).click();
      await expect(page.getByTestId('entry-row').filter({ hasText: 'e2e-file' })).toContainText('e2e-events.jsonl', { timeout: 10_000 });
      // A path outside the data directory is refused by the server.
      const csrf = await csrfOf(page);
      const bad = await page.request.put('/api/v1/sinks/e2e-evil', { headers: { 'x-csrf-token': csrf }, data: { type: 'file', path: '../../etc/cron.d/x' } });
      expect(bad.status()).toBe(422);
      // Remove both.
      for (const name of ['e2e-loki', 'e2e-file']) {
        await page.getByTestId('entry-row').filter({ hasText: name }).getByRole('button', { name: 'Remove' }).click();
        await expect(page.getByTestId('entry-row').filter({ hasText: name })).toHaveCount(0, { timeout: 10_000 });
      }
    } finally {
      await page.close();
    }
  });

  // REQ: OBS-905, OBS-906 (T55.1, ADR-1139 points 7 to 10) — a SIEM format and the audit events are
  // chosen in the sink editor: a syslog sink offers the SIEM formats but not the batch formats, the
  // events are checkboxes (queries answered and blocked on by default, audit entries off), and what is
  // saved is what the node reports. Nothing listens at the address used.
  test('obs_905 a sink takes a SIEM format and audit events from the UI', async ({ browser }) => {
    const page = await signIn(browser, ADMIN);
    try {
      await page.getByRole('button', { name: 'Add sink' }).click();
      await page.getByRole('textbox', { name: 'Name', exact: true }).fill('e2e-siem');
      await page.getByRole('combobox', { name: 'Type', exact: true }).selectOption('syslog');
      await page.getByRole('textbox', { name: 'Address', exact: true }).fill('udp://127.0.0.1:9');
      // The format offers the SIEM formats on syslog; the batch formats are for webhooks.
      const format = page.getByRole('combobox', { name: 'Format', exact: true });
      const offered = await format.locator('option').allTextContents();
      expect(offered).toEqual(['(default)', 'json_lines', 'cef', 'leef', 'ecs']);
      await format.selectOption('cef');
      // The events: queries answered and blocked are ticked by default; audit entries are not.
      const events = page.getByTestId('checks-events');
      await expect(events.getByRole('checkbox', { name: /Queries answered/ })).toBeChecked();
      await expect(events.getByRole('checkbox', { name: /Queries blocked/ })).toBeChecked();
      await expect(events.getByRole('checkbox', { name: /Audit entries/ })).not.toBeChecked();
      await events.getByRole('checkbox', { name: /Audit entries/ }).check();
      await page.getByRole('button', { name: 'Check', exact: true }).click();
      await page.getByRole('button', { name: 'Apply', exact: true }).click();
      const row = page.getByTestId('entry-row').filter({ hasText: 'e2e-siem' });
      await expect(row).toBeVisible({ timeout: 10_000 });
      await expect(row).toContainText('syslog: udp://127.0.0.1:9');
      // The node reports what was saved: the format and the events, the default ones included.
      await expect
        .poll(
          async () => {
            const items = (await (await page.request.get('/api/v1/config/entries?kind=sink')).json()).items as { name: string; definition: { format?: string; events?: string[] } }[];
            const d = items.find((s) => s.name === 'e2e-siem')?.definition;
            return d ? { format: d.format, events: [...(d.events ?? [])].sort() } : null;
          },
          { timeout: 10_000 },
        )
        .toEqual({ format: 'cef', events: ['audit', 'block', 'query'] });
      // Remove it again.
      await row.getByRole('button', { name: 'Remove' }).click();
      await expect(page.getByTestId('entry-row').filter({ hasText: 'e2e-siem' })).toHaveCount(0, { timeout: 10_000 });
    } finally {
      await page.close();
    }
  });

  test('api_016 a sink set by file is read-only', async ({ browser }) => {
    const page = await signIn(browser, ADMIN);
    try {
      await page.route('**/api/v1/config/entries?kind=sink', (route) =>
        route.fulfill({
          json: {
            items: [
              { kind: 'sink', name: 'from-file', source: 'file', definition: { type: 'syslog', address: 'udp://192.168.1.20:514' }, redacted: [], setByFile: [] },
              { kind: 'sink', name: 'from-ui', source: 'added', definition: { type: 'file', path: 'x.jsonl' }, redacted: [], setByFile: [] },
            ],
          },
        }),
      );
      await page.reload();
      await expect(page.getByTestId('telemetry-tab')).toBeVisible({ timeout: 30_000 });
      const file = page.getByTestId('entry-row').filter({ hasText: 'from-file' });
      await expect(file.getByTestId('set-by-file-row')).toContainText('Set by file');
      await expect(file.getByRole('button', { name: 'Edit' })).toHaveCount(0);
      await expect(file.getByRole('button', { name: 'Remove' })).toHaveCount(0);
      const mine = page.getByTestId('entry-row').filter({ hasText: 'from-ui' });
      await expect(mine.getByRole('button', { name: 'Edit' })).toBeVisible();
    } finally {
      await page.close();
    }
  });

  // REQ: API-014, CLU-004 (ADR-1118, review of 2026-12-01) — a sink made in the UI by an older
  // version and left out at upgrade (a `?secret=` in its URL): the list shows why it isn't running,
  // and the editor offers Remove, which sends the DELETE. Mocked like the set-by-file test above.
  test('api_014 a left-out sink shows why and can be removed', async ({ browser }) => {
    const page = await signIn(browser, ADMIN);
    const reason = 'left out at load, not running: `url` carries a credential (https://c.example/in?secret=<redacted>)';
    const definition = { type: 'webhook', url: 'https://c.example/in?secret=<redacted>' };
    let removed = false;
    const deletes: string[] = [];
    try {
      await page.route('**/api/v1/config/entries?kind=sink', (route) =>
        route.fulfill({
          json: { items: removed ? [] : [{ kind: 'sink', name: 'old', source: 'added', definition, redacted: ['url'], setByFile: [] }] },
        }),
      );
      await page.route('**/api/v1/sinks', (route) =>
        route.fulfill({
          json: {
            filesDir: '/var/lib/wrendns/sinks',
            items: removed
              ? []
              : [{ name: 'old', type: 'webhook', source: 'api', location: 'https://c.example/in?secret=<redacted>', definition, running: false, reason, dropped: 0, tokenSource: 'none' }],
          },
        }),
      );
      await page.route('**/api/v1/sinks/old', (route) => {
        if (route.request().method() !== 'DELETE') return route.continue();
        deletes.push(route.request().url());
        removed = true;
        return route.fulfill({ json: { applied: true, configVersion: 2, before: definition, after: null, warnings: [] } });
      });
      await page.reload();
      await expect(page.getByTestId('telemetry-tab')).toBeVisible({ timeout: 30_000 });
      const state = page.getByTestId('sink-state').filter({ hasText: 'old' });
      await expect(state).toContainText('not running on this node');
      await expect(state).toContainText('left out at load');
      const row = page.getByTestId('entry-row').filter({ hasText: 'old' });
      await expect(row).toContainText('?secret=<redacted>');
      await row.getByRole('button', { name: 'Remove' }).click();
      await expect.poll(() => deletes.length, { timeout: 10_000 }).toBe(1);
      expect(new URL(deletes[0]).pathname).toBe('/api/v1/sinks/old');
      await expect(page.getByTestId('entry-row').filter({ hasText: 'old' })).toHaveCount(0, { timeout: 10_000 });
    } finally {
      await page.close();
    }
  });

  // REQ: API-016, API-014 (ADR-1129) — a sink stored through the API that a sink of the same name in the
  // files hides: the list shows it beside the file's sink, marked hidden and not running; an admin's
  // Remove asks first (the file's sink stays) and then sends the DELETE; the file's sink is untouched.
  // Mocked like the tests above (the suite's own server has no sink defined in its file): this proves the
  // page; what the server accepts and keeps is covered by the Rust tests (sink_settings_tests.rs). The
  // confirmation shows the dry run's impact and warnings, not a fixed text.
  test('api_016 a sink hidden by the configuration file is marked and its stored copy can be removed', async ({ browser }) => {
    const page = await signIn(browser, ADMIN);
    const reason = 'hidden by the sink of the same name in the configuration file, not running';
    const fileDef = { type: 'webhook', url: 'https://f.example/in' };
    const storedDef = { type: 'webhook', url: 'https://stored.example/in' };
    let removed = false;
    const deletes: string[] = [];
    const dryRuns: string[] = [];
    try {
      await page.route('**/api/v1/config/entries?kind=sink', (route) =>
        route.fulfill({ json: { items: [{ kind: 'sink', name: 'from-file', source: 'file', definition: fileDef, redacted: [], setByFile: [] }] } }),
      );
      await page.route('**/api/v1/sinks', (route) =>
        route.fulfill({
          json: {
            filesDir: '/var/lib/wrendns/sinks',
            items: [
              { name: 'from-file', type: 'webhook', source: 'file', location: 'https://f.example/in', definition: fileDef, running: true, dropped: 0, tokenSource: 'none' },
              ...(removed
                ? []
                : [{ name: 'from-file', type: 'webhook', source: 'api', location: 'https://stored.example/in', definition: storedDef, running: false, reason, dropped: 0, tokenSource: 'none', hiddenByFile: true }]),
            ],
          },
        }),
      );
      await page.route('**/api/v1/sinks/from-file**', (route) => {
        if (route.request().method() !== 'DELETE') return route.continue();
        const url = route.request().url();
        if (new URL(url).searchParams.get('dryRun') === 'true') {
          dryRuns.push(url);
          return route.fulfill({
            json: {
              applied: false,
              configVersion: 1,
              before: storedDef,
              after: null,
              impact: 'Removes the stored copy; the sink defined in the file stays and keeps running.',
              warnings: ['Members whose configuration files do not define `from-file` run this stored sink: there it stops.'],
            },
          });
        }
        deletes.push(url);
        removed = true;
        return route.fulfill({ json: { applied: true, configVersion: 2, before: storedDef, after: null, warnings: [] } });
      });
      await page.reload();
      await expect(page.getByTestId('telemetry-tab')).toBeVisible({ timeout: 30_000 });
      const states = page.getByTestId('sink-state').filter({ hasText: 'from-file' });
      await expect(states).toHaveCount(2);
      const hidden = page.locator('[data-testid="sink-state"][data-hidden="true"]');
      await expect(hidden.getByTestId('sink-hidden-badge')).toHaveText('hidden by the configuration file');
      await expect(hidden).toContainText('not running on this node');
      await expect(hidden).toContainText(reason);
      const mine = page.locator('[data-testid="sink-state"]:not([data-hidden])').filter({ hasText: 'from-file' });
      await expect(mine).toContainText('running on this node');
      await expect(mine.getByTestId('sink-hidden-remove')).toHaveCount(0);
      // Asked first, and Cancel sends nothing.
      await hidden.getByTestId('sink-hidden-remove').click();
      await expect(hidden.getByTestId('sink-hidden-confirm-text')).toContainText('sink defined in the file stays and keeps running');
      await expect(hidden.getByTestId('sink-hidden-warning')).toContainText('do not define `from-file`');
      expect(dryRuns).toHaveLength(1);
      await hidden.getByTestId('sink-hidden-cancel').click();
      await expect(hidden.getByTestId('sink-hidden-confirm-text')).toHaveCount(0);
      expect(deletes).toHaveLength(0);
      // Confirmed: the DELETE goes out, and the hidden item is gone while the file's sink stays.
      await hidden.getByTestId('sink-hidden-remove').click();
      await hidden.getByTestId('sink-hidden-confirm').click();
      await expect.poll(() => deletes.length, { timeout: 10_000 }).toBe(1);
      expect(new URL(deletes[0]).pathname).toBe('/api/v1/sinks/from-file');
      await expect(page.locator('[data-testid="sink-state"][data-hidden="true"]')).toHaveCount(0, { timeout: 10_000 });
      await expect(page.getByTestId('sink-state').filter({ hasText: 'from-file' })).toHaveCount(1);
      await expect(page.getByTestId('sink-state').filter({ hasText: 'from-file' })).toContainText('running on this node');
    } finally {
      await page.close();
    }
  });

  // REQ: API-016, API-014 (ADR-1129) - a refused delete (Git authority, or the row already gone) is shown in
  // words, the confirmation closes, and the list is read again. Mocked; the server side is in the Rust tests.
  for (const [code, detail, shown] of [
    ['gitops_managed', 'the configuration comes from Git: this sink cannot be deleted here', 'the configuration comes from Git: this sink cannot be deleted here'],
    ['set_by_file', 'sink `from-file` is defined in the configuration files, which win: it is read-only here', 'The configuration file sets `from-file`, and it wins over the UI and the API.'],
  ] as const) {
    test(`api_016 a refused delete of a hidden sink (${code}) is shown and the list is read again`, async ({ browser }) => {
      const page = await signIn(browser, ADMIN);
      const fileDef = { type: 'webhook', url: 'https://f.example/in' };
      const hiddenItem = { name: 'from-file', type: 'webhook', source: 'api', location: 'https://stored.example/in', definition: { type: 'webhook' }, running: false, reason: 'hidden', dropped: 0, tokenSource: 'none', hiddenByFile: true };
      let lists = 0;
      // gitops_managed is refused by the dry run too, before anything is planned; set_by_file lets the
      // dry run succeed and is refused by the confirmed DELETE.
      const refusedAtDryRun = code === 'gitops_managed';
      try {
        await page.route('**/api/v1/config/entries?kind=sink', (route) =>
          route.fulfill({ json: { items: [{ kind: 'sink', name: 'from-file', source: 'file', definition: fileDef, redacted: [], setByFile: [] }] } }),
        );
        await page.route('**/api/v1/sinks', (route) => {
          lists += 1;
          return route.fulfill({
            json: {
              filesDir: '/var/lib/wrendns/sinks',
              items: [{ name: 'from-file', type: 'webhook', source: 'file', location: 'https://f.example/in', definition: fileDef, running: true, dropped: 0, tokenSource: 'none' }, hiddenItem],
            },
          });
        });
        await page.route('**/api/v1/sinks/from-file**', (route) => {
          if (route.request().method() !== 'DELETE') return route.continue();
          const dryRun = new URL(route.request().url()).searchParams.get('dryRun') === 'true';
          if (dryRun && !refusedAtDryRun) {
            return route.fulfill({ json: { applied: false, configVersion: 1, before: {}, after: null, impact: 'Removes the stored copy.', warnings: [] } });
          }
          return route.fulfill({ status: 409, contentType: 'application/problem+json', json: { type: 'about:blank', title: code, status: 409, code, detail } });
        });
        await page.reload();
        const hidden = page.locator('[data-testid="sink-state"][data-hidden="true"]');
        await expect(hidden).toBeVisible({ timeout: 30_000 });
        if (refusedAtDryRun) {
          // The refusal comes from the first click (the ask): the error is shown, nothing is offered to confirm.
          const before = lists;
          await hidden.getByTestId('sink-hidden-remove').click();
          await expect(page.getByText(shown, { exact: false })).toBeVisible({ timeout: 10_000 });
          await expect(hidden.getByTestId('sink-hidden-confirm-text')).toHaveCount(0);
          await expect(hidden.getByTestId('sink-hidden-confirm')).toHaveCount(0);
          await expect(hidden.getByTestId('sink-hidden-remove')).toBeVisible();
          await expect.poll(() => lists, { timeout: 10_000 }).toBeGreaterThan(before);
        } else {
          await hidden.getByTestId('sink-hidden-remove').click();
          await expect(hidden.getByTestId('sink-hidden-confirm-text')).toBeVisible({ timeout: 10_000 });
          const before = lists;
          await hidden.getByTestId('sink-hidden-confirm').click();
          await expect(page.getByText(shown, { exact: false })).toBeVisible({ timeout: 10_000 });
          await expect(hidden.getByTestId('sink-hidden-confirm-text')).toHaveCount(0);
          await expect.poll(() => lists, { timeout: 10_000 }).toBeGreaterThan(before);
          // A fresh Remove (askRemove) clears the old error when it starts; the dry run succeeds, so the ask is shown.
          await hidden.getByTestId('sink-hidden-remove').click();
          await expect(page.getByText(shown, { exact: false })).toHaveCount(0);
          await expect(hidden.getByTestId('sink-hidden-confirm-text')).toBeVisible();
        }
      } finally {
        await page.close();
      }
    });
  }

  test('obs_006 otlp header from a stored secret', async ({ browser }) => {
    const page = await signIn(browser, ADMIN);
    try {
      await expect(page.getByTestId('otlp-off')).toBeVisible();
      await page.getByTestId('otlp-edit').click();
      await page.getByRole('textbox', { name: 'Collector address' }).fill('http://127.0.0.1:9');
      await page.getByTestId('otlp-add-header').click();
      await page.getByRole('textbox', { name: 'Header name 1' }).fill('x-api-key');
      // The value goes through SecretField: typed once, stored by name, never shown again.
      const secret = page.getByTestId('otlp-secret-0');
      await secret.getByLabel('Value of x-api-key', { exact: true }).fill('otlp-e2e-key-7788');
      await secret.getByRole('button', { name: 'Save secret' }).click();
      await expect(secret).toHaveAttribute('data-mode', 'set', { timeout: 10_000 });
      await expect(page.locator('body')).not.toContainText('otlp-e2e-key-7788');
      // REQ: OBS-006 (issue #155) — requests can go out gzip compressed.
      await page.getByTestId('otlp-compression-select').selectOption('gzip');
      // REQ: OBS-006 (T41.2) — the protobuf encoding and an extra resource attribute.
      await page.getByTestId('otlp-encoding-select').selectOption('protobuf');
      await page.getByTestId('otlp-add-attr').click();
      await page.getByRole('textbox', { name: 'Attribute name 1' }).fill('deployment.environment');
      await page.getByRole('textbox', { name: 'Attribute value 1' }).fill('home');
      await page.getByTestId('otlp-save').click();
      await expect(page.getByTestId('otlp-notice')).toContainText('no restart', { timeout: 10_000 });
      const header = page.getByTestId('otlp-header').filter({ hasText: 'x-api-key' });
      await expect(header).toContainText('otlp.default.header-x-api-key');
      await expect(page.getByTestId('otlp-source')).toHaveText('From the UI');
      await expect(page.getByTestId('otlp-endpoint')).toHaveText('http://127.0.0.1:9');
      const answer = await (await page.request.get('/api/v1/otlp')).text();
      expect(answer).toContain('otlp.default.header-x-api-key');
      expect(JSON.parse(answer).compression).toBe('gzip');
      expect(JSON.parse(answer).encoding).toBe('protobuf');
      expect(JSON.parse(answer).resourceAttributes).toEqual({ 'deployment.environment': 'home' });
      await expect(page.getByTestId('otlp-compression')).toHaveText('gzip compressed');
      await expect(page.getByTestId('otlp-encoding')).toHaveText('protobuf');
      await expect(page.getByTestId('otlp-attributes')).toContainText('deployment.environment=home');
      expect(answer).not.toContain('otlp-e2e-key-7788');
      // An inline value never comes back: here the list is mocked as a node whose file sets it.
      await page.route('**/api/v1/otlp', (route) =>
        route.request().method() === 'GET'
          ? route.fulfill({
              json: {
                source: 'file', endpoint: 'https://otel.example', intervalSecs: 60, tracesSampleEvery: 0, tracesSlowMs: 0, active: true,
                headers: [{ name: 'api-key', source: 'inline', value: '<redacted>' }],
              },
            })
          : route.continue(),
      );
      await page.reload();
      await expect(page.getByTestId('otlp-header-redacted')).toHaveText('<redacted>', { timeout: 30_000 });
      await expect(page.getByTestId('otlp-file-note')).toContainText('read-only');
      await expect(page.getByTestId('otlp-edit')).toHaveCount(0);
      await page.unroute('**/api/v1/otlp');
      await page.reload();
      // Turn it off again.
      await expect(page.getByTestId('otlp-off-button')).toBeVisible({ timeout: 30_000 });
      await page.getByTestId('otlp-off-button').click();
      await page.getByTestId('otlp-off-confirm').click();
      await expect(page.getByTestId('otlp-off')).toBeVisible({ timeout: 10_000 });
    } finally {
      await page.close();
    }
  });

  // REQ: OBS-006 (T41.2) — a collector behind a private CA: the CA is a stored secret of the pem
  // kind picked on the card; it needs an https address; the answer shows where it comes from and
  // never the certificate; reserved attribute names are refused before anything is sent.
  test('obs_006 otlp private ca from a stored pem secret', async ({ browser }) => {
    const page = await signIn(browser, ADMIN);
    const pem = '-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUZGVtby1jYS1mb3ItZTJlLW9ubHkwCgYIKoZIzj0EAwIw\n-----END CERTIFICATE-----';
    try {
      const csrf = await csrfOf(page);
      const put = await page.request.put('/api/v1/secrets/otlp-e2e-ca', { headers: { 'x-csrf-token': csrf }, data: { value: pem, kind: 'pem' } });
      expect(put.status()).toBe(200);
      await page.reload();
      await expect(page.getByTestId('otlp-off')).toBeVisible({ timeout: 30_000 });
      await page.getByTestId('otlp-edit').click();
      await page.getByRole('textbox', { name: 'Collector address' }).fill('http://127.0.0.1:9');
      await page.getByTestId('otlp-ca-select').selectOption('otlp-e2e-ca');
      // A CA is for TLS: an http address is refused on the page.
      await page.getByTestId('otlp-save').click();
      await expect(page.getByTestId('otlp-error')).toContainText('https://');
      // A reserved attribute name is refused too.
      await page.getByRole('textbox', { name: 'Collector address' }).fill('https://127.0.0.1:9');
      await page.getByTestId('otlp-add-attr').click();
      await page.getByRole('textbox', { name: 'Attribute name 1' }).fill('service.name');
      await page.getByRole('textbox', { name: 'Attribute value 1' }).fill('x');
      await page.getByTestId('otlp-save').click();
      await expect(page.getByTestId('otlp-error')).toContainText('sets service.name');
      await page.getByRole('textbox', { name: 'Attribute name 1' }).fill('deployment.environment');
      await page.getByTestId('otlp-save').click();
      await expect(page.getByTestId('otlp-notice')).toContainText('no restart', { timeout: 10_000 });
      await expect(page.getByTestId('otlp-ca')).toContainText('otlp-e2e-ca');
      const answer = await (await page.request.get('/api/v1/otlp')).text();
      expect(JSON.parse(answer).tlsCa.source).toBe('stored');
      expect(JSON.parse(answer).tlsCa.secret).toBe('otlp-e2e-ca');
      expect(answer).not.toContain('BEGIN CERTIFICATE');
      // The server refuses a CA file path in a body (the files set it) and a text secret as a CA.
      const csrf2 = await csrfOf(page);
      const file = await page.request.put('/api/v1/otlp/default', { headers: { 'x-csrf-token': csrf2 }, data: { endpoint: 'https://127.0.0.1:9', tls_ca: '/etc/ssl/ca.pem' } });
      expect(file.status()).toBe(422);
      // Turn it off, then the secret can go.
      await page.getByTestId('otlp-off-button').click();
      await page.getByTestId('otlp-off-confirm').click();
      await expect(page.getByTestId('otlp-off')).toBeVisible({ timeout: 10_000 });
      const del = await page.request.delete('/api/v1/secrets/otlp-e2e-ca', { headers: { 'x-csrf-token': await csrfOf(page) } });
      expect(del.status()).toBe(200);
    } finally {
      await page.close();
    }
  });

  test('api_016 operator sees telemetry read-only', async ({ browser }) => {
    const admin = await signIn(browser, ADMIN);
    try {
      const made = await admin.request.post('/api/v1/users', {
        headers: { 'x-csrf-token': await csrfOf(admin) },
        data: { username: 'telemetry-operator', password: 'operator telemetry password', role: 'operator' },
      });
      expect([200, 201, 409]).toContain(made.status());
    } finally {
      await admin.close();
    }
    const op = await signIn(browser, { user: 'telemetry-operator', pass: 'operator telemetry password' });
    try {
      await expect(op.getByTestId('telemetry-readonly')).toBeVisible();
      await expect(op.getByRole('button', { name: 'Add sink' })).toHaveCount(0);
      await expect(op.getByTestId('otlp-edit')).toHaveCount(0);
      await expect(op.getByTestId('otlp-readonly')).toBeVisible();
      // REQ: API-016, API-014 (ADR-1129) — a hidden stored copy is shown to an operator, read-only.
      await op.route('**/api/v1/sinks', (route) =>
        route.fulfill({
          json: {
            filesDir: '/var/lib/wrendns/sinks',
            items: [{ name: 'hid', type: 'webhook', source: 'api', location: 'https://s.example/in', definition: { type: 'webhook' }, running: false, reason: 'hidden', dropped: 0, tokenSource: 'none', hiddenByFile: true }],
          },
        }),
      );
      await op.reload();
      await expect(op.getByTestId('sink-hidden-badge')).toBeVisible({ timeout: 30_000 });
      await expect(op.getByTestId('sink-hidden-remove')).toHaveCount(0);
      await op.unroute('**/api/v1/sinks');
      // The server says no whatever the page does.
      const csrf = await csrfOf(op);
      expect((await op.request.get('/api/v1/sinks')).status()).toBe(200);
      const put = await op.request.put('/api/v1/sinks/sneaky', { headers: { 'x-csrf-token': csrf }, data: { type: 'webhook', url: 'http://127.0.0.1:9/x' } });
      expect(put.status()).toBe(403);
      const otlp = await op.request.put('/api/v1/otlp/default', { headers: { 'x-csrf-token': csrf }, data: { endpoint: 'http://127.0.0.1:9' } });
      expect(otlp.status()).toBe(403);
    } finally {
      await op.close();
    }
  });
});
