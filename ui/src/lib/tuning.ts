// REQ: OBS-016, OBS-020, OBS-019, OBS-013, OBS-003, OBS-005 (T27.5, ADR-1007) — the form metadata
// of the tuning sections: the objectives (`[slo]`), the listener checks (`[probe]`), second opinions
// (`[upstream_check]`), device anomaly settings, the query log's store, per-client metric series,
// and dnstap output. Static field arrays and long prose live in `/data/ui-data.json` (ADR-1020
// amendment); validators and one-line summaries stay here.
export type TuningKey = 'slo' | 'probe' | 'upstream_check' | 'edns' | 'anomaly' | 'qlog' | 'metrics' | 'dnstap';

export type TuningSpec = {
  /** The kind the server lists the entry under (`GET /config/entries?kind=`). */
  kind: 'slo' | 'probe' | 'upstream_check' | 'edns' | 'anomaly_settings' | 'qlog_settings' | 'metrics_settings' | 'dnstap_settings';
  /** The entry path (`PUT /{path}/default`). */
  path: 'slo-settings' | 'probe-settings' | 'upstream-check-settings' | 'edns-settings' | 'anomaly-settings' | 'qlog-settings' | 'metrics-settings' | 'dnstap-settings';
  title: string;
  noun: string;
  /** Who may change it: the telemetry sections are an admin's (ADR-1007). */
  role: 'operator' | 'admin';
  /** The one-line summary of the disclosure, before it is opened. */
  summary: string;
  /** The guarded row that takes a change the server refuses as `guarded_only` (dnstap: a widening). */
  guardedId?: string;
  describe: (def: Record<string, unknown>) => string;
  /** The reason a draft is refused, or null (the server checks the same; this is the sooner check). */
  validate?: (values: Record<string, unknown>, loaded?: Record<string, unknown>, setByFile?: string[]) => string | null;
};

const num = (v: unknown) => (typeof v === 'number' ? v : Number(v ?? 0));
/** A value the user gave (an empty field is left out, so the server's default applies). */
const given = (v: unknown) => v !== undefined && v !== null && v !== '';
/** The histogram bounds of /metrics (`SLO_LATENCY_MS` in wrendns-config). */
const SLO_LATENCY_MS = [1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000];
/** A byte size as the server reads it (`ByteSize::parse`): a number, then an optional unit. */
const SIZE = /^\s*\d+\s*(B|KiB|K|k|MiB|M|GiB|G|TiB|T|KB|kB|MB|GB|TB)?\s*$/;

export const TUNING: Record<TuningKey, TuningSpec> = {
  slo: {
    kind: 'slo',
    path: 'slo-settings',
    title: 'Objectives',
    noun: 'objectives',
    role: 'operator',
    summary: 'Change the objectives',
    describe: (d) =>
      `Availability ${num(d.availability_target)}%, latency ${num(d.latency_target)}% within ${num(d.latency_ms)} ms, over ${num(d.window_days)} days${d.enabled === false ? ' (off)' : ''}.`,
    validate: (v) => {
      for (const [k, label] of [['availability_target', 'Answers that must not fail'], ['latency_target', 'Answers that must be fast enough']] as const) {
        if (given(v[k]) && !(Number(v[k]) >= 50 && Number(v[k]) < 100)) return `${label}: a percentage from 50 up to (not including) 100.`;
      }
      if (given(v.latency_ms) && !SLO_LATENCY_MS.includes(Number(v.latency_ms)))
        return `Fast enough means within one of ${SLO_LATENCY_MS.join(', ')} ms (the histogram bounds of /metrics).`;
      return null;
    },
  },
  probe: {
    kind: 'probe',
    path: 'probe-settings',
    title: 'Listener checks',
    noun: 'listener checks',
    role: 'operator',
    summary: 'Change the listener checks',
    describe: (d) => {
      const nd = d.network_dns as Record<string, unknown> | undefined;
      const extra = nd?.enabled ? ` Network DNS checks on (every ${num(nd.interval_secs ?? 60)} s).` : '';
      return `Every ${num(d.interval_secs)} s, timeout ${num(d.timeout_ms)} ms${d.enabled === false ? ' (off)' : ''}.${extra}`;
    },
    validate: (v) => {
      if (given(v.timeout_ms) && given(v.interval_secs) && Math.floor(Number(v.timeout_ms) / 1000) >= Number(v.interval_secs))
        return 'The timeout must be shorter than the interval: the timeout in whole seconds must be below the interval in seconds.';
      const ndTimeout = v['network_dns.timeout_ms'];
      const ndInterval = v['network_dns.interval_secs'];
      if (given(ndTimeout) && given(ndInterval) && Math.floor(Number(ndTimeout) / 1000) >= Number(ndInterval))
        return 'Network DNS timeout must be shorter than its interval.';
      return null;
    },
  },
  upstream_check: {
    kind: 'upstream_check',
    path: 'upstream-check-settings',
    title: 'Second opinions',
    noun: 'second opinions',
    role: 'operator',
    summary: 'Change the second opinions',
    describe: (d) =>
      num(d.sample_every) === 0 ? 'Off.' : `One answer in ${num(d.sample_every)} is checked against a second upstream.`,
  },
  // REQ: DNS-908 (T40.7)
  edns: {
    kind: 'edns',
    path: 'edns-settings',
    title: 'Cookies, padding and keepalive',
    noun: 'EDNS options',
    role: 'operator',
    summary: 'Change cookies, padding and keepalive',
    describe: (d) => {
      const on = [d.cookies && 'cookies', d.padding && 'padding', d.keepalive && 'keepalive'].filter(Boolean);
      return on.length ? `On: ${on.join(', ')}.` : 'All off.';
    },
  },
  anomaly: {
    kind: 'anomaly_settings',
    path: 'anomaly-settings',
    title: 'Device anomaly settings',
    noun: 'anomaly settings',
    role: 'admin',
    summary: 'Change the anomaly settings',
    describe: (d) =>
      `${d.enabled === false ? 'Off' : `${String(d.sensitivity ?? 'normal')} sensitivity, learning ${num(d.learning_days)} days`}.`,
  },
  qlog: {
    kind: 'qlog_settings',
    path: 'qlog-settings',
    title: 'Query log store',
    noun: 'query log settings',
    role: 'admin',
    summary: 'Change the store, retention and privacy',
    describe: (d) =>
      `Privacy level ${num(d.privacy_level)}, kept ${num(d.retention_days)} days${d.record_answers === false ? ', answer addresses not kept' : ''}${d.enabled === false ? ' (off)' : ''}.`,
    validate: (v) =>
      given(v.retention_bytes) && !SIZE.test(String(v.retention_bytes))
        ? 'Keep at most: a size such as 500MiB or 2GiB (B, KiB, MiB, GiB, TiB, KB, MB, GB or TB).'
        : null,
  },
  metrics: {
    kind: 'metrics_settings',
    path: 'metrics-settings',
    title: 'Per-client metric series',
    noun: 'metric series settings',
    role: 'admin',
    summary: 'Change the per-client metric series',
    describe: (d) => (d.per_client ? `Per device, up to ${num(d.per_client_cap)} devices.` : 'Off.'),
  },
  // REQ: OBS-007, API-905 (T40.13) — the whole [telemetry.dnstap] section.
  dnstap: {
    kind: 'dnstap_settings',
    path: 'dnstap-settings',
    title: 'dnstap output',
    noun: 'dnstap settings',
    role: 'admin',
    summary: 'Change the dnstap output',
    guardedId: 'dnstap-output',
    describe: (d) =>
      `${d.socket || d.address ? `Copying to ${String(d.socket || d.address)}, one query in ${num(d.sample_every)}` : 'Off'}; upstream ${d.forwarder ? 'on' : 'off'}, resolver ${d.resolver ? 'on' : 'off'}.${d.restart_needed ? ' Restart needed.' : ''}`,
    validate: (v, loaded, setByFile) => {
      const kept = (k: string) => (setByFile ?? []).includes(k) || String(v[k] ?? '') === String(loaded?.[k] ?? '');
      if (given(v.socket) && given(v.address)) return 'Set a socket or an address, not both.';
      // eslint-disable-next-line no-control-regex
      if (given(v.socket) && !kept('socket') && (!String(v.socket).startsWith('/') || /[\u0000-\u001f\u007f]/.test(String(v.socket)))) return 'The socket is an absolute path, for example /run/dnstap.sock.';
      if (given(v.address) && !kept('address') && !/:\d{1,5}$/.test(String(v.address))) return 'The address is tcp://host:port.';
      if (given(v.sample_every) && !(Number.isInteger(Number(v.sample_every)) && Number(v.sample_every) >= 1)) return 'Copy one query in: a whole number, at least 1.';
      if (given(v.buffer) && !kept('buffer') && !(Number(v.buffer) >= 100 && Number(v.buffer) <= 1000000)) return 'Copies held: from 100 to 1,000,000.';
      return null;
    },
  },
};
