// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OBS-902 (T26.10) - a writer of small MaxMind-format databases for the GeoIP tests. The tests
// never download a real third-party database: they build a file with a handful of networks here and
// serve it from the fake source. IPv4 tree, 24-bit records, version 2 of the format.

type Val = string | { u16: number } | { u32: number } | { u64: number } | { f64: number } | Val[] | { [key: string]: Val };

function header(type: number, size: number, out: number[]): void {
  const t = type <= 7 ? type : 0;
  let low: number;
  let extra: number[] = [];
  if (size < 29) low = size;
  else if (size < 285) [low, extra] = [29, [size - 29]];
  else if (size < 65821) [low, extra] = [30, [(size - 285) >> 8, (size - 285) & 0xff]];
  else [low, extra] = [31, [(size - 65821) >> 16, ((size - 65821) >> 8) & 0xff, (size - 65821) & 0xff]];
  out.push((t << 5) | low);
  if (type > 7) out.push(type - 7);
  out.push(...extra);
}

function uint(type: number, v: number, out: number[]): void {
  const bytes: number[] = [];
  for (let x = v; x > 0; x = Math.floor(x / 256)) bytes.unshift(x % 256);
  header(type, bytes.length, out);
  out.push(...bytes);
}

function encode(v: Val, out: number[]): void {
  if (typeof v === 'string') {
    const b = Buffer.from(v, 'utf8');
    header(2, b.length, out);
    out.push(...b);
  } else if (Array.isArray(v)) {
    header(11, v.length, out);
    for (const x of v) encode(x, out);
  } else if ('u16' in v) uint(5, v.u16, out);
  else if ('u32' in v) uint(6, v.u32, out);
  else if ('u64' in v) uint(9, v.u64, out);
  else if ('f64' in v) {
    header(3, 8, out);
    const b = Buffer.alloc(8);
    b.writeDoubleBE(v.f64);
    out.push(...b);
  } else {
    const entries = Object.entries(v);
    header(7, entries.length, out);
    for (const [k, x] of entries) {
      encode(k, out);
      encode(x as Val, out);
    }
  }
}

/** One IPv4 network and the record it holds. */
export interface Net {
  cidr: string;
  record: Val;
}

/** A database file of `nets` (IPv4, /1 to /32), of the given `database_type`, built now. */
export function mmdb(databaseType: string, nets: Net[], buildEpoch = Math.floor(Date.now() / 1000)): Buffer {
  type Link = { node: number } | { data: number } | null;
  const nodes: [Link, Link][] = [[null, null]];
  const data: number[] = [];
  for (const { cidr, record } of nets) {
    const [addr, lenText] = cidr.split('/');
    const len = Number(lenText);
    const octets = addr.split('.').map(Number);
    const at = data.length;
    encode(record, data);
    let cur = 0;
    for (let i = 0; i < len; i++) {
      const bit = (octets[i >> 3] >> (7 - (i & 7))) & 1;
      if (i + 1 === len) nodes[cur][bit] = { data: at };
      else {
        const next = nodes[cur][bit];
        if (next && 'node' in next) cur = next.node;
        else {
          nodes.push([null, null]);
          nodes[cur][bit] = { node: nodes.length - 1 };
          cur = nodes.length - 1;
        }
      }
    }
  }
  const count = nodes.length;
  const value = (l: Link) => (l === null ? count : 'node' in l ? l.node : count + 16 + l.data);
  const out: number[] = [];
  for (const [l, r] of nodes) {
    for (const x of [value(l), value(r)]) out.push((x >> 16) & 0xff, (x >> 8) & 0xff, x & 0xff);
  }
  out.push(...new Array(16).fill(0), ...data, ...Buffer.from([0xab, 0xcd, 0xef]), ...Buffer.from('MaxMind.com'));
  encode(
    {
      node_count: { u32: count },
      record_size: { u16: 24 },
      ip_version: { u16: 4 },
      database_type: databaseType,
      languages: ['en'],
      binary_format_major_version: { u16: 2 },
      binary_format_minor_version: { u16: 0 },
      build_epoch: { u64: buildEpoch },
      description: { en: `A database the tests wrote (${databaseType})` },
    },
    out,
  );
  return Buffer.from(out);
}

/** A city record of the layout the node reads. */
export const city = (cc: string, name: string, lat: number, lon: number): Val => ({
  country: { iso_code: cc },
  city: { names: { en: name } },
  location: { latitude: { f64: lat }, longitude: { f64: lon } },
});

/** A network owner record of the layout the node reads. */
export const owner = (asn: number, org: string): Val => ({
  autonomous_system_number: { u32: asn },
  autonomous_system_organization: org,
});
