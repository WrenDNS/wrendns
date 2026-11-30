// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OBS-902, NFR-001 (T26.4, T26.9, T26.10) - the words of the GeoIP card: the states, the error
// codes (never a response body), sizes and times, and the three editions of the database.

export const STATE_WORDS: Record<string, string> = {
  off: 'Off: nothing is fetched',
  missing: 'On, with no database on this node yet',
  downloading: 'Downloading',
  ready: 'Ready',
  failed: 'The last fetch failed',
};

/** What each error code means, in words. */
export const ERROR_WORDS: Record<string, string> = {
  not_found: "the source doesn't have the file (404)",
  http_error: 'the source answered with an error',
  redirect_refused: 'the source redirected to plain HTTP, which is refused',
  too_many_redirects: 'the source redirected too many times',
  too_large: 'the file is larger than the limit (the largest file below, or 96 MiB once unpacked for the country file)',
  no_space: "the volume doesn't have room for the install",
  needs_download: 'the new file is of another size than the last one, so it waits for you: press Download',
  dir_unwritable: "this node can't write in the database folder",
  unsupported_format: 'the file is not a gzip file of the kind this database reads (the country file is a gzip CSV; the city and network owner files are gzipped MaxMind-format files)',
  tls_failed: "the source's certificate or TLS handshake was not accepted",
  dns_failed: "the source's host name did not resolve",
  timeout: 'no data arrived for 60 seconds, or the download took longer than its time limit (it resumes where it stopped)',
  corrupt_download: 'the file is truncated or its checksum is wrong',
  malformed_row: 'a row of the file is not start,end,country; the source must be the country-level CSV',
  overlapping_ranges: 'ranges in the file overlap',
  too_few_rows: 'the file has too few rows to be the database',
  too_few_countries: 'the file has too few countries',
  missing_family: 'the file lacks IPv4 or IPv6 ranges',
  size_changed: 'the file differs from the database it replaces by more than 30%',
  digest_mismatch: "the file's SHA-256 is not the pinned one",
  write_failed: "the database couldn't be written to the data directory",
  not_https: 'the source is not an HTTPS URL',
  address_refused: 'the source is a link-local or cloud-metadata address',
  download_failed: 'the download failed',
  blocked_by_own_list: "one of this node's own block lists blocks the source's host",
  // REQ: OBS-902, NFR-003 (T26.10) - a MaxMind-format file that failed a check; the old file is kept.
  mmdb_no_marker: 'the file is not a MaxMind-format database (no metadata at its end)',
  mmdb_bad_metadata: "the file's metadata is missing a key, has a value out of range, or names another kind of database than this edition's",
  mmdb_bad_record_size: "the file's record size is not 24, 28 or 32 bits",
  mmdb_bad_version: 'the file is of a format version this node does not read, or of an unknown IP version',
  mmdb_tree_out_of_bounds: "the file's search tree is longer than the file",
  mmdb_empty_data: 'the file has no data section',
  mmdb_too_large: 'the file is larger than the limit (the largest file below)',
  mmdb_bad_pointer: 'a record of the file points outside its data',
  mmdb_pointer_loop: 'a pointer of the file points to a pointer',
  mmdb_too_deep: "the file's data is nested deeper than this node reads",
  mmdb_too_big: "a value in the file is larger than this node reads",
  mmdb_bad_utf8: 'the file holds text that is not UTF-8',
  mmdb_bad_type: 'the file holds a data type this node does not read',
  mmdb_bad_size: 'a value in the file has a size its type does not allow',
  mmdb_corrupt: 'the file is damaged (a value runs past the end of its data)',
  mmdb_unreadable: "the file couldn't be read",
};

export const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString() : '');

export const size = (b: number) =>
  b >= 1073741824 ? `${(b / 1073741824).toFixed(1)} GiB` : b >= 1048576 ? `${(b / 1048576).toFixed(1)} MiB` : `${Math.max(1, Math.round(b / 1024))} KiB`;

export const percent = (a: number, b: number) => (b > 0 ? Math.min(100, Math.floor((a / b) * 100)) : 0);

/** The editions of the database, as the card offers them (sizes are of DB-IP's files of 2026-11: about). */
export const EDITIONS = [
  { id: 'country', switch: 'geoip-db-country', title: 'Country', product: 'IP to Country Lite', size: 'about 5 MB to download, 6 MB on disk', gives: 'the country of an address (the world view)' },
  { id: 'city', switch: 'geoip-db-city', title: 'City', product: 'IP to City Lite', size: 'about 60 MB to download, 127 MB on disk', gives: 'region, city and coordinates (the file also answers the country)' },
  { id: 'network_owner', switch: 'geoip-db-network-owner', title: 'Network owner', product: 'IP to ASN Lite', size: 'about 5 MB to download, 10 MB on disk', gives: 'the network owner and its AS number' },
] as const;

export type EditionId = (typeof EDITIONS)[number]['id'];
