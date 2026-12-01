# Changelog: `wrendns-observation`

The public items of the crate the node and the CMDB companion share (DSC-918, ADR-1118). The crate
follows the workspace version; this file lists what each change adds, changes or removes, so the
companion can tell what a node it reads was built with. Within the schema `wrendns.observation/1`
fields are only added (design `docs/design/cmdb-companion.md` section 3.4).

## Unreleased

### Changed (2026-12-01, owner decision)

- `lists`: `PLACEHOLDER_SERIALS` gains `DEFAULTSTRING`, `NOTSPECIFIED`, `NULL` and `1234567890`;
  `REFUSED_MAC_PREFIXES` gains HSRP version 2, HSRP for IPv6 and GLBP (every group, Cisco's
  documented format `0007.b400.XXYY`, prefix `0007b400`). A record those entries
  match is now refused; no other record changes.

### Added (T31.9a, 2026-11-30)

- `SCHEMA` (`"wrendns.observation/1"`).
- `record`: `Observation` with every field of design section 3.1 (including the source
  `wren_app` and `name_kind`), `Observation::new`, `finish`, `normalise`, `compute_obs_id` and
  `compute_body_hash`; `ObsId` (`compute`, 32 hex), `BodyHash` (16 hex), `SourceSystem`
  (`new`, `as_str`, `is_wren_app`, `is_external`, `WREN_APP`, `WRENDNS_REGISTRY`), `Kind`,
  `CiCategory`, `NameKind` (`parse`, `as_str`, `is_known`, an `Unknown` for values this version
  does not know), `Serial`, `SerialRank`, `SerialRole`, `Address`, `Parent`, `Relation`,
  `StableKey`, `ObservationError`, `is_token`, `is_location_slug`, and the limits
  (`INSTANCE_MAX`, `COLLECTOR_MAX`, `RECORD_ID_MAX`, `FIELD_MAX`, `MAX_SERIALS`, `MAX_MACS`,
  `MAX_ADDRESSES`, `MAX_STABLE_KEYS`, `MAX_ATTRS`, `MAX_ATTR_LIST`, `ATTR_SERIAL_REFUSED`,
  `ATTR_APP_VERSION`). Reading a record normalises it; a `wren_app` record's serials are always
  `asset` rank and it carries no `fqdn` and no `stable_keys`.
- `normalise`: `normalise_serial` and `SerialRefused`, `SERIAL_MAX`; `Mac` (`normalise`,
  `is_locally_administered`) and `MacRefused`; `normalise_fqdn`, `FqdnRefused` and `FQDN_MAX`;
  `Status` (`normalise`, `from_unifi_state`, `from_home_assistant`, `from_lease`, `as_str`,
  `is_unknown`).
- `lists`: `PLACEHOLDER_SERIALS`, `REFUSED_MAC_PREFIXES`, `SOURCE_SYSTEMS`, as data.
- `safe_string`: `SafeString` (moved from `wrendns-config`, which re-exports it unchanged),
  `clean_text`, `clean_opt`, `SHORT_TEXT_MAX`, `TEXT_MAX` (the DSC-015 cleaning).

Not here: `outbound` and `echo_of` (T44.4), the producer, the ring and the routes (T31.9b).

### Changed (T31.9a review, 2026-12-01; ADR-1118 note (j))

- `record`: `RAW_MAX` (16 KiB) and `RAW_TRUNCATED` added; `raw` is capped on write and on read,
  the largest fields that are not identity fields (`RAW_IDENTITY_KEYS`) dropped first and
  `raw_truncated: true` set inside it. The redaction of credentials stays the producer's.
- `record`: a `wren_app` record's `raw` keeps only the report's listed fields (no `resolvers`,
  `encryptedDns` or `server`); its serials' role is `unknown`, its status `UNKNOWN`, and it has
  no `ci_class` and no `ci_category`.
- `record`: `source_instance`, `collector` and `source_record_id` are refused, not cut, when
  over their limits or holding a control or format character or an outer space.
- `record`: `finish()` drops a `Mac` that `Mac::normalise` would refuse; `serial_refused`
  always has room in `attrs`; a reader clears `ingested_at` and echoes a wrong `schema` only
  cleaned and cut to 64 bytes.
- `record`: `BodyHash` is documented as unauthenticated: use it only scoped to the record's
  `(source_system, source_instance, source_record_id)`, never as a global key.
- `normalise`: `Mac::check` added; `SerialRefused::TooLong` added (a serial over `SERIAL_MAX`
  is refused, not cut); `FQDN_INPUT_MAX` added (a longer input is refused first); an `xn--`
  label goes through IDNA; a last label of `0x` and hex digits is an address.
- `safe_string`: `is_hidden_format` added; `clean_text` also removes the bidirectional,
  zero-width and separator characters and U+FEFF. `SafeString` is unchanged.

### Changed (T31.9a closure check, 2026-12-01; ADR-1118 note (k))

- `record`: a `wren_app` record's `raw` texts are cut to the report's limits and cleaned, its
  identifiers and addresses dropped rather than cut, and `raw_truncated: true` kept, so a capped
  record reads back to itself with its flag.
- `record`: every record `finish()` accepts is written, read and written again as the same bytes:
  `serde_json` is built with `float_roundtrip` (numbers in `attrs` and `raw` bit-exact), and a
  `name_kind` built directly is written as it reads back.
- `record`: `parent.source_record_id` and a stable key's value are dropped, not cut, when over
  255 bytes or unclean.
- `record`: `ERROR_MAX` (256) added; `Observation`'s `Deserialize` cleans every error and cuts it
  to `ERROR_MAX` bytes. A caller must not log or return serde's raw error from reading `Kind`,
  `CiCategory` or `Relation` on their own; read the record through `Observation`.
- `record`: `ATTR_SERIAL_REFUSED` is documented as a hint from the sender, never evidence; it
  also covers a serial refused for length.
- `safe_string`: `is_hidden_format` (and so `clean_text`) also covers the default-ignorable code
  points and the rest of the format class (the soft hyphen, the Hangul fillers, U+2061 to
  U+206F, the variation selectors, the tags and others; the list is in its doc comment).

### Changed (T31.9a second closure check, 2026-12-01; ADR-1118 note (l))

- `record`: a `wren_app` record's `raw` limits that the report gives in characters are counted
  in characters after NFC: `appVersion` (32) and `os.version` (64) are put in NFC and cut to that
  many characters; `hostName.value` (253) and `serial.value` (64) are dropped when over it in
  characters, unclean or not in NFC. The other raw limits stay in bytes.
- `record`: `Observation`'s `Deserialize` returns an error whose text is already clean and within
  `ERROR_MAX` unchanged, so `serde_json`'s class is kept (`is_syntax()`, `is_eof()`); only a
  message quoting the sender, or a refused record, is rebuilt as a data error.
- `safe_string`: `clean_text_chars`, `is_clean_within_chars` and `char_limit_bytes` added (a
  limit in characters after NFC, with a byte bound a text within it cannot meet).
- Depends on `icu_normalizer` (compiled data; already in the tree through `idna`).
