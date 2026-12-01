# Changelog: `wrendns-observation`

The public items of the crate the node and the CMDB companion share (DSC-918, ADR-1118). The crate
follows the workspace version; this file lists what each change adds, changes or removes, so the
companion can tell what a node it reads was built with. Within the schema `wrendns.observation/1`
fields are only added (design `docs/design/cmdb-companion.md` section 3.4).

## Unreleased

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
