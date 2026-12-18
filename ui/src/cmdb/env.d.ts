// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: DSC-918 (T31.11c) - the companion's help topics, bundled by vite.cmdb.config.ts from
// docs/help/topics.json (the `cmdb-companion-*` ones only).
declare module 'virtual:cmdb-help' {
  const topics: {
    id: string;
    title: string;
    term: string;
    summary: string;
    when?: string;
    example?: string;
    caution?: string;
    docs?: string;
  }[];
  export default topics;
}
