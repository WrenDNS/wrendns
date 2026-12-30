<script lang="ts" module>
  // T6.8 — a few line icons drawn here (no icon library: the bundle budget, ADR-1041). Lucide-style
  // (the brand book): 24×24 viewBox, 20px by default, a 1.75 stroke in currentColor (ink or ink-muted).
  export const paths: Record<string, string> = {
    dashboard: 'M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z',
    queries: 'M4 6h16M4 12h16M4 18h10',
    explain: 'M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13zM20 20l-4.8-4.8M10.5 8v3.5l2 1.5',
    anomalies: 'M3 17l5-6 4 4 4-7 5 9M3 21h18',
    clients: 'M4 5h16v10H4zM9 19h6M12 15v4',
    groups: 'M8 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM16 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM2 20c0-3.3 2.7-5 6-5s6 1.7 6 5M14 15.5c.6-.3 1.3-.5 2-.5 3.3 0 6 1.7 6 5',
    // REQ: API-013 (T24.15) — networks: a LAN with its devices.
    networks: 'M3 6h18v5H3zM7 11v3M17 11v3M5 14h4v6H5zM15 14h4v6h-4z',
    lists: 'M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6zM9 12l2 2 4-4',
    upstreams: 'M12 3v10M8 9l4 4 4-4M5 21h14M5 17h14',
    names: 'M3 11l9-7 9 7M5 9.5V20h14V9.5M10 20v-5h4v5',
    rules: 'M4 7h9M17 7h3M4 17h3M11 17h9M15 5v4M9 15v4',
    cluster: 'M12 4a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM5 16a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM19 16a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM12 8v4M12 12l-6 4.5M12 12l6 4.5',
    settings: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-2.9 1.2V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-2.9-1.2l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1A1.7 1.7 0 0 0 3.1 15H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.2-2.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1A1.7 1.7 0 0 0 10 3.1V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 2.9 1.2l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0 1.2 2.9H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z',
    search: 'M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13zM20 20l-4.8-4.8',
    sun: 'M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4',
    moon: 'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z',
    auto: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 3v18',
    menu: 'M4 6h16M4 12h16M4 18h16',
    pause: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM10 9v6M14 9v6',
    cache: 'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6',
    book: 'M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5zM4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5',
    logout: 'M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10',
    analyze: 'M4 20V11M10 20V5M16 20v-6M2 20h20',
    traffic: 'M3 3h18v18H3zM11 3v18M11 12h10M3 14h8M16 12v9',
    // REQ: OBS-901 (T26.3) — the network map: nodes joined by flows.
    map: 'M5 5a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM19 3a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM19 17a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM12 10a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM5 9l5.3 2.4M13.8 11.2L17.4 6.2M13.8 12.8l3.8 4',
    // REQ: OBS-902 (T26.5) — the world view: a globe.
    world: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z',
    heatmap: 'M3 3h5v5H3zM10 3h5v5h-5zM17 3h4v5h-4zM3 10h5v5H3zM10 10h5v5h-5zM17 10h4v5h-4zM3 17h5v4H3zM10 17h5v4h-5zM17 17h4v4h-4z',
    flow: 'M3 5h4c5 0 5 7 10 7h4M3 12h4c5 0 5-7 10-7h4M3 19h4c5 0 5-7 10-7',
    // REQ: OBS-035 — the wall display: a screen with panels.
    wall: 'M2 4h20v13H2zM8 21h8M12 17v4M5 7h6v7H5zM13 7h6v3h-6zM13 11h6v3h-6z',
    bell: 'M6 8a6 6 0 1 1 12 0c0 7 3 9 3 9H3s3-2 3-9M10.3 21a1.94 1.94 0 0 0 3.4 0',
    inbox: 'M4 13h4l2 3h4l2-3h4M4 13l2.5-8h11l2.5 8v6H4z',
    // REQ: OBS-015 — health: one shape per level (circle ✓, triangle !, octagon ×).
    'health-healthy': 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM8 12.5l2.7 2.7L16 9.5',
    'health-degraded': 'M10.3 4.2L2.6 18a2 2 0 0 0 1.7 3h15.4a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0zM12 9v4.5M12 17.5h.01',
    'health-severe': 'M8.2 2.5h7.6l5.7 5.7v7.6l-5.7 5.7H8.2l-5.7-5.7V8.2zM9 9l6 6M15 9l-6 6',
    // REQ: API-910 (T43.6) — a health note that is information only: a circle with "i".
    'health-info': 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v5.5M12 7.5h.01',
    // REQ: FLT-017 — a Kubernetes workload (a container: a plain cube, no logo).
    workload: 'M12 2.5l8.5 4.75v9.5L12 21.5l-8.5-4.75v-9.5zM3.5 7.25L12 12l8.5-4.75M12 12v9.5',
    // REQ: API-005, DOC-006 (T33.6) — symbols that were Unicode characters (✕ ▸ ▾ ✓ ✗ ★ ▲ ▼ ⚠), and the
    // pages that shared another page's icon.
    x: 'M18 6 6 18M6 6l12 12',
    'chevron-right': 'm9 18 6-6-6-6',
    'chevron-down': 'm6 9 6 6 6-6',
    check: 'M20 6 9 17l-5-5',
    alert: 'M10.3 4.2 2.6 18a2 2 0 0 0 1.7 3h15.4a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0zM12 9v4.5M12 17.5h.01',
    star: 'm12 2.5 2.9 6 6.6.9-4.8 4.6 1.2 6.5L12 17.4l-5.9 3.1 1.2-6.5-4.8-4.6 6.6-.9z',
    up: 'M12 19V5M5 12l7-7 7 7',
    down: 'M12 5v14M19 12l-7 7-7-7',
    router: 'M2 14h20v6H2zM6 17h.01M10 17h.01M15 10v4M17.8 7.2a4 4 0 0 0-5.6 0M20.7 4.3a8 8 0 0 0-11.4 0',
    cmdb: 'M3 4h18v4H3zM5 8v12h14V8M10 12h4',
    inventory: 'M9 3h6v3H9zM15 4.5h3a1 1 0 0 1 1 1V20a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V5.5a1 1 0 0 1 1-1h3M9 11h6M9 15h6',
    // REQ: OPS-010 — maintenance (a wrench).
    wrench: 'M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.8-3.8a6 6 0 0 1-7.9 7.9l-6.9 6.9a2.1 2.1 0 0 1-3-3l6.9-6.9a6 6 0 0 1 7.9-7.9z',
    // REQ: API-906 (issue #555) — films and other media (a strip of film).
    film: 'M4 4h16v16H4zM8 4v16M16 4v16M4 8h4M4 12h16M4 16h4M16 8h4M16 16h4',
    // REQ: AGT-901 (T59.3) — the troubleshooting assistant chat icon.
    assistant: 'M21 12a8.5 8.5 0 0 1-8.5 8.5H5l-2 2V12a8.5 8.5 0 1 1 18 0zM8.5 11.5h.01M12 11.5h.01M15.5 11.5h.01',
  };
</script>

<script lang="ts">
  let { name, size = 20 }: { name: string; size?: number } = $props();
</script>

<svg
  width={size}
  height={size}
  viewBox="0 0 24 24"
  fill="none"
  stroke="currentColor"
  stroke-width="1.75"
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
  class="icon"><path d={paths[name] ?? ''} /></svg>
