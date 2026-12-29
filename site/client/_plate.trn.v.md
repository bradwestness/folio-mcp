# folio_site_client

Pure-Terrane, Z3-verified browser WebAssembly controller (`Only: alloc, dom`) powering all
client-side interactivity on **`folio-mcp.westness.cc`** via `ext/browser/{js,dom,ux,device}`
and `wasm/terrane.boot.mjs` — zero hand-written UI JavaScript:
- System-aware light/dark desk lighting switcher (`#theme-toggle`, `ext/browser/ux::mount_theme_toggle`)
- Interactive monthly executive desk calendar pad (`#cal-grid`, `#cal-prev`, `#cal-today`, `#cal-next`)
- Stdio vs Streamable HTTP configuration tab switcher (`.config-tab`, `.config-panel`)
- One-click clipboard copy buttons (`[data-copy-target]`, `#copy-active-config`)

## Permissions
- Only: `alloc, dom`

## Dependencies
- `std/core` (allow: `pure`)
- `std/alloc` (allow: `alloc`)
- `ext/browser` (allow: `alloc, dom`)

## Entrypoint
- `main::mount`

## Limits
- Wasm size: <= 64 KB
- Memory: <= 2 MB
- Fuel: <= 1,000,000
- Max fn params: <= 10
- Max fn branches: <= 35
- Max file lines: <= 450
- Overflow: checked
