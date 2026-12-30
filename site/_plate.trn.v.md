# folio_site

Pure-Terrane static site generator for **[folio-mcp.westness.cc](https://folio-mcp.westness.cc)**
powered by **Slipform** (`ext/slipform/{site_index,serve}`) + **Tarmac** (`views/*.trn.{html,xml}`)
and a pure-Terrane browser WebAssembly controller (`client/` -> `wasm/site.wasm` +
`wasm/terrane.boot.mjs`) — zero Node.js and zero hand-written UI JavaScript. Audits internal links
and `#anchor` fragments at build time via `ssg_check_links` and supports `--serve [--port <N>]`
live-reload preview via `slipform_serve`.

## Permissions
- Only: `alloc, async, clock, fs, io, net, rng, dom`

## Dependencies
- `std` (allow: `alloc, async, clock, fs, io, net, rng`)
- `ext/slipform` (allow: `alloc, async, clock, fs, io, net, rng`)
- `ext/browser` (allow: `alloc, dom`)

## Entrypoint
- `main`

## Limits
- Wasm size: <= 768 KB
- Memory: <= 16 MB
- Fuel: <= 200,000,000
- Max fn params: <= 10
- Max fn branches: <= 35
- Max file lines: <= 450
- Overflow: checked
