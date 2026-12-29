# folio_site

Pure-Terrane static site generator for **[folio-mcp.westness.cc](https://folio-mcp.westness.cc)**
powered by **Slipform** + **Tarmac** (`views/*.trn.{html,xml}`) and a pure-Terrane browser
WebAssembly controller (`client/` -> `wasm/site.wasm` + `wasm/terrane.boot.mjs`) — zero Node.js
and zero hand-written UI JavaScript.

## Permissions
- Only: `alloc, io, fs, dom`

## Dependencies
- `std` (allow: `alloc, io, fs`)
- `ext/browser` (allow: `alloc, dom`)

## Entrypoint
- `main`

## Limits
- Wasm size: <= 256 KB
- Memory: <= 16 MB
- Fuel: <= 50,000,000
- Max fn params: <= 10
- Max fn branches: <= 35
- Max file lines: <= 450
- Overflow: checked
