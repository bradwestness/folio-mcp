# folio_site/main

Pure-Terrane Slipform + Tarmac static site builder entrypoint for `folio-mcp.westness.cc`.

Renders `index.html`, `api/index.html`, and `sitemap.xml`, audits internal links and `#anchor`
fragments across rendered pages via `ext/slipform/site_index::ssg_check_links`, emits
`wasm/terrane.boot.mjs`, copies static assets (`styles.css`, `robots.txt`, `og-image.png`) into
the target output directory (defaulting to `site/dist` when run from repository root or `dist`
when run from `site/`), and supports `--serve [--port <N>]` zero-Node live-reload local preview
via `ext/slipform/serve::slipform_serve`.

## Permissions
- Only: `alloc, async, clock, fs, io, net, rng`

## Dependencies
- `std` (allow: `alloc, async, clock, fs, io, net, rng`)
- `ext/slipform` (allow: `alloc, async, clock, fs, io, net, rng`)
- `ext/browser` (allow: `alloc`)

## Limits
- Wasm size: <= 768 KB
- Memory: <= 16 MB
- Fuel: <= 200,000,000
- Max fn params: <= 10
- Max fn branches: <= 35
- Max file lines: <= 450
- Overflow: checked

## Behavior

### `main(args: string) -> int`

Builds the complete static site into the relative output directory specified in `args` (or
`--out <dir>`, defaulting to `site/dist` from repo root or `dist` from `site/`) and verifies all
internal links and `#anchor` references. Pass `--serve` (with optional `--port <N>`, default
`8080`) to launch Slipform's live-reload preview server on `127.0.0.1:<port>`. Returns `0` on
success or `1` on error.

- Returns `result == 0 or result == 1`
