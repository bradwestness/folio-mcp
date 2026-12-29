# folio_site/main

Pure-Terrane Slipform + Tarmac static site builder entrypoint for `folio-mcp.westness.cc`.

Renders `index.html`, `api/index.html`, and `sitemap.xml`, emits `wasm/terrane.boot.mjs`, and
copies static assets (`styles.css`, `robots.txt`, `og-image.png`) into the target output
directory (defaulting to `site/dist` when run from repository root or `dist` when run from
`site/`).

## Permissions
- Only: `alloc, io, fs`

## Dependencies
- `std` (allow: `alloc, io, fs`)
- `ext/browser` (allow: `alloc`)

## Limits
- Wasm size: <= 256 KB
- Memory: <= 16 MB
- Fuel: <= 50,000,000
- Max fn params: <= 10
- Max fn branches: <= 35
- Max file lines: <= 450
- Overflow: checked

## Behavior

### `main(args: string) -> int`

Builds the complete static site into the relative output directory specified in `args` (or
`site/dist` by default), returning `0` on success or `1` on error.

- Returns `result == 0 or result == 1`
