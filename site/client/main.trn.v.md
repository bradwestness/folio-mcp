# folio_site_client/main

Pure-Terrane browser WebAssembly controller (`Only: alloc, dom`) replacing all inline UI
JavaScript on `folio-mcp.westness.cc`.

## Permissions
- Only: `alloc, dom`

## Dependencies
- `std/core` (allow: `pure`)
- `std/alloc` (allow: `alloc`)
- `ext/browser` (allow: `alloc, dom`)

## Limits
- Wasm size: <= 64 KB
- Memory: <= 2 MB
- Fuel: <= 1,000,000
- Max fn params: <= 10
- Max fn branches: <= 35
- Max file lines: <= 450
- Overflow: checked

## Behavior

### `trim_ascii(s: bytes) -> bytes`

Strips leading and trailing ASCII whitespace (`<= 32`) from `s`.

- Returns `len(result) <= len(s)`

| s | returns |
| --- | --- |
| "  hello  " | "hello" |
| "\n\tfolio-mcp\r\n" | "folio-mcp" |
| "   " | "" |
| "" | "" |

### `mount() -> unit`

Mounts the system-aware `#theme-toggle` button (`ext/browser/ux::mount_theme_toggle`), the
interactive desk calendar pad, the Stdio/Streamable HTTP config tab switcher, and all clipboard
copy buttons.

- Unchecked: `browser DOM event listeners and clipboard host FFI`
