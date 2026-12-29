# folio_site_client/calendar

Pure-Terrane calendar math and DOM controller (`Only: alloc, dom`) for the interactive monthly
executive desk calendar pad (`#cal-grid`, `#cal-month-label`, `#cal-prev`, `#cal-today`,
`#cal-next`).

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

### `is_leap_year(year: int) -> bool`

Returns `true` iff Gregorian `year` (`1..=9999`) is a leap year.

- Given `year >= 1 and year <= 9999`

| year | returns |
| --- | --- |
| 2000 | true |
| 1900 | false |
| 2024 | true |
| 2026 | false |

### `days_in_month(year: int, month: int) -> int`

Returns the number of days (`28..=31`) in zero-indexed Gregorian `month` (`0..=11`) of `year`.

- Given `year >= 1 and year <= 9999 and month >= 0 and month <= 11`
- Returns `result >= 28 and result <= 31`

| year | month | returns |
| --- | --- | --- |
| 2024 | 1 | 29 |
| 2026 | 1 | 28 |
| 2026 | 3 | 30 |
| 2026 | 11 | 31 |

### `first_weekday(year: int, month: int) -> int`

Returns the day of week (`0 = Sun .. 6 = Sat`) for the 1st of zero-indexed `month` (`0..=11`)
in Gregorian `year` (`1970..=9999`) using Sakamoto's algorithm.

- Given `year >= 1970 and year <= 9999 and month >= 0 and month <= 11`
- Returns `result >= 0 and result <= 6`

| year | month | returns |
| --- | --- | --- |
| 2026 | 11 | 2 |
| 2024 | 1 | 4 |
| 2000 | 0 | 6 |
| 1970 | 0 | 4 |

### `month_name(month: int) -> bytes`

Returns the English month name for zero-indexed `month` (`0..=11`).

- Given `month >= 0 and month <= 11`
- Returns `len(result) >= 3`

| month | returns |
| --- | --- |
| 0 | "January" |
| 11 | "December" |

### `mount_calendar() -> unit`

Reads the browser's current local date, renders the interactive desk calendar grid, and wires
`#cal-prev`, `#cal-next`, and `#cal-today` navigation buttons.

- Unchecked: `browser DOM event listeners and Date host FFI`
