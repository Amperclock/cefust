# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`cefust` — a Rust CLI that converts CEF (Common Event Format) security logs into a single CSV.
Written collaboratively with an LLM ("vibecoded"); the parser is tested and benchmarked, but
treat unfamiliar corners as unverified rather than assuming intent.

Binary-only crate — there is no lib target, so **`cargo test --lib` fails**. Unit tests live in
`#[cfg(test)] mod tests` blocks inside each source file, which is deliberate: most of the parsing
logic is private and only reachable from the same module.

## Commands

```bash
cargo build --release          # binary at target/release/cefust
cargo test                     # 57 unit tests
cargo test unescape            # run tests matching a substring
cargo test -- --nocapture      # see println! output from tests
cargo fmt && cargo fmt --check  # repo is rustfmt-clean; keep it that way
```

The tree builds with **zero warnings** in dev, release, and test profiles. A new warning is a
regression worth fixing before moving on.

Run it against the checked-in sample:

```bash
cargo run --release -- -i forti_sample.cef -o /tmp/out.csv -f syslog
```

## CLI surface

| Flag | Default | Notes |
| --- | --- | --- |
| `-i`, `--input` | *required* | A file, or a directory scanned non-recursively |
| `-o`, `--output` | `output.csv` | One CSV, however many inputs there are |
| `-f`, `--format` | `extension` | `syslog` / `plain` / `extension`; a clap `ValueEnum`, so a bad value is rejected with the valid list rather than silently defaulting |
| `-e`, `--ext` | `cef` | Directory input only; a leading dot is tolerated |
| `-v`, `--verbose` | off | Lists the resolved input files, nothing more |

Help text comes from `///` doc comments on `Args` (`main.rs:13`), and `README.md` reproduces the
`--help` block verbatim. Change one, change the other — nothing enforces it.

## Architecture

Two source files with a hard split of responsibility:

| File | Role |
| --- | --- |
| `src/main.rs` | CLI, path resolution and validation, the two passes, CSV writing. All I/O lives here. |
| `src/custom_structures.rs` | All parsing. Pure functions over `&str`; performs no I/O and knows nothing about files. |

Everything else at the root is documentation or fixtures: `README.md` (user-facing), this file,
`forti_sample.cef` (the fixture), and two scratch leftovers noted under *Reference data*.

### The two-pass design

A CSV header must be written before any data row, but the full column set is only known after
reading the last line — a device can emit a new key anywhere in the input. The alternative
(buffering every row) costs memory proportional to input size, so the code reads the inputs
**twice** instead:

1. `get_unique_keys` (`main.rs:162`) — scans every line of every input, accumulating the union of
   extension keys in first-seen order. That ordering becomes the column layout.
2. `get_data` (`main.rs:218`) — reopens the inputs, writes the header, then streams one CSV row
   per line straight to a `BufWriter`.

Peak memory therefore depends only on the longest single line and the number of distinct columns,
never on input size. Benchmark to preserve: **102 MB in → 63 MB CSV out, ~1 s, ~2 MB peak RSS**.
A change that makes memory scale with input size is a regression, not an optimization.

Both passes reopen each file by path. An earlier single-file version used `seek(0)` to rewind one
shared handle; that was removed when directory input landed.

### Parsing layers

`ParsedLine::parse` (`custom_structures.rs:123`) peels the envelope named by `-f`, then
`ExtensionPairs` tokenizes what's left:

```
Dec 27 11:07:55 FGT-A-LOG CEF: 0|Fortinet|Fortigate|v6.0.3|00013|traffic:forward close|3|src=10.1.100.11 spt=54190
└────────── syslog prefix ─────────┘└──────────── 7 CEF header fields ─────────────┘└────── extension ──────┘
     SyslogLine::parse                       CEFLine::parse                          ExtensionPairs
```

`-f` selects which of the three shapes to expect and applies to a whole run:
`syslog` (prefix + header + extension), `plain` (header + extension), `extension` (bare pairs).
Lines that don't match are skipped, not fatal.

## Function map

### `src/main.rs`

- `main:34` — resolve inputs, validate output, run both passes.
- `fail:64` — prints `error: …` and exits 1. Deliberately **not** called from the validation
  functions: they return `Result<_, String>` so tests can assert on failures without
  `std::process::exit` killing the test binary. Keep that split.
- `collect_input_files:76` — resolves `-i` into a sorted `Vec<PathBuf>`. A file path is used as-is
  regardless of extension; a directory contributes non-recursively the files matching `--ext`.
  Opens every candidate to prove readability.
- `check_readable:129` — opens the file; the only trustworthy permission check.
- `check_output_writable:138` — rejects a directory or a missing parent, then opens with
  `create` **but not `truncate`**.
- `get_unique_keys:162` / `get_data:218` — the two passes.
- `open_input:204`, `read_line:209` — abort helpers that attach the offending path to the message.
- `write_csv_row:299`, `write_csv_field:314` — RFC 4180 writer.

### `src/custom_structures.rs`

- `LogFormat:6`, `header_columns:17` — the format enum (also the clap `ValueEnum`) and the columns
  each format contributes ahead of the extension keys.
- `CEFLine:50` / `parse:65` — the seven header fields, as `Cow<'a, str>`.
- `SyslogLine:82` / `parse:92` — `date`/`time`/`host` plus a nested `CEFLine`.
- `ParsedLine:113` — the union type the passes actually consume: `parse:123`, `extension:131`,
  `fill_header_fields:142`, `MAX_HEADER_FIELDS:121`.
- `split_header_fields:169` — splits at the first seven *unescaped* pipes into a stack array.
- `next_token:196` — byte range of the next whitespace-delimited token.
- `ExtensionPairs:221` / `new:228` — the tokenizer; `Iterator::next:240` holds the real work.
  Fields are private on purpose: `new` is the only way to build one, so the cursor can't be
  desynchronised from the line it points into.
- `find_next_key_start:317` — the one-token lookahead (see below).
- `unescape:345`, `unescape_header:380` — escape resolution, borrowing when there's nothing to undo.

## Invariants and traps

These are load-bearing. Each was arrived at by fixing a real bug or a measured regression.

**1. Nothing allocates on the happy path.** `ExtensionPairs` yields `(&str, Cow<'a, str>)` borrowed
from the caller's line buffer; `unescape` returns `Cow::Borrowed` unless the value actually contains
a backslash. Converting these to `String` for readability would reintroduce millions of allocations.

**2. Never collect `ExtensionPairs` results into a buffer that outlives the line.** Both passes
reuse one `String` and call `line.clear()` each iteration. Anything holding `&str` into that buffer
must be consumed within the same iteration. This is why the tokenizer is an `Iterator` rather than a
function returning `Vec` — the borrow checker rejecting a reused `Vec` here is the design working,
not an obstacle to route around.

**3. Scanning is over `&[u8]`, never `chars()`.** Every CEF delimiter (`=`, `"`, `\`, `|`,
whitespace) is ASCII, and UTF-8 continuation bytes are all ≥ 0x80, so an ASCII byte can never occur
inside a multibyte sequence — byte offsets at delimiters are always valid char boundaries. A
`chars().collect::<Vec<char>>()` version was ~3.6× slower and allocated 4 bytes per character.

**4. Key dedup tests the borrowed `&str` before allocating.** `HashSet<String>::contains` accepts
`&str` via `Borrow`, so `to_string()` runs only for genuinely new keys. Reverting to
`Vec::contains(&key)` forces an allocation per key per line.

**5. `header_columns()` and `fill_header_fields()` must stay in lockstep**, and
`MAX_HEADER_FIELDS` must be ≥ the longest `header_columns()`. A mismatch silently shifts every
column in the output. Two tests guard this: `declared_columns_and_filled_cells_stay_in_step` and
`filled_cells_follow_the_declared_column_order`.

**6. Escape rules differ by region and are not interchangeable.**
Header fields: `\|` and `\\` only (equals needs no escaping there, and `\n` is extension-only).
Extension values: `\=`, `\\`, `\n`, `\r`. Pipes inside the extension are **never** escaped, which is
exactly why `split_header_fields` stops after seven delimiters and returns the remainder untouched.

**7. The one-token lookahead is the core algorithm.** CEF values are unquoted and may contain
spaces, so whitespace is ambiguous:

```
FTNTFGTdstcountry=United States FTNTFGTsrccountry=Reserved
                        ↑                       ↑
              inside a value              a real separator
```

On hitting whitespace, `find_next_key_start` peeks at the next token and asks whether it terminates
at an **unescaped** `=`. Skipping escaped pairs during that peek is what stops `msg=hello world\=x`
from inventing a phantom `world\` column. Each token is scanned at most twice, so this stays O(n)
per line despite looking quadratic.

**8. Duplicate keys on one line: last wins.** Real Fortinet emailfilter events carry `duser=` twice.
`get_data` clears the cell before writing, so the values don't concatenate.

**9. CSV quoting is mandatory, not cosmetic.** Real values contain commas
(`FTNTFGTipaddr=10.0.0.1, 10.0.0.2`). Unquoted, they shift every later column on that row.

**10. Validation order matters.** All inputs are proven readable *before* the output file is
touched, and the writability check must not truncate. Otherwise an unreadable input on file 9 of 10
destroys the user's previous CSV before failing.

**11. The parser always receives `line.trim_end()`.** Trailing-whitespace handling in the last
unquoted value depends on this.

## Behavior contracts (chosen by the user; don't change without asking)

- Any unreadable input **aborts** the whole run — no partial CSV, no skip-and-continue.
- Rows carry **no** source-file column, even when many files merge into one CSV.
- `--ext` defaults to `cef`, applies only to directory input, tolerates a leading dot.
- Directory input is **non-recursive**; a subdirectory named `archive.cef` is ignored.
- A directory with no matching files is an **error**, not an empty CSV.
- One `-f` applies to every file in a run; there is no per-file auto-detection.

## Testing

57 tests: 31 in `custom_structures.rs` (parser internals, escaping, malformed input, multibyte),
26 in `main.rs` (CSV quoting, path/permission validation, end-to-end conversion for all three
formats, directory merging).

Regression tests are named after the bug they pin — e.g.
`an_escaped_equals_does_not_start_a_new_key`, `a_pipe_inside_the_extension_does_not_truncate_the_row`,
`unquoted_values_may_contain_spaces`. When fixing a parser bug, add one in that style.

Tests use `temp_path`/`temp_dir_with` helpers built on `std::env::temp_dir()` plus a nanosecond
timestamp and an atomic counter — no dev-dependencies, and safe under parallel test threads.

Worth repeating when adding tests: **verify a new test can actually fail.** Temporarily revert the
fix it covers and confirm it goes red.

## Reference data

`forti_sample.cef` — 14 real Fortinet FortiGate lines, syslog-prefixed. It is the de facto fixture
because it contains most of the hard cases: unquoted multi-word values (`United States`), an
embedded pipe inside an extension value (`FTNTFGTrawdata`), `\=` escapes, a comma inside a value,
and a duplicate `duser=` on line 7. Note Fortinet writes `CEF: 0` with a space, which
`CEFLine::parse` trims.

`output.csv` and `sample_text_file.txt` at the repo root are leftover scratch artifacts, not inputs.
Nothing reads them; they predate the current CLI and can be deleted.

## Known limitations

- `-f` is per-run, so a directory mixing syslog-prefixed and plain CEF needs two invocations.
- Rows carry no source-file column, so once merged you cannot tell which file a row came from.
  This was a deliberate choice, not an oversight — see *Behavior contracts*.
- A trailing unquoted value retains trailing whitespace (unreachable in practice — lines are
  trimmed before parsing).
- Nothing is committed yet: the working tree is entirely untracked on branch `master`, and the
  repo has no initial commit. `README.md` and this file are new and uncommitted too.
- No license file yet.

## State at handover

Feature-complete for what has been asked so far, and green: 57 tests pass, `cargo fmt --check` is
clean, and all three build profiles emit zero warnings. The last verification run converted the
14-line sample to 118 columns × 14 rows, and a 10-file / 102 MB directory to 140,000 rows in ~1 s
at ~2 MB RSS.

No known bugs are outstanding. The natural next steps, none of them started, are: a license file,
an initial commit, per-file format auto-detection, and an optional source-file column — the last
two would both reverse an explicit user decision, so ask first.
