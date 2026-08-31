# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`cefust` — a Rust CLI that converts CEF (Common Event Format) security logs into a single CSV.
Written collaboratively with an LLM ("vibecoded"); the parser is tested and benchmarked, but
treat unfamiliar corners as unverified rather than assuming intent.

### Dependencies

Four, and the feature sets are deliberate — do not "tidy" them:

| Crate | Why |
| --- | --- |
| `clap` (derive) | the CLI |
| `sha2` | digests for `--trace` |
| `whoami` | operator identity via `getpwuid`/`gethostname`, not the forgeable `$USER`/`$HOSTNAME` |
| `chrono` (`default-features = false`, `clock` + `std`) | RFC 3339 timestamps with a real offset |

`chrono`'s `default-features = false` keeps `wasm-bindgen` and `js-sys` out of the tree; restoring
the defaults pulls both in for nothing. `clock` is what provides `Local`.

Parallelism is `std::thread::scope` from std, deliberately not `rayon`: the pool this needs is a
shared counter and a channel, and the four-dependency story is worth more than the twenty lines
it would save. Same reasoning for the hand-rolled FxHash in `pipeline.rs` and the SWAR scans in
`custom_structures.rs` — `rustc-hash` and `memchr` would each be a fifth crate for a page of code.

Binary-only crate — there is no lib target, so **`cargo test --lib` fails**. Unit tests live in
`#[cfg(test)] mod tests` blocks inside each source file, which is deliberate: most of the parsing
logic is private and only reachable from the same module.

## Commands

```bash
cargo build --release          # binary at target/release/cefust
cargo test                     # 99 unit tests
cargo test unescape            # run tests matching a substring
cargo test -- --nocapture      # see println! output from tests
cargo fmt && cargo fmt --check  # repo is rustfmt-clean; keep it that way
```

The tree builds with **zero warnings** in dev, release, and test profiles. A new warning is a
regression worth fixing before moving on.

Run it against the checked-in sample:

```bash
cargo run --release -- -i forti_sample.cef -o /tmp/out.csv -f syslog
cargo run --release -- -i forti_sample.cef -o /tmp/out.csv -f syslog -t   # + transcript
```

## CLI surface

| Flag | Default | Notes |
| --- | --- | --- |
| `-i`, `--input` | *required* | A file, or a directory scanned non-recursively |
| `-o`, `--output` | `output.csv` | One CSV, however many inputs there are |
| `-f`, `--format` | `extension` | `syslog` / `plain` / `extension`; a clap `ValueEnum`, so a bad value is rejected with the valid list rather than silently defaulting |
| `-e`, `--ext` | `cef` | Directory input only; a leading dot is tolerated |
| `-v`, `--verbose` | off | Narrates the run; see *The verbose narration* |
| `-t`, `--trace` | off | Writes `<output-stem>_summary.txt` beside the CSV; see *The trace transcript* |
| `-V`, `--version` | — | Added with `-t`, since the transcript reports a version |

Help text comes from `///` doc comments on `Args` (`main.rs:20`), and `README.md` reproduces the
`--help` block verbatim. Change one, change the other — nothing enforces it.

Version lives in `Cargo.toml` only; `--version` and the transcript both read `CARGO_PKG_VERSION`.
Two places do hard-code it and need updating by hand on a bump: the sample transcript and the
Status heading in `README.md`. Every version bump also gets a one-line row in the README's
**Changelog** table — newest first, with the date. Keep the sample transcript internally
coherent while you are there: its `version:` line and its `started:`/`ended:` timestamps should
look like they came from the same run.

**`README.md` carries no performance numbers.** No timings, no RSS figures, no multipliers — a
user-facing document should not go stale the moment someone runs the tool on different hardware,
and a benchmark reprinted without its method invites exactly that. State performance
qualitatively there ("parallel across cores", "substantially faster") and let *this* file hold
the measurements, which it can, because it also holds the corpora and the method. Three things in
the README look like numbers and are not, so leave them alone: the **1.5 GiB budget**, which is a
design constant a user needs in order to predict memory, the `conversion:` line inside the sample
transcript, and the durations inside the sample `-v` block. The last two illustrate the tool's own
output format on a fixture-sized input; neither is a claim about throughput.

## Architecture

Five source files. The rule that matters is the purity split, not the file count:

| File | Role |
| --- | --- |
| `src/main.rs` | CLI, path resolution and validation. Owns no conversion logic. |
| `src/pipeline.rs` | The conversion: window reading, chunking, the thread pool, row rendering, CSV writing. |
| `src/custom_structures.rs` | All parsing. Pure functions over `&str`; performs no I/O and knows nothing about files. |
| `src/trace.rs` | Everything `--trace` writes: hashing, host/program lookup, the transcript. Unreachable without `-t`. |
| `src/status.rs` | Everything `--verbose` prints: the settings summary, the file list, the narration of both passes. Unreachable without `-v`. |

`trace.rs` and `pipeline.rs` were split out rather than folded into `main.rs` to keep the
conversion path readable; the invariant to preserve is that **`custom_structures.rs` never gains
I/O**. `main.rs` is now validation and wiring only — the passes live behind `Conversion`.
`status.rs` follows `trace.rs`'s pattern: one flag's entire output in one file, so no wording for
the terminal lives in the conversion path. The pipeline reports through the `Progress` trait
(`pipeline.rs:61`) and knows nothing about how any of it is presented.

Everything else at the root is documentation or fixtures: `README.md` (user-facing), this file,
`forti_sample.cef` (the fixture), and two scratch leftovers noted under *Reference data*.

### The two-phase design

A CSV header must be written before any data row, but the full column set is only known after
reading the last line — a device can emit a new key anywhere in the input. So the conversion is
two phases separated by a hard barrier, and **that barrier is not negotiable**: phase A finishes
over every input before phase B writes a byte.

1. `Conversion::discover_keys` (`pipeline.rs:158`) — scans every line of every input, accumulating
   the union of extension keys in first-seen order. That ordering becomes the column layout.
2. `Conversion::write_csv` (`pipeline.rs:199`) — writes the header, then one CSV row per line.

What changed in 1.2.0 is the unit of work, not the phase structure. Inputs are read in **window
groups**: as many whole files as fit `MEMORY_BUDGET`, or budget-sized runs of lines for a file
larger than the budget on its own. Two modes fall out of that:

- **Retained** — the whole input fit in one group, so phase A hands its bytes to phase B. Each
  file is read from disk **once**; phase B re-parses from memory. This is the common case.
- **Windowed** — the input exceeded the budget, so each phase streams groups in turn and the
  files are read twice, as before. Peak memory stays capped by the budget.

Within a group, work is cut at line boundaries into chunks that worker threads pull from a shared
counter (`available_parallelism` threads by default).

Benchmarks to preserve, warm cache, M2 Pro (6P+4E), **without `-t`**:

| input | time | peak RSS |
| --- | --- | --- |
| 110 MB → 68 MB CSV | ~0.08 s | ~145 MB |
| 110 MB, ~500 extra columns | ~0.11 s | ~178 MB |
| 1.5 GB → 946 MB CSV (retained) | ~1.2 s | ~1.53 GB |
| 1.65 GB (windowed) | ~1.75 s | ~1.66 GB |

The memory contract is now **bounded**, not constant: peak ≈ min(total input, `MEMORY_BUDGET`)
plus the in-flight rendered buffers. A change that pushes peak past ~1.7 GB on any input, or that
makes the *windowed* mode scale with input size, is a regression.

`-t` adds a full read of every input plus the output and the binary, single-threaded, so it is a
much larger relative cost than it used to be: **110 MB traced measured 0.22 s / 161 MB against
0.08 s / 145 MB untraced**. Expect a wider gap on a cold page cache.

### Parsing layers

`ParsedLine::parse` (`custom_structures.rs:133`) peels the envelope named by `-f`, then
`ExtensionPairs` tokenizes what's left:

```
Dec 27 11:07:55 FGT-A-LOG CEF: 0|Fortinet|Fortigate|v6.0.3|00013|traffic:forward close|3|src=10.1.100.11 spt=54190
└────────── syslog prefix ─────────┘└──────────── 7 CEF header fields ─────────────┘└────── extension ──────┘
     SyslogLine::parse                       CEFLine::parse                          ExtensionPairs
```

`-f` selects which of the three shapes to expect and applies to a whole run:
`syslog` (prefix + header + extension), `plain` (header + extension), `extension` (bare pairs).
Lines that don't match are skipped, not fatal.

### The verbose narration

`-v` is the only thing `status.rs` exists for, and the coupling to the pipeline is one trait:
`Progress` (`pipeline.rs:61`). `main` builds a `Status`, hands it to `Conversion::report_to`, and
the conversion calls four methods as it goes — `reading`, `scanned`, `rendering`, `rendered`.
Three properties are deliberate:

- **Every call is made from the single-threaded group loop, never from a worker.** A run therefore
  narrates itself identically whatever the thread count, which is the same contract the output
  itself keeps. `the_narration_does_not_depend_on_the_thread_count` pins it.
- **Reporting is per file and per group, never per line.** A run emits a handful of formatted
  strings whatever the input size, so `-v` costs nothing measurable and needs no benchmark of its
  own. Row counts come back with the rendered buffers rather than from a shared counter.
- **Nothing it prints can fail the run.** A status line that will not write is dropped
  (`cefust -v | head` closes the pipe long before a large conversion ends), which is the same
  call the transcript makes for a different reason.

Where the reports land differs by mode, and that is worth knowing before "fixing" it: phase A
reports a `read` per file (or per window), while phase B reports `converting` per segment and only
re-reads — so only prints `read` — in windowed mode. A file whose size is an exact multiple of
the budget gets one last `read` line for the window that turns out empty; that is `has_more`'s
conservatism showing through, not a bug.

## Function map

### `src/main.rs`

- `main:44` — capture argv, resolve inputs, validate every destination, run both phases, then
  write the transcript if `-t` was given. The `Status` is built before the `Conversion` because the
  conversion borrows it for the whole run; without `-v` it is `None` and the old one-line summary
  is all that prints.
- `fail:151` — prints `error: …` and exits 1. Deliberately **not** called from the validation
  functions: they return `Result<_, String>` so tests can assert on failures without
  `std::process::exit` killing the test binary. Keep that split.
- `collect_input_files:163` — resolves `-i` into a sorted `Vec<PathBuf>`. A file path is used as-is
  regardless of extension; a directory contributes non-recursively the files matching `--ext`.
  Opens every candidate to prove readability.
- `check_readable:216` — opens the file; the only trustworthy permission check.
- `check_output_writable:295` — rejects a directory or a missing parent, then opens with
  `create` **but not `truncate`**.
- `check_not_an_input:231` — refuses a destination that resolves to one of the inputs. Compares
  canonical paths, and canonicalizes an existing destination *whole* so a symlink sitting at the
  output is caught, not just its parent directory.
- `check_trace_destination:270` — derives the transcript path and proves it writable, all before
  the first phase.

### `src/pipeline.rs`

- `Progress:61` — the four reports `-v` renders; see *The verbose narration*.
- `Conversion:80` — one conversion. `new:124` reads `available_parallelism`; `budget`, `threads`
  and `chunk_target` are private knobs the tests pin to force windowing and multi-chunk runs on
  tiny inputs. Nothing on the CLI reaches them. `report_to:141` attaches a sink, and
  `threads:148` / `budget:152` read back what `-v` reports.
- `discover_keys:158` / `write_csv:199` — the two phases. `write_csv` consumes `retained` if
  `discover_keys` left it there, and otherwise re-reads.
- `Segment:98` — one run of complete lines from one input, still **raw bytes**. Validation is
  deliberately not done here; see invariant 3.
- `Chunk:106` / `chunk_text:114` — one work unit and its UTF-8 check, which runs inside the worker.
- `group_bytes:336` — how much of the budget a loaded group holds; the figure `-v` reports and
  the one `chunk_target_for` divides up.
- `GroupReader:345` / `next_group:383` — window groups, and where every `reading` report is made
  — before the read, so a big file is announced as it starts rather than once it lands.
  `has_more:379` is conservative on purpose: a false "more" only costs the retained fast path,
  never correctness.
- `read_window:467` — reads a window, trims to the last newline, carries the partial tail into
  the next one. Its second return value is *file exhausted*, **not** *read hit EOF* — see
  invariant 14.
- `read_up_to:512` — `reserve_exact` before the read is load-bearing; see invariant 13.
- `chunks_of:536` — cuts a group at line boundaries, in input order.
- `complete_lines:567` — the lines of a chunk, matching what the old `read_line` loop produced.
- `scan_group_keys:597` / `chunk_keys:635` — phase A workers. Results are indexed so the caller
  merges in chunk order.
- `Renderer:676` / `render_chunk:702` — phase B worker state, reused across chunks. `Source:661`
  and `Cell:667` are the generation-stamped row slots (invariant 8). `render_chunk` returns its row
  count alongside the buffer: skipped lines are not rows, so the count cannot be recovered later.
- `render_group:252` — spawns the workers, drains the channel, reorders by chunk index, and sums
  the row counts as it drains.
- `FxHasher:789` — the hand-rolled hasher; see invariant 12.
- `write_csv_row:833`, `needs_quoting:849`, `write_csv_field:860` — RFC 4180 writer.

### `src/trace.rs`

- `Run:31` — what one traced run reports; borrowed from `main`, written once, dropped.
- `summary_path:44` — `out.csv` → `out_summary.txt`. `None` when the path has no file name
  (`/`, `..`). It appends to the *stem*, so the result can never equal the output itself —
  which is why no aliasing guard is needed.
- `write:59` — gathers, then renders. `File::create`, i.e. **truncating**, deliberately unlike
  `check_output_writable`.
- `FileRecord:74` / `Transcript:95` — gather-then-render, so `render:143` is pure and testable
  against a `Vec<u8>` including its failure paths.
- `Transcript::gather:112` — every hash is taken here, *after* both passes. Hashing first would
  warm the page cache and flatter the duration the transcript then reports.
- `hash_file:235` — streams through `HASH_CHUNK` (64 KiB). See invariant 12.
- `hex:261`, `resolved:275`, `timestamp:284`, `duration:292`, `or_unavailable:304`.

### `src/status.rs`

- `Settings:27` — what the opening summary needs, borrowed from `main`. `directory` decides
  whether `--ext` is mentioned at all, since it does not apply to a single file.
- `Status:40` — the sink. `RefCell` because the pipeline reports through a shared reference while
  `main` still writes to the same handle; `rows` accumulates the per-group counts so `wrote:162`
  can total the run.
- `settings:60`, `files:87`, `scanning:133`, `columns:140`, `writing:155`, `wrote:162`, `done:180`
  — the blocks `main` prints, in the order it prints them. `files` stats each input, which is the
  only I/O in the file beyond the writer.
- `line:186` — the one place anything is written, and where a write error is dropped rather than
  propagated.
- `Progress for Status:202` — the four pipeline reports.
- `name:245` — progress lines show the file name, not the path. Safe because `-i` takes one file
  or one directory scanned without recursion, so names in a run cannot collide; the file list above
  has already given both in full.
- `plural:254`, `size:261`, `count:281`, `duration:296` — the number formatting. `size` guards
  against rounding to "1024.0 KiB"; `duration` is deliberately *not* `trace.rs`'s, which has a
  document format to keep.
- `wrapped:309` — greedy wrap of the key list, each broken line keeping its comma. A wide device
  emits hundreds of keys and both obvious layouts — one long line, or one key per line — are
  unreadable.

### `src/custom_structures.rs`

- `LogFormat:6`, `name:18`, `header_columns:27` — the format enum (also the clap `ValueEnum`),
  the spelling `-f` uses for it, and the columns each format contributes ahead of the extension
  keys. `name` exists because `Debug` prints `Syslog` where the CLI says `syslog`.
- `CEFLine:60` / `parse:75` — the seven header fields, as `Cow<'a, str>`.
- `SyslogLine:92` / `parse:102` — `date`/`time`/`host` plus a nested `CEFLine`.
- `ParsedLine:123` — the union type the passes actually consume: `parse:133`, `extension:141`,
  `fill_header_fields:152`, `MAX_HEADER_FIELDS:131`.
- `split_header_fields:179` — splits at the first seven *unescaped* pipes into a stack array.
- `next_token:213` — byte range of the next whitespace-delimited token.
- `ExtensionPairs:238` / `new:245` — the tokenizer. Fields are private on purpose: `new` is the
  only way to build one, so the cursor can't be desynchronised from the line it points into.
- `RawPair:258` / `next_raw:270` — the real work. Yields the value **unresolved**, with `escaped`
  flagging whether a backslash is present. `Iterator::next:365` is a thin wrapper that turns that
  into a `Cow`; the pipeline calls `next_raw` directly. `append_unescaped_value:391` is the
  scratch-buffer path (invariant 1).
- `find_next_key_start:405` — the one-token lookahead (see below).
- `find_stop:476` — the SWAR scan every hot loop rides on, with `eq_lanes:461`,
  `below_space_lanes:468`, and the two composite stop sets `value_stop_lanes:502` /
  `key_stop_lanes:514`. See invariant 3.
- `unescape:527`, `unescape_into:537`, `unescape_header:566` — escape resolution, borrowing when
  there's nothing to undo.

## Invariants and traps

These are load-bearing. Each was arrived at by fixing a real bug or a measured regression.

**1. Nothing allocates per value on the happy path.** `next_raw` yields borrowed `&str` halves and
a flag; the renderer either points a cell straight at the chunk or appends into one reusable
scratch `String`. `ExtensionPairs`'s `Iterator` impl still hands out a `Cow` for external callers,
but the pipeline must not use it — a `Cow::Owned` per escaped value is an allocation per value.

**2. Row cells are spans, not owned `String`s.** `Source::Chunk` stores byte offsets into the
chunk, `Source::Scratch` offsets into the line's scratch buffer. Offsets and not borrows because
the scratch keeps growing while earlier cells already point into it — a `&str` there would be
invalidated by the next `push_str`. Turning these back into `String` cells reintroduces a copy per
cell per row.

**3. Scanning is over `&[u8]`, eight bytes at a time, never `chars()`.** Every CEF delimiter (`=`,
`"`, `\`, `|`, whitespace) is ASCII, and UTF-8 continuation bytes are all ≥ 0x80, so an ASCII byte
can never occur inside a multibyte sequence — byte offsets at delimiters are always valid char
boundaries. `find_stop` tests a whole `u64` per iteration with the zero-in-a-word trick. Two
things about it that look like bugs and are not:

- **The masks over-approximate.** Borrow propagation can light lanes *above* a genuinely matching
  lane, and the `< 0x21` class covers control bytes that are not whitespace. Only the **lowest**
  set lane is ever used, and every caller re-checks the exact class at the byte `find_stop`
  returned, continuing the scan on a false stop. Both halves are load-bearing; dropping either
  breaks values containing control bytes.
- **`is_stop` must agree with `lanes`** (or be its byte-wise over-approximation). The two run on
  different parts of the same buffer — words, then the sub-word tail — so a disagreement produces
  a split that depends on the input's length. `find_stop_agrees_with_a_naive_scan_at_every_offset`
  pins every stop set against a naive scan at every offset, over buffers planting delimiters and
  their borrow-triggering neighbours at each lane position.

A `chars().collect::<Vec<char>>()` version was ~3.6× slower and allocated 4 bytes per character.

**4. Key dedup tests the borrowed `&str` before allocating.** `HashSet<String>::contains` accepts
`&str` via `Borrow`, so `to_string()` runs only for genuinely new keys. Per chunk the set holds
`&str` outright, so a repeated key allocates nothing at all; only the cross-chunk merge in
`discover_keys` pays a `String`, once per genuinely new key.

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
Each write replaces the cell's whole `Source`, so the values can't concatenate. Cells are **not**
cleared between rows — a cell counts as set only when its `generation` stamp matches the
renderer's, which is what keeps a 500-column layout from wiping 500 cells per row. Anything that
reads a cell must check the stamp; `stale_cells_from_an_earlier_row_never_leak_into_a_later_one`
pins it.

**9. CSV quoting is mandatory, not cosmetic.** Real values contain commas
(`FTNTFGTipaddr=10.0.0.1, 10.0.0.2`). Unquoted, they shift every later column on that row.

**10. Validation order matters.** All inputs are proven readable *before* any destination is
touched, and the writability check must not truncate. Otherwise an unreadable input on file 9 of 10
destroys the user's previous CSV before failing. `--trace` extends this: the transcript's
destination is resolved and proven writable in the same phase, so a bad `-t` destination fails the
run instead of surfacing once the CSV is already written. Note the consequence — validation now
*creates* up to two empty files, so a run that dies mid-pass leaves two stray artifacts.

**11. The parser always receives `line.trim_end()`.** Trailing-whitespace handling in the last
unquoted value depends on this.

**12. Hashing streams through a fixed buffer.** `hash_file` reads through a 64 KiB `Vec` and
accumulates the byte count as it goes. `fs::read`/`read_to_end` here would add the whole file to a
peak that already holds the retained input. Measured: 110 MB traced peaks at 161 MB against
145 MB untraced — the delta is the trace machinery, not the file.

**13. `reserve_exact` before each window read.** `read_to_end` doubles its buffer as it fills, and
the final doubling holds the old allocation and the new one at once — at window scale that peaked
at **3.2 GB for a 1.5 GiB budget**, twice what the budget promises. Reserving the exact window up
front means it fills without reallocating. A file shorter than the window leaves the excess as
untouched, and therefore non-resident, capacity.

**14. `read_window`'s second return value is "file exhausted", not "the read hit EOF".** A read can
reach EOF with whole lines still sitting in the carry. Returning EOF there drops that final window
along with the handle, silently losing the tail of every file whose last read came up short —
which is most of them. The distinction is `eof && carry.is_empty()`;
`every_budget_produces_the_same_bytes_as_retained_mode` caught it and pins it.

**15. Determinism is by ordered merge, not by luck.** Phase A's per-chunk key lists are merged in
**chunk order**, which is what reproduces the sequential first-seen column order; phase B's
rendered buffers are drained in **chunk index order**. Neither may become "whatever finishes
first" — the column layout and the row order both depend on it, and so does which validation error
surfaces when several chunks are bad. `thread_counts_do_not_change_a_single_byte` and
`key_first_seen_order_survives_chunking` pin both halves. What `-v` prints is bound by the same
rule for the same reason — see invariant 20.

**16. UTF-8 validation belongs in the worker, not the reader.** `Segment` carries raw bytes and
`chunk_text` validates inside the worker, so validation parallelizes with everything else; doing
it once per window at load time cost ~0.25 s on the 1.5 GB run. This is safe only because chunks
are cut at newlines and a multibyte sequence never contains one, so a chunk boundary can never
split a character.

**17. The hand-rolled `FxHasher` is a performance choice, not a security one.** SipHash's
DoS resistance buys nothing here — the keys come from logs the operator chose to convert — and it
costs real time across the ~10M lookups a large run makes. Do not use it for anything reached by
untrusted input selection.

**18. Two crate APIs that everyone gets wrong here.** Both were verified against docs.rs, and both
look like bugs if you don't know:

- **`sha2 0.11` / `digest 0.11` provide no `std::io::Write` impl** — removed on purpose, with a
  separate `digest-io` crate for it. `io::copy(&mut file, &mut hasher)` **does not compile**. The
  explicit read loop in `hash_file` is not an oversight; do not "simplify" it.
- **`whoami 2.x` has no `fallible` module.** It existed in 1.x, and every search result still
  says to use it. In 2.x `whoami::hostname()` and `whoami::username()` return
  `whoami::Result<String>` directly and are not deprecated.

**19. `{:02x}`, never `{:x}`, when hex-encoding a digest.** A `0x0f` byte renders as `f` under
`{:x}` and silently shortens the hash. `hex_encoding_pads_single_digit_bytes_with_a_leading_zero`
pins it, because published test vectors mostly don't.

**20. Progress reports come from the group loop, never from a worker.** Everything `-v` prints is
emitted between the parallel sections — `reading` from the group reader before the read,
`rendering` before the workers start, `scanned`/`rendered` once the group is done — so a run's
account of itself is as reproducible as its output.
`the_narration_does_not_depend_on_the_thread_count` pins it. Two consequences worth keeping:
row counts ride back with the rendered buffers and are summed in the *ordered* drain, and nothing
is reported per line, so `-v` stays free whatever the input size. Moving a report inside a worker
closure would also force `Sync` on the trait for no gain.

## Behavior contracts (chosen by the user; don't change without asking)

- Any unreadable input **aborts** the whole run — no partial CSV, no skip-and-continue. Same for
  an input that is not valid UTF-8.
- **The output is byte-identical whatever the thread count, and whichever mode ran.** This is a
  contract, not an implementation detail: a traced CSV has to be reproducible by a third party on
  different hardware. Any change that makes output depend on scheduling is a bug.
- Memory is bounded by `MEMORY_BUDGET` (1.5 GiB, `pipeline.rs:37`), not constant. It is a soft
  cap — a single line longer than the budget is still read whole — and a compile-time constant,
  not a flag.
- Rows carry **no** source-file column, even when many files merge into one CSV.
- `-v` narrates to **stdout** and never fails a run: a status line that cannot be written is
  dropped, on the same reasoning that makes an unwritable transcript a warning. Without `-v` the
  output is the one summary line it has always been.
- `--ext` defaults to `cef`, applies only to directory input, tolerates a leading dot.
- Directory input is **non-recursive**; a subdirectory named `archive.cef` is ignored.
- A directory with no matching files is an **error**, not an empty CSV.
- One `-f` applies to every file in a run; there is no per-file auto-detection.
- The output may not resolve to one of the inputs; `cefust` aborts rather than truncating a log it
  is about to read. Same for the `-t` transcript's destination.
- The transcript is named `<output-stem>_summary.txt` and is **overwritten** in full each traced run.
- A transcript that cannot be written is a **warning on stderr, exit 0** — the conversion itself
  succeeded, and the exit status goes on meaning that. Do not promote it to `fail()`.
- The duration in the transcript covers the two phases **only**, so it deliberately does not
  reconcile with `ended - started`; the gap is the hashing, which is now the larger share.

## Testing

122 tests: 35 in `custom_structures.rs` (parser internals, escaping, malformed input, multibyte,
the SWAR scans against a naive one), 19 in `pipeline.rs` (CSV quoting, window boundaries,
thread-count determinism, chunk-order key merging, stale-cell leakage, the progress reports), 33 in
`main.rs` (path/permission validation, end-to-end conversion for all three formats, directory
merging, trace destination validation), 18 in `status.rs` (the number formatting, the key-list
wrapping, and every block `-v` prints), 17 in `trace.rs` (hashing, the transcript's destination,
rendering).

Three habits specific to this suite:

- **The golden digest is the safety net for optimization work.**
  `the_sample_conversion_matches_its_recorded_digest` pins `forti_sample.cef` → an exact SHA-256,
  the same one the README's sample transcript shows. Unit tests catch logic errors; that digest
  catches the byte-level drift a parser rewrite actually produces. Any change to the conversion
  should also be diffed against a large corpus before it lands — see *Benchmarking*.
- **Pipeline tests pin `budget`, `threads` and `chunk_target` explicitly.** A test that leaves
  them at their defaults exercises one machine's core count over a two-line input, i.e. nothing.
  `chunk_target: Some(1)` forces one chunk per line and is how the ordering tests get their teeth.

Two habits specific to the status tests:

- **Assert on whole blocks, not on fragments.** `-v`'s output is the feature, so the tests compare
  `text.lines()` against the exact lines. `Status` is generic over its writer and `&mut Vec<u8>`
  is a `Write`, so no test-only constructor is needed — `Status::new(&mut buffer)`, then read the
  buffer once the borrow ends.
- **Pipeline-side narration is tested through a recorder**, not through `Status`: a `Progress` impl
  that appends to a `Mutex<Vec<String>>`, so the tests compare event *sequences* across thread
  counts without any formatting in the way.

Two habits specific to the trace tests:

- **Digests are checked against published vectors** (FIPS 180-4 `abc`, the empty-file digest), and
  the end-to-end tests recompute the CSV's digest with `Sha256` *directly* rather than calling
  `hash_file` — checking the transcript against itself would pass whatever it computed.
- **Never build a test output path as `temp_path("out.csv")`.** That yields
  `cefust_test_out.csv_<nanos>_<seq>`, whose stem is `cefust_test_out`, so every parallel test
  derives the *same* `cefust_test_out_summary.txt`. Use `temp_path("out")`.

Regression tests are named after the bug they pin — e.g.
`an_escaped_equals_does_not_start_a_new_key`, `a_pipe_inside_the_extension_does_not_truncate_the_row`,
`unquoted_values_may_contain_spaces`. When fixing a parser bug, add one in that style.

Tests use `temp_path`/`temp_dir_with` helpers built on `std::env::temp_dir()` plus a nanosecond
timestamp and an atomic counter — no dev-dependencies, and safe under parallel test threads.

Worth repeating when adding tests: **verify a new test can actually fail.** Temporarily revert the
fix it covers and confirm it goes red.

## Benchmarking

**This file is the only place performance numbers live** — `README.md` deliberately carries none
(see *CLI surface*). The figures in *The two-phase design* were taken the way described here;
reproduce them before claiming a speedup or clearing a regression, and update them here when they
move.

Corpora, built from the fixture into a scratch directory (not the repo):

| corpus | recipe |
| --- | --- |
| ~110 MB | `forti_sample.cef` repeated 10,240× |
| ~110 MB, wide | same, with `uq<n>=v<n>` appended to every 200th line, 500 distinct keys |
| ~1.5 GB | repeated 143,360× — just under the budget, so it stays in retained mode |
| ~1.65 GB | the 1.5 GB and 110 MB corpora concatenated, to force **windowed** mode |

Method: one warmup run, then best-of-5 under `/usr/bin/time -l`, reading `real` and `maximum
resident set size`. Always `-f syslog`. Both modes must be measured — they are different code
paths, and the windowed one is where a memory regression hides (invariant 13 was found exactly
this way, and only on the 1.65 GB corpus).

Correctness gate, every time, before looking at any timing: convert the corpora and diff the
output digests against these, recorded from **1.1.0** before the 1.2.0 optimization work began
and unchanged by all of it. A speedup that changes an output byte is a bug.

```
411e998a265dc90d07023fb286d3283422f75df1ec3c9c0cfabc7eed5d40ec2d  ~110 MB
4c4b1b7f95a3cd0b4dc6b0e60af249f623809ab9bbdd7037d914bad00947f0ad  ~110 MB, wide
edf83bf00a1215d70538dd7d5123f8a8e2463ae54949101b42030aa542ffa454  ~1.5 GB
```

These hold only for corpora built exactly as the table says, `-f syslog`. The 1.65 GB corpus has
no digest here because it is a concatenation — check its row count instead,
`(143360 + 10240) * 14 + 1` = 2,150,401, which is what catches a dropped window.
`forti_sample.cef`'s own digest needs no note here: it is pinned in a test.

### Checking a change that should cost nothing

The `-v` work claimed to be free rather than fast, which needs the opposite of a benchmark: an A/B
against the pre-change binary that fails to find a difference, on a machine whose noise floor has
been measured. The method, when the corpora and the M2 Pro are not to hand:

1. Build two binaries from the same corpus-driving `main`, one against `git show HEAD~1:src/pipeline.rs`
   and one against the working tree, identical `rustc` flags.
2. Diff the output digests first — byte-identical or the timing does not matter.
3. Run them **interleaved** (A/B/A/B, 15 reps, warm cache), not one arm then the other: on a shared
   machine the drift between two blocks is larger than anything worth measuring.
4. Run the same binary against *itself* as a control. That A/A delta is the resolution; a real
   delta smaller than it has not been measured, whatever sign it carries.

Done that way for the `-v` change on a 4-core Xeon 2.80 GHz over a 110 MB synthetic corpus
(343,680 lines, so ~2.4× more lines per byte than the corpus table above, which is the direction
that flatters a per-line regression into visibility). **Not comparable to the table above** —
different hardware, different corpus. The A/A control came out at 0.25% on the minimum; old vs new
landed inside that band and changed sign between configurations, single- and multi-threaded, in
both modes. Peak RSS matched to 0.2 MiB. Which is what the accounting predicts: the only
unconditional addition to the hot path is one `usize` increment per rendered row, ~0.02% of a
single-threaded run at that line count, and everything else `-v` does is per file or per group.


## Reference data

`forti_sample.cef` — 14 real Fortinet FortiGate lines, syslog-prefixed. **It is not tracked in
git**, so a fresh clone has no fixture and `the_sample_conversion_matches_its_recorded_digest`
fails until the file is restored beside `Cargo.toml`. It is the de facto fixture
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
- The transcript name is built from the output's *stem*, so anything after the last dot is dropped:
  `report.2026-08-24` and `report.2026-08-25` share one `report_summary.txt`. Chosen knowingly, in
  favour of the cleaner name.
- The binary digest is of the executable file on disk, read after the run — not of the running
  image, and `current_exe()` may resolve to a moved or replaced file. Worded that way in the
  transcript on purpose; keep it honest.
- The memory budget is a compile-time constant. A `--memory` flag is the obvious next step and
  nothing in the design resists it; it just has not been asked for.
- Hashing under `-t` is single-threaded, so it now costs more wall time than the conversion it
  describes (0.14 s against 0.08 s on 110 MB). Hashing the inputs in parallel would fix that;
  the ordering constraint in `Transcript::gather` (hash *after* the passes) must survive it.
- `-t`'s three extra reads are not covered by the memory budget, though they are bounded (64 KiB).
- `-v` announces a window before reading it, so a file whose size is an exact multiple of the
  budget gets one last `read` line for the window that comes back empty. Reporting after the read
  instead would fix it and lose the point of the line, which is to name a big file as it starts.
- `-v` reports no progress *within* a group, so a single 1.5 GiB window is one `converting` line
  and then silence until it is done. Per-chunk reporting would have to come from the workers,
  which invariant 20 rules out.
- Branch is `main`; `.gitignore` is untracked.
- No license file yet.

## State at handover

Feature-complete for what has been asked so far: 122 tests, and `rustfmt --check` is clean.

**Verify with `cargo test` before trusting that count.** The `-v` work was authored in an
environment with no crates.io access, so `cargo build` and `cargo test` could not run there. What
*was* verified: the whole crate type-checks (`main.rs` and `trace.rs` included, tests and all)
against hand-written stand-ins for clap/sha2/whoami/chrono, and the 72 tests in the modules that
need no external crate — `custom_structures.rs`, `pipeline.rs`, `status.rs` — were compiled and
run for real, including the new ones, each checked against a mutation that makes it fail. The 50
tests in `main.rs` and `trace.rs` were type-checked but not executed; none of them were touched.

1.2.0 is the speedup release: **~11× faster** (110 MB: 0.92 s → 0.08 s; 1.5 GB: 13.1 s → 1.2 s)
in exchange for the constant-memory guarantee, which the user traded away deliberately with a
2 GB ceiling in mind. The route was windowed reads → parallel chunks → FxHash → SWAR scans, each
step measured, each verified byte-identical against digests recorded from 1.1.0 before any code
changed. Two bugs were caught by the new tests during that work and are pinned by invariants 13
and 14; both were in the window reader, neither in the parser.

The last verification run converted all four corpora against the 1.1.0 digests (all match),
converted the 14-line sample under `-t` and confirmed all three recorded digests against
`shasum -a 256`, and measured both the retained and windowed modes.

The README was then stripped of every performance figure at the user's request — the speedup is
described there qualitatively and nowhere numerically. That is a standing convention, not a gap
to fill in later; the numbers, the corpora and the method all live in this file instead. See
*CLI surface* for the two things in the README that resemble measurements but are not.

`-v` was then rebuilt as a narration rather than two debug prints (settings summary, input list,
and both passes reporting as they go), which is where `status.rs`, the `Progress` trait and
invariant 20 come from. The version was deliberately **not** bumped: the user framed this as the
first step of the `-v` work, so the changelog row and the `1.x` bump belong to whatever finishes
it. Nothing about the CSV, the transcript, or the memory contract changed, and the benchmarks
above were not re-measured because nothing on the hot path moved — the per-line cost of the new
row counter is one increment, and every report is per file or per group.

No known bugs are outstanding.

Natural next steps, none started: a license file, a `--memory` flag, parallel hashing under `-t`,
per-file format auto-detection, and an optional source-file column — the last two would both
reverse an explicit user decision, so ask first.
