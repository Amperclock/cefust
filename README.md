# cefust

A small, fast CLI that converts [CEF](https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-8.3/cef-implementation-standard/Content/CEF/Chapter%201%20What%20is%20CEF.htm)
(Common Event Format) logs into a single CSV file.

CEF is a flat `key=value` log format, which is awkward to open in a spreadsheet
or feed to a dataframe: every line carries a different subset of keys, and the
column set is only knowable after reading the whole input. `cefust` works that
out for you and emits one CSV with a consistent header.

> **Note:** this project is vibecoded — written in collaboration with an LLM
> (Claude Code) rather than hand-typed line by line. It is tested (see below), but
> read it with that in mind before putting it in a critical path.

## Features

- Converts a **single file** or **every matching file in a directory** into one CSV
- Handles the three shapes CEF turns up in: syslog-prefixed, plain CEF, or a bare extension
- **Parallel** across cores, with byte-identical output whatever the thread count
- **Bounded memory**: inputs are held in memory up to a 1.5 GiB budget, and anything
  larger streams through windows of that size
- Spec-correct escaping (`\|` in headers, `\=` `\\` `\n` `\r` in extension values)
- RFC 4180 CSV quoting, so values containing commas, quotes or newlines survive intact
- Unquoted multi-word values (`FTNTFGTdstcountry=United States`) parsed correctly
- `--trace` writes a chain-of-custody transcript beside the CSV, with a SHA-256
  for every file read and written
- `--verbose` narrates the run: what was resolved, which files are being read,
  and where each pass has got to

## Install

```bash
git clone <repo-url> && cd cefust
cargo build --release
```

The binary lands in `target/release/cefust`.

## Usage

```
Usage: cefust [OPTIONS] --input <INPUT>

Options:
  -i, --input <INPUT>        CEF file, or a directory of them, to convert
  -o, --output <OUTPUT>      Destination CSV [default: output.csv]
  -v, --verbose              Narrate the run: the resolved settings and input
                             files, then each pass as it happens, with the
                             extension keys it discovered
  -f, --format <LOG_FORMAT>  How much CEF envelope wraps each line
                             [default: extension] [possible values: syslog, plain, extension]
  -e, --ext <EXT>            Which files to pick up when --input names a
                             directory [default: cef]
  -t, --trace                Write a transcript of the conversion next to the
                             output, recording the operator, this binary, and a
                             SHA-256 of every file read and written
  -h, --help                 Print help
  -V, --version              Print version
```

(Reflowed to fit; `cefust --help` prints the same options on single lines.)

### Examples

Convert one syslog-style CEF file:

```bash
cefust -i forti_sample.cef -o events.csv -f syslog
```

Convert every `*.cef` file in a directory into one CSV:

```bash
cefust -i /var/log/cef -o merged.csv -f syslog
```

Same, but for `*.log` files:

```bash
cefust -i /var/log/cef -e log -o merged.csv -f syslog
```

### Picking a format

`-f` tells the parser how much envelope wraps the `key=value` payload. It applies
to **every** file in a run.

| `-f` | Expected line shape |
| --- | --- |
| `syslog` | `Dec 27 11:07:55 host CEF:0\|vendor\|...\|extension` |
| `plain` | `CEF:0\|vendor\|product\|version\|class\|name\|severity\|extension` |
| `extension` *(default)* | `key=value key=value ...` — no CEF header at all |

`syslog` adds `date, time, host` columns; `syslog` and `plain` both add the seven
CEF header columns (`cef_version`, `device_vendor`, …, `severity`). Extension keys
always follow. Lines that don't match the chosen format are skipped.

### Directory input

- Non-recursive — subdirectories are ignored, even one named `archive.cef`
- Only files matching `--ext` are read; everything else is left alone
- Files are processed in sorted filename order, so output is reproducible
- If **any** file can't be read, the run aborts before writing anything, leaving
  an existing output file untouched
- The output may not be one of the inputs — `cefust` refuses rather than
  truncating a log it is about to read
- A traced run drops a second artifact (`..._summary.txt`) beside the CSV. If that
  lands inside the scanned directory *and* matches `--ext`, a later run would pick
  it up as an input; `cefust` refuses that too rather than overwriting it

## Watching a run (`-v`)

Without `-v`, a conversion prints one line and gets on with it. With it, the run
narrates itself: the settings it resolved, the files it is about to read, and
where each of the two passes has got to.

```bash
cefust -i /var/log/cef -o merged.csv -f syslog -v
```

```
cefust 1.2.0

  input     /var/log/cef   (directory, *.cef)
  output    merged.csv
  format    syslog
  trace     off
  threads   8
  memory    1.5 GiB budget

files (2, 33.0 KiB)
  /var/log/cef/traffic.cef   21.0 KiB
  /var/log/cef/utm.cef       12.0 KiB

pass 1/2  scanning for extension keys
  read traffic.cef (21.0 KiB)
  read utm.cef (12.0 KiB)
  scanned 33.0 KiB, 18 keys so far
  18 extension keys -> 28 columns, in 0.4 ms
    deviceExternalId, FTNTFGTlogid, cat, FTNTFGTsubtype, src, spt, dst, dpt,
    proto, act, FTNTFGTdstcountry, FTNTFGTsrccountry, out, in, request, msg,
    FTNTFGTcatdesc, duser

pass 2/2  writing rows
  converting traffic.cef (21.0 KiB)
  converting utm.cef (12.0 KiB)
  rendered 33.0 KiB, 101 rows
  101 rows -> merged.csv (23.0 KiB), in 0.3 ms

done, both passes in 0.7 ms
```

Reading it:

- **The settings block** is what the run resolved, defaults included — the format
  it will parse with, how many worker threads it found, and the memory budget that
  decides whether the inputs are read once or twice.
- **`files`** lists every input in the order it will be read, so a `--ext` filter
  or a directory that picked up more than you expected shows up before any work
  starts.
- **`pass 1/2`** is the key scan. `read` marks a file starting; `scanned` closes a
  group of loaded bytes with the running key total. The pass ends with the column
  layout: the extension keys, plus the header columns the format contributes.
- **`pass 2/2`** is the conversion. `converting` marks a file starting, `rendered`
  closes a group with the rows it produced, and the last line names the CSV.

An input larger than the memory budget is read in windows, and both passes say so
(`read big.cef (2.1 GiB) window 2`). Only then does `pass 2/2` report reads of its
own: below the budget the inputs are read once, in pass 1, and pass 2 re-parses
them from memory.

The closing time covers the two passes, the same figure `--trace` records as the
conversion — not the hashing a traced run does afterwards.

## Forensic transcript (`-t`)

CEF logs turn up in incident response and in litigation, where a CSV on its own
is not much of an exhibit: nothing in it records who produced it, from what, or
with which build of the tool. `-t` writes a plain-text transcript beside the CSV
so a third party can re-verify all three.

```bash
cefust -i forti_sample.cef -o /tmp/out.csv -f syslog -t
```

The name comes from the output's, with the extension replaced — `out.csv` gives
`out_summary.txt`, `report` gives `report_summary.txt`. It is rewritten in full
on every traced run.

```
cefust forensic transcript

[Host]
hostname:   [REDACTED]
username:   [REDACTED]

[Program]
name:       cefust
version:    1.2.0
argv[0]:    ./target/release/cefust
path:       [REDACTED]/cefust/target/release/cefust   (resolved)
size:       1266960 bytes
sha256:     dca0ace90836547ce2656892901cbdd58d97e9a38239fe78bd707dd4c3a2c8d6
            (of the executable file at the path above, read after the run)

[Transcript]
started:    2026-08-29T18:47:06.439+02:00

arguments:
  [0] ./target/release/cefust
  [1] -i
  [2] forti_sample.cef
  ...

inputs (1):

  [1]
      name:       forti_sample.cef
      path:       [REDACTED]/cefust/forti_sample.cef   (resolved)
      size:       10727 bytes
      sha256:     d4bd4a764469521a8c33f94177145409f75a28f8720b1dca6204f64c58e2edd2

conversion: 0.436 ms   (both passes only; hashing excluded)

output:
      name:       out.csv
      path:       /private/tmp/out.csv   (resolved)
      size:       8177 bytes
      sha256:     4e81ea429b46706dc8608cbf339e30a46d1bb4f62050c62b300fec03c9a3118b

ended:      2026-08-29T18:47:06.444+02:00
```

The `[REDACTED]` fields above are this README's doing, not the tool's — a real
transcript prints the operator's hostname, username and absolute paths verbatim.
That is the whole point of the file; see the privacy note below.

Every digest is reproducible with a standard tool:

```bash
shasum -a 256 forti_sample.cef /tmp/out.csv target/release/cefust
```

Worth knowing:

- **Cost.** Hashing re-reads every input, plus the output and the binary, and
  unlike the conversion it is single-threaded — so on a large input it can take
  longer than the conversion it describes. Memory is unaffected: files are hashed
  through a fixed 64 KiB buffer rather than read whole. Expect a wider gap when the
  page cache is cold.
- **The binary digest is of the file on disk**, read after the run — not of the
  running memory image. `argv[0]` is recorded alongside the resolved path, because
  a divergence between the two is itself worth seeing.
- **The reported duration covers the two conversion passes only**, so it will not
  reconcile with `ended - started`; the difference is the hashing.
- **Privacy.** The transcript embeds the operator's username and hostname, and the
  absolute path of every file involved, in plaintext — in a file sitting next to a
  CSV that people forward by email. There is no redaction option; check before
  sending one on.
- If the transcript cannot be written, `cefust` warns on stderr and still exits
  `0` — the conversion itself succeeded, and the exit status keeps meaning that.

## How the conversion works

A CSV needs its header row written before any data row, but the full set of
columns isn't known until the last line has been read. So the conversion runs in
two phases, with a hard barrier between them:

1. **Discover columns.** Scan every line of every input, collecting the union of
   extension keys in first-seen order.
2. **Stream rows.** Write each line out as one CSV row, slotting values into their
   column and leaving missing keys empty.

Inputs are read in **windows**. When everything fits inside the 1.5 GiB budget —
the usual case — the bytes stay in memory between the phases, so the second phase
re-parses from RAM and the files are read from disk only once. Above the budget,
each phase streams budget-sized windows in turn, cut at line boundaries, and the
inputs are read twice. Peak memory is therefore bounded by the budget rather than
by the input.

Within a window, the work is split at line boundaries into chunks that worker
threads process in parallel — one per core by default. The output does not depend
on how many threads ran: per-chunk key lists are merged in chunk order, which
reproduces the single-threaded first-seen order exactly, and rendered chunks are
written in chunk order. Any thread count, and either mode, produces byte-identical
CSV.

Parsing happens in two layers. First the envelope is peeled off: the syslog prefix,
then the seven pipe-separated CEF header fields (splitting only on *unescaped*
pipes, since `\|` is a literal one and pipes inside the extension are never
escaped). What remains is the extension.

The extension is the interesting part. Values are unquoted and may contain spaces,
so whitespace is ambiguous — it's either a field separator or part of a value, and
nothing local tells you which:

```
FTNTFGTdstcountry=United States FTNTFGTsrccountry=Reserved
                        ↑                       ↑
              inside a value              a real separator
```

The tokenizer resolves this with **one-token lookahead**: on hitting whitespace it
peeks at the next token and asks whether it terminates at an unescaped `=`. If so,
that whitespace ended the value; otherwise it belongs to the value. An escaped
`\=` is skipped during the peek, so a URL inside a message can't fabricate a
column.

Scanning is done over raw bytes rather than `char`s, eight at a time: each hunt for
a delimiter tests a whole 64-bit word with the usual zero-in-a-word bit tricks and
only falls back to single bytes for the tail. Every CEF delimiter is ASCII, and a
UTF-8 multibyte sequence never contains an ASCII byte, so byte offsets always land
on character boundaries — multibyte values pass through untouched. Keys and values
are returned as slices borrowed from the read buffer, so a line that needs no
unescaping is parsed with **zero allocations**.

## Tests

```bash
cargo test
```

122 unit tests covering the parser internals (escaping, header splitting, the
tokenizer's ambiguity handling, the word-at-a-time scans against a naive one,
malformed input), the pipeline (window boundaries, lines longer than a window,
thread-count determinism, CSV quoting), path and permission validation, end-to-end
conversion for all three formats, the trace transcript (digests against published
SHA-256 vectors, destination validation, and the recorded hashes checked against an
independent computation), and what `-v` prints (the formatting, and a run's account
of itself being the same whatever the thread count).

The end-to-end tests include a golden digest: converting `forti_sample.cef` must
produce the exact SHA-256 the sample transcript above records, so no optimization
can quietly move an output byte.

## Status

`1.2.0`. Current limitations:

- `--format` applies to a whole run; a directory mixing syslog-prefixed and plain
  CEF needs two passes with different flags
- Rows carry no record of which file they came from
- A trailing unquoted value keeps trailing whitespace (never triggered in
  practice, since lines are trimmed before parsing)
- The transcript name drops whatever follows the last dot in the output name, so
  `report.2026-08-24` and `report.2026-08-25` would share one `report_summary.txt`
- The memory budget is a compile-time constant, not a flag
- A single line longer than the budget is still read whole; the budget is a soft
  cap, not a hard one

## Changelog

| Version | Date | Change |
| --- | --- | --- |
| `1.2.0` | 2026-08-29 | Substantially faster: the inputs are now read in windows and converted in parallel across cores, with a 1.5 GiB memory budget replacing the old constant-memory streaming. Output is byte-identical to `1.1.0`, whatever the thread count. `-v` now also gates the discovered-key list, which used to print unconditionally. |
| `1.1.0` | 2026-08-24 | Add `--trace`, writing a chain-of-custody transcript beside the CSV that records the operator, the binary, and a SHA-256 for every file read and written; refuse an output that resolves to one of the inputs. |
| `0.1.0` | 2026-08-24 | Initial release: CEF-to-CSV conversion for syslog, plain and bare-extension inputs, single file or directory, in constant memory. |
