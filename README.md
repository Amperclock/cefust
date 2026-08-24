# cefust

A small, fast CLI that converts [CEF](https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-8.3/cef-implementation-standard/Content/CEF/Chapter%201%20What%20is%20CEF.htm)
(Common Event Format) logs into a single CSV file.

CEF is a flat `key=value` log format, which is awkward to open in a spreadsheet
or feed to a dataframe: every line carries a different subset of keys, and the
column set is only knowable after reading the whole input. `cefust` works that
out for you and emits one CSV with a consistent header.

> **Note:** this project is vibecoded — written in collaboration with an LLM
> (Claude Code) rather than hand-typed line by line. It is tested and benchmarked
> (see below), but read it with that in mind before putting it in a critical path.

## Features

- Converts a **single file** or **every matching file in a directory** into one CSV
- Handles the three shapes CEF turns up in: syslog-prefixed, plain CEF, or a bare extension
- **Constant memory**, whatever the input size — 102 MB of logs converts in ~1 s at ~2 MB RSS
- Spec-correct escaping (`\|` in headers, `\=` `\\` `\n` `\r` in extension values)
- RFC 4180 CSV quoting, so values containing commas, quotes or newlines survive intact
- Unquoted multi-word values (`FTNTFGTdstcountry=United States`) parsed correctly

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
  -v, --verbose              List the resolved input files
  -f, --format <LOG_FORMAT>  How much CEF envelope wraps each line
                             [default: extension] [possible values: syslog, plain, extension]
  -e, --ext <EXT>            Which files to pick up when --input names a
                             directory [default: cef]
  -h, --help                 Print help
```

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

## How the conversion works

A CSV needs its header row written before any data row, but the full set of
columns isn't known until the last line has been read. Rather than buffer every
row in memory, `cefust` reads the input **twice**:

1. **Discover columns.** Scan every line of every input, collecting the union of
   extension keys in first-seen order.
2. **Stream rows.** Re-read the inputs and write each line straight to disk as one
   CSV row, slotting values into their column and leaving missing keys empty.

The cost is a second sequential read; the payoff is that peak memory depends only
on the longest single line and the number of distinct columns — never on the file
size.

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

Scanning is done over raw bytes rather than `char`s. Every CEF delimiter is ASCII,
and a UTF-8 multibyte sequence never contains an ASCII byte, so byte offsets always
land on character boundaries — multibyte values pass through untouched. Keys and
values are returned as slices borrowed from the read buffer, so a line that needs
no unescaping is parsed with **zero allocations**.

## Tests

```bash
cargo test
```

57 unit tests covering the parser internals (escaping, header splitting, the
tokenizer's ambiguity handling, malformed input), CSV quoting, path and permission
validation, and end-to-end conversion for all three formats.

## Status

Early — `0.1.0`. Current limitations:

- `--format` applies to a whole run; a directory mixing syslog-prefixed and plain
  CEF needs two passes with different flags
- Rows carry no record of which file they came from
- A trailing unquoted value keeps trailing whitespace (never triggered in
  practice, since lines are trimmed before parsing)
