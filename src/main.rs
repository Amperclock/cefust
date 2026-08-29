use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::Local;
use clap::Parser;

mod custom_structures;
mod trace;
use custom_structures::ExtensionPairs;
use custom_structures::LogFormat;
use custom_structures::ParsedLine;

// Capacity for every reader and writer on the conversion path. std's default is 8 KiB;
// Deliberately not larger: past this the buffer stops fitting in L2, so the bytes are written to DRAM.
const IO_BUFFER: usize = 64 * 1024; // 64 KiB

/// Convert CEF logs into a single CSV file.
#[derive(Parser)]
// --trace reports the version, so it should be possible to ask for it directly.
// clap's default short for this is a capital -V, which does not clash with -v.
#[command(version)]
struct Args {
    /// CEF file, or a directory of them, to convert
    #[arg(short = 'i', long = "input")]
    input: PathBuf,
    /// Destination CSV
    #[arg(short = 'o', long = "output", default_value = "output.csv")]
    output: PathBuf,
    /// List the resolved input files
    #[arg(short = 'v', long = "verbose")]
    verbose: bool,
    /// How much CEF envelope wraps each line
    #[arg(short = 'f', long = "format", value_enum, default_value = "extension")]
    log_format: LogFormat,
    /// Which files to pick up when --input names a directory. Ignored for a
    /// single file, which is converted whatever it happens to be called.
    #[arg(short = 'e', long = "ext", default_value = "cef")]
    ext: String,
    /// Write a transcript of the conversion next to the output, recording the
    /// operator, this binary, and a SHA-256 of every file read and written
    #[arg(short = 't', long = "trace")]
    trace: bool,
}

fn main() {
    // Captured first, and with args_os rather than args: the latter panics on a
    // non-UTF-8 argument, which a tool whose job is to record what it was given
    // must never do.
    let argv: Vec<OsString> = std::env::args_os().collect();
    let started = Local::now();

    let args = Args::parse();
    let format = args.log_format;

    // Every check runs before any work, so a bad path fails immediately rather
    // than after reading every input -- and before the output is opened, so a
    // failure here cannot cost the user an earlier CSV.
    let inputs = collect_input_files(&args.input, &args.ext).unwrap_or_else(|error| fail(error));
    check_not_an_input(&inputs, &args.output, "output").unwrap_or_else(|error| fail(error));
    check_output_writable(&args.output).unwrap_or_else(|error| fail(error));

    let trace_dest = args.trace.then(|| {
        check_trace_destination(&inputs, &args.output).unwrap_or_else(|error| fail(error))
    });

    println!(
        "{} file(s) -> {} ({:?} format)",
        inputs.len(),
        args.output.display(),
        format
    );
    if args.verbose {
        for path in &inputs {
            println!("  {}", path.display());
        }
    }

    // Timed in two segments so the debug print between them stays out of the
    // figure: what --trace reports is the conversion, not the terminal.
    let clock = Instant::now();

    // Get unique keys, across every input, so the single CSV has one stable
    // set of columns
    let extension_keys = get_unique_keys(&inputs, format);
    let mut conversion = clock.elapsed();
    println!("{:?}", extension_keys);

    // Get data and stream it out as CSV
    let clock = Instant::now();
    get_data(&inputs, &extension_keys, format, &args.output);
    conversion += clock.elapsed();

    if let Some(dest) = trace_dest {
        let run = trace::Run {
            argv: &argv,
            inputs: &inputs,
            output: &args.output,
            started,
            conversion,
        };

        // The CSV is on disk and correct by now, so a transcript that cannot be
        // written is a warning rather than a failure: the exit status should go
        // on meaning "did the conversion succeed".
        match trace::write(&dest, &run) {
            Ok(()) => println!("trace -> {}", dest.display()),
            Err(error) => eprintln!("warning: could not write the trace file: {error}"),
        }
    }
}

fn fail(message: String) -> ! {
    eprintln!("error: {message}");
    std::process::exit(1);
}

// Resolves -i into the files to convert. A path to a file is taken as given; a
// directory contributes the files directly inside it whose extension matches
// `ext`, with no recursion. The list is sorted so that both the column order
// and the row order are reproducible from one run to the next.
//
// Every candidate is opened here to prove it is readable, because a permission
// error halfway through the second pass would leave a truncated CSV behind.
fn collect_input_files(input: &Path, ext: &str) -> Result<Vec<PathBuf>, String> {
    let metadata = std::fs::metadata(input)
        .map_err(|error| format!("cannot read '{}': {error}", input.display()))?;

    if metadata.is_file() {
        check_readable(input)?;
        return Ok(vec![input.to_path_buf()]);
    }
    if !metadata.is_dir() {
        return Err(format!(
            "'{}' is neither a file nor a directory",
            input.display()
        ));
    }

    let wanted = ext.trim_start_matches('.');
    let entries = std::fs::read_dir(input)
        .map_err(|error| format!("cannot list '{}': {error}", input.display()))?;

    let mut files = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|error| format!("cannot list '{}': {error}", input.display()))?
            .path();

        // Filter by name first: a stray broken symlink that isn't a candidate
        // anyway should not abort the run.
        if path.extension().and_then(|e| e.to_str()) != Some(wanted) {
            continue;
        }

        // Follows symlinks, so a link to a log file still counts, while a
        // directory that merely ends in ".cef" does not.
        let entry_metadata = std::fs::metadata(&path)
            .map_err(|error| format!("cannot read '{}': {error}", path.display()))?;
        if !entry_metadata.is_file() {
            continue;
        }

        check_readable(&path)?;
        files.push(path);
    }

    if files.is_empty() {
        return Err(format!("no *.{wanted} files in '{}'", input.display()));
    }

    files.sort();
    Ok(files)
}

// Opening the file is the only trustworthy permission check; the mode bits
// alone say nothing about ACLs or the mount it lives on.
fn check_readable(path: &Path) -> Result<(), String> {
    File::open(path)
        .map(|_| ())
        .map_err(|error| format!("cannot read '{}': {error}", path.display()))
}

// The output must not be one of the inputs. Without this, an -o pointing at an
// input is truncated by File::create in the second pass before the first pass
// has read it, silently destroying the log and leaving a header-only CSV. With
// --trace it is worse still: the transcript would go on to attest to the digest
// of a file cefust itself emptied.
//
// Paths are compared canonically, so neither a symlink nor a "./" prefix slips
// past. The output usually does not exist yet, so its parent is resolved and the
// file name rejoined rather than canonicalizing the whole path.
fn check_not_an_input(inputs: &[PathBuf], path: &Path, what: &str) -> Result<(), String> {
    let Some(name) = path.file_name() else {
        return Err(format!("{what} '{}' has no file name", path.display()));
    };

    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };

    // When the path already exists, canonicalize it whole: that resolves a
    // symlink sitting *at* the destination, which File::create would happily
    // follow and truncate. Otherwise resolve the parent and rejoin the name,
    // since a path that is about to be created cannot be canonicalized. A
    // parent that will not resolve either is reported by check_output_writable,
    // which gives the clearer message.
    let resolved = match path.canonicalize() {
        Ok(resolved) => resolved,
        Err(_) => match parent.canonicalize() {
            Ok(parent) => parent.join(name),
            Err(_) => return Ok(()),
        },
    };

    for input in inputs {
        if input.canonicalize().is_ok_and(|input| input == resolved) {
            return Err(format!(
                "{what} '{}' is also an input; it would be overwritten before it could be read",
                path.display()
            ));
        }
    }

    Ok(())
}

// Works out where --trace will write and proves it can, all before the first
// pass, so a bad destination fails the run outright instead of surfacing once
// the CSV is already written.
fn check_trace_destination(inputs: &[PathBuf], output: &Path) -> Result<PathBuf, String> {
    // summary_path only declines when the output has no file name at all, and
    // check_output_writable would reject such a path as a directory anyway --
    // but it returns an Option, so say what happened rather than unwrap it.
    let dest = trace::summary_path(output).ok_or_else(|| {
        format!(
            "cannot place a trace file next to output '{}'",
            output.display()
        )
    })?;

    // Reachable: a traced run over a directory drops the transcript into it, and
    // with a matching --ext a later run picks that transcript up as an input.
    check_not_an_input(inputs, &dest, "trace file")?;

    // Reused verbatim, so its wording (and the tests pinning that wording) stay
    // put; the prefix says which of the two files is at fault.
    check_output_writable(&dest).map_err(|error| format!("trace {error}"))?;

    Ok(dest)
}

// Proves the destination can be written before the first pass starts. The file
// is created when missing but never truncated here, so a run that fails later
// leaves any existing CSV intact.
fn check_output_writable(output: &Path) -> Result<(), String> {
    if output.is_dir() {
        return Err(format!("output '{}' is a directory", output.display()));
    }

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return Err(format!(
            "output directory '{}' does not exist",
            parent.display()
        ));
    }

    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .open(output)
        .map(|_| ())
        .map_err(|error| format!("cannot write '{}': {error}", output.display()))
}

// First pass over every input: the union of all extension keys, in first-seen
// order, which becomes the column layout of the one CSV.
fn get_unique_keys(inputs: &[PathBuf], format: LogFormat) -> Vec<String> {
    // Create the vector to store the unique values, in first-seen order so the
    // CSV column order stays stable. `seen` only exists to make the membership
    // test O(1) instead of a linear scan over `unique_keys`.
    let mut unique_keys: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // One buffer for the whole run, reused across files as well as lines
    let mut line = String::new();

    for path in inputs {
        // Read file line by line
        let mut reader = BufReader::with_capacity(IO_BUFFER, open_input(path));

        // Parses each line
        loop {
            line.clear(); // scrap the previous content, keep the allocation
            let bytes_read = read_line(&mut reader, &mut line, path);
            if bytes_read == 0 {
                break; // EOF
            }

            // Peel off whatever envelope the chosen format puts around the
            // extension (syslog prefix, CEF header, or nothing at all).
            let parsed = match ParsedLine::parse(line.trim_end(), format) {
                Some(parsed) => parsed,
                None => continue, // not a well-formed line for this format, skip it
            };

            // Add the new extension keys to the list. `key` borrows from `line`,
            // so nothing is allocated until a genuinely new key shows up.
            for (key, _value) in ExtensionPairs::new(parsed.extension()) {
                if !seen.contains(key) {
                    seen.insert(key.to_string());
                    unique_keys.push(key.to_string());
                }
            }
        }
    }
    unique_keys
}

fn open_input(path: &Path) -> File {
    File::open(path)
        .unwrap_or_else(|error| fail(format!("cannot read '{}': {error}", path.display())))
}

fn read_line(reader: &mut impl BufRead, line: &mut String, path: &Path) -> usize {
    reader
        .read_line(line)
        .unwrap_or_else(|error| fail(format!("failed reading '{}': {error}", path.display())))
}

// Second pass: re-reads every input and writes one CSV row per line straight
// to disk. Nothing bigger than a single row is ever held in memory, so peak
// usage is independent of how large, or how many, the inputs are.
fn get_data(inputs: &[PathBuf], extension_keys: &[String], format: LogFormat, output: &Path) {
    let mut writer = BufWriter::with_capacity(
        IO_BUFFER,
        File::create(output)
            .unwrap_or_else(|error| fail(format!("cannot write '{}': {error}", output.display()))),
    );

    // Column layout is fixed up front, so a key only needs looking up once to
    // know which cell it belongs in.
    let column_index: HashMap<&str, usize> = extension_keys
        .iter()
        .enumerate()
        .map(|(i, key)| (key.as_str(), i))
        .collect();

    // Reused across every line: the cells keep their allocations, so after the
    // first few rows this loop stops allocating entirely.
    let mut row: Vec<String> = vec![String::new(); extension_keys.len()];

    // The syslog/CEF header columns come first, then one column per extension key.
    let header_columns = format.header_columns();
    write_csv_row(
        &mut writer,
        header_columns
            .iter()
            .copied()
            .chain(extension_keys.iter().map(|k| k.as_str())),
    )
    .expect("failed to write the CSV header");

    let mut line = String::new();
    for path in inputs {
        let mut reader = BufReader::with_capacity(IO_BUFFER, open_input(path));

        loop {
            line.clear(); // scrap the previous content, keep the allocation
            let bytes_read = read_line(&mut reader, &mut line, path);
            if bytes_read == 0 {
                break; // EOF
            }

            // Parses each line into its envelope and extension
            let parsed = match ParsedLine::parse(line.trim_end(), format) {
                Some(parsed) => parsed,
                None => continue, // not a well-formed line for this format, skip it
            };

            // Header cells live on the stack and borrow straight from `line`.
            let mut header_cells = [""; ParsedLine::MAX_HEADER_FIELDS];
            let header_len = parsed.fill_header_fields(&mut header_cells);

            // Blank out the previous row, keeping every cell's buffer
            for cell in row.iter_mut() {
                cell.clear();
            }

            // Drops each extension value into its column
            for (key, value) in ExtensionPairs::new(parsed.extension()) {
                if let Some(&i) = column_index.get(key) {
                    // A key can legitimately show up twice on one line (duser=
                    // in the Fortinet emailfilter events), so the last one wins.
                    row[i].clear();
                    row[i].push_str(&value);
                }
            }

            write_csv_row(
                &mut writer,
                header_cells[..header_len]
                    .iter()
                    .copied()
                    .chain(row.iter().map(|c| c.as_str())),
            )
            .expect("failed to write a CSV row");
        }
    }

    // BufWriter swallows write errors on drop, so flush explicitly to catch a
    // full disk instead of silently truncating the output.
    writer.flush().expect("failed to flush the output file");
}

fn write_csv_row<'a>(
    writer: &mut impl Write,
    fields: impl Iterator<Item = &'a str>,
) -> io::Result<()> {
    for (i, field) in fields.enumerate() {
        if i > 0 {
            writer.write_all(b",")?;
        }
        write_csv_field(writer, field)?;
    }
    writer.write_all(b"\n")
}

// RFC 4180: a field only needs quoting if it contains a separator, a quote or a
// newline, and an embedded quote is escaped by doubling it.
fn write_csv_field(writer: &mut impl Write, field: &str) -> io::Result<()> {
    if !field.contains([',', '"', '\n', '\r']) {
        return writer.write_all(field.as_bytes());
    }

    writer.write_all(b"\"")?;
    let mut start = 0;
    for (i, _) in field.match_indices('"') {
        writer.write_all(&field.as_bytes()[start..i])?;
        writer.write_all(b"\"\"")?;
        start = i + 1;
    }
    writer.write_all(&field.as_bytes()[start..])?;
    writer.write_all(b"\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    // A unique scratch path under the system temp dir; no dev-dependency needed.
    fn temp_path(name: &str) -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);

        let mut path = std::env::temp_dir();
        path.push(format!("cefust_test_{name}_{nanos}_{seq}"));
        path
    }

    fn csv_field(value: &str) -> String {
        let mut out = Vec::new();
        write_csv_field(&mut out, value).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn csv_row<'a>(fields: impl Iterator<Item = &'a str>) -> String {
        let mut out = Vec::new();
        write_csv_row(&mut out, fields).unwrap();
        String::from_utf8(out).unwrap()
    }

    // Runs the whole pipeline over `contents` and returns the CSV it produced.
    fn convert(contents: &str, format: LogFormat) -> String {
        let input = temp_path("in");
        std::fs::write(&input, contents).unwrap();

        let csv = convert_path(&input, "cef", format);
        let _ = std::fs::remove_file(&input);
        csv
    }

    // Same, but starting from a path that may be a file or a directory, so the
    // -i resolution is exercised too.
    fn convert_path(input: &Path, ext: &str, format: LogFormat) -> String {
        let output = temp_path("out");
        let inputs = collect_input_files(input, ext).unwrap();

        check_output_writable(&output).unwrap();
        let extension_keys = get_unique_keys(&inputs, format);
        get_data(&inputs, &extension_keys, format, &output);

        let csv = std::fs::read_to_string(&output).unwrap();
        let _ = std::fs::remove_file(&output);
        csv
    }

    // Runs the whole pipeline with tracing on. Returns the CSV's path, still on
    // disk so the caller can hash it, and the transcript that described it.
    fn convert_with_trace(input: &Path, ext: &str, format: LogFormat) -> (PathBuf, String) {
        let output = temp_path("out");
        let inputs = collect_input_files(input, ext).unwrap();

        check_not_an_input(&inputs, &output, "output").unwrap();
        check_output_writable(&output).unwrap();
        let dest = check_trace_destination(&inputs, &output).unwrap();

        let clock = Instant::now();
        let extension_keys = get_unique_keys(&inputs, format);
        get_data(&inputs, &extension_keys, format, &output);

        let run = trace::Run {
            argv: &[OsString::from("cefust")],
            inputs: &inputs,
            output: &output,
            started: Local::now(),
            conversion: clock.elapsed(),
        };
        trace::write(&dest, &run).unwrap();

        let transcript = std::fs::read_to_string(&dest).unwrap();
        let _ = std::fs::remove_file(&dest);
        (output, transcript)
    }

    // Digests a file without going through trace.rs, so the transcript is
    // checked against an independent computation rather than against itself.
    fn digest_of(path: &Path) -> String {
        use sha2::{Digest, Sha256};

        let bytes = std::fs::read(path).unwrap();
        Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    // Builds a scratch directory holding the given (filename, contents) pairs.
    fn temp_dir_with(files: &[(&str, &str)]) -> PathBuf {
        let dir = temp_path("dir");
        std::fs::create_dir(&dir).unwrap();
        for (name, contents) in files {
            std::fs::write(dir.join(name), contents).unwrap();
        }
        dir
    }

    // ---------- CSV writing ----------

    #[test]
    fn csv_fields_are_quoted_only_when_they_need_it() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field(""), "");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("line1\nline2"), "\"line1\nline2\"");
        assert_eq!(csv_field("line1\rline2"), "\"line1\rline2\"");
    }

    #[test]
    fn csv_fields_double_their_embedded_quotes() {
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("\""), "\"\"\"\"");
    }

    #[test]
    fn csv_rows_are_comma_separated_and_newline_terminated() {
        assert_eq!(csv_row(["a", "b", "c"].into_iter()), "a,b,c\n");
        assert_eq!(csv_row(["a,b", "c"].into_iter()), "\"a,b\",c\n");
        assert_eq!(csv_row(std::iter::empty::<&str>()), "\n");
    }

    // ---------- end to end ----------

    #[test]
    fn keys_become_columns_in_first_seen_order() {
        let csv = convert("b=2 a=1\nc=3 a=9\n", LogFormat::Extension);
        assert_eq!(csv.lines().next().unwrap(), "b,a,c");
    }

    #[test]
    fn rows_stay_aligned_when_a_line_omits_a_key() {
        let csv = convert("a=1 b=2\nb=5\n", LogFormat::Extension);
        assert_eq!(csv.lines().collect::<Vec<_>>(), ["a,b", "1,2", ",5"]);
    }

    #[test]
    fn both_passes_see_the_whole_input() {
        // the second pass reopens each file; if it inherited a handle already
        // at EOF this would emit a header and no rows at all
        let csv = convert("a=1\na=2\na=3\n", LogFormat::Extension);
        assert_eq!(csv.lines().collect::<Vec<_>>(), ["a", "1", "2", "3"]);
    }

    #[test]
    fn a_repeated_key_on_one_line_keeps_the_last_value() {
        let csv = convert("duser=bob duser=alice\n", LogFormat::Extension);
        assert_eq!(csv.lines().last().unwrap(), "alice");
    }

    #[test]
    fn values_containing_commas_are_quoted_in_the_output() {
        let csv = convert("ipaddr=10.0.0.1, 10.0.0.2 act=pass\n", LogFormat::Extension);
        assert_eq!(csv.lines().last().unwrap(), "\"10.0.0.1, 10.0.0.2\",pass");
    }

    #[test]
    fn syslog_format_prepends_prefix_and_header_columns() {
        let csv = convert(
            "Dec 27 11:07:55 FGT-A-LOG CEF: 0|Fortinet|Fortigate|v6.0.3|00013|traffic:forward close|3|src=1.2.3.4\n",
            LogFormat::Syslog,
        );
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines[0],
            "date,time,host,cef_version,device_vendor,device_product,device_version,device_event_class_id,name,severity,src"
        );
        assert_eq!(
            lines[1],
            "Dec 27,11:07:55,FGT-A-LOG,0,Fortinet,Fortigate,v6.0.3,00013,traffic:forward close,3,1.2.3.4"
        );
    }

    #[test]
    fn plain_format_prepends_only_the_cef_header_columns() {
        let csv = convert("CEF:0|V|P|1.0|100|n|3|src=1.2.3.4\n", LogFormat::Plain);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines[0],
            "cef_version,device_vendor,device_product,device_version,device_event_class_id,name,severity,src"
        );
        assert_eq!(lines[1], "0,V,P,1.0,100,n,3,1.2.3.4");
    }

    #[test]
    fn extension_format_has_no_header_columns() {
        let csv = convert("src=1.2.3.4 act=pass\n", LogFormat::Extension);
        assert_eq!(csv.lines().collect::<Vec<_>>(), ["src,act", "1.2.3.4,pass"]);
    }

    #[test]
    fn a_pipe_inside_the_extension_does_not_truncate_the_row() {
        // regression: splitting the whole line on '|' used to drop everything
        // after the pipe embedded in FTNTFGTrawdata
        let csv = convert(
            "CEF:0|V|P|1|1|n|3|raw=Method\\=GET|User-Agent\\=curl act=pass\n",
            LogFormat::Plain,
        );
        let lines: Vec<&str> = csv.lines().collect();
        assert!(lines[0].ends_with("raw,act"), "{}", lines[0]);
        assert!(
            lines[1].ends_with("Method=GET|User-Agent=curl,pass"),
            "{}",
            lines[1]
        );
    }

    #[test]
    fn lines_that_do_not_match_the_format_are_skipped() {
        let csv = convert(
            "CEF:0|V|P|1|1|n|3|a=1\nnot a cef line at all\n",
            LogFormat::Plain,
        );
        assert_eq!(csv.lines().count(), 2); // header plus the one good row
    }

    #[test]
    fn an_empty_input_still_produces_a_header() {
        let csv = convert("", LogFormat::Extension);
        assert_eq!(csv, "\n");
    }

    // ---------- input resolution ----------

    #[test]
    fn a_directory_merges_every_matching_file_into_one_csv() {
        let dir = temp_dir_with(&[("a.cef", "x=1 y=2\n"), ("b.cef", "x=3 y=4\n")]);
        let csv = convert_path(&dir, "cef", LogFormat::Extension);

        assert_eq!(csv.lines().collect::<Vec<_>>(), ["x,y", "1,2", "3,4"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn columns_are_the_union_across_files_in_filename_order() {
        // b.cef introduces a key a.cef never mentions; it is appended, and
        // rows that lack it stay aligned with an empty cell
        let dir = temp_dir_with(&[("a.cef", "x=1\n"), ("b.cef", "x=2 z=9\n")]);
        let csv = convert_path(&dir, "cef", LogFormat::Extension);

        assert_eq!(csv.lines().collect::<Vec<_>>(), ["x,z", "1,", "2,9"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_files_matching_the_extension_are_read() {
        let dir = temp_dir_with(&[
            ("keep.cef", "x=1\n"),
            ("skip.log", "ignored=1\n"),
            ("skip.txt", "ignored=2\n"),
        ]);
        let csv = convert_path(&dir, "cef", LogFormat::Extension);

        assert_eq!(csv.lines().collect::<Vec<_>>(), ["x", "1"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_extension_filter_is_configurable_and_dot_tolerant() {
        let dir = temp_dir_with(&[("a.log", "x=1\n"), ("b.cef", "y=2\n")]);

        assert_eq!(collect_input_files(&dir, "log").unwrap().len(), 1);
        assert_eq!(collect_input_files(&dir, ".log").unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn subdirectories_are_not_recursed_into() {
        let dir = temp_dir_with(&[("top.cef", "x=1\n")]);
        let nested = dir.join("nested.cef"); // a directory that looks like a log
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(nested.join("deep.cef"), "buried=1\n").unwrap();

        let inputs = collect_input_files(&dir, "cef").unwrap();
        assert_eq!(inputs.len(), 1);
        assert!(inputs[0].ends_with("top.cef"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_single_file_is_converted_whatever_it_is_called() {
        // the extension filter only applies to directory input
        let path = temp_path("lonely.weird");
        std::fs::write(&path, "x=1\n").unwrap();

        let inputs = collect_input_files(&path, "cef").unwrap();
        assert_eq!(inputs, vec![path.clone()]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_directory_with_no_matching_file_is_an_error() {
        let dir = temp_dir_with(&[("only.txt", "x=1\n")]);
        let error = collect_input_files(&dir, "cef").unwrap_err();

        assert!(error.contains("no *.cef files"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_input_path_is_an_error() {
        let error = collect_input_files(&temp_path("nope"), "cef").unwrap_err();
        assert!(error.contains("cannot read"), "{error}");
    }

    // ---------- output validation ----------

    #[test]
    fn a_writable_output_path_is_accepted() {
        let output = temp_path("out");
        assert!(check_output_writable(&output).is_ok());
        let _ = std::fs::remove_file(&output);
    }

    #[test]
    fn an_output_that_is_a_directory_is_rejected() {
        let dir = temp_dir_with(&[]);
        let error = check_output_writable(&dir).unwrap_err();

        assert!(error.contains("is a directory"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_output_in_a_missing_directory_is_rejected() {
        let missing = temp_path("absent").join("out.csv");
        let error = check_output_writable(&missing).unwrap_err();

        assert!(error.contains("does not exist"), "{error}");
    }

    #[test]
    fn validating_the_output_does_not_truncate_an_existing_file() {
        // the check runs before the first pass, so it must not destroy a CSV
        // that a later failure would leave the user with
        let output = temp_path("existing");
        std::fs::write(&output, "previous contents").unwrap();

        check_output_writable(&output).unwrap();

        assert_eq!(
            std::fs::read_to_string(&output).unwrap(),
            "previous contents"
        );
        let _ = std::fs::remove_file(&output);
    }

    // ---------- the trace transcript ----------

    #[test]
    fn an_output_that_is_also_an_input_is_rejected() {
        // Without this the second pass truncates the input before the first
        // pass reads it, destroying the log and leaving a header-only CSV.
        let input = temp_path("both");
        std::fs::write(&input, "a=1\n").unwrap();

        let inputs = collect_input_files(&input, "cef").unwrap();
        let error = check_not_an_input(&inputs, &input, "output").unwrap_err();

        assert!(error.contains("is also an input"), "{error}");
        assert_eq!(std::fs::read_to_string(&input).unwrap(), "a=1\n");
        let _ = std::fs::remove_file(&input);
    }

    #[test]
    fn an_output_that_reaches_an_input_by_another_route_is_still_rejected() {
        // "./name" and a bare "name" are the same file; the check canonicalizes
        // so neither spelling gets through.
        let dir = temp_dir_with(&[("a.cef", "a=1\n")]);
        let inputs = collect_input_files(&dir, "cef").unwrap();

        let indirect = dir.join(".").join("a.cef");
        let error = check_not_an_input(&inputs, &indirect, "output").unwrap_err();

        assert!(error.contains("is also an input"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn an_output_symlinked_onto_an_input_is_rejected() {
        // File::create follows the link and truncates its target, so resolving
        // only the parent directory would miss this.
        let dir = temp_dir_with(&[("a.cef", "a=1\n")]);
        let inputs = collect_input_files(&dir, "cef").unwrap();

        let link = dir.join("out.csv");
        std::os::unix::fs::symlink(dir.join("a.cef"), &link).unwrap();

        let error = check_not_an_input(&inputs, &link, "output").unwrap_err();
        assert!(error.contains("is also an input"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_trace_file_that_would_land_on_an_input_is_rejected() {
        // A traced run drops its transcript beside the CSV; with a matching
        // --ext a later run over that directory picks it up as an input.
        let dir = temp_dir_with(&[("out_summary.txt", "a=1\n"), ("a.txt", "b=2\n")]);
        let inputs = collect_input_files(&dir, "txt").unwrap();

        let error = check_trace_destination(&inputs, &dir.join("out.csv")).unwrap_err();

        assert!(error.contains("trace file"), "{error}");
        assert!(error.contains("is also an input"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_trace_destination_is_validated_before_any_conversion_runs() {
        let output = temp_path("absent-dir").join("out.csv");
        let error = check_trace_destination(&[], &output).unwrap_err();

        assert!(error.starts_with("trace "), "{error}");
        assert!(error.contains("does not exist"), "{error}");
        assert!(!output.exists());
    }

    #[test]
    fn validating_the_trace_destination_does_not_truncate_an_existing_transcript() {
        // Same contract as the CSV: a run that fails later must not have cost
        // the user the previous transcript.
        let output = temp_path("out");
        let dest = trace::summary_path(&output).unwrap();
        std::fs::write(&dest, "previous transcript").unwrap();

        check_trace_destination(&[], &output).unwrap();

        assert_eq!(
            std::fs::read_to_string(&dest).unwrap(),
            "previous transcript"
        );
        let _ = std::fs::remove_file(&dest);
    }

    #[test]
    fn the_recorded_output_hash_matches_the_csv_that_was_written() {
        // Catches hashing the wrong file, hashing before the write, and a
        // missing flush, all at once.
        let input = temp_path("in");
        std::fs::write(&input, "a=1 b=2\nc=3\n").unwrap();

        let (output, transcript) = convert_with_trace(&input, "cef", LogFormat::Extension);
        let digest = digest_of(&output);

        assert!(
            transcript.contains(&digest),
            "{digest} missing from:\n{transcript}"
        );

        let _ = std::fs::remove_file(&input);
        let _ = std::fs::remove_file(&output);
    }

    #[test]
    fn the_recorded_input_hash_matches_every_file_that_was_converted() {
        let dir = temp_dir_with(&[("a.cef", "a=1\n"), ("b.cef", "b=2\n")]);
        let (output, transcript) = convert_with_trace(&dir, "cef", LogFormat::Extension);

        assert!(transcript.contains("inputs (2):"), "{transcript}");
        for name in ["a.cef", "b.cef"] {
            let digest = digest_of(&dir.join(name));
            assert!(
                transcript.contains(&digest),
                "{name} digest {digest} missing from:\n{transcript}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&output);
    }

    #[test]
    fn the_transcript_records_the_arguments_it_was_given() {
        let input = temp_path("in");
        std::fs::write(&input, "a=1\n").unwrap();

        let (output, transcript) = convert_with_trace(&input, "cef", LogFormat::Extension);

        assert!(transcript.contains("arguments:"), "{transcript}");
        assert!(transcript.contains("[0] cefust"), "{transcript}");

        let _ = std::fs::remove_file(&input);
        let _ = std::fs::remove_file(&output);
    }
}
