use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use clap::Parser;

mod custom_structures;
use custom_structures::ExtensionPairs;
use custom_structures::LogFormat;
use custom_structures::ParsedLine;

/// Convert CEF logs into a single CSV file.
#[derive(Parser)]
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
}

fn main() {
    let args = Args::parse();
    let format = args.log_format;

    // Both checks run before any work, so a bad path fails immediately rather
    // than after reading every input.
    let inputs = collect_input_files(&args.input, &args.ext).unwrap_or_else(|error| fail(error));
    check_output_writable(&args.output).unwrap_or_else(|error| fail(error));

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

    // Get unique keys, across every input, so the single CSV has one stable
    // set of columns
    let extension_keys = get_unique_keys(&inputs, format);
    println!("{:?}", &extension_keys);

    // Get data and stream it out as CSV
    get_data(&inputs, &extension_keys, format, &args.output);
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

// Proves the destination can be written before the first pass starts. The file
// is created when missing but never truncated here, so a run that fails later
// leaves any existing CSV intact.
fn check_output_writable(output: &Path) -> Result<(), String> {
    if output.is_dir() {
        return Err(format!("output '{}' is a directory", output.display()));
    }

    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            return Err(format!(
                "output directory '{}' does not exist",
                parent.display()
            ));
        }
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
        let mut reader = BufReader::new(open_input(path));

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
    return unique_keys;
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
    let mut writer = BufWriter::new(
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
        let mut reader = BufReader::new(open_input(path));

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
        writer.write_all(field[start..i].as_bytes())?;
        writer.write_all(b"\"\"")?;
        start = i + 1;
    }
    writer.write_all(field[start..].as_bytes())?;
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
}
