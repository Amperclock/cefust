// Everything -v prints, and the only place anything prints it: the same split
// trace.rs makes for -t. main.rs decides what to narrate, pipeline.rs reports
// what it is doing through Progress, and neither of them formats a byte of it.
//
// Nothing here can fail a run. A status line that will not write is dropped --
// `cefust -v | head` closes the pipe long before a large conversion ends, and
// the CSV, not the narration, is what the exit status is about.

use std::cell::{Cell, RefCell};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::custom_structures::LogFormat;
use crate::pipeline::Progress;

// Label column of the settings block, wide enough for the longest label plus
// two spaces of gutter.
const LABEL_WIDTH: usize = 10;

// Where the wrapped key list breaks. Narrow enough to survive a half-width
// terminal, which is where a 500-key layout is least readable.
const WRAP_WIDTH: usize = 78;

// What the run was asked to do, gathered by main for the opening summary.
// Borrowed, rendered once, dropped.
pub struct Settings<'a> {
    pub input: &'a Path,
    // -e only applies to directory input, so the summary only mentions it there.
    pub directory: bool,
    pub ext: &'a str,
    pub output: &'a Path,
    pub format: LogFormat,
    // Where the transcript will go, when -t was given.
    pub trace: Option<&'a Path>,
    pub threads: usize,
    pub budget: usize,
}

pub struct Status<W: Write> {
    // RefCell and not &mut: the pipeline reports through a shared reference,
    // so that a Conversion can hold the sink while main still writes to it.
    out: RefCell<W>,
    // Accumulated from the per-group reports, so the closing lines can
    // describe the whole run rather than just its last group.
    rows: Cell<usize>,
}

impl<W: Write> Status<W> {
    pub fn new(out: W) -> Self {
        Status {
            out: RefCell::new(out),
            rows: Cell::new(0),
        }
    }

    // The resolved settings, defaults included: what the run is about to do,
    // not what was typed. A default that surprises the operator is exactly the
    // thing worth seeing before a long conversion starts.
    pub fn settings(&self, settings: &Settings<'_>) {
        self.line(format_args!("cefust {}", env!("CARGO_PKG_VERSION")));
        self.blank();

        let input = settings.input.display();
        if settings.directory {
            let ext = settings.ext.trim_start_matches('.');
            self.field("input", format_args!("{input}   (directory, *.{ext})"));
        } else {
            self.field("input", format_args!("{input}   (file)"));
        }

        self.field("output", format_args!("{}", settings.output.display()));
        self.field("format", format_args!("{}", settings.format.name()));
        match settings.trace {
            Some(dest) => self.field("trace", format_args!("{}", dest.display())),
            None => self.field("trace", format_args!("off")),
        }
        self.field("threads", format_args!("{}", settings.threads));
        self.field(
            "memory",
            format_args!("{} budget", size(settings.budget as u64)),
        );
    }

    // Every input, in the order they will be read, with the sizes that decide
    // whether the run stays inside the memory budget or gets windowed.
    pub fn files(&self, files: &[PathBuf]) {
        let shown: Vec<String> = files
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        let sizes: Vec<Option<u64>> = files
            .iter()
            .map(|path| std::fs::metadata(path).ok().map(|meta| meta.len()))
            .collect();
        let total: u64 = sizes.iter().flatten().sum();

        self.blank();
        self.line(format_args!(
            "files ({}, {})",
            count(files.len()),
            size(total)
        ));

        // Two columns, the sizes right-aligned against each other so a long
        // listing can be read down rather than across.
        let rendered: Vec<Option<String>> = sizes.iter().map(|bytes| bytes.map(size)).collect();
        let names = shown
            .iter()
            .map(|name| name.chars().count())
            .max()
            .unwrap_or(0);
        let figures = rendered
            .iter()
            .flatten()
            .map(|size| size.chars().count())
            .max()
            .unwrap_or(0);

        for (name, bytes) in shown.iter().zip(&rendered) {
            match bytes {
                Some(bytes) => self.line(format_args!("  {name:names$}   {bytes:>figures$}")),
                // Only reachable if a file goes away between validation and
                // here; the run will fail on it soon enough, so just say so.
                None => self.line(format_args!("  {name:names$}   (size unavailable)")),
            }
        }
    }

    pub fn scanning(&self) {
        self.blank();
        self.line(format_args!("pass 1/2  scanning for extension keys"));
    }

    // Closes phase A: the column layout the CSV is about to get, and the keys
    // themselves -- which is what -v listed before, as a Debug dump of the Vec.
    pub fn columns(&self, format: LogFormat, keys: &[String], elapsed: Duration) {
        let columns = format.header_columns().len() + keys.len();
        self.line(format_args!(
            "  {} extension key{} -> {} column{}, in {}",
            count(keys.len()),
            plural(keys.len()),
            count(columns),
            plural(columns),
            duration(elapsed)
        ));
        for line in wrapped(keys, 4, WRAP_WIDTH) {
            self.line(format_args!("    {line}"));
        }
    }

    pub fn writing(&self) {
        self.blank();
        self.line(format_args!("pass 2/2  writing rows"));
    }

    // Closes phase B. The output is stat'ed rather than counted as it goes:
    // what reached the disk is the honest number, and it is one syscall.
    pub fn wrote(&self, output: &Path, elapsed: Duration) {
        let written = match std::fs::metadata(output).ok().map(|meta| meta.len()) {
            Some(bytes) => format!(" ({})", size(bytes)),
            None => String::new(),
        };
        let rows = self.rows.get();
        self.line(format_args!(
            "  {} row{} -> {}{written}, in {}",
            count(rows),
            plural(rows),
            output.display(),
            duration(elapsed)
        ));
    }

    // The two passes only, matching what -t records as the conversion; the
    // wording says so, because a traced run spends more wall clock than this
    // on hashing afterwards.
    pub fn done(&self, elapsed: Duration) {
        self.blank();
        self.line(format_args!("done, both passes in {}", duration(elapsed)));
    }

    // One line, written or dropped; see the note at the top of the file.
    fn line(&self, args: std::fmt::Arguments<'_>) {
        let mut out = self.out.borrow_mut();
        let _ = writeln!(out, "{args}");
    }

    fn blank(&self) {
        self.line(format_args!(""));
    }

    fn field(&self, label: &str, value: std::fmt::Arguments<'_>) {
        self.line(format_args!("  {label:LABEL_WIDTH$}{value}"));
    }
}

// Reporting is per file and per group, never per line: -v costs a handful of
// formatted strings over a run, whatever the input size.
impl<W: Write> Progress for Status<W> {
    fn reading(&self, path: &Path, bytes: u64, window: Option<usize>) {
        let file = name(path);
        let whole = size(bytes);
        match window {
            None => self.line(format_args!("  read {file} ({whole})")),
            // The size is the whole file's: a window is a slice of it, and the
            // group line below reports what the slice actually came to.
            Some(n) => self.line(format_args!("  read {file} ({whole}) window {n}")),
        }
    }

    fn scanned(&self, bytes: usize, keys: usize) {
        self.line(format_args!(
            "  scanned {}, {} key{} so far",
            size(bytes as u64),
            count(keys),
            plural(keys)
        ));
    }

    fn rendering(&self, path: &Path, bytes: usize) {
        self.line(format_args!(
            "  converting {} ({})",
            name(path),
            size(bytes as u64)
        ));
    }

    fn rendered(&self, bytes: usize, rows: usize) {
        self.rows.set(self.rows.get() + rows);
        self.line(format_args!(
            "  rendered {}, {} row{}",
            size(bytes as u64),
            count(rows),
            plural(rows)
        ));
    }
}

// Progress lines name the file rather than repeating its path on every window:
// the listing above them already resolved both, and -i takes one file or one
// directory scanned without recursion, so the names in a run cannot collide.
fn name(path: &Path) -> std::borrow::Cow<'_, str> {
    match path.file_name() {
        Some(name) => name.to_string_lossy(),
        None => path.to_string_lossy(),
    }
}

// Single-line conversions are common enough -- one event pulled out of a log --
// that "1 rows" would be a regular sight rather than an edge case.
fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

// Binary units, because everything they describe is: the budget, the windows
// cut from it, and the chunk bounds are all powers of two, and decimal units
// would print a 1.5 GiB budget as 1.6 GB next to the windows it explains.
fn size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];

    if bytes < 1024 {
        return format!("{bytes} B");
    }

    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    // 1023.95 and not 1024.0: one decimal place rounds anything above it to
    // "1024.0 KiB", which should read as the next unit up.
    while value >= 1023.95 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

// Grouped in threes. Row counts are the one number here that regularly runs to
// eight digits, and "10485760" is not a figure a reader takes in at a glance.
fn count(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, digit) in digits.char_indices() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

// Deliberately not trace.rs's duration(): that one's fixed three decimals are
// part of a document a third party re-reads and compares, while this is a
// status line, where two figures either side of the unit switch read better.
fn duration(elapsed: Duration) -> String {
    let seconds = elapsed.as_secs_f64();
    if seconds < 1.0 {
        format!("{:.1} ms", seconds * 1000.0)
    } else {
        format!("{seconds:.2} s")
    }
}

// Greedy wrap of the key list, each line but the last ending on its comma so
// the continuation is visible. A wide device emits hundreds of keys, and both
// obvious layouts are unreadable: one line that wraps at the terminal's mercy,
// or one key per line for three screens.
fn wrapped(items: &[String], indent: usize, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();

    for (i, item) in items.iter().enumerate() {
        let last = i + 1 == items.len();
        let token = if last {
            item.clone()
        } else {
            format!("{item},")
        };

        // + 1 for the space this token would need after the current line.
        if !line.is_empty() && indent + line.chars().count() + 1 + token.chars().count() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(&token);
    }

    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    // A deliberate copy of main.rs's helper: there is no lib target and no
    // dev-dependencies, so a shared one would need a file of its own.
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

    // Narrates into a Vec rather than stdout, so what -v prints can be
    // asserted on in full. &mut Vec<u8> is a Write, so Status needs no
    // test-only constructor for it.
    fn narrated(report: impl FnOnce(&Status<&mut Vec<u8>>)) -> String {
        let mut buffer = Vec::new();
        {
            let status = Status::new(&mut buffer);
            report(&status);
        }
        String::from_utf8(buffer).unwrap()
    }

    fn keys(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    // ---------- numbers ----------

    #[test]
    fn sizes_are_binary_and_switch_unit_at_the_next_power_of_two() {
        assert_eq!(size(0), "0 B");
        assert_eq!(size(1023), "1023 B");
        assert_eq!(size(1024), "1.0 KiB");
        assert_eq!(size(1536), "1.5 KiB");
        assert_eq!(size(1024 * 1024), "1.0 MiB");
        // The memory budget, which is the figure the unit choice exists for.
        assert_eq!(size(1536 * 1024 * 1024), "1.5 GiB");
    }

    #[test]
    fn a_size_that_would_round_up_to_a_whole_unit_takes_the_next_one() {
        // Without the guard in size() these render as "1024.0 KiB" and
        // "1024.0 MiB", which is a unit that does not exist.
        assert_eq!(size(1024 * 1024 - 1), "1.0 MiB");
        assert_eq!(size(1024 * 1024 * 1024 - 1), "1.0 GiB");
    }

    #[test]
    fn counts_are_grouped_in_threes() {
        assert_eq!(count(0), "0");
        assert_eq!(count(999), "999");
        assert_eq!(count(1000), "1,000");
        assert_eq!(count(10_485_760), "10,485,760");
    }

    #[test]
    fn durations_switch_to_seconds_at_one_second() {
        assert_eq!(duration(Duration::from_micros(1500)), "1.5 ms");
        assert_eq!(duration(Duration::from_millis(999)), "999.0 ms");
        assert_eq!(duration(Duration::from_millis(1000)), "1.00 s");
        assert_eq!(duration(Duration::from_millis(1250)), "1.25 s");
    }

    // ---------- the key list ----------

    #[test]
    fn the_key_list_wraps_and_every_broken_line_keeps_its_comma() {
        let wrapped = wrapped(&keys(&["alpha", "beta", "gamma", "delta"]), 0, 12);
        assert_eq!(wrapped, ["alpha, beta,", "gamma, delta"]);
    }

    #[test]
    fn the_indent_counts_against_the_wrap_width() {
        // Same keys and the same width, four columns further in: the second
        // line no longer has room for "delta".
        let wrapped = wrapped(&keys(&["alpha", "beta", "gamma", "delta"]), 4, 12);
        assert_eq!(wrapped, ["alpha,", "beta,", "gamma,", "delta"]);
    }

    #[test]
    fn a_lone_key_wraps_to_one_line_with_no_trailing_comma() {
        assert_eq!(wrapped(&keys(&["alpha"]), 4, 78), ["alpha"]);
        assert!(wrapped(&[], 4, 78).is_empty());
    }

    // ---------- the blocks -v prints ----------

    #[test]
    fn the_settings_block_reports_the_resolved_run_not_the_typed_flags() {
        let text = narrated(|status| {
            status.settings(&Settings {
                input: Path::new("/logs"),
                directory: true,
                // A leading dot is tolerated on the flag, so it must not reach
                // the summary and read as "*..cef".
                ext: ".cef",
                output: Path::new("/tmp/out.csv"),
                format: LogFormat::Syslog,
                trace: Some(Path::new("/tmp/out_summary.txt")),
                threads: 8,
                budget: 1536 * 1024 * 1024,
            })
        });

        assert_eq!(
            text.lines().collect::<Vec<_>>(),
            [
                concat!("cefust ", env!("CARGO_PKG_VERSION")),
                "",
                "  input     /logs   (directory, *.cef)",
                "  output    /tmp/out.csv",
                // "syslog", not the Debug spelling "Syslog": the summary
                // echoes back what -f accepts.
                "  format    syslog",
                "  trace     /tmp/out_summary.txt",
                "  threads   8",
                "  memory    1.5 GiB budget",
            ]
        );
    }

    #[test]
    fn a_single_file_input_says_so_and_leaves_the_extension_filter_out() {
        let text = narrated(|status| {
            status.settings(&Settings {
                input: Path::new("one.cef"),
                directory: false,
                ext: "cef",
                output: Path::new("out.csv"),
                format: LogFormat::Extension,
                trace: None,
                threads: 1,
                budget: 1024,
            })
        });

        assert!(text.contains("  input     one.cef   (file)"), "{text}");
        assert!(!text.contains("*.cef"), "{text}");
        assert!(text.contains("  trace     off"), "{text}");
    }

    #[test]
    fn the_file_list_reports_every_input_with_its_size_and_a_total() {
        let small = temp_path("small");
        let large = temp_path("large");
        std::fs::write(&small, "abc").unwrap();
        std::fs::write(&large, "hello!").unwrap();

        let files = vec![small.clone(), large.clone()];
        let text = narrated(|status| status.files(&files));
        let _ = std::fs::remove_file(&small);
        let _ = std::fs::remove_file(&large);

        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "");
        assert_eq!(lines[1], "files (2, 9 B)");
        assert!(lines[2].ends_with("   3 B"), "{text}");
        assert!(lines[3].ends_with("   6 B"), "{text}");
        // Both paths sit in one column, so the sizes line up under each other.
        assert_eq!(lines[2].find(" 3 B"), lines[3].find(" 6 B"));
    }

    #[test]
    fn an_input_that_vanished_is_listed_without_inventing_a_size() {
        let missing = vec![temp_path("gone")];
        let text = narrated(|status| status.files(&missing));

        assert!(text.contains("files (1, 0 B)"), "{text}");
        assert!(text.contains("(size unavailable)"), "{text}");
    }

    #[test]
    fn closing_phase_a_reports_the_column_layout_and_lists_the_keys() {
        let discovered = keys(&["src", "spt", "act"]);
        let text = narrated(|status| {
            status.scanning();
            status.columns(LogFormat::Syslog, &discovered, Duration::from_millis(3));
        });

        assert_eq!(
            text.lines().collect::<Vec<_>>(),
            [
                "",
                "pass 1/2  scanning for extension keys",
                // 10 syslog header columns ahead of the three keys.
                "  3 extension keys -> 13 columns, in 3.0 ms",
                "    src, spt, act",
            ]
        );
    }

    #[test]
    fn closing_phase_b_totals_the_rows_of_every_group() {
        let output = temp_path("wrote");
        std::fs::write(&output, "a,b\n1,2\n").unwrap();

        let text = narrated(|status| {
            status.writing();
            status.rendered(2048, 10);
            status.rendered(1024, 5);
            status.wrote(&output, Duration::from_millis(2));
        });
        let _ = std::fs::remove_file(&output);

        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[1], "pass 2/2  writing rows");
        assert_eq!(lines[2], "  rendered 2.0 KiB, 10 rows");
        assert_eq!(lines[3], "  rendered 1.0 KiB, 5 rows");
        assert!(lines[4].starts_with("  15 rows -> "), "{text}");
        assert!(lines[4].ends_with(" (8 B), in 2.0 ms"), "{text}");
    }

    #[test]
    fn the_progress_reports_read_as_the_states_of_one_run() {
        let text = narrated(|status| {
            status.reading(Path::new("a.cef"), 4096, None);
            status.reading(Path::new("big.cef"), 4096, Some(2));
            status.scanned(2048, 47);
            status.rendering(Path::new("a.cef"), 2048);
        });

        assert_eq!(
            text.lines().collect::<Vec<_>>(),
            [
                "  read a.cef (4.0 KiB)",
                "  read big.cef (4.0 KiB) window 2",
                "  scanned 2.0 KiB, 47 keys so far",
                "  converting a.cef (2.0 KiB)",
            ]
        );
    }

    #[test]
    fn a_count_of_one_reads_as_a_singular() {
        let output = temp_path("one");
        std::fs::write(&output, "a\n1\n").unwrap();

        let text = narrated(|status| {
            status.columns(
                LogFormat::Extension,
                &keys(&["src"]),
                Duration::from_millis(1),
            );
            status.scanned(16, 1);
            status.rendered(16, 1);
            status.wrote(&output, Duration::from_millis(1));
        });
        let _ = std::fs::remove_file(&output);

        assert!(text.contains("1 extension key -> 1 column,"), "{text}");
        assert!(text.contains("1 key so far"), "{text}");
        assert!(text.contains("rendered 16 B, 1 row\n"), "{text}");
        assert!(text.contains("  1 row -> "), "{text}");
    }

    #[test]
    fn the_file_list_right_aligns_sizes_of_different_widths() {
        let small = temp_path("bytes");
        let large = temp_path("kibs");
        std::fs::write(&small, "x").unwrap();
        std::fs::write(&large, vec![b'x'; 2048]).unwrap();

        let files = vec![small.clone(), large.clone()];
        let text = narrated(|status| status.files(&files));
        let _ = std::fs::remove_file(&small);
        let _ = std::fs::remove_file(&large);

        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[2].ends_with("     1 B"), "{text}");
        assert!(lines[3].ends_with("2.0 KiB"), "{text}");
        // Both figures end in the same column.
        assert_eq!(lines[2].chars().count(), lines[3].chars().count());
    }

    #[test]
    fn progress_lines_name_the_file_rather_than_repeat_its_path() {
        // The listing above them already gave the paths in full; a windowed
        // run would otherwise repeat one on every window of every pass.
        let text = narrated(|status| {
            status.reading(Path::new("/var/log/cef/a.cef"), 1024, Some(1));
            status.rendering(Path::new("/var/log/cef/a.cef"), 1024);
        });

        assert_eq!(
            text.lines().collect::<Vec<_>>(),
            [
                "  read a.cef (1.0 KiB) window 1",
                "  converting a.cef (1.0 KiB)"
            ]
        );
    }

    #[test]
    fn the_closing_line_says_which_clock_it_reports() {
        let text = narrated(|status| status.done(Duration::from_millis(4500)));
        assert_eq!(text, "\ndone, both passes in 4.50 s\n");
    }
}
