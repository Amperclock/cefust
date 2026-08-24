// Everything `--trace` writes.
//
// A CSV on its own is not evidence: it says nothing about who produced it, from
// what, or with which build of the tool. The transcript is the chain-of-custody
// record that lets a third party re-verify all three. None of it runs unless -t
// was given.
//
// This module and main.rs are the only ones that touch the filesystem;
// custom_structures.rs stays pure.

use std::ffi::OsString;
use std::fmt::Display;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Local, SecondsFormat};
use sha2::{Digest, Sha256};

// Files are hashed through one buffer of this size rather than read whole, so
// peak memory stays flat however large the input is -- the same guarantee the
// two-pass conversion exists to provide.
const HASH_CHUNK: usize = 64 * 1024;

// Every label is padded to this width so the values line up in a column.
const LABEL_WIDTH: usize = 12;

// What one traced run has to report. Borrowed rather than owned: all of it
// already exists in main, and the transcript is written once and dropped.
pub struct Run<'a> {
    pub argv: &'a [OsString],
    pub inputs: &'a [PathBuf],
    pub output: &'a Path,
    pub started: DateTime<Local>,
    pub conversion: Duration,
}

// The transcript sits beside the CSV, with the output's extension replaced:
// "out.csv" -> "out_summary.txt", "report" -> "report_summary.txt".
//
// None when the path has no file name at all ("/" or ".."), which the caller
// reports rather than guessing at a destination.
pub fn summary_path(output: &Path) -> Option<PathBuf> {
    // OsString throughout, so an output whose name isn't valid UTF-8 still
    // gets a transcript instead of being silently mangled.
    let mut name = output.file_stem()?.to_os_string();
    name.push("_summary.txt");

    Some(match output.parent() {
        Some(parent) => parent.join(name),
        None => PathBuf::from(name),
    })
}

// Truncating on purpose, so a shorter run cannot leave the tail of a longer one
// behind. Note this is File::create and deliberately *not* main's
// check_output_writable, which does not truncate.
pub fn write(dest: &Path, run: &Run) -> Result<(), String> {
    let transcript = Transcript::gather(run);

    let file = File::create(dest)
        .map_err(|error| format!("cannot write '{}': {error}", dest.display()))?;
    let mut writer = BufWriter::new(file);

    render(&mut writer, &transcript)
        .and_then(|()| writer.flush())
        .map_err(|error| format!("failed writing '{}': {error}", dest.display()))
}

// One file as the transcript records it. Gathering is kept separate from
// rendering so that render() is pure and can be checked against a Vec<u8>,
// failure paths included.
struct FileRecord {
    name: String,
    path: String,
    facts: Result<(u64, String), String>,
}

impl FileRecord {
    fn gather(path: &Path) -> Self {
        FileRecord {
            name: path
                .file_name()
                .unwrap_or(path.as_os_str())
                .to_string_lossy()
                .into_owned(),
            path: resolved(path),
            facts: hash_file(path),
        }
    }
}

// A whole transcript, already gathered.
struct Transcript<'a> {
    hostname: String,
    username: String,
    argv: &'a [OsString],
    // Err when current_exe() itself failed, so there was no path to hash.
    binary: Result<FileRecord, String>,
    inputs: Vec<FileRecord>,
    output: FileRecord,
    started: DateTime<Local>,
    conversion: Duration,
    ended: DateTime<Local>,
}

impl<'a> Transcript<'a> {
    // Every hash is taken here, once both passes have already finished.
    // Hashing the inputs up front would warm the page cache and flatter the
    // conversion time the transcript goes on to report.
    fn gather(run: &Run<'a>) -> Self {
        let hostname = or_unavailable(whoami::hostname());
        let username = or_unavailable(whoami::username());

        // The path is resolved and read now, after the run -- so this is the
        // executable file currently sitting there, which is not quite the same
        // claim as "the image that ran". render() words it that way.
        let binary = std::env::current_exe()
            .map_err(|error| error.to_string())
            .map(|path| FileRecord::gather(&path));

        let inputs = run.inputs.iter().map(|p| FileRecord::gather(p)).collect();
        let output = FileRecord::gather(run.output);

        Transcript {
            hostname,
            username,
            argv: run.argv,
            binary,
            inputs,
            output,
            started: run.started,
            conversion: run.conversion,
            // Taken last, so it covers the hashing above as well as the passes.
            ended: Local::now(),
        }
    }
}

// Pure: everything printed here was gathered beforehand, so the only thing that
// can still fail is the writer.
fn render(w: &mut impl Write, transcript: &Transcript) -> io::Result<()> {
    writeln!(w, "cefust forensic transcript")?;

    writeln!(w, "\n[Host]")?;
    field(w, "", "hostname:", &transcript.hostname)?;
    field(w, "", "username:", &transcript.username)?;

    writeln!(w, "\n[Program]")?;
    field(w, "", "name:", "cefust")?;
    field(w, "", "version:", env!("CARGO_PKG_VERSION"))?;
    // argv[0] is whatever the caller passed and can differ entirely from the
    // resolved path below; a divergence between the two is worth seeing.
    let argv0 = transcript.argv.first().map(|a| a.to_string_lossy());
    field(w, "", "argv[0]:", argv0.as_deref().unwrap_or("<none>"))?;
    match &transcript.binary {
        Ok(binary) => {
            field(w, "", "path:", &binary.path)?;
            facts(w, "", &binary.facts)?;
            writeln!(
                w,
                "{:LABEL_WIDTH$}(of the executable file at the path above, read after the run)",
                ""
            )?;
        }
        Err(error) => field(w, "", "path:", &format!("<unavailable: {error}>"))?,
    }

    writeln!(w, "\n[Transcript]")?;
    field(w, "", "started:", &timestamp(transcript.started))?;

    // One argument per line: joining them with spaces is ambiguous exactly when
    // an argument contains a space, which is the case worth disambiguating.
    writeln!(w, "\narguments:")?;
    for (i, argument) in transcript.argv.iter().enumerate() {
        writeln!(w, "  [{i}] {}", argument.to_string_lossy())?;
    }

    writeln!(w, "\ninputs ({}):", transcript.inputs.len())?;
    for (i, input) in transcript.inputs.iter().enumerate() {
        // The index sits on its own line so that a two- or three-digit one
        // cannot shift the columns of the entry beneath it.
        writeln!(w, "\n  [{}]", i + 1)?;
        field(w, "      ", "name:", &input.name)?;
        field(w, "      ", "path:", &input.path)?;
        facts(w, "      ", &input.facts)?;
    }

    writeln!(w)?;
    field(
        w,
        "",
        "conversion:",
        &format!(
            "{}   (both passes only; hashing excluded)",
            duration(transcript.conversion)
        ),
    )?;

    writeln!(w, "\noutput:")?;
    field(w, "      ", "name:", &transcript.output.name)?;
    field(w, "      ", "path:", &transcript.output.path)?;
    facts(w, "      ", &transcript.output.facts)?;

    writeln!(w)?;
    field(w, "", "ended:", &timestamp(transcript.ended))
}

fn field(w: &mut impl Write, indent: &str, label: &str, value: &str) -> io::Result<()> {
    writeln!(w, "{indent}{label:LABEL_WIDTH$}{value}")
}

// Size and digest, or the reason there are none.
fn facts(
    w: &mut impl Write,
    indent: &str,
    facts: &Result<(u64, String), String>,
) -> io::Result<()> {
    match facts {
        Ok((size, digest)) => {
            field(w, indent, "size:", &format!("{size} bytes"))?;
            field(w, indent, "sha256:", digest)
        }
        Err(error) => field(w, indent, "sha256:", &format!("<unavailable: {error}>")),
    }
}

// Streams the file through one fixed buffer and returns (bytes read, digest).
// The byte count is what was actually hashed, which is the number worth
// recording: metadata().len() is a separate reading that could disagree with it.
//
// Reading the file whole would make memory scale with input size and break the
// guarantee the two-pass design exists to provide.
fn hash_file(path: &Path) -> Result<(u64, String), String> {
    let mut file =
        File::open(path).map_err(|error| format!("cannot read '{}': {error}", path.display()))?;

    let mut hasher = Sha256::new();
    // Heap rather than a stack array: test threads get only a couple of
    // megabytes of stack, and this is a one-off allocation either way.
    let mut buffer = vec![0u8; HASH_CHUNK];
    let mut size: u64 = 0;

    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("failed reading '{}': {error}", path.display()))?;
        if read == 0 {
            break; // EOF
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
    }

    Ok((size, hex(&hasher.finalize())))
}

// Lowercase, two characters per byte. `{:02x}` and not `{:x}`: a 0x0f byte has
// to render as "0f", or every digest containing one comes out short.
fn hex(bytes: &[u8]) -> String {
    // Scoped deliberately -- imported at module level this collides with io::Write.
    use std::fmt::Write as _;

    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

// Absolute where it can be, so the transcript still means something read from
// another machine. Symlinks resolve to their target, which is the point; the
// suffix tells a reader which of the two they are looking at.
fn resolved(path: &Path) -> String {
    match path.canonicalize() {
        Ok(full) => format!("{}   (resolved)", full.display()),
        Err(_) => format!("{}   (as given; could not be resolved)", path.display()),
    }
}

// RFC 3339 with an explicit offset. use_z is false so that UTC prints as
// +00:00, keeping every timestamp the same shape wherever it was taken.
fn timestamp(at: DateTime<Local>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Millis, false)
}

// Switches unit below a second: a 14-line conversion rendered in seconds rounds
// to "0.000 s", which reads like a broken clock rather than a fast run. Three
// decimals either way; finer would imply a repeatability the filesystem cannot
// offer anyway.
fn duration(elapsed: Duration) -> String {
    let seconds = elapsed.as_secs_f64();
    if seconds < 1.0 {
        format!("{:.3} ms", seconds * 1000.0)
    } else {
        format!("{seconds:.3} s")
    }
}

// A lookup that failed is recorded, not fatal: by the time the transcript is
// written the CSV is already on disk, and refusing to describe a conversion
// that did happen helps nobody.
fn or_unavailable<E: Display>(value: Result<String, E>) -> String {
    match value {
        Ok(value) => value,
        Err(error) => format!("<unavailable: {error}>"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A deliberate copy of main.rs's helper: there is no lib target and no
    // dev-dependencies, so a shared one would need a fourth file to live in.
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

    // Hashes `contents` written to a scratch file, then cleans up.
    fn hash_of(contents: &[u8]) -> (u64, String) {
        let path = temp_path("hash");
        std::fs::write(&path, contents).unwrap();
        let facts = hash_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        facts
    }

    // A transcript with everything present, for the rendering tests.
    fn sample(inputs: Vec<FileRecord>) -> Transcript<'static> {
        static ARGV: std::sync::OnceLock<Vec<OsString>> = std::sync::OnceLock::new();
        let argv = ARGV.get_or_init(|| vec![OsString::from("cefust"), OsString::from("-t")]);

        Transcript {
            hostname: "host".to_string(),
            username: "operator".to_string(),
            argv,
            binary: Ok(record("cefust", Ok((10, "ab".repeat(32))))),
            inputs,
            output: record("out.csv", Ok((20, "cd".repeat(32)))),
            started: Local::now(),
            conversion: Duration::from_millis(1234),
            ended: Local::now(),
        }
    }

    fn record(name: &str, facts: Result<(u64, String), String>) -> FileRecord {
        FileRecord {
            name: name.to_string(),
            path: format!("/tmp/{name}   (resolved)"),
            facts,
        }
    }

    fn rendered(transcript: &Transcript) -> String {
        let mut out = Vec::new();
        render(&mut out, transcript).unwrap();
        String::from_utf8(out).unwrap()
    }

    // ---------- hashing ----------

    #[test]
    fn sha256_of_an_empty_file_matches_the_published_vector() {
        let (size, digest) = hash_of(b"");
        assert_eq!(size, 0);
        assert_eq!(
            digest,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sha256_of_abc_matches_the_published_vector() {
        // FIPS 180-4. A published vector is what proves the wiring; comparing
        // our own output against itself would pass no matter what we computed.
        let (size, digest) = hash_of(b"abc");
        assert_eq!(size, 3);
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hashing_a_file_larger_than_the_read_buffer_matches_a_one_shot_digest() {
        // The +7 leaves a short final read, so the chunk boundary and the tail
        // are both exercised.
        let bytes: Vec<u8> = (0..HASH_CHUNK * 3 + 7).map(|i| (i % 251) as u8).collect();
        let (size, digest) = hash_of(&bytes);

        assert_eq!(size, bytes.len() as u64);
        assert_eq!(digest, hex(&Sha256::digest(&bytes)));
    }

    #[test]
    fn hashing_reports_the_number_of_bytes_it_actually_read() {
        let (size, _) = hash_of(&vec![b'x'; 1237]);
        assert_eq!(size, 1237);
    }

    #[test]
    fn hashing_a_missing_file_is_an_error_not_a_panic() {
        let error = hash_file(&temp_path("absent")).unwrap_err();
        assert!(error.contains("cannot read"), "{error}");
    }

    #[test]
    fn hex_encoding_pads_single_digit_bytes_with_a_leading_zero() {
        // {:x} would render this as "0fffa0" and silently shorten the digest.
        assert_eq!(hex(&[0x00, 0x0f, 0xff, 0xa0]), "000fffa0");
    }

    #[test]
    fn a_digest_is_sixty_four_lowercase_hex_characters() {
        let (_, digest) = hash_of(b"anything at all");
        assert_eq!(digest.len(), 64);
        assert!(
            digest
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "{digest}"
        );
    }

    // ---------- the transcript's destination ----------

    #[test]
    fn the_summary_name_replaces_the_output_extension() {
        let cases = [
            ("out.csv", "out_summary.txt"),
            ("report", "report_summary.txt"),
            ("/a/b/out.csv", "/a/b/out_summary.txt"),
            ("archive.tar.gz", "archive.tar_summary.txt"),
        ];
        for (output, expected) in cases {
            assert_eq!(
                summary_path(Path::new(output)),
                Some(PathBuf::from(expected)),
                "for {output}"
            );
        }
    }

    #[test]
    fn an_output_path_with_no_file_name_has_no_summary_path() {
        // Left to the caller to report: there is no sensible destination to
        // invent, and silently returning the path itself would alias the two.
        assert_eq!(summary_path(Path::new("/")), None);
        assert_eq!(summary_path(Path::new("..")), None);
    }

    // ---------- rendering ----------

    #[test]
    fn the_transcript_sections_appear_in_the_documented_order() {
        let text = rendered(&sample(vec![record("a.cef", Ok((1, "ff".repeat(32))))]));
        let at = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("missing {needle}"))
        };

        assert!(at("[Host]") < at("[Program]"));
        assert!(at("[Program]") < at("[Transcript]"));
        assert!(at("started:") < at("arguments:"));
        assert!(at("arguments:") < at("inputs (1):"));
        assert!(at("inputs (1):") < at("conversion:"));
        assert!(at("conversion:") < at("output:"));
        assert!(at("output:") < at("ended:"));
    }

    #[test]
    fn the_transcript_records_one_entry_per_input_file() {
        let inputs = vec![
            record("a.cef", Ok((11, "11".repeat(32)))),
            record("b.cef", Ok((22, "22".repeat(32)))),
        ];
        let text = rendered(&sample(inputs));

        assert!(text.contains("inputs (2):"), "{text}");
        assert!(text.contains("  [1]\n"), "{text}");
        assert!(text.contains("  [2]\n"), "{text}");
        assert!(text.contains("a.cef"), "{text}");
        assert!(text.contains("b.cef"), "{text}");
        assert!(text.contains("11 bytes"), "{text}");
        assert!(text.contains("22 bytes"), "{text}");
    }

    #[test]
    fn a_failed_lookup_is_recorded_as_unavailable_rather_than_aborting() {
        let inputs = vec![record(
            "gone.cef",
            Err("cannot read 'gone.cef'".to_string()),
        )];
        let mut transcript = sample(inputs);
        transcript.hostname = or_unavailable(Err::<String, _>("no nodename"));
        transcript.binary = Err("no such process image".to_string());

        let text = rendered(&transcript);
        assert!(text.contains("<unavailable: no nodename>"), "{text}");
        assert!(
            text.contains("<unavailable: no such process image>"),
            "{text}"
        );
        assert!(
            text.contains("<unavailable: cannot read 'gone.cef'>"),
            "{text}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_non_unicode_argument_is_rendered_without_panicking() {
        // std::env::args() panics on this; a tool whose job is to record what
        // it was given must not.
        use std::os::unix::ffi::OsStringExt;

        let argv = vec![
            OsString::from("cefust"),
            OsString::from_vec(vec![0xff, 0xfe]),
        ];
        let mut transcript = sample(Vec::new());
        transcript.argv = &argv;

        let text = rendered(&transcript);
        assert!(text.contains("[1] "), "{text}");
    }

    #[test]
    fn the_recorded_timestamps_are_rfc_3339_with_an_explicit_offset() {
        let stamp = timestamp(Local::now());

        assert_eq!(stamp.as_bytes()[10], b'T', "{stamp}");
        assert!(stamp.contains('.'), "{stamp}");

        let offset = &stamp[stamp.len() - 6..];
        assert!(offset.starts_with(['+', '-']), "{stamp}");
        assert_eq!(offset.as_bytes()[3], b':', "{stamp}");
    }

    #[test]
    fn a_sub_second_conversion_is_reported_in_milliseconds() {
        // Rendered in seconds these would all read "0.000 s", which looks like
        // a failure to measure rather than a fast run.
        assert_eq!(duration(Duration::from_micros(431)), "0.431 ms");
        assert_eq!(duration(Duration::from_millis(7)), "7.000 ms");
        assert_eq!(duration(Duration::from_micros(999_999)), "999.999 ms");
    }

    #[test]
    fn a_conversion_of_a_second_or_more_is_reported_in_seconds() {
        assert_eq!(duration(Duration::from_millis(1234)), "1.234 s");
        assert_eq!(duration(Duration::from_secs(90)), "90.000 s");
    }

    #[test]
    fn writing_the_transcript_replaces_a_previous_one_completely() {
        // The non-truncating OpenOptions in main's check_output_writable sits
        // one call away; reaching for it here would leave the tail of an older,
        // longer transcript attached to a shorter one.
        let dest = temp_path("summary");
        std::fs::write(&dest, "X".repeat(4096)).unwrap();

        let inputs: Vec<PathBuf> = Vec::new();
        let output = temp_path("out");
        std::fs::write(&output, "col\n").unwrap();

        let run = Run {
            argv: &[OsString::from("cefust")],
            inputs: &inputs,
            output: &output,
            started: Local::now(),
            conversion: Duration::from_millis(1),
        };
        write(&dest, &run).unwrap();

        let text = std::fs::read_to_string(&dest).unwrap();
        assert!(!text.contains('X'), "{text}");
        assert!(text.starts_with("cefust forensic transcript"), "{text}");

        let _ = std::fs::remove_file(&dest);
        let _ = std::fs::remove_file(&output);
    }
}
