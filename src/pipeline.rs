// The conversion pipeline: both passes over the inputs, run over large
// in-memory windows and parallelized within each window.
//
// The CSV header can only be written once the last line of the last input has
// been seen, so the shape is still two phases with a hard barrier between
// them: discover_keys() finishes over every input before write_csv() emits a
// byte. What changed from the per-line streaming version is the unit of work.
// Inputs are read in "window groups" -- as many whole files as fit the memory
// budget, or budget-sized runs of lines for a file bigger than the budget on
// its own. When everything fits in one group, its bytes are retained between
// the phases, so the render pass re-parses from memory instead of re-reading
// from disk. When it doesn't, each phase streams the groups in turn and peak
// memory stays capped by the budget.
//
// Within a group, work is split at line boundaries into ordered chunks that
// worker threads pull from a shared counter. Output is byte-identical for any
// thread count and either mode, by construction: per-chunk first-seen key
// lists are merged in chunk order (which reproduces the sequential first-seen
// order exactly), and rendered chunk buffers are written in chunk order.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

use crate::custom_structures::{
    ExtensionPairs, LogFormat, ParsedLine, append_unescaped_value, eq_lanes, find_stop,
};

// How much input is held in memory at once. Below this total, every input is
// kept loaded between the phases (one read, one parse per phase); above it,
// each phase streams windows of this size and reads the inputs again. A soft
// cap: a single line longer than a window still gets read whole, exactly as
// the old per-line reader let its String grow.
const MEMORY_BUDGET: usize = 1536 * 1024 * 1024; // 1.5 GiB

// Capacity of the output BufWriter, matching the old conversion path.
const IO_BUFFER: usize = 64 * 1024;

// How far a window grows per read while hunting for the end of a line longer
// than the window itself.
const GROW_STEP: usize = 1024 * 1024;

// Bounds for one parallel work unit. The lower bound keeps small inputs from
// being shredded into pointless chunks; the upper bound keeps the in-flight
// rendered buffers (a few per worker) small next to the window itself.
const CHUNK_MIN: usize = 256 * 1024;
const CHUNK_MAX: usize = 4 * 1024 * 1024;

// What a conversion reports about its own progress, for -v. The pipeline
// knows nothing about how any of it is presented; src/status.rs does the
// wording.
//
// Every call is made from the single-threaded group loop and never from a
// worker, so a run narrates itself identically whatever the thread count --
// the same reason the key merge and the row writes are ordered. Reporting is
// per file and per group, never per line, so an attached sink costs nothing
// measurable.
pub trait Progress {
    // A file is about to be read: the whole of it, or -- for one too big for
    // the memory budget -- its `window`th window, numbered from 1.
    fn reading(&self, path: &Path, bytes: u64, window: Option<usize>);

    // A group of loaded bytes has been scanned for keys. `keys` is the running
    // total across the phase, not this group's own contribution.
    fn scanned(&self, bytes: usize, keys: usize);

    // A file, or one window of one, is about to be rendered into rows. Phase B
    // re-reads only when the input did not fit in one group, so this -- and
    // not reading() -- is what names the file being converted in both modes.
    fn rendering(&self, path: &Path, bytes: usize);

    // A group has been rendered and written.
    fn rendered(&self, bytes: usize, rows: usize);
}

// One conversion, holding what may be retained between the two phases.
pub struct Conversion<'a> {
    inputs: &'a [PathBuf],
    format: LogFormat,
    threads: usize,
    budget: usize,
    // Tests pin this to force multi-chunk runs on tiny inputs; None derives it
    // from the group size and thread count.
    chunk_target: Option<usize>,
    // The one window group, kept between the phases when the whole input fit
    // inside it during discover_keys().
    retained: Option<Vec<Segment<'a>>>,
    // Where -v's narration goes; None when nothing is watching.
    progress: Option<&'a dyn Progress>,
}

// One contiguous run of complete lines from one input, still raw bytes: UTF-8
// validation happens per chunk inside the workers, where it parallelizes,
// rather than serially at load time.
struct Segment<'a> {
    path: &'a Path,
    bytes: Vec<u8>,
}

// One parallel work unit: a whole-lines slice of a segment, with the path kept
// for the validation error message.
#[derive(Clone, Copy)]
struct Chunk<'g> {
    path: &'g Path,
    bytes: &'g [u8],
}

// Validates one chunk. Chunks are cut at newlines and a multibyte sequence
// never contains one, so a chunk boundary can never split a character; the
// error reads the same as the old per-line reader's.
fn chunk_text<'g>(chunk: Chunk<'g>) -> Result<&'g str, String> {
    std::str::from_utf8(chunk.bytes).map_err(|_| {
        format!(
            "failed reading '{}': stream did not contain valid UTF-8",
            chunk.path.display()
        )
    })
}

impl<'a> Conversion<'a> {
    pub fn new(inputs: &'a [PathBuf], format: LogFormat) -> Self {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        Conversion {
            inputs,
            format,
            threads,
            budget: MEMORY_BUDGET,
            chunk_target: None,
            retained: None,
            progress: None,
        }
    }

    // Narrate this conversion. Off by default, so a run says nothing unless -v
    // asked it to.
    pub fn report_to(&mut self, progress: &'a dyn Progress) {
        self.progress = Some(progress);
    }

    // Both are derived, not configured, which is exactly why -v reports them:
    // how many workers ran, and the budget that decides whether the inputs are
    // read once or twice.
    pub fn threads(&self) -> usize {
        self.threads
    }

    pub fn budget(&self) -> usize {
        self.budget
    }

    // Phase A: the union of every extension key across every input, in
    // first-seen order -- the CSV column layout.
    pub fn discover_keys(&mut self) -> Result<Vec<String>, String> {
        let mut unique_keys: Vec<String> = Vec::new();
        let mut seen: FxHashSet<String> = FxHashSet::default();

        self.retained = None;
        let mut reader = GroupReader::new(self.inputs, self.budget, self.progress);
        let mut first = true;
        while let Some(group) = reader.next_group()? {
            let chunks = chunks_of(&group, self.chunk_target_for(&group));
            let workers = self.threads.min(chunks.len()).max(1);

            // Per-chunk lists come back in chunk order, so appending unseen
            // keys here reproduces the sequential first-seen order exactly --
            // and so does surfacing the earliest chunk's validation error.
            for local in scan_group_keys(&chunks, self.format, workers) {
                for key in local? {
                    if !seen.contains(key) {
                        seen.insert(key.to_string());
                        unique_keys.push(key.to_string());
                    }
                }
            }

            if let Some(progress) = self.progress {
                progress.scanned(group_bytes(&group), unique_keys.len());
            }

            // Keep the bytes for the render phase only when this is provably
            // the only group; holding them any longer than that would double
            // the peak while the next group loads.
            if first && !reader.has_more() {
                self.retained = Some(group);
            }
            first = false;
        }
        Ok(unique_keys)
    }

    // Phase B: stream one CSV row per line, in input order. Runs strictly
    // after discover_keys, which is what guarantees the header below is
    // complete before the first row.
    pub fn write_csv(&mut self, keys: &[String], output: &Path) -> Result<(), String> {
        let file = File::create(output)
            .map_err(|error| format!("cannot write '{}': {error}", output.display()))?;
        let mut writer = BufWriter::with_capacity(IO_BUFFER, file);
        let write_error =
            |error: io::Error| format!("failed writing '{}': {error}", output.display());

        // Column layout is fixed up front, so a key only needs looking up once
        // to know which cell it belongs in.
        let column_index: FxHashMap<&str, usize> = keys
            .iter()
            .enumerate()
            .map(|(i, key)| (key.as_str(), i))
            .collect();

        // The syslog/CEF header columns come first, then one per extension key.
        let header_columns = self.format.header_columns();
        write_csv_row(
            &mut writer,
            header_columns
                .iter()
                .copied()
                .chain(keys.iter().map(|k| k.as_str())),
        )
        .map_err(write_error)?;

        match self.retained.take() {
            Some(group) => self.render_group(&group, &column_index, &mut writer, output)?,
            None => {
                let mut reader = GroupReader::new(self.inputs, self.budget, self.progress);
                while let Some(group) = reader.next_group()? {
                    self.render_group(&group, &column_index, &mut writer, output)?;
                }
            }
        }

        // BufWriter swallows write errors on drop, so flush explicitly to
        // catch a full disk instead of silently truncating the output.
        writer.flush().map_err(write_error)
    }

    fn chunk_target_for(&self, group: &[Segment<'_>]) -> usize {
        self.chunk_target.unwrap_or_else(|| {
            // Aim for a few chunks per worker so a slow chunk can't strand the
            // rest of the pool behind it.
            (group_bytes(group) / (self.threads * 4)).clamp(CHUNK_MIN, CHUNK_MAX)
        })
    }

    // Renders one group's chunks in parallel and writes them in chunk order.
    // Workers pull chunk indices from a shared counter and send finished
    // buffers over a bounded channel, so at most a few buffers per worker are
    // ever in flight; the writer reorders by index as it drains.
    fn render_group(
        &self,
        group: &[Segment<'_>],
        column_index: &FxHashMap<&str, usize>,
        writer: &mut impl Write,
        output: &Path,
    ) -> Result<(), String> {
        let chunks = chunks_of(group, self.chunk_target_for(group));
        if chunks.is_empty() {
            return Ok(());
        }
        let workers = self.threads.min(chunks.len());
        let format = self.format;

        // Announced before the workers start, in input order, so the narration
        // does not depend on which chunk a thread happened to pick up.
        if let Some(progress) = self.progress {
            for segment in group {
                progress.rendering(segment.path, segment.bytes.len());
            }
        }

        let next = AtomicUsize::new(0);
        let (tx, rx) = mpsc::sync_channel::<(usize, Result<(Vec<u8>, usize), String>)>(workers * 2);

        // Counted here rather than by the workers: the drain below is already
        // ordered, so the total cannot depend on the scheduling either.
        let mut rows = 0usize;

        // Annotated because the closure's error type is only pinned by a `?`
        // several statements down inside it.
        let outcome: Result<(), String> = std::thread::scope(|scope| {
            let next = &next;
            let chunks = &chunks;
            for _ in 0..workers {
                let tx = tx.clone();
                scope.spawn(move || {
                    let mut renderer = Renderer::new(column_index.len());
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= chunks.len() {
                            break;
                        }
                        let rendered = renderer.render_chunk(chunks[i], format, column_index);
                        // The writer bailing out (a write error) drops the
                        // receiver; stop rendering rather than block forever.
                        if tx.send((i, rendered)).is_err() {
                            break;
                        }
                    }
                });
            }
            // The workers hold their own clones; without this drop the
            // receiver below would never see the channel close.
            drop(tx);

            let mut pending: HashMap<usize, Result<(Vec<u8>, usize), String>> = HashMap::new();
            let mut next_write = 0;
            for (i, rendered) in rx {
                pending.insert(i, rendered);
                // Draining strictly in index order also means a validation
                // error surfaces at its place in the input, not whenever its
                // chunk happened to finish.
                while let Some(rendered) = pending.remove(&next_write) {
                    let (bytes, written) = rendered?;
                    writer.write_all(&bytes).map_err(|error| {
                        format!("failed writing '{}': {error}", output.display())
                    })?;
                    rows += written;
                    next_write += 1;
                }
            }
            Ok(())
        });
        outcome?;

        if let Some(progress) = self.progress {
            progress.rendered(group_bytes(group), rows);
        }
        Ok(())
    }
}

// How much of the budget a loaded group holds.
fn group_bytes(group: &[Segment<'_>]) -> usize {
    group.iter().map(|segment| segment.bytes.len()).sum()
}

// ---------- reading ----------

// Iterates the inputs as window groups. Every group boundary is a line
// boundary: a file bigger than the budget is cut at the last newline inside
// each window and the partial tail line is carried into the next one.
struct GroupReader<'a> {
    inputs: &'a [PathBuf],
    budget: usize,
    next_file: usize,
    // A file mid-windowing: the open handle and the carried partial line.
    open: Option<OpenFile<'a>>,
    progress: Option<&'a dyn Progress>,
}

struct OpenFile<'a> {
    path: &'a Path,
    file: File,
    carry: Vec<u8>,
    // Both only for the narration: the size is the whole file's, and the
    // counter says which window of it is being read.
    size: u64,
    windows: usize,
}

impl<'a> GroupReader<'a> {
    fn new(inputs: &'a [PathBuf], budget: usize, progress: Option<&'a dyn Progress>) -> Self {
        GroupReader {
            inputs,
            budget,
            next_file: 0,
            open: None,
            progress,
        }
    }

    // Whether another group may follow. Deliberately conservative: a file that
    // ends exactly on a window boundary still counts as "more" until its EOF
    // is actually observed, which only costs the retained fast path, never
    // correctness.
    fn has_more(&self) -> bool {
        self.open.is_some() || self.next_file < self.inputs.len()
    }

    fn next_group(&mut self) -> Result<Option<Vec<Segment<'a>>>, String> {
        let mut group: Vec<Segment<'a>> = Vec::new();
        let mut used = 0usize;

        while used < self.budget {
            // A file mid-windowing continues before anything else is loaded.
            if let Some(open) = self.open.as_mut() {
                let path = open.path;
                open.windows += 1;
                if let Some(progress) = self.progress {
                    progress.reading(path, open.size, Some(open.windows));
                }
                let (window, exhausted) =
                    read_window(&mut open.file, &mut open.carry, self.budget - used, path)?;
                if exhausted {
                    self.open = None;
                }
                if !window.is_empty() {
                    used += window.len();
                    group.push(Segment {
                        path,
                        bytes: window,
                    });
                }
                continue;
            }

            let Some(path) = self.inputs.get(self.next_file) else {
                break;
            };
            let size = std::fs::metadata(path)
                .map_err(|error| format!("cannot read '{}': {error}", path.display()))?
                .len();

            if size as usize > self.budget {
                // An oversized file is windowed on its own; close the group in
                // progress first so windows get the whole budget.
                if !group.is_empty() {
                    return Ok(Some(group));
                }
                let file = File::open(path)
                    .map_err(|error| format!("cannot read '{}': {error}", path.display()))?;
                self.open = Some(OpenFile {
                    path,
                    file,
                    carry: Vec::new(),
                    size,
                    windows: 0,
                });
                self.next_file += 1;
                continue;
            }

            if used + size as usize > self.budget {
                return Ok(Some(group)); // doesn't fit; it starts the next group
            }

            if let Some(progress) = self.progress {
                progress.reading(path, size, None);
            }
            let bytes = std::fs::read(path)
                .map_err(|error| format!("failed reading '{}': {error}", path.display()))?;
            self.next_file += 1;
            used += bytes.len();
            group.push(Segment { path, bytes });
        }

        if group.is_empty() {
            Ok(None)
        } else {
            Ok(Some(group))
        }
    }
}

// Reads the next window of complete lines: the carried partial line from the
// previous window plus up to `want` fresh bytes, trimmed back to the last
// newline; what follows it becomes the new carry. At EOF the final line is
// included, terminated or not, exactly as the old read_line loop saw it.
//
// The second half of the result is "this file is exhausted", which is not the
// same claim as "the reads hit EOF": a growing read can reach EOF with whole
// lines still sitting in the carry, and those must come back as one more
// window rather than be dropped with the handle.
fn read_window(
    file: &mut File,
    carry: &mut Vec<u8>,
    want: usize,
    path: &Path,
) -> Result<(Vec<u8>, bool), String> {
    let mut window = std::mem::take(carry);
    let got = read_up_to(file, &mut window, want, path)?;
    let mut eof = got < want;

    if !eof {
        // The carry never contains a newline, so searching the whole window
        // still finds only fresh ones.
        match window.iter().rposition(|&b| b == b'\n') {
            Some(pos) => {
                carry.extend_from_slice(&window[pos + 1..]);
                window.truncate(pos + 1);
            }
            None => {
                // A single line longer than the window: the budget is a soft
                // cap, so keep growing until the line ends or the file does.
                loop {
                    let fresh_from = window.len();
                    let got = read_up_to(file, &mut window, GROW_STEP, path)?;
                    if got < GROW_STEP {
                        eof = true;
                    }
                    if let Some(offset) = window[fresh_from..].iter().position(|&b| b == b'\n') {
                        let pos = fresh_from + offset;
                        carry.extend_from_slice(&window[pos + 1..]);
                        window.truncate(pos + 1);
                        break;
                    }
                    if eof {
                        break;
                    }
                }
            }
        }
    }
    Ok((window, eof && carry.is_empty()))
}

// Appends up to `want` bytes to `buf`, returning how many arrived; fewer means
// end of file.
fn read_up_to(
    file: &mut File,
    buf: &mut Vec<u8>,
    want: usize,
    path: &Path,
) -> Result<usize, String> {
    // Reserved exactly, up front. Left to grow on its own, read_to_end
    // doubles the buffer as it fills, and at window scale the transient
    // old-plus-new peak of the final realloc reaches about twice the budget.
    // With the spare already in place it fills without reallocating, and its
    // end-of-input probe is a stack read. A file shorter than `want` leaves
    // the excess as untouched -- so never resident -- capacity.
    buf.reserve_exact(want);
    // &mut File reads like File; spelled this way because File's `by_ref` is
    // ambiguous between its Read and Write impls.
    (&mut *file)
        .take(want as u64)
        .read_to_end(buf)
        .map_err(|error| format!("failed reading '{}': {error}", path.display()))
}

// ---------- chunking ----------

// Cuts a group into work units at line boundaries, in input order.
fn chunks_of<'g>(group: &'g [Segment<'_>], target: usize) -> Vec<Chunk<'g>> {
    let mut chunks = Vec::new();
    for segment in group {
        let bytes = segment.bytes.as_slice();
        let mut start = 0;
        while start < bytes.len() {
            let end = if bytes.len() - start <= target {
                bytes.len()
            } else {
                match bytes[start + target..].iter().position(|&b| b == b'\n') {
                    Some(offset) => start + target + offset + 1,
                    None => bytes.len(),
                }
            };
            chunks.push(Chunk {
                path: segment.path,
                bytes: &bytes[start..end],
            });
            start = end;
        }
    }
    chunks
}

// The lines of a chunk, exactly as the old read_line loop produced them: the
// trailing newline excluded, a trailing '\r' left for trim_end, and no phantom
// empty line after a final newline.
struct CompleteLines<'a> {
    rest: &'a str,
}

fn complete_lines(text: &str) -> CompleteLines<'_> {
    CompleteLines { rest: text }
}

impl<'a> Iterator for CompleteLines<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        if self.rest.is_empty() {
            return None;
        }
        match self.rest.find('\n') {
            Some(pos) => {
                let line = &self.rest[..pos];
                self.rest = &self.rest[pos + 1..];
                Some(line)
            }
            None => {
                let line = self.rest;
                self.rest = "";
                Some(line)
            }
        }
    }
}

// ---------- phase A workers ----------

// Tokenizes every chunk in parallel; per-chunk results come back indexed, so
// the caller can merge them in chunk order.
fn scan_group_keys<'g>(
    chunks: &[Chunk<'g>],
    format: LogFormat,
    workers: usize,
) -> Vec<Result<Vec<&'g str>, String>> {
    let next = AtomicUsize::new(0);
    let mut per_chunk: Vec<Result<Vec<&'g str>, String>> = Vec::new();
    per_chunk.resize_with(chunks.len(), || Ok(Vec::new()));

    std::thread::scope(|scope| {
        let next = &next;
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(move || {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= chunks.len() {
                            break;
                        }
                        mine.push((i, chunk_keys(chunks[i], format)));
                    }
                    mine
                })
            })
            .collect();
        for handle in handles {
            for (i, keys) in handle.join().expect("a key-discovery worker panicked") {
                per_chunk[i] = keys;
            }
        }
    });
    per_chunk
}

// One chunk's extension keys in first-seen order. The set holds borrowed keys,
// so a key seen before allocates nothing however often it repeats; only the
// cross-chunk merge pays for a String, once per genuinely new key.
fn chunk_keys<'g>(chunk: Chunk<'g>, format: LogFormat) -> Result<Vec<&'g str>, String> {
    let text = chunk_text(chunk)?;
    let mut seen: FxHashSet<&str> = FxHashSet::default();
    let mut first_seen: Vec<&'g str> = Vec::new();

    for line in complete_lines(text) {
        let Some(parsed) = ParsedLine::parse(line.trim_end(), format) else {
            continue; // not a well-formed line for this format, skip it
        };
        let mut pairs = ExtensionPairs::new(parsed.extension());
        while let Some(raw) = pairs.next_raw() {
            if seen.insert(raw.key) {
                first_seen.push(raw.key);
            }
        }
    }
    Ok(first_seen)
}

// ---------- phase B workers ----------

// Where a cell's text lives: still in the chunk (nothing to unescape), or in
// this line's stretch of the scratch buffer (it needed unescaping). Offsets
// rather than borrows, so the scratch can keep growing while cells point into
// it.
#[derive(Clone, Copy)]
enum Source {
    Chunk { start: usize, end: usize },
    Scratch { start: usize, end: usize },
}

#[derive(Clone, Copy)]
struct Cell {
    // Cells are never cleared between lines; a cell belongs to the current
    // row only if its stamp matches the renderer's. Wide layouts would
    // otherwise pay for wiping hundreds of cells on every row.
    generation: u64,
    source: Source,
}

// One worker's reusable rendering state.
struct Renderer {
    cells: Vec<Cell>,
    generation: u64,
    scratch: String,
}

impl Renderer {
    fn new(columns: usize) -> Self {
        Renderer {
            cells: vec![
                Cell {
                    generation: 0,
                    source: Source::Chunk { start: 0, end: 0 },
                };
                columns
            ],
            generation: 0,
            scratch: String::new(),
        }
    }

    // One chunk in, its CSV rows out, with how many rows those are: a line
    // that does not match the format is skipped, so the count is not the
    // chunk's line count and -v should not report it as one. Writing into a
    // Vec cannot fail, so this stays infallible; real I/O errors belong to the
    // writer thread.
    fn render_chunk(
        &mut self,
        chunk: Chunk<'_>,
        format: LogFormat,
        column_index: &FxHashMap<&str, usize>,
    ) -> Result<(Vec<u8>, usize), String> {
        let text = chunk_text(chunk)?;
        let mut out = Vec::with_capacity(text.len());
        let base = text.as_ptr() as usize;
        let mut rows = 0usize;

        for line in complete_lines(text) {
            let Some(parsed) = ParsedLine::parse(line.trim_end(), format) else {
                continue; // not a well-formed line for this format, skip it
            };

            self.generation += 1;
            self.scratch.clear();

            let mut pairs = ExtensionPairs::new(parsed.extension());
            while let Some(raw) = pairs.next_raw() {
                // Every key was discovered in phase A; one can be missing only
                // if an input changed between the phases, and then it is
                // skipped exactly as the old second pass skipped it.
                let Some(&column) = column_index.get(raw.key) else {
                    continue;
                };
                let source = if raw.escaped {
                    let start = self.scratch.len();
                    append_unescaped_value(&raw, &mut self.scratch);
                    Source::Scratch {
                        start,
                        end: self.scratch.len(),
                    }
                } else {
                    let start = raw.value.as_ptr() as usize - base;
                    Source::Chunk {
                        start,
                        end: start + raw.value.len(),
                    }
                };
                // A key can legitimately show up twice on one line (duser= in
                // the Fortinet emailfilter events); the last one wins.
                self.cells[column] = Cell {
                    generation: self.generation,
                    source,
                };
            }

            // Header cells live on the stack and borrow straight from the line.
            let mut header_cells = [""; ParsedLine::MAX_HEADER_FIELDS];
            let header_len = parsed.fill_header_fields(&mut header_cells);

            let generation = self.generation;
            let scratch = &self.scratch;
            write_csv_row(
                &mut out,
                header_cells[..header_len]
                    .iter()
                    .copied()
                    .chain(self.cells.iter().map(|cell| {
                        if cell.generation == generation {
                            match cell.source {
                                Source::Chunk { start, end } => &text[start..end],
                                Source::Scratch { start, end } => &scratch[start..end],
                            }
                        } else {
                            ""
                        }
                    })),
            )
            .expect("writing a row to memory cannot fail");
            rows += 1;
        }
        Ok((out, rows))
    }
}

// ---------- hashing ----------

// The multiply-xor construction rustc's own FxHash uses, hand-rolled because
// the crate would be a fifth dependency for twenty lines. SipHash's DoS
// resistance buys nothing here -- the keys come from logs the operator chose
// to convert -- and it costs real time on the ~10M lookups a large run makes.
const FX_SEED: u64 = 0x51_7c_c1_b7_27_22_0a_95;

#[derive(Default)]
struct FxHasher {
    hash: u64,
}

impl FxHasher {
    #[inline]
    fn add(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FX_SEED);
    }
}

impl std::hash::Hasher for FxHasher {
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while let Some(word) = bytes.first_chunk::<8>() {
            self.add(u64::from_le_bytes(*word));
            bytes = &bytes[8..];
        }
        if let Some(half) = bytes.first_chunk::<4>() {
            self.add(u32::from_le_bytes(*half) as u64);
            bytes = &bytes[4..];
        }
        for &byte in bytes {
            self.add(byte as u64);
        }
    }

    #[inline]
    fn write_u8(&mut self, byte: u8) {
        self.add(byte as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
}

type FxBuild = std::hash::BuildHasherDefault<FxHasher>;
type FxHashMap<K, V> = HashMap<K, V, FxBuild>;
type FxHashSet<T> = HashSet<T, FxBuild>;

// ---------- CSV writing ----------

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

// RFC 4180: a field only needs quoting if it contains a separator, a quote or
// a newline. This test runs once per cell of output, so it rides the same
// SWAR scan the tokenizer uses instead of a char-by-char `contains`.
fn needs_quoting(field: &str) -> bool {
    let bytes = field.as_bytes();
    find_stop(
        bytes,
        0,
        |w| eq_lanes(w, b',') | eq_lanes(w, b'"') | eq_lanes(w, b'\n') | eq_lanes(w, b'\r'),
        |b| matches!(b, b',' | b'"' | b'\n' | b'\r'),
    ) < bytes.len()
}

// An embedded quote is escaped by doubling it.
fn write_csv_field(writer: &mut impl Write, field: &str) -> io::Result<()> {
    if !needs_quoting(field) {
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
    use std::sync::Mutex;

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

    // Runs a conversion with pinned limits and returns the CSV it produced.
    fn convert_with(
        inputs: &[PathBuf],
        format: LogFormat,
        budget: usize,
        threads: usize,
        chunk_target: Option<usize>,
    ) -> String {
        let output = temp_path("out");
        let mut conversion = Conversion::new(inputs, format);
        conversion.budget = budget;
        conversion.threads = threads;
        conversion.chunk_target = chunk_target;

        let keys = conversion.discover_keys().unwrap();
        conversion.write_csv(&keys, &output).unwrap();

        let csv = std::fs::read_to_string(&output).unwrap();
        let _ = std::fs::remove_file(&output);
        csv
    }

    fn write_inputs(contents: &[&str]) -> Vec<PathBuf> {
        contents
            .iter()
            .map(|text| {
                let path = temp_path("in");
                std::fs::write(&path, text).unwrap();
                path
            })
            .collect()
    }

    fn remove(paths: &[PathBuf]) {
        for path in paths {
            let _ = std::fs::remove_file(path);
        }
    }

    // A Progress sink that keeps what it was told, in the order it was told.
    // File names rather than whole paths, so an event line stays readable in a
    // failure message.
    #[derive(Default)]
    struct Recorder {
        events: Mutex<Vec<String>>,
        rows: AtomicUsize,
    }

    impl Recorder {
        fn push(&self, event: String) {
            self.events.lock().unwrap().push(event);
        }

        fn events(&self) -> Vec<String> {
            self.events.lock().unwrap().clone()
        }

        fn matching(&self, prefix: &str) -> Vec<String> {
            self.events()
                .into_iter()
                .filter(|event| event.starts_with(prefix))
                .collect()
        }

        fn rows(&self) -> usize {
            self.rows.load(Ordering::Relaxed)
        }
    }

    fn name_of(path: &Path) -> String {
        path.file_name().unwrap().to_string_lossy().into_owned()
    }

    impl Progress for Recorder {
        fn reading(&self, path: &Path, bytes: u64, window: Option<usize>) {
            self.push(format!("read {} {bytes} {window:?}", name_of(path)));
        }

        fn scanned(&self, bytes: usize, keys: usize) {
            self.push(format!("scanned {bytes} {keys}"));
        }

        fn rendering(&self, path: &Path, bytes: usize) {
            self.push(format!("rendering {} {bytes}", name_of(path)));
        }

        fn rendered(&self, bytes: usize, rows: usize) {
            self.rows.fetch_add(rows, Ordering::Relaxed);
            self.push(format!("rendered {bytes} {rows}"));
        }
    }

    // Runs a conversion with a sink attached and returns everything it heard.
    fn narrate(
        inputs: &[PathBuf],
        format: LogFormat,
        budget: usize,
        threads: usize,
    ) -> (Recorder, String) {
        let output = temp_path("out");
        let recorder = Recorder::default();

        let mut conversion = Conversion::new(inputs, format);
        conversion.budget = budget;
        conversion.threads = threads;
        conversion.chunk_target = Some(1);
        conversion.report_to(&recorder);

        let keys = conversion.discover_keys().unwrap();
        conversion.write_csv(&keys, &output).unwrap();

        let csv = std::fs::read_to_string(&output).unwrap();
        let _ = std::fs::remove_file(&output);
        (recorder, csv)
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

    // ---------- windowing ----------

    // Content long enough to be cut by small budgets, with escapes, quotes and
    // multi-word values sitting near the cut points.
    const WINDOW_FODDER: [&str; 2] = [
        "alpha=1 msg=hello world beta=2\nmsg=Administrator login failed act=block\ngamma=3\n",
        "delta=4 raw=Method\\=GET|UA\\=curl act=pass\nmsg=\"quo ted\" epsilon=5\nzeta=6 country=United States\n",
    ];

    #[test]
    fn every_budget_produces_the_same_bytes_as_retained_mode() {
        let inputs = write_inputs(&WINDOW_FODDER);
        let retained = convert_with(&inputs, LogFormat::Extension, usize::MAX, 1, None);

        // 16 is smaller than any line here, so windows must grow through the
        // soft cap; 64 cuts mid-file; the exact first-file length lands a
        // window boundary right on a file edge.
        for budget in [16, 64, WINDOW_FODDER[0].len(), 4096] {
            let windowed = convert_with(&inputs, LogFormat::Extension, budget, 1, None);
            assert_eq!(windowed, retained, "budget {budget}");
        }
        remove(&inputs);
    }

    #[test]
    fn a_window_smaller_than_one_line_still_converts_it_whole() {
        let inputs = write_inputs(&["key=a rather long unquoted value that dwarfs the budget\n"]);
        let csv = convert_with(&inputs, LogFormat::Extension, 8, 1, None);

        assert_eq!(
            csv,
            "key\na rather long unquoted value that dwarfs the budget\n"
        );
        remove(&inputs);
    }

    #[test]
    fn a_file_without_a_trailing_newline_keeps_its_last_line() {
        let inputs = write_inputs(&["a=1\nb=2"]);
        let csv = convert_with(&inputs, LogFormat::Extension, usize::MAX, 1, None);

        assert_eq!(csv.lines().collect::<Vec<_>>(), ["a,b", "1,", ",2"]);
        remove(&inputs);
    }

    #[test]
    fn crlf_line_endings_are_trimmed_like_bare_newlines() {
        let inputs = write_inputs(&["a=1 b=x\r\nb=y\r\n"]);
        let csv = convert_with(&inputs, LogFormat::Extension, usize::MAX, 1, None);

        assert_eq!(csv.lines().collect::<Vec<_>>(), ["a,b", "1,x", ",y"]);
        remove(&inputs);
    }

    #[test]
    fn invalid_utf8_aborts_with_the_offending_path_in_the_error() {
        let path = temp_path("bad");
        std::fs::write(&path, b"key=\xff\xfe\n").unwrap();

        let inputs = vec![path.clone()];
        let mut conversion = Conversion::new(&inputs, LogFormat::Extension);
        let error = conversion.discover_keys().unwrap_err();

        assert!(error.contains("did not contain valid UTF-8"), "{error}");
        assert!(error.contains(&path.display().to_string()), "{error}");
        let _ = std::fs::remove_file(&path);
    }

    // ---------- parallel determinism ----------

    #[test]
    fn thread_counts_do_not_change_a_single_byte() {
        let inputs = write_inputs(&WINDOW_FODDER);
        // A one-byte chunk target puts every line in its own chunk, so the
        // merge and reorder logic is exercised even on this tiny input.
        let serial = convert_with(&inputs, LogFormat::Extension, usize::MAX, 1, Some(1));
        for threads in [2, 4, 8] {
            let parallel =
                convert_with(&inputs, LogFormat::Extension, usize::MAX, threads, Some(1));
            assert_eq!(parallel, serial, "threads {threads}");
        }
        remove(&inputs);
    }

    #[test]
    fn key_first_seen_order_survives_chunking() {
        // Later lines introduce keys the earlier ones never mention; merging
        // per-chunk lists in chunk order must reproduce the sequential order.
        let inputs = write_inputs(&["b=1 a=1\nc=1 b=1\nd=1 a=1\n"]);
        let csv = convert_with(&inputs, LogFormat::Extension, usize::MAX, 4, Some(1));

        assert_eq!(csv.lines().next().unwrap(), "b,a,c,d");
        remove(&inputs);
    }

    #[test]
    fn duplicate_keys_still_keep_the_last_value_per_line() {
        // The generation-stamped cells replace the old clear-every-cell row;
        // the last-wins contract must survive that change.
        let inputs = write_inputs(&["duser=bob duser=alice x=1\nduser=carol\n"]);
        let csv = convert_with(&inputs, LogFormat::Extension, usize::MAX, 2, Some(1));

        assert_eq!(
            csv.lines().collect::<Vec<_>>(),
            ["duser,x", "alice,1", "carol,"]
        );
        remove(&inputs);
    }

    #[test]
    fn stale_cells_from_an_earlier_row_never_leak_into_a_later_one() {
        // Row two omits every key row one set; its cells' stamps are stale, so
        // the row must come out empty rather than repeating row one's values.
        let inputs = write_inputs(&["a=1 b=2 c=3\nd=4\na=5\n"]);
        let csv = convert_with(&inputs, LogFormat::Extension, usize::MAX, 1, None);

        assert_eq!(
            csv.lines().collect::<Vec<_>>(),
            ["a,b,c,d", "1,2,3,", ",,,4", "5,,,"]
        );
        remove(&inputs);
    }

    #[test]
    fn escaped_values_render_through_the_scratch_buffer() {
        // Two escaped values on one line share the scratch; their offsets must
        // not tread on each other, and an unescaped value must still borrow
        // from the chunk.
        let inputs = write_inputs(&["a=x\\=1 b=plain c=y\\=2\n"]);
        let csv = convert_with(&inputs, LogFormat::Extension, usize::MAX, 1, None);

        assert_eq!(csv.lines().collect::<Vec<_>>(), ["a,b,c", "x=1,plain,y=2"]);
        remove(&inputs);
    }

    // ---------- progress reporting ----------

    #[test]
    fn the_narration_does_not_depend_on_the_thread_count() {
        // Same contract as the output itself: every report is made from the
        // group loop, so nothing about a run's account of itself may come from
        // whichever worker finished first.
        let inputs = write_inputs(&WINDOW_FODDER);
        let (serial, _) = narrate(&inputs, LogFormat::Extension, usize::MAX, 1);

        for threads in [2, 4, 8] {
            let (parallel, _) = narrate(&inputs, LogFormat::Extension, usize::MAX, threads);
            assert_eq!(parallel.events(), serial.events(), "threads {threads}");
        }
        remove(&inputs);
    }

    #[test]
    fn a_retained_run_reports_one_read_per_input_and_none_in_the_second_pass() {
        let inputs = write_inputs(&["a=1\n", "b=2\n"]);
        let (recorder, _) = narrate(&inputs, LogFormat::Extension, usize::MAX, 2);

        // Both files fit one group, so phase B re-parses from memory: the two
        // reads are phase A's, and phase B only reports what it converts.
        assert_eq!(recorder.matching("read ").len(), 2);
        assert_eq!(recorder.matching("scanned ").len(), 1);
        assert_eq!(recorder.matching("rendering ").len(), 2);
        assert_eq!(recorder.matching("rendered ").len(), 1);
        remove(&inputs);
    }

    #[test]
    fn a_windowed_run_reports_every_window_of_every_pass() {
        // Two 4-byte lines under a 4-byte budget: one window each, plus the
        // read that turns up empty and proves the file is exhausted.
        let inputs = write_inputs(&["a=1\na=2\n"]);
        let (recorder, _) = narrate(&inputs, LogFormat::Extension, 4, 1);

        let reads = recorder.matching("read ");
        let window = |n| format!("Some({n})");
        assert_eq!(reads.len(), 6, "{reads:?}");
        assert!(reads[0].ends_with(&window(1)), "{reads:?}");
        assert!(reads[1].ends_with(&window(2)), "{reads:?}");
        // The whole file's size is what a window line reports, since how much
        // of it the window took is only known once the read is done.
        assert!(reads[0].contains(" 8 "), "{reads:?}");
        // Windows are numbered afresh for the second pass.
        assert_eq!(&reads[..3], &reads[3..]);
        remove(&inputs);
    }

    #[test]
    fn the_reported_row_count_leaves_out_the_lines_that_were_skipped() {
        // The middle line is not CEF, so it never becomes a row; a count of
        // lines read would say three.
        let inputs = write_inputs(&[
            "CEF:0|v|p|1|c|n|3|a=1\nnot a cef line at all\nCEF:0|v|p|1|c|n|3|a=2\n",
        ]);
        let (recorder, csv) = narrate(&inputs, LogFormat::Plain, usize::MAX, 4);

        assert_eq!(recorder.rows(), 2);
        assert_eq!(recorder.rows(), csv.lines().count() - 1); // minus the header
        remove(&inputs);
    }

    #[test]
    fn every_group_of_a_windowed_run_is_counted_into_the_row_total() {
        let inputs = write_inputs(&["a=1\n", "a=2\n", "a=3\n"]);
        let (recorder, csv) = narrate(&inputs, LogFormat::Extension, 4, 2);

        assert!(recorder.matching("rendered ").len() > 1, "one group only");
        assert_eq!(recorder.rows(), 3);
        assert_eq!(recorder.rows(), csv.lines().count() - 1);
        remove(&inputs);
    }

    #[test]
    fn windowed_mode_re_reads_and_matches_the_retained_result_across_files() {
        // Three files, a budget that packs the first two into one group and
        // windows nothing: the group split must not reorder or drop rows.
        let inputs = write_inputs(&["a=1\n", "b=2\na=3\n", "c=4\n"]);
        let retained = convert_with(&inputs, LogFormat::Extension, usize::MAX, 2, None);
        let grouped = convert_with(&inputs, LogFormat::Extension, 10, 2, None);

        assert_eq!(grouped, retained);
        assert_eq!(
            retained.lines().collect::<Vec<_>>(),
            ["a,b,c", "1,,", ",2,", "3,,", ",,4"]
        );
        remove(&inputs);
    }
}
