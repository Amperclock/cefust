use clap::ValueEnum;
use std::borrow::Cow;

// How much of the CEF envelope the input lines actually carry.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    // "Mmm dd hh:mm:ss host CEF:0|...|extension"
    Syslog,
    // "CEF:0|...|extension", no syslog prefix
    Plain,
    // bare "key=value key=value", no CEF header at all
    Extension,
}

impl LogFormat {
    // What -f calls this format. Debug prints the variant ("Syslog"), which is
    // not what anything echoing the settings back should show the operator.
    pub fn name(self) -> &'static str {
        match self {
            LogFormat::Syslog => "syslog",
            LogFormat::Plain => "plain",
            LogFormat::Extension => "extension",
        }
    }

    // CSV columns this format contributes ahead of the extension keys.
    pub fn header_columns(self) -> &'static [&'static str] {
        const CEF: [&str; 7] = [
            "cef_version",
            "device_vendor",
            "device_product",
            "device_version",
            "device_event_class_id",
            "name",
            "severity",
        ];
        const SYSLOG: [&str; 10] = [
            "date",
            "time",
            "host",
            "cef_version",
            "device_vendor",
            "device_product",
            "device_version",
            "device_event_class_id",
            "name",
            "severity",
        ];

        match self {
            LogFormat::Syslog => &SYSLOG,
            LogFormat::Plain => &CEF,
            LogFormat::Extension => &[],
        }
    }
}

// Every field borrows from the line it was parsed out of, so decoding a header
// only allocates for the rare field that actually carries an escape.
pub struct CEFLine<'a> {
    pub cef_version: Cow<'a, str>,
    pub device_vendor: Cow<'a, str>,
    pub device_product: Cow<'a, str>,
    pub device_version: Cow<'a, str>,
    pub device_event_class_id: Cow<'a, str>,
    pub name: Cow<'a, str>,
    pub severity: Cow<'a, str>,
    // Left raw: each value is unescaped individually by ExtensionPairs.
    pub extension: &'a str,
}

impl<'a> CEFLine<'a> {
    // Parses "CEF:<version>|vendor|product|version|class|name|severity|extension".
    // Fortinet writes the version as "CEF: 0" with a space, hence the trim.
    pub fn parse(line: &'a str) -> Option<Self> {
        let rest = line.strip_prefix("CEF:")?;
        let (fields, extension) = split_header_fields(rest)?;

        Some(Self {
            cef_version: unescape_header(fields[0].trim()),
            device_vendor: unescape_header(fields[1]),
            device_product: unescape_header(fields[2]),
            device_version: unescape_header(fields[3]),
            device_event_class_id: unescape_header(fields[4]),
            name: unescape_header(fields[5]),
            severity: unescape_header(fields[6]),
            extension,
        })
    }
}

pub struct SyslogLine<'a> {
    pub date: &'a str,
    pub time: &'a str,
    pub host: &'a str,
    pub cef_line: CEFLine<'a>,
}

impl<'a> SyslogLine<'a> {
    // Parses "Mmm dd hh:mm:ss host CEF:0|...". Anything between the host and
    // the "CEF:" marker (a syslog tag, for instance) is ignored.
    pub fn parse(line: &'a str) -> Option<Self> {
        let cef_at = line.find("CEF:")?;
        let prefix = &line[..cef_at];

        // Token ranges rather than tokens, so `date` can span both the month
        // and the day without joining them into a new String.
        let (month_start, month_end) = next_token(prefix, 0)?;
        let (_, day_end) = next_token(prefix, month_end)?;
        let (time_start, time_end) = next_token(prefix, day_end)?;
        let (host_start, host_end) = next_token(prefix, time_end)?;

        Some(Self {
            date: &prefix[month_start..day_end],
            time: &prefix[time_start..time_end],
            host: &prefix[host_start..host_end],
            cef_line: CEFLine::parse(&line[cef_at..])?,
        })
    }
}

// One line, decoded as far as the chosen format allows.
pub enum ParsedLine<'a> {
    Syslog(SyslogLine<'a>),
    Cef(CEFLine<'a>),
    Extension(&'a str),
}

impl<'a> ParsedLine<'a> {
    // Widest `fill_header_fields` result, for sizing a stack buffer.
    pub const MAX_HEADER_FIELDS: usize = 10;

    pub fn parse(line: &'a str, format: LogFormat) -> Option<Self> {
        match format {
            LogFormat::Syslog => SyslogLine::parse(line).map(ParsedLine::Syslog),
            LogFormat::Plain => CEFLine::parse(line).map(ParsedLine::Cef),
            LogFormat::Extension => Some(ParsedLine::Extension(line)),
        }
    }

    pub fn extension(&self) -> &'a str {
        match self {
            ParsedLine::Syslog(syslog) => syslog.cef_line.extension,
            ParsedLine::Cef(cef) => cef.extension,
            ParsedLine::Extension(extension) => extension,
        }
    }

    // Writes the header-derived cells into `out` in the same order as
    // `LogFormat::header_columns`, returning how many were written. The cells
    // borrow from this ParsedLine, which owns any unescaped header field.
    pub fn fill_header_fields<'b>(&'b self, out: &mut [&'b str]) -> usize {
        let (cef, n) = match self {
            ParsedLine::Extension(_) => return 0,
            ParsedLine::Cef(cef) => (cef, 0),
            ParsedLine::Syslog(syslog) => {
                out[0] = syslog.date;
                out[1] = syslog.time;
                out[2] = syslog.host;
                (&syslog.cef_line, 3)
            }
        };

        out[n] = cef.cef_version.as_ref();
        out[n + 1] = cef.device_vendor.as_ref();
        out[n + 2] = cef.device_product.as_ref();
        out[n + 3] = cef.device_version.as_ref();
        out[n + 4] = cef.device_event_class_id.as_ref();
        out[n + 5] = cef.name.as_ref();
        out[n + 6] = cef.severity.as_ref();
        n + 7
    }
}

// Splits at the first seven *unescaped* pipes. The CEF standard escapes a
// literal pipe inside a header value as "\|", while pipes in the extension are
// not escaped at all, so everything past the seventh delimiter comes back
// untouched.
fn split_header_fields(s: &str) -> Option<([&str; 7], &str)> {
    let bytes = s.as_bytes();
    let mut fields: [&str; 7] = [""; 7];
    let mut found = 0;
    let mut start = 0;
    let mut i = 0;

    while found < 7 {
        i = find_stop(
            bytes,
            i,
            |w| eq_lanes(w, b'\\') | eq_lanes(w, b'|'),
            |b| b == b'\\' || b == b'|',
        );
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'\\' {
            i += 2; // escaped character, skip the pair
        } else {
            fields[found] = &s[start..i];
            found += 1;
            start = i + 1;
            i += 1;
        }
    }

    if found < 7 {
        return None; // too few header fields, not a CEF line
    }
    Some((fields, &s[start..]))
}

// Byte range of the next whitespace-delimited token at or after `from`.
fn next_token(s: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = from;

    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }

    let start = i;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    Some((start, i))
}

// Walks a CEF extension field and yields its key/value pairs without copying:
// both halves borrow from the original line. Only a quoted value that actually
// contains a `\"` or `\\` escape needs an owned String, hence the Cow.
//
// Scanning is done over bytes rather than chars: every delimiter CEF uses
// (`=`, `"`, `\`, whitespace) is ASCII, and a UTF-8 multibyte sequence never
// contains an ASCII byte, so byte offsets always land on char boundaries.
pub struct ExtensionPairs<'a> {
    line: &'a str,
    bytes: &'a [u8],
    i: usize,
}

impl<'a> ExtensionPairs<'a> {
    pub fn new(line: &'a str) -> Self {
        Self {
            line,
            bytes: line.as_bytes(),
            i: 0,
        }
    }
}

// One key/value pair as raw slices of the line, before any unescaping. The
// value excludes a quoted value's quotes; `escaped` is true exactly when the
// raw value contains a backslash, so a caller can defer the unescape without
// rescanning for one.
pub struct RawPair<'a> {
    pub key: &'a str,
    pub value: &'a str,
    pub quoted: bool,
    pub escaped: bool,
}

impl<'a> ExtensionPairs<'a> {
    // Scans the next pair without resolving escapes. The conversion pipeline
    // consumes this directly: key discovery needs no values at all, and the
    // renderer unescapes into a reusable scratch buffer instead of a String
    // per value. `Iterator::next` is a thin wrapper over this.
    pub fn next_raw(&mut self) -> Option<RawPair<'a>> {
        let bytes = self.bytes;
        let len = bytes.len();
        let mut i = self.i;

        // skip separating whitespace
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            self.i = i;
            return None;
        }

        // key: everything up to '='
        let key_start = i;
        i = find_stop(bytes, i, |w| eq_lanes(w, b'='), |b| b == b'=');
        if i >= len {
            self.i = i;
            return None; // malformed trailing text with no '=', stop here
        }
        let key = &self.line[key_start..i];
        i += 1; // consume '='

        let quoted = i < len && bytes[i] == b'"';
        let mut escaped = false;
        let value;

        if quoted {
            // quoted value: runs to the next unescaped quote
            i += 1; // consume opening quote
            let value_start = i;
            loop {
                i = find_stop(
                    bytes,
                    i,
                    |w| eq_lanes(w, b'\\') | eq_lanes(w, b'"'),
                    |b| b == b'\\' || b == b'"',
                );
                if i >= len || bytes[i] == b'"' {
                    break;
                }
                escaped = true;
                // escaped pair, skip both; a trailing lone backslash stands
                // for itself
                i += if i + 1 < len { 2 } else { 1 };
            }
            value = &self.line[value_start..i.min(len)];
            if i < len {
                i += 1; // consume closing quote
            }
        } else {
            // unquoted value: keep consuming, including spaces, until we hit
            // whitespace that's actually followed by the next "key=" token
            let value_start = i;
            let mut value_end = len;
            while i < len {
                i = find_stop(bytes, i, value_stop_lanes, is_value_stop);
                if i >= len {
                    break;
                }
                match bytes[i] {
                    b'\\' => {
                        escaped = true;
                        i += if i + 1 < len { 2 } else { 1 };
                    }
                    c if c.is_ascii_whitespace() => {
                        if let Some(next_key_start) = find_next_key_start(bytes, i) {
                            value_end = i; // drop the separating whitespace
                            i = next_key_start;
                            break;
                        }
                        i += 1;
                    }
                    // a control byte below 0x21 that is not whitespace: it
                    // belongs to the value, keep scanning
                    _ => i += 1,
                }
            }
            value = &self.line[value_start..value_end];
        }

        self.i = i;
        Some(RawPair {
            key,
            value,
            quoted,
            escaped,
        })
    }
}

impl<'a> Iterator for ExtensionPairs<'a> {
    type Item = (&'a str, Cow<'a, str>);

    fn next(&mut self) -> Option<Self::Item> {
        let raw = self.next_raw()?;
        // `escaped` is precisely "the raw value contains a backslash", so the
        // borrow decision needs no rescan.
        let value = if raw.escaped {
            unescape(raw.value, value_literals(raw.quoted), true)
        } else {
            Cow::Borrowed(raw.value)
        };
        Some((raw.key, value))
    }
}

// The characters a backslash makes literal inside an extension value; a quoted
// value additionally escapes its delimiting quote.
fn value_literals(quoted: bool) -> &'static [char] {
    if quoted {
        &['"', '=', '\\']
    } else {
        &['=', '\\']
    }
}

// Appends a raw pair's value, unescaped, to `out`. The renderer keeps resolved
// values in one reusable scratch buffer; going through `unescape`'s Cow here
// would allocate a String per escaped value just to copy and drop it.
pub fn append_unescaped_value(raw: &RawPair<'_>, out: &mut String) {
    if raw.escaped {
        unescape_into(raw.value, value_literals(raw.quoted), true, out);
    } else {
        out.push_str(raw.value);
    }
}

// From a whitespace position, checks whether it's followed by a "key=" token
// (the start of the next pair) rather than just being whitespace inside an
// unquoted value. Returns the index to resume parsing at when it is.
//
// An escaped "\=" is a literal equals sign inside a value, not a delimiter, so
// escaped pairs are skipped rather than counted as the end of a key.
fn find_next_key_start(bytes: &[u8], from: usize) -> Option<usize> {
    let len = bytes.len();
    let mut j = from;
    while j < len && bytes[j].is_ascii_whitespace() {
        j += 1;
    }

    let key_start = j;
    while j < len {
        j = find_stop(bytes, j, key_stop_lanes, is_key_stop);
        if j >= len {
            break;
        }
        match bytes[j] {
            b'\\' if j + 1 < len => j += 2, // escaped pair, not a delimiter
            b'=' => break,
            c if c.is_ascii_whitespace() => break,
            // a lone trailing backslash, or a control byte that is not
            // actually whitespace
            _ => j += 1,
        }
    }

    if j < len && bytes[j] == b'=' && j > key_start {
        Some(key_start)
    } else {
        None
    }
}

// ---------- SWAR scanning ----------
//
// The tokenizer's hot loops advance byte by byte; these helpers jump eight
// bytes at a time. Each mask flags the lanes of a little-endian u64 that
// belong to its stop set; find_stop returns the index of the first byte at or
// after `from` that the set flags, or the slice's length when none does.
//
// The masks are the classic zero-in-a-word bit tricks. Borrow propagation can
// produce false-positive lanes, but only *above* a genuinely flagged lane --
// below the first true flag every lane computes exactly -- so the lowest
// flagged lane, the only one used, is always right. The `< 0x21` class
// over-approximates ASCII whitespace by a few control bytes; every caller
// re-checks the exact class at the stop byte and just keeps scanning past a
// false stop, which costs one extra iteration on a byte logs barely contain.

const LSB: u64 = 0x0101_0101_0101_0101;
const MSB: u64 = 0x8080_8080_8080_8080;

// 0x80 in every lane that holds 0x00.
#[inline]
fn zero_lanes(word: u64) -> u64 {
    word.wrapping_sub(LSB) & !word & MSB
}

// 0x80 in every lane that holds `byte`.
#[inline]
pub(crate) fn eq_lanes(word: u64, byte: u8) -> u64 {
    zero_lanes(word ^ (LSB * byte as u64))
}

// 0x80 in every lane below 0x21: all of ASCII whitespace plus the other
// control bytes, which the callers filter back out.
#[inline]
fn below_space_lanes(word: u64) -> u64 {
    word.wrapping_sub(LSB * 0x21) & !word & MSB
}

// The first byte at or after `from` that the stop set flags. `lanes` is the
// SWAR form of the set and `is_stop` the same set (or its byte-wise
// over-approximation) for the sub-word tail; the two must agree.
#[inline]
pub(crate) fn find_stop(
    bytes: &[u8],
    from: usize,
    lanes: impl Fn(u64) -> u64,
    is_stop: impl Fn(u8) -> bool,
) -> usize {
    let len = bytes.len();
    let mut i = from;
    while i + 8 <= len {
        let word = u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
        let mask = lanes(word);
        if mask != 0 {
            // Little-endian: the lowest set lane is the earliest byte.
            return i + (mask.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < len && !is_stop(bytes[i]) {
        i += 1;
    }
    i
}

// The stop set of an unquoted value scan: an escape, or anything that might
// be whitespace.
#[inline]
fn value_stop_lanes(word: u64) -> u64 {
    eq_lanes(word, b'\\') | below_space_lanes(word)
}

#[inline]
fn is_value_stop(byte: u8) -> bool {
    byte == b'\\' || byte < 0x21
}

// The stop set of the key lookahead: an escape, a delimiter, or anything that
// might be whitespace.
#[inline]
fn key_stop_lanes(word: u64) -> u64 {
    eq_lanes(word, b'\\') | eq_lanes(word, b'=') | below_space_lanes(word)
}

#[inline]
fn is_key_stop(byte: u8) -> bool {
    byte == b'\\' || byte == b'=' || byte < 0x21
}

// Undoes CEF's backslash escaping. `literals` are the characters a backslash
// simply makes literal; `newlines` enables the "\n"/"\r" line-break encoding,
// which the standard permits only inside extension values. Borrows unchanged
// when there is nothing to undo, which is the overwhelmingly common case.
fn unescape<'a>(raw: &'a str, literals: &[char], newlines: bool) -> Cow<'a, str> {
    if !raw.contains('\\') {
        return Cow::Borrowed(raw);
    }

    let mut out = String::with_capacity(raw.len());
    unescape_into(raw, literals, newlines, &mut out);
    Cow::Owned(out)
}

fn unescape_into(raw: &str, literals: &[char], newlines: bool, out: &mut String) {
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }

        match chars.peek() {
            Some('n') if newlines => {
                out.push('\n');
                chars.next();
            }
            Some('r') if newlines => {
                out.push('\r');
                chars.next();
            }
            Some(&next) if literals.contains(&next) => {
                out.push(next);
                chars.next();
            }
            // a backslash before anything else stands for itself
            _ => out.push('\\'),
        }
    }
}

// Header fields escape a literal pipe and a literal backslash. Equals signs
// need no escaping there, and the newline encoding is extension-only.
fn unescape_header(field: &str) -> Cow<'_, str> {
    unescape(field, &['|', '\\'], false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYSLOG_LINE: &str = "Dec 27 11:07:55 FGT-A-LOG CEF: 0|Fortinet|Fortigate|v6.0.3|00013|traffic:forward close|3|src=10.1.100.11 spt=54190";

    fn pairs(extension: &str) -> Vec<(String, String)> {
        ExtensionPairs::new(extension)
            .map(|(key, value)| (key.to_string(), value.into_owned()))
            .collect()
    }

    fn keys(extension: &str) -> Vec<String> {
        ExtensionPairs::new(extension)
            .map(|(key, _)| key.to_string())
            .collect()
    }

    fn expected(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    // ---------- SWAR scanning ----------

    fn assert_scan_matches(
        buffer: &[u8],
        lanes: impl Fn(u64) -> u64 + Copy,
        is_stop: impl Fn(u8) -> bool + Copy,
    ) {
        for from in 0..=buffer.len() {
            let mut naive = from;
            while naive < buffer.len() && !is_stop(buffer[naive]) {
                naive += 1;
            }
            assert_eq!(
                find_stop(buffer, from, lanes, is_stop),
                naive,
                "from {from} in {buffer:?}"
            );
        }
    }

    #[test]
    fn find_stop_agrees_with_a_naive_scan_at_every_offset() {
        // Every stop set the parser uses, against buffers planting stop and
        // near-miss bytes at every lane position. 0x3c is '=' minus one and
        // 0x21 sits just above the whitespace bound -- the neighbours that
        // tickle the masks' borrow-propagation false positives -- and the
        // second round plants a true zero lane right below each byte so those
        // borrows actually fire.
        let interesting: &[u8] = &[
            b'=', b'\\', b'|', b'"', b' ', b'\t', b'\n', b'\r', 0x0c, 0x00, 0x01, 0x20, 0x21, 0x3c,
            0x3d, 0x5b, 0x5c, 0x7c, 0x7d, 0x80, 0xe6, 0xff,
        ];

        let mut buffers: Vec<Vec<u8>> = Vec::new();
        for &byte in interesting {
            for position in 0..24 {
                let mut buffer = vec![b'x'; 24];
                buffer[position] = byte;
                buffers.push(buffer);
            }
            for position in 0..16 {
                let mut buffer = vec![b'x'; 24];
                buffer[position] = 0x00;
                buffer[position + 1] = byte;
                buffers.push(buffer);
            }
        }

        for buffer in &buffers {
            assert_scan_matches(buffer, |w| eq_lanes(w, b'='), |b| b == b'=');
            assert_scan_matches(
                buffer,
                |w| eq_lanes(w, b'\\') | eq_lanes(w, b'"'),
                |b| b == b'\\' || b == b'"',
            );
            assert_scan_matches(
                buffer,
                |w| eq_lanes(w, b'\\') | eq_lanes(w, b'|'),
                |b| b == b'\\' || b == b'|',
            );
            assert_scan_matches(buffer, value_stop_lanes, is_value_stop);
            assert_scan_matches(buffer, key_stop_lanes, is_key_stop);
        }
    }

    // ---------- unescape ----------

    #[test]
    fn unescape_borrows_when_there_is_nothing_to_undo() {
        assert!(matches!(
            unescape("plain value", &['=', '\\'], true),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn unescape_resolves_extension_escapes() {
        assert_eq!(unescape(r"a\=b", &['=', '\\'], true), "a=b");
        assert_eq!(unescape(r"C:\\dir", &['=', '\\'], true), r"C:\dir");
        assert_eq!(
            unescape(r"line1\nline2", &['=', '\\'], true),
            "line1\nline2"
        );
        assert_eq!(
            unescape(r"line1\rline2", &['=', '\\'], true),
            "line1\rline2"
        );
    }

    #[test]
    fn unescape_keeps_a_lone_backslash() {
        assert_eq!(unescape(r"back\slash", &['=', '\\'], true), r"back\slash");
        assert_eq!(unescape(r"end\", &['=', '\\'], true), r"end\");
    }

    #[test]
    fn header_escapes_cover_pipes_but_not_equals_or_newlines() {
        assert_eq!(unescape_header(r"Vend\|or"), "Vend|or");
        assert_eq!(unescape_header(r"C:\\dir"), r"C:\dir");
        // "=" needs no escaping in a header and the newline encoding is
        // extension-only, so a backslash before either stands for itself
        assert_eq!(unescape_header(r"a\=b"), r"a\=b");
        assert_eq!(unescape_header(r"line1\nline2"), r"line1\nline2");
    }

    // ---------- split_header_fields ----------

    #[test]
    fn split_header_fields_takes_seven_and_keeps_the_rest() {
        let (fields, extension) = split_header_fields("0|V|P|1.0|100|name|3|a=1 b=2").unwrap();
        assert_eq!(fields, ["0", "V", "P", "1.0", "100", "name", "3"]);
        assert_eq!(extension, "a=1 b=2");
    }

    #[test]
    fn split_header_fields_ignores_escaped_pipes() {
        let (fields, extension) =
            split_header_fields(r"0|Vend\|or|P|1.0|100|na\|me|3|a=1").unwrap();
        assert_eq!(fields[1], r"Vend\|or");
        assert_eq!(fields[5], r"na\|me");
        assert_eq!(extension, "a=1");
    }

    #[test]
    fn split_header_fields_leaves_extension_pipes_alone() {
        let (_, extension) =
            split_header_fields(r"0|V|P|1|1|n|3|raw=Method\=GET|User-Agent\=curl").unwrap();
        assert_eq!(extension, r"raw=Method\=GET|User-Agent\=curl");
    }

    #[test]
    fn split_header_fields_rejects_short_lines() {
        assert!(split_header_fields("0|V|P").is_none());
        assert!(split_header_fields("").is_none());
    }

    // ---------- next_token ----------

    #[test]
    fn next_token_walks_whitespace_separated_tokens() {
        let s = "Dec  7 09:01:02 host1";
        let (month_start, month_end) = next_token(s, 0).unwrap();
        assert_eq!(&s[month_start..month_end], "Dec");

        let (_, day_end) = next_token(s, month_end).unwrap();
        assert_eq!(&s[month_start..day_end], "Dec  7"); // spans the padded day

        assert!(next_token("   ", 0).is_none());
        assert!(next_token("", 0).is_none());
    }

    // ---------- CEFLine ----------

    #[test]
    fn cef_line_parses_a_standard_header() {
        let cef = CEFLine::parse(
            "CEF:0|Fortinet|Fortigate|v6.0.3|00013|traffic:forward close|3|src=1.2.3.4",
        )
        .unwrap();
        assert_eq!(cef.cef_version, "0");
        assert_eq!(cef.device_vendor, "Fortinet");
        assert_eq!(cef.device_product, "Fortigate");
        assert_eq!(cef.device_version, "v6.0.3");
        assert_eq!(cef.device_event_class_id, "00013");
        assert_eq!(cef.name, "traffic:forward close");
        assert_eq!(cef.severity, "3");
        assert_eq!(cef.extension, "src=1.2.3.4");
    }

    #[test]
    fn cef_line_tolerates_fortinets_spaced_version() {
        let cef = CEFLine::parse("CEF: 0|V|P|1|1|n|3|a=1").unwrap();
        assert_eq!(cef.cef_version, "0");
    }

    #[test]
    fn cef_line_unescapes_its_header_fields() {
        let cef = CEFLine::parse(r"CEF:0|Vend\|or|P|1|1|na\|me|3|a=1").unwrap();
        assert_eq!(cef.device_vendor, "Vend|or");
        assert_eq!(cef.name, "na|me");
    }

    #[test]
    fn cef_line_rejects_non_cef_input() {
        assert!(CEFLine::parse("a=1 b=2").is_none());
        assert!(CEFLine::parse("CEF:0|too|few").is_none());
        assert!(CEFLine::parse("").is_none());
    }

    // ---------- SyslogLine ----------

    #[test]
    fn syslog_line_parses_prefix_and_header() {
        let syslog = SyslogLine::parse(SYSLOG_LINE).unwrap();
        assert_eq!(syslog.date, "Dec 27");
        assert_eq!(syslog.time, "11:07:55");
        assert_eq!(syslog.host, "FGT-A-LOG");
        assert_eq!(syslog.cef_line.device_vendor, "Fortinet");
        assert_eq!(syslog.cef_line.extension, "src=10.1.100.11 spt=54190");
    }

    #[test]
    fn syslog_line_handles_an_rfc3164_padded_day() {
        let syslog = SyslogLine::parse("Dec  7 09:01:02 host1 CEF:0|V|P|1|1|n|3|a=1").unwrap();
        assert_eq!(syslog.date, "Dec  7");
        assert_eq!(syslog.time, "09:01:02");
        assert_eq!(syslog.host, "host1");
    }

    #[test]
    fn syslog_line_ignores_a_tag_between_host_and_marker() {
        let syslog =
            SyslogLine::parse("Dec 27 11:07:55 host1 fortigate: CEF:0|V|P|1|1|n|3|a=1").unwrap();
        assert_eq!(syslog.host, "host1");
    }

    #[test]
    fn syslog_line_rejects_lines_without_a_usable_prefix() {
        assert!(SyslogLine::parse("Dec 27 11:07:55 host1 nothing here").is_none());
        assert!(SyslogLine::parse("CEF:0|V|P|1|1|n|3|a=1").is_none());
    }

    // ---------- ParsedLine ----------

    #[test]
    fn parsed_line_extension_depends_on_the_format() {
        let syslog = ParsedLine::parse(SYSLOG_LINE, LogFormat::Syslog).unwrap();
        assert_eq!(syslog.extension(), "src=10.1.100.11 spt=54190");

        let plain = ParsedLine::parse("CEF:0|V|P|1|1|n|3|a=1", LogFormat::Plain).unwrap();
        assert_eq!(plain.extension(), "a=1");

        let bare = ParsedLine::parse("a=1 b=2", LogFormat::Extension).unwrap();
        assert_eq!(bare.extension(), "a=1 b=2");
    }

    #[test]
    fn parsed_line_rejects_input_that_does_not_match_the_format() {
        assert!(ParsedLine::parse("a=1 b=2", LogFormat::Syslog).is_none());
        assert!(ParsedLine::parse("a=1 b=2", LogFormat::Plain).is_none());
        // the extension format has no envelope to validate
        assert!(ParsedLine::parse("literally anything", LogFormat::Extension).is_some());
    }

    #[test]
    fn declared_columns_and_filled_cells_stay_in_step() {
        // a mismatch here would silently shift every column in the CSV
        for (format, line) in [
            (LogFormat::Syslog, SYSLOG_LINE),
            (LogFormat::Plain, "CEF:0|V|P|1|1|n|3|a=1"),
            (LogFormat::Extension, "a=1"),
        ] {
            let parsed = ParsedLine::parse(line, format).unwrap();
            let mut cells = [""; ParsedLine::MAX_HEADER_FIELDS];
            let filled = parsed.fill_header_fields(&mut cells);
            assert_eq!(filled, format.header_columns().len(), "{format:?}");
        }
    }

    #[test]
    fn filled_cells_follow_the_declared_column_order() {
        let parsed = ParsedLine::parse(SYSLOG_LINE, LogFormat::Syslog).unwrap();
        let mut cells = [""; ParsedLine::MAX_HEADER_FIELDS];
        let filled = parsed.fill_header_fields(&mut cells);

        let named: Vec<(&str, &str)> = LogFormat::Syslog
            .header_columns()
            .iter()
            .copied()
            .zip(cells[..filled].iter().copied())
            .collect();

        assert_eq!(
            named,
            vec![
                ("date", "Dec 27"),
                ("time", "11:07:55"),
                ("host", "FGT-A-LOG"),
                ("cef_version", "0"),
                ("device_vendor", "Fortinet"),
                ("device_product", "Fortigate"),
                ("device_version", "v6.0.3"),
                ("device_event_class_id", "00013"),
                ("name", "traffic:forward close"),
                ("severity", "3"),
            ]
        );
    }

    #[test]
    fn max_header_fields_fits_every_format() {
        for format in [LogFormat::Syslog, LogFormat::Plain, LogFormat::Extension] {
            assert!(format.header_columns().len() <= ParsedLine::MAX_HEADER_FIELDS);
        }
    }

    // ---------- ExtensionPairs ----------

    #[test]
    fn extension_pairs_reads_simple_pairs() {
        assert_eq!(
            pairs("src=1.2.3.4 spt=443"),
            expected(&[("src", "1.2.3.4"), ("spt", "443")])
        );
    }

    #[test]
    fn unquoted_values_may_contain_spaces() {
        // Fortinet does not quote its multi-word values
        assert_eq!(
            pairs("FTNTFGTdstcountry=United States FTNTFGTsrccountry=Reserved"),
            expected(&[
                ("FTNTFGTdstcountry", "United States"),
                ("FTNTFGTsrccountry", "Reserved"),
            ])
        );
    }

    #[test]
    fn a_trailing_sentence_is_not_chopped_into_keys() {
        assert_eq!(
            pairs("act=login msg=Administrator admin1 login failed because of invalid user name"),
            expected(&[
                ("act", "login"),
                (
                    "msg",
                    "Administrator admin1 login failed because of invalid user name"
                ),
            ])
        );
    }

    #[test]
    fn quoted_values_keep_their_spaces_and_escapes() {
        assert_eq!(
            pairs(r#"msg="hello world" act=block"#),
            expected(&[("msg", "hello world"), ("act", "block")])
        );
        assert_eq!(
            pairs(r#"msg="she said \"hi\"" act=block"#),
            expected(&[("msg", "she said \"hi\""), ("act", "block")])
        );
    }

    #[test]
    fn an_escaped_equals_does_not_start_a_new_key() {
        // regression: this used to produce a phantom "world\" key
        assert_eq!(
            pairs(r"msg=hello world\=x act=block"),
            expected(&[("msg", "hello world=x"), ("act", "block")])
        );
        assert_eq!(keys(r"msg=hello world\=x act=block"), ["msg", "act"]);
    }

    #[test]
    fn extension_values_are_unescaped() {
        assert_eq!(
            pairs(r"ref=http://x/ve?vn\=EICAR"),
            expected(&[("ref", "http://x/ve?vn=EICAR")])
        );
        assert_eq!(pairs(r"path=C:\\temp"), expected(&[("path", r"C:\temp")]));
        assert_eq!(
            pairs(r"msg=line1\nline2"),
            expected(&[("msg", "line1\nline2")])
        );
    }

    #[test]
    fn pipes_inside_the_extension_are_literal() {
        assert_eq!(
            pairs(r"raw=Method\=GET|User-Agent\=curl/7.47.0"),
            expected(&[("raw", "Method=GET|User-Agent=curl/7.47.0")])
        );
    }

    #[test]
    fn multibyte_values_survive_byte_scanning() {
        assert_eq!(
            pairs("city=東京 都市 spt=443"),
            expected(&[("city", "東京 都市"), ("spt", "443")])
        );
        assert_eq!(
            pairs("emoji=🔥🔥 fire act=block"),
            expected(&[("emoji", "🔥🔥 fire"), ("act", "block")])
        );
    }

    // ---------- the raw-pair layer ----------

    // Extensions covering every tokenizer path: unquoted, quoted, escapes in
    // both, multi-word values, trailing lone backslashes, malformed tails.
    const TRICKY_EXTENSIONS: &[&str] = &[
        "src=1.2.3.4 spt=443",
        "FTNTFGTdstcountry=United States FTNTFGTsrccountry=Reserved",
        r"msg=hello world\=x act=block",
        r#"msg="she said \"hi\"" act=block"#,
        r"raw=Method\=GET|User-Agent\=curl/7.47.0 path=C:\\temp",
        r"msg=line1\nline2 end\",
        r#"k="unterminated \" tail"#,
        "trailing=",
        "  lead=space  gap=2",
        "city=東京 都市 emoji=🔥🔥 fire",
    ];

    #[test]
    fn raw_pairs_report_quoting_and_escaping() {
        let mut pairs = ExtensionPairs::new(r#"a=plain b="quo ted" c=has\=escape"#);

        let a = pairs.next_raw().unwrap();
        assert_eq!(
            (a.key, a.value, a.quoted, a.escaped),
            ("a", "plain", false, false)
        );

        let b = pairs.next_raw().unwrap();
        assert_eq!(
            (b.key, b.value, b.quoted, b.escaped),
            ("b", "quo ted", true, false)
        );

        let c = pairs.next_raw().unwrap();
        assert_eq!(
            (c.key, c.value, c.quoted, c.escaped),
            ("c", r"has\=escape", false, true)
        );

        assert!(pairs.next_raw().is_none());
    }

    #[test]
    fn the_escaped_flag_matches_the_presence_of_a_backslash() {
        // The iterator's borrow-or-allocate decision rides on this flag, so it
        // must agree exactly with what a rescan of the raw value would find.
        for extension in TRICKY_EXTENSIONS {
            let mut pairs = ExtensionPairs::new(extension);
            while let Some(raw) = pairs.next_raw() {
                assert_eq!(
                    raw.escaped,
                    raw.value.contains('\\'),
                    "key {:?} value {:?} in {extension:?}",
                    raw.key,
                    raw.value
                );
            }
        }
    }

    #[test]
    fn append_unescaped_value_agrees_with_the_iterator() {
        // The renderer's scratch-buffer path and the public Cow path must
        // resolve every escape identically.
        for extension in TRICKY_EXTENSIONS {
            let via_iterator: Vec<(String, String)> = pairs(extension);

            let mut via_scratch = Vec::new();
            let mut scratch = String::new();
            let mut raw_pairs = ExtensionPairs::new(extension);
            while let Some(raw) = raw_pairs.next_raw() {
                scratch.clear();
                append_unescaped_value(&raw, &mut scratch);
                via_scratch.push((raw.key.to_string(), scratch.clone()));
            }

            assert_eq!(via_iterator, via_scratch, "for {extension:?}");
        }
    }

    #[test]
    fn malformed_extensions_do_not_panic() {
        assert_eq!(pairs(""), expected(&[]));
        assert_eq!(pairs("novalue"), expected(&[]));
        assert_eq!(pairs("trailing="), expected(&[("trailing", "")]));
        assert_eq!(
            pairs(r#"k="unterminated"#),
            expected(&[("k", "unterminated")])
        );
        assert_eq!(
            pairs("  lead=space  gap=2"),
            expected(&[("lead", "space"), ("gap", "2")])
        );
    }
}
