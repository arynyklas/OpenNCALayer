//! `cargo xtask docs-check`: mechanical checks for `.agents/skills/docs-style/SKILL.md`.
//!
//! Enforces three rules across the repository documentation:
//! 1. **Docs index completeness**: every tracked `.md` file under `docs/` (excluding
//!    `docs/README.md`) is referenced by a relative link inside `docs/README.md`.
//! 2. **Valid relative markdown links**: in `README.md`, `CONTRIBUTING.md`, `SECURITY.md`,
//!    `PRIVACY.md`, `CHANGELOG.md` and every `docs/**/*.md`, every relative inline or
//!    reference-style markdown link resolves (exact-case, tracked in git mode) to an
//!    existing path inside the repository.
//! 3. **No leaked internal plan/task IDs in prose**: in `docs/**/*.md`, `README.md` and
//!    `CONTRIBUTING.md`, prose outside fenced code blocks, inline code and URLs must not
//!    contain internal plan/task identifiers such as `P12`, `MP6` or `G1`.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::ops::Range;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, anyhow, bail, ensure};
use regex::Regex;

/// Documentation index that must link to every tracked markdown page under `docs/`.
pub const DOCS_INDEX: &str = "docs/README.md";

/// Root-level markdown files whose relative links are checked.
const LINK_CHECK_ROOT_FILES: &[&str] = &[
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "PRIVACY.md",
    "CHANGELOG.md",
];

/// Root-level markdown files whose prose is checked for leaked internal plan/task IDs.
const PROSE_CHECK_ROOT_FILES: &[&str] = &["README.md", "CONTRIBUTING.md"];

/// What a docs-check finding breaks.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rule {
    /// A tracked `.md` file under `docs/` is not linked from `docs/README.md`.
    UnindexedDoc,
    /// A relative markdown link points to a path that does not exist in the repository.
    BrokenLink(String),
    /// A forbidden internal plan/task identifier appears in documentation prose.
    ForbiddenTaskId(String),
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rule::UnindexedDoc => write!(f, "not linked from {DOCS_INDEX}"),
            Rule::BrokenLink(target) => write!(f, "broken relative link: {target}"),
            Rule::ForbiddenTaskId(id) => write!(f, "forbidden plan/task id in prose: {id}"),
        }
    }
}

/// One finding: `file:line: rule` (or `file: rule` when no single line applies).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    /// Repository-relative path with forward slashes.
    pub file: String,
    /// 1-based line number, absent for missing index entries.
    pub line: Option<usize>,
    pub rule: Rule,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "{}:{line}: {}", self.file, self.rule),
            None => write!(f, "{}: {}", self.file, self.rule),
        }
    }
}

/// Exact-case repository inventory of files and directories.
struct RepoInventory {
    files: HashSet<String>,
    dirs: HashSet<String>,
    docs_files: Vec<String>,
}

impl RepoInventory {
    fn load(root: &Path) -> anyhow::Result<Self> {
        let mut files = HashSet::new();
        let mut dirs = HashSet::new();
        dirs.insert(String::new());
        let mut docs_files = Vec::new();

        if root.join(".git").exists() {
            let out = Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["ls-files", "-z"])
                .output()
                .context("running git ls-files")?;
            ensure!(
                out.status.success(),
                "git ls-files: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
            let text =
                String::from_utf8(out.stdout).map_err(|_| anyhow!("git ls-files: not UTF-8"))?;
            for rel in text.split('\0').filter(|s| !s.is_empty()) {
                let Ok(meta) = fs::symlink_metadata(root.join(rel)) else {
                    continue;
                };
                insert_ancestors(&mut dirs, rel);
                files.insert(rel.to_owned());
                if meta.is_file() && rel.starts_with("docs/") && is_markdown_path(rel) {
                    docs_files.push(rel.to_owned());
                }
            }
        } else {
            walk_repo(root, root, &mut files, &mut dirs, &mut docs_files)?;
        }

        docs_files.sort();
        Ok(Self {
            files,
            dirs,
            docs_files,
        })
    }

    fn contains(&self, path: &str) -> bool {
        self.files.contains(path) || self.dirs.contains(path)
    }
}

fn insert_ancestors(dirs: &mut HashSet<String>, rel_path: &str) {
    let mut prefix = rel_path;
    while let Some((parent, _)) = prefix.rsplit_once('/') {
        if !dirs.insert(parent.to_owned()) {
            break;
        }
        prefix = parent;
    }
}

fn is_markdown_path(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
}

fn walk_repo(
    root: &Path,
    dir: &Path,
    files: &mut HashSet<String>,
    dirs: &mut HashSet<String>,
    docs_files: &mut Vec<String>,
) -> anyhow::Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry.with_context(|| format!("reading entry in {}", dir.display()))?;
        let file_type = entry
            .file_type()
            .with_context(|| format!("reading file type of {}", entry.path().display()))?;
        let path = entry.path();
        if entry.file_name() == ".git" {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .with_context(|| format!("stripping root from {}", path.display()))?;
        let rel_str = rel
            .to_str()
            .ok_or_else(|| anyhow!("non-UTF-8 path: {}", path.display()))?
            .replace('\\', "/");

        if file_type.is_dir() {
            dirs.insert(rel_str);
            walk_repo(root, &path, files, dirs, docs_files)?;
        } else if file_type.is_file() {
            insert_ancestors(dirs, &rel_str);
            if rel_str.starts_with("docs/") && is_markdown_path(&rel_str) {
                docs_files.push(rel_str.clone());
            }
            files.insert(rel_str);
        }
    }
    Ok(())
}

/// Run all documentation checks against workspace `root`, returning sorted, deduplicated findings.
pub fn check(root: &Path) -> anyhow::Result<Vec<Finding>> {
    let task_id_re =
        Regex::new(r"\b(?:MP|P|G)[0-9]{1,2}\b").context("compiling task id pattern")?;
    let bare_url_re = Regex::new(r"https?://\S+").context("compiling bare url pattern")?;

    let inventory = RepoInventory::load(root)?;
    let mut findings = Vec::new();

    // 1. Docs index completeness: every tracked `docs/**/*.md` (excluding `docs/README.md`)
    //    must be linked from `docs/README.md`.
    let non_index_docs: Vec<&str> = inventory
        .docs_files
        .iter()
        .map(String::as_str)
        .filter(|path| *path != DOCS_INDEX)
        .collect();
    if !non_index_docs.is_empty() {
        if !inventory.files.contains(DOCS_INDEX) {
            bail!("{DOCS_INDEX} is missing");
        }
        let index_path = root.join(DOCS_INDEX);
        let index_text = fs::read_to_string(&index_path)
            .with_context(|| format!("reading {}", index_path.display()))?;
        let mut indexed = HashSet::new();
        for parsed in parse_markdown_lines(&index_text)? {
            for target in parsed.links {
                let TargetKind::Relative(rel) = classify_target(&target) else {
                    continue;
                };
                if let Some(resolved) = resolve_repo_path("docs", &rel) {
                    indexed.insert(resolved);
                }
            }
        }
        for doc in non_index_docs {
            if !indexed.contains(doc) {
                findings.push(Finding {
                    file: doc.to_owned(),
                    line: None,
                    rule: Rule::UnindexedDoc,
                });
            }
        }
    }

    // 2. Valid relative markdown links across root docs and `docs/**/*.md`.
    let mut link_files = Vec::new();
    for &name in LINK_CHECK_ROOT_FILES {
        if inventory.files.contains(name) {
            link_files.push(name.to_owned());
        }
    }
    link_files.extend(inventory.docs_files.iter().cloned());
    link_files.sort();
    link_files.dedup();

    let prose_root_set: HashSet<&str> = PROSE_CHECK_ROOT_FILES.iter().copied().collect();

    for rel_path in &link_files {
        let full_path = root.join(rel_path);
        let text = fs::read_to_string(&full_path)
            .with_context(|| format!("reading {}", full_path.display()))?;
        let base_dir = rel_path.rsplit_once('/').map_or("", |(dir, _)| dir);
        let check_prose =
            rel_path.starts_with("docs/") || prose_root_set.contains(rel_path.as_str());

        for parsed in parse_markdown_lines(&text)? {
            for target in parsed.links {
                let exists = match classify_target(&target) {
                    TargetKind::Skip => continue,
                    TargetKind::Invalid => false,
                    TargetKind::Relative(rel_target) => resolve_repo_path(base_dir, &rel_target)
                        .is_some_and(|resolved| inventory.contains(&resolved)),
                };
                if !exists {
                    findings.push(Finding {
                        file: rel_path.clone(),
                        line: Some(parsed.line_number),
                        rule: Rule::BrokenLink(target),
                    });
                }
            }

            // 3. No leaked internal plan/task IDs in prose.
            if check_prose {
                let prose = bare_url_re.replace_all(&parsed.prose, " ");
                for found in task_id_re.find_iter(&prose) {
                    findings.push(Finding {
                        file: rel_path.clone(),
                        line: Some(parsed.line_number),
                        rule: Rule::ForbiddenTaskId(found.as_str().to_owned()),
                    });
                }
            }
        }
    }

    findings.sort();
    findings.dedup();
    Ok(findings)
}

/// Extracted links and code/URL-free prose for one non-fenced markdown line.
struct ParsedLine {
    /// 1-based line number.
    line_number: usize,
    /// Raw link targets extracted from inline links or reference definitions on this line.
    links: Vec<String>,
    /// Line text with inline code spans and markdown link destinations replaced by spaces.
    prose: String,
}

struct FenceState {
    ch: u8,
    len: usize,
}

fn parse_markdown_lines(text: &str) -> anyhow::Result<Vec<ParsedLine>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = Vec::new();
    let mut fence: Option<FenceState> = None;

    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if let Some(ref open) = fence {
            let count = trimmed.bytes().take_while(|&b| b == open.ch).count();
            if count >= open.len && trimmed[count..].trim().is_empty() {
                fence = None;
            }
            continue;
        }
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            let ch = trimmed.as_bytes()[0];
            let len = trimmed.bytes().take_while(|&b| b == ch).count();
            let info = &trimmed[len..];
            // Per CommonMark, a backtick fence info string cannot contain backticks
            // (otherwise a line like ```` ```code``` ```` is inline code, not a fence).
            if ch == b'~' || !info.contains('`') {
                fence = Some(FenceState { ch, len });
                continue;
            }
        }

        let no_code = mask_inline_code(line)?;
        if let Some((target, dest_start, dest_end)) = parse_link_ref_def(&no_code) {
            let mut prose = no_code.into_bytes();
            prose[dest_start..dest_end].fill(b' ');
            let prose = String::from_utf8(prose).context("masking reference link destination")?;
            out.push(ParsedLine {
                line_number: idx + 1,
                links: vec![target],
                prose,
            });
            continue;
        }

        let (links, prose) = extract_links_and_prose(&no_code)?;
        out.push(ParsedLine {
            line_number: idx + 1,
            links,
            prose,
        });
    }

    Ok(out)
}

/// Replaces inline code spans (`` `...` ``, ``` ``...`` ```, etc.) with ASCII spaces so
/// neither link extraction nor prose scanning inspects code content.
fn mask_inline_code(line: &str) -> anyhow::Result<String> {
    let bytes = line.as_bytes();
    let mut masked = bytes.to_vec();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] != b'`' {
            i += 1;
            continue;
        }
        let open_start = i;
        while i < bytes.len() && bytes[i] == b'`' {
            i += 1;
        }
        let ticks = i - open_start;

        // Find an exact matching run of `ticks` backticks on this line.
        let mut j = i;
        let mut found_end = None;
        while j < bytes.len() {
            if bytes[j] != b'`' {
                j += 1;
                continue;
            }
            let close_start = j;
            while j < bytes.len() && bytes[j] == b'`' {
                j += 1;
            }
            if j - close_start == ticks {
                found_end = Some(j);
                break;
            }
        }
        if let Some(close_end) = found_end {
            masked[open_start..close_end].fill(b' ');
            i = close_end;
        }
    }

    String::from_utf8(masked).context("masking inline code spans")
}

/// Parses a standalone CommonMark link reference definition line:
/// `[id]: <dest> "optional title"` or `[id]: dest "optional title"`.
///
/// Returns `(raw_destination, dest_byte_start, dest_byte_end)` when the whole line is a valid
/// reference definition.
fn parse_link_ref_def(line: &str) -> Option<(String, usize, usize)> {
    let bytes = line.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() && pos < 3 && bytes[pos] == b' ' {
        pos += 1;
    }
    if bytes.get(pos) != Some(&b'[') {
        return None;
    }

    // Scan link label until unescaped `]` (rejecting unescaped `[`).
    let mut i = pos + 1;
    let mut close_bracket = None;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'[' {
            return None;
        }
        if bytes[i] == b']' {
            close_bracket = Some(i);
            break;
        }
        i += 1;
    }
    let close_bracket = close_bracket?;
    if close_bracket <= pos + 1 || bytes.get(close_bracket + 1) != Some(&b':') {
        return None;
    }

    // Skip optional horizontal whitespace after `:`.
    let mut dest_start = close_bracket + 2;
    while dest_start < bytes.len() && matches!(bytes[dest_start], b' ' | b'\t') {
        dest_start += 1;
    }
    if dest_start >= bytes.len() {
        return None;
    }

    let (target, dest_end) = if bytes[dest_start] == b'<' {
        let mut j = dest_start + 1;
        let mut close_angle = None;
        while j < bytes.len() {
            if bytes[j] == b'\\' && j + 1 < bytes.len() {
                j += 2;
                continue;
            }
            if bytes[j] == b'<' {
                return None;
            }
            if bytes[j] == b'>' {
                close_angle = Some(j);
                break;
            }
            j += 1;
        }
        let close_angle = close_angle?;
        (line[dest_start + 1..close_angle].trim(), close_angle + 1)
    } else {
        let mut j = dest_start;
        let mut paren_depth = 0usize;
        while j < bytes.len() {
            if bytes[j] == b'\\' && j + 1 < bytes.len() {
                j += 2;
                continue;
            }
            match bytes[j] {
                b' ' | b'\t' => break,
                b'(' => paren_depth += 1,
                b')' => {
                    if paren_depth == 0 {
                        return None;
                    }
                    paren_depth -= 1;
                }
                _ => {}
            }
            j += 1;
        }
        if j == dest_start || paren_depth != 0 {
            return None;
        }
        (&line[dest_start..j], j)
    };

    // After the destination: optional whitespace and optional title, then end of line.
    let mut tail = dest_end;
    let mut saw_space = false;
    while tail < bytes.len() && matches!(bytes[tail], b' ' | b'\t') {
        saw_space = true;
        tail += 1;
    }
    if tail < bytes.len() {
        if !saw_space {
            return None;
        }
        tail = skip_title(bytes, tail, bytes.len())?;
        while tail < bytes.len() && matches!(bytes[tail], b' ' | b'\t') {
            tail += 1;
        }
        if tail != bytes.len() {
            return None;
        }
    }

    Some((target.to_owned(), dest_start, dest_end))
}

/// Extracts all inline `[text](target)` destinations from `line` (which has inline code
/// masked) and returns both the raw destinations and the line with `(...)` spans masked out.
fn extract_links_and_prose(line: &str) -> anyhow::Result<(Vec<String>, String)> {
    let mut prose = line.as_bytes().to_vec();
    let mut links = Vec::new();
    let mut dest_ranges: Vec<(usize, usize)> = Vec::new();

    extract_links_in_range(line, 0..line.len(), &mut links, &mut dest_ranges);

    for (start, end) in dest_ranges {
        prose[start..=end].fill(b' ');
    }

    let prose = String::from_utf8(prose).context("masking link destinations")?;
    Ok((links, prose))
}

/// Recursively extracts inline links within `range`, recursing into link labels (so badge
/// syntax `[![alt](img.png)](target.md)` extracts both links) while jumping past each
/// matched `(destination "title")` so destinations and titles are never rescanned.
fn extract_links_in_range(
    line: &str,
    range: Range<usize>,
    links: &mut Vec<String>,
    dest_ranges: &mut Vec<(usize, usize)>,
) {
    let bytes = line.as_bytes();
    let mut i = range.start;
    while i < range.end {
        if bytes[i] == b'\\' && i + 1 < range.end {
            i += 2;
            continue;
        }
        if bytes[i] == b'['
            && let Some(close_bracket) = find_matching_bracket(bytes, i, range.end)
            && close_bracket + 1 < range.end
            && bytes[close_bracket + 1] == b'('
            && let Some((target, close_paren)) =
                parse_inline_destination(line, close_bracket + 2, range.end)
        {
            extract_links_in_range(line, (i + 1)..close_bracket, links, dest_ranges);
            links.push(target.to_owned());
            dest_ranges.push((close_bracket + 1, close_paren));
            i = close_paren + 1;
            continue;
        }
        i += 1;
    }
}

/// Finds the `]` matching the `[` at `open` within `open..end`, tracking nested brackets
/// and backslash escapes.
fn find_matching_bracket(bytes: &[u8], open: usize, end: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open;
    while i < end {
        if bytes[i] == b'\\' && i + 1 < end {
            i += 2;
            continue;
        }
        match bytes[i] {
            b'[' => depth += 1,
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Parses a CommonMark inline link destination starting right after `(` at `start` within `end`.
///
/// Supports optional `<...>` angle brackets, balanced parentheses in bare URLs, and an
/// optional CommonMark title (`"..."`, `'...'`, or `(...)`) followed by optional whitespace
/// and `)`. Rejects arbitrary prose inside parentheses such as `[ключ](см. раздел выше)`.
fn parse_inline_destination(line: &str, start: usize, end: usize) -> Option<(&str, usize)> {
    let bytes = line.as_bytes();
    let mut pos = start;
    while pos < end && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos >= end {
        return None;
    }
    if bytes[pos] == b')' {
        return Some(("", pos));
    }

    if bytes[pos] == b'<' {
        let mut j = pos + 1;
        while j < end {
            if bytes[j] == b'\\' && j + 1 < end {
                j += 2;
                continue;
            }
            if bytes[j] == b'<' {
                return None;
            }
            if bytes[j] == b'>' {
                let target = line[pos + 1..j].trim();
                let close_paren = parse_optional_title_and_close(bytes, j + 1, end, false)?;
                return Some((target, close_paren));
            }
            j += 1;
        }
        return None;
    }

    let mut j = pos;
    let mut paren_depth = 0usize;
    while j < end {
        if bytes[j] == b'\\' && j + 1 < end {
            j += 2;
            continue;
        }
        match bytes[j] {
            b'(' => paren_depth += 1,
            b')' => {
                if paren_depth == 0 {
                    return Some((&line[pos..j], j));
                }
                paren_depth -= 1;
            }
            b' ' | b'\t' => {
                if paren_depth != 0 {
                    return None;
                }
                let target = &line[pos..j];
                let close_paren = parse_optional_title_and_close(bytes, j + 1, end, true)?;
                return Some((target, close_paren));
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// Parses optional whitespace, an optional CommonMark title (`"..."`, `'...'`, `(...)`),
/// optional trailing whitespace, and the closing `)`.
fn parse_optional_title_and_close(
    bytes: &[u8],
    start: usize,
    end: usize,
    had_space: bool,
) -> Option<usize> {
    let mut i = start;
    let mut saw_space = had_space;
    while i < end && matches!(bytes[i], b' ' | b'\t') {
        saw_space = true;
        i += 1;
    }
    if i >= end {
        return None;
    }
    if bytes[i] == b')' {
        return Some(i);
    }
    if !saw_space {
        return None;
    }
    i = skip_title(bytes, i, end)?;
    while i < end && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    if i < end && bytes[i] == b')' {
        Some(i)
    } else {
        None
    }
}

/// Skips a CommonMark link title (`"..."`, `'...'`, or `(...)`) starting at `start` within `end`,
/// returning the index immediately after its closing delimiter.
fn skip_title(bytes: &[u8], start: usize, end: usize) -> Option<usize> {
    if start >= end {
        return None;
    }
    match bytes[start] {
        q @ (b'"' | b'\'') => {
            let mut i = start + 1;
            while i < end {
                if bytes[i] == b'\\' && i + 1 < end {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    return Some(i + 1);
                }
                i += 1;
            }
            None
        }
        b'(' => {
            let mut i = start + 1;
            while i < end {
                if bytes[i] == b'\\' && i + 1 < end {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'(' {
                    return None;
                }
                if bytes[i] == b')' {
                    return Some(i + 1);
                }
                i += 1;
            }
            None
        }
        _ => None,
    }
}

/// Classification of a raw markdown link target before lexical path resolution.
enum TargetKind {
    /// External URI scheme, anchor-only (`#...`), or empty target.
    Skip,
    /// Percent-decoded relative target path ready for [`resolve_repo_path`].
    Relative(String),
    /// Malformed percent-encoding or non-UTF-8 decoded target.
    Invalid,
}

/// Classifies `raw`, skipping RFC 3986 URI schemes (length >= 2, so single-letter drive
/// prefixes are NOT treated as external schemes) and `#anchor` links, stripping `#fragment`
/// and `?query`, and percent-decoding `%HH` escapes before path resolution.
fn classify_target(raw: &str) -> TargetKind {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || has_uri_scheme(trimmed) {
        return TargetKind::Skip;
    }
    let end = trimmed.find(['#', '?']).unwrap_or(trimmed.len());
    let path = &trimmed[..end];
    if path.is_empty() {
        return TargetKind::Skip;
    }
    match percent_decode(path) {
        Some(decoded) if !decoded.is_empty() => TargetKind::Relative(decoded),
        _ => TargetKind::Invalid,
    }
}

/// Whether `target` begins with an RFC 3986 URI scheme of length >= 2 (`ALPHA *(ALPHA /
/// DIGIT / "+" / "-" / ".") ":"`). Requiring length >= 2 ensures Windows drive letters
/// are not mistaken for external URI schemes.
fn has_uri_scheme(target: &str) -> bool {
    let bytes = target.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_alphabetic) {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate().skip(1) {
        if b == b':' {
            return i >= 2;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
            return false;
        }
    }
    false
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1)?)?;
            let lo = hex_nibble(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Lexically resolves a relative forward-slash `target` against repo-relative `base_dir`.
/// Returns `None` if `target` contains backslashes or NUL bytes, has a drive prefix,
/// starts with `/`, or escapes above the repository root.
fn resolve_repo_path(base_dir: &str, target: &str) -> Option<String> {
    if target.starts_with('/') || target.contains('\\') || target.contains('\0') {
        return None;
    }
    let bytes = target.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return None;
    }
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').filter(|s| !s.is_empty()).collect()
    };
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, content: &str) {
        let full = root.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, content).unwrap();
    }

    fn run_git(root: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn passing_repo_has_no_findings() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        write(
            root,
            "README.md",
            "\u{feff}# Project\n\nSee [docs](docs/README.md) and [install](docs/user/install.md#steps).\n\
             External: [web](https://example.com/P12), [ws](wss://127.0.0.1:13579), \
             [mail](mailto:test@example.invalid), [tel](tel:+77000000000), [top](#project).\n\
             Terms: PKCS#12, SHA-256, P-256, P256, `P12`, `MP6`, `G1`.\n",
        );
        write(
            root,
            "CONTRIBUTING.md",
            "# Contributing\n\nRead [README](README.md).\n",
        );
        write(
            root,
            "SECURITY.md",
            "# Security\n\nSee [privacy](PRIVACY.md).\n",
        );
        write(root, "PRIVACY.md", "# Privacy\n\nNo telemetry.\n");
        write(
            root,
            "CHANGELOG.md",
            "# Changelog\n\nSee [install](docs/user/install.md).\n",
        );
        write(
            root,
            "docs/README.md",
            "# Docs\n\n\
             - [`install.md`](user/install.md)\n\
             - [Dev](<dev/dev.md#build>)\n",
        );
        write(
            root,
            "docs/user/install.md",
            "# Install\n\nUse `.p12` files or `P01` probe.\n\n```sh\ncargo run -- --case P12\n```\n",
        );
        write(
            root,
            "docs/dev/dev.md",
            "# Dev\n\nBack to [index](../README.md) and [root](../../README.md?view=raw).\n\
             Inline link example skipped: `[broken](no-such-file.md)`.\n\
             Fenced link skipped:\n```md\n[broken](also-missing.md)\nMP6 and G1\n```\n",
        );

        let findings = check(root).unwrap();
        assert_eq!(findings, Vec::new());
    }

    #[test]
    fn unindexed_doc_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        write(root, "docs/README.md", "# Docs\n\n- [a](user/a.md)\n");
        write(root, "docs/user/a.md", "# A\n");
        write(root, "docs/dev/orphan.md", "# Orphan\n");

        let findings = check(root).unwrap();
        assert_eq!(
            findings,
            vec![Finding {
                file: "docs/dev/orphan.md".to_owned(),
                line: None,
                rule: Rule::UnindexedDoc,
            }]
        );
    }

    #[test]
    fn broken_relative_links_are_reported_and_special_forms_handled() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        write(
            root,
            "README.md",
            "# Root\n\n\
             Good: [docs](docs/README.md)\n\
             Missing: [nope](docs/missing.md#heading)\n\
             Angle missing: [nope2](<docs/missing2.md?x=1>)\n\
             Absolute rejected: [abs](/etc/hosts)\n\
             Escapes root: [escape](../outside.md)\n\
             Skipped inline: `[skip](not-a-real-link.md)`\n",
        );
        write(
            root,
            "SECURITY.md",
            "# Security\n\nBroken [sec](docs/no-sec.md \"Title\").\n",
        );
        write(
            root,
            "CHANGELOG.md",
            "# Changelog\n\nBroken [chg](docs/no-chg.md).\n",
        );
        write(root, "docs/README.md", "# Docs\n\n- [page](user/page.md)\n");
        write(
            root,
            "docs/user/page.md",
            "# Page\n\nValid [back](../README.md).\nBroken [rel](../dev/gone.md).\n",
        );

        let findings = check(root).unwrap();
        assert_eq!(
            findings,
            vec![
                Finding {
                    file: "CHANGELOG.md".to_owned(),
                    line: Some(3),
                    rule: Rule::BrokenLink("docs/no-chg.md".to_owned()),
                },
                Finding {
                    file: "README.md".to_owned(),
                    line: Some(4),
                    rule: Rule::BrokenLink("docs/missing.md#heading".to_owned()),
                },
                Finding {
                    file: "README.md".to_owned(),
                    line: Some(5),
                    rule: Rule::BrokenLink("docs/missing2.md?x=1".to_owned()),
                },
                Finding {
                    file: "README.md".to_owned(),
                    line: Some(6),
                    rule: Rule::BrokenLink("/etc/hosts".to_owned()),
                },
                Finding {
                    file: "README.md".to_owned(),
                    line: Some(7),
                    rule: Rule::BrokenLink("../outside.md".to_owned()),
                },
                Finding {
                    file: "SECURITY.md".to_owned(),
                    line: Some(3),
                    rule: Rule::BrokenLink("docs/no-sec.md".to_owned()),
                },
                Finding {
                    file: "docs/user/page.md".to_owned(),
                    line: Some(4),
                    rule: Rule::BrokenLink("../dev/gone.md".to_owned()),
                },
            ]
        );
    }

    #[test]
    fn cross_platform_bypasses_and_case_mismatch_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        let drive_target = format!("{}:/windows/file.md", 'C');
        write(
            root,
            "README.md",
            &format!(
                "# Root\n\n\
                 Backslash: [bs](docs\\dev\\development.md)\n\
                 Case mismatch: [case](docs/dev/Development.md)\n\
                 Drive prefix: [drv]({drive_target})\n\
                 NUL byte: [nul](docs/dev/dev%00.md)\n"
            ),
        );
        write(
            root,
            "docs/README.md",
            "# Docs\n\n- [dev](dev/development.md)\n",
        );
        write(root, "docs/dev/development.md", "# Development\n");

        let findings = check(root).unwrap();
        assert_eq!(
            findings,
            vec![
                Finding {
                    file: "README.md".to_owned(),
                    line: Some(3),
                    rule: Rule::BrokenLink(r"docs\dev\development.md".to_owned()),
                },
                Finding {
                    file: "README.md".to_owned(),
                    line: Some(4),
                    rule: Rule::BrokenLink("docs/dev/Development.md".to_owned()),
                },
                Finding {
                    file: "README.md".to_owned(),
                    line: Some(5),
                    rule: Rule::BrokenLink(drive_target),
                },
                Finding {
                    file: "README.md".to_owned(),
                    line: Some(6),
                    rule: Rule::BrokenLink("docs/dev/dev%00.md".to_owned()),
                },
            ]
        );
    }

    #[test]
    fn inline_parser_avoids_false_positives_and_title_rescanning() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        write(
            root,
            "README.md",
            "# Root\n\n\
             Prose parens not a link: [ключ](см. раздел выше).\n\
             Title with link syntax not rescanned: [install](docs/user/install.md \"see [ref](missing.md)\").\n\
             Parenthesized title: [doc](docs/user/install.md (install guide)).\n\
             Nested badge valid: [![img](assets/a.png)](docs/user/install.md).\n\
             Nested badge broken img: [![img](assets/missing.png)](docs/user/install.md).\n\
             Nested badge broken link: [![img](assets/a.png)](docs/user/missing.md).\n",
        );
        write(root, "assets/a.png", "png");
        write(
            root,
            "docs/README.md",
            "# Docs\n\n- [install](user/install.md)\n",
        );
        write(root, "docs/user/install.md", "# Install\n");

        let findings = check(root).unwrap();
        assert_eq!(
            findings,
            vec![
                Finding {
                    file: "README.md".to_owned(),
                    line: Some(7),
                    rule: Rule::BrokenLink("assets/missing.png".to_owned()),
                },
                Finding {
                    file: "README.md".to_owned(),
                    line: Some(8),
                    rule: Rule::BrokenLink("docs/user/missing.md".to_owned()),
                },
            ]
        );
    }

    #[test]
    fn reference_style_links_and_percent_encoding_work() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        write(
            root,
            "docs/README.md",
            "# Docs\n\n\
             - [Spaced][sp]\n\
             - [Other][oth]\n\n\
             [sp]: user/my%20doc.md \"Title\"\n\
             [oth]: <user/other.md>\n",
        );
        write(root, "docs/user/my doc.md", "# Spaced\n");
        write(
            root,
            "docs/user/other.md",
            "# Other\n\n\
             See [ext][ext], [bad][bad], [trav][trav], [bs][bs], [hex][hex].\n\n\
             [ext]: https://example.com/P12/MP6\n\
             [bad]: missing.md\n\
             [trav]: %2e%2e/%2e%2e/%2e%2e/outside.md\n\
             [bs]: foo%5cbar.md\n\
             [hex]: bad%ZZescape.md\n",
        );

        let findings = check(root).unwrap();
        assert_eq!(
            findings,
            vec![
                Finding {
                    file: "docs/user/other.md".to_owned(),
                    line: Some(6),
                    rule: Rule::BrokenLink("missing.md".to_owned()),
                },
                Finding {
                    file: "docs/user/other.md".to_owned(),
                    line: Some(7),
                    rule: Rule::BrokenLink("%2e%2e/%2e%2e/%2e%2e/outside.md".to_owned()),
                },
                Finding {
                    file: "docs/user/other.md".to_owned(),
                    line: Some(8),
                    rule: Rule::BrokenLink("foo%5cbar.md".to_owned()),
                },
                Finding {
                    file: "docs/user/other.md".to_owned(),
                    line: Some(9),
                    rule: Rule::BrokenLink("bad%ZZescape.md".to_owned()),
                },
            ]
        );
    }

    #[test]
    fn forbidden_task_ids_in_prose_are_reported_while_code_and_terms_pass() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        write(
            root,
            "README.md",
            "# Root\n\n\
             Clean terms: PKCS#12, SHA-256, P-256, P256, P384, p12.\n\
             Leaked in prose: see P12 and MP6.\n\
             Link text leak: [track G1](https://example.com/ok).\n\
             Bare URL ignored: https://example.com/P12/MP6/G1\n",
        );
        write(
            root,
            "CONTRIBUTING.md",
            "# Contributing\n\nInline `P12` and ``MP6`` are ignored, G2 is not.\n",
        );
        write(root, "docs/README.md", "# Docs\n\n- [a](design/a.md)\n");
        write(
            root,
            "docs/design/a.md",
            "# Design\n\n\
             Owner decision Р12 (Cyrillic) is fine.\n\
             ```text\nP12 MP6 G1 inside fence\n```\n\
             ~~~text\nP9 inside tilde fence\n~~~\n\
             Inline triple backticks ```P12``` on one line stay inline.\n\
             Real leak (P4) after fences.\n",
        );

        let findings = check(root).unwrap();
        assert_eq!(
            findings,
            vec![
                Finding {
                    file: "CONTRIBUTING.md".to_owned(),
                    line: Some(3),
                    rule: Rule::ForbiddenTaskId("G2".to_owned()),
                },
                Finding {
                    file: "README.md".to_owned(),
                    line: Some(4),
                    rule: Rule::ForbiddenTaskId("MP6".to_owned()),
                },
                Finding {
                    file: "README.md".to_owned(),
                    line: Some(4),
                    rule: Rule::ForbiddenTaskId("P12".to_owned()),
                },
                Finding {
                    file: "README.md".to_owned(),
                    line: Some(5),
                    rule: Rule::ForbiddenTaskId("G1".to_owned()),
                },
                Finding {
                    file: "docs/design/a.md".to_owned(),
                    line: Some(11),
                    rule: Rule::ForbiddenTaskId("P4".to_owned()),
                },
            ]
        );
    }

    #[test]
    fn git_repo_checks_only_tracked_docs_and_rejects_untracked_link_targets() {
        if oncl_testkit::tool::GIT.or_skip(&["--version"]).is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        run_git(root, &["init", "-q"]);
        write(root, "docs/README.md", "# Docs\n\n- [a](user/a.md)\n");
        write(
            root,
            "docs/user/a.md",
            "# A\n\nLink to [untracked](untracked.md).\n",
        );
        run_git(root, &["add", "docs/README.md", "docs/user/a.md"]);
        run_git(root, &["commit", "-q", "-m", "init"]);

        // An untracked file exists on disk: it is NOT treated as a valid tracked link target,
        // and its own prose/indexing is ignored until tracked.
        write(root, "docs/user/untracked.md", "# Untracked P12\n");
        assert_eq!(
            check(root).unwrap(),
            vec![Finding {
                file: "docs/user/a.md".to_owned(),
                line: Some(3),
                rule: Rule::BrokenLink("untracked.md".to_owned()),
            }]
        );

        // Once tracked, the link resolves, and the new tracked doc is checked for indexing & prose.
        run_git(root, &["add", "docs/user/untracked.md"]);
        assert_eq!(
            check(root).unwrap(),
            vec![
                Finding {
                    file: "docs/user/untracked.md".to_owned(),
                    line: None,
                    rule: Rule::UnindexedDoc,
                },
                Finding {
                    file: "docs/user/untracked.md".to_owned(),
                    line: Some(1),
                    rule: Rule::ForbiddenTaskId("P12".to_owned()),
                },
            ]
        );
    }
}
