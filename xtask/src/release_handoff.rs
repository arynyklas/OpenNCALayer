//! `cargo xtask release-handoff`: read-only pre-flight audit and PowerShell 5.1 handoff
//! generator for an OpenNCALayer release (`docs/dev/release.md`, `.agents/skills/release`).
//!
//! Architecture: pure core (input validation, expected asset inventory, filename-mismatch
//! detection, gate status classification, readiness evaluation, PowerShell 5.1 script
//! rendering) separated from thin read-only I/O adapters (`gh` CLI and `git` / filesystem
//! hygiene probes). This module NEVER signs, commits, pushes, or publishes anything, and
//! NEVER reads secret key files.
//!
//! Exit codes:
//! - `0`: `READINESS: READY`, or blocker-free `READINESS: OFFLINE`.
//! - `1`: `READINESS: BLOCKED` (after writing the full text or valid `--json` report to stdout)
//!   or an execution/validation error.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, bail};
use clap::Args as ClapArgs;
use oncl_update::{Channel, Flavor, Index, MAX_INDEX_LEN, Version};
use serde::{Deserialize, Serialize};

use crate::index::{self, CONFORMANCE, INDEX_DIR, VM_SMOKE};
use crate::package::{arch, linux, macos, windows};
use crate::publishers::PUBLISHERS_DIR;
use crate::publishers::sdk_revisions::SdkRevisions;
use crate::tuf;

/// Default GitHub `owner/repo` slug for OpenNCALayer releases.
pub const DEFAULT_REPO: &str = "arynyklas/OpenNCALayer";

/// Placeholder shown in the generated PowerShell block when `--keys` is omitted.
pub const KEYS_PLACEHOLDER: &str = "<KEYS_DIR>";

/// Job names expected from `ci.yml`, `mac-smoke.yml`, and `release.yml`.
pub const CHECK_CI: &str = "check";
pub const CHECK_MAC_ARM64: &str = "smoke (apple-silicon)";
pub const CHECK_MAC_INTEL: &str = "smoke (intel)";
pub const JOB_RELEASE_INDEX: &str = "index";

/// Artifact name prefixes uploaded by `.github/workflows/mac-smoke.yml` (`if: always()`).
pub const MAC_SMOKE_ARTIFACT_ARM64_PREFIX: &str = "mac-smoke-apple-silicon-";
pub const MAC_SMOKE_ARTIFACT_INTEL_PREFIX: &str = "mac-smoke-intel-";

/// CLI arguments for `cargo xtask release-handoff`.
#[derive(ClapArgs, Debug)]
pub struct Args {
    /// Release version (`0.1.4` or `v0.1.4`, optional pre-release suffix `-beta.1` / `-rc.1`).
    #[arg(long, value_parser = parse_version_arg)]
    pub version: ReleaseVersion,
    /// Target update channel (`stable` or `beta`).
    #[arg(long, default_value = "stable", value_parser = parse_channel_arg)]
    pub channel: Channel,
    /// Optional local directory containing TUF signing keys (metadata-only existence check;
    /// key files are NEVER read or logged).
    #[arg(long)]
    pub keys: Option<PathBuf>,
    /// Optional local lab / downloaded release artifacts directory to check for existence and
    /// filename mismatches.
    #[arg(long)]
    pub lab_dir: Option<PathBuf>,
    /// GitHub repository (`owner/name`).
    #[arg(long, default_value = DEFAULT_REPO, value_parser = parse_repo_arg)]
    pub repo: RepoSlug,
    /// Skip all `gh` subprocess queries; run local checks and emit an unverified offline plan.
    #[arg(long)]
    pub offline: bool,
    /// Emit structured JSON instead of the human-readable report.
    #[arg(long)]
    pub json: bool,
}

fn parse_version_arg(raw: &str) -> Result<ReleaseVersion, String> {
    ReleaseVersion::parse(raw).map_err(|e| e.to_string())
}

fn parse_channel_arg(raw: &str) -> Result<Channel, String> {
    Channel::ALL
        .into_iter()
        .find(|c| c.as_str() == raw)
        .ok_or_else(|| format!("{raw:?} is not a channel (stable, beta)"))
}

fn parse_repo_arg(raw: &str) -> Result<RepoSlug, String> {
    RepoSlug::parse(raw).map_err(|e| e.to_string())
}

/// Whether `text` is a 40-character lowercase hexadecimal Git commit SHA.
#[must_use]
pub fn is_git_sha40(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Strictly validated semantic version without build metadata or shell metacharacters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseVersion {
    version: Version,
}

impl ReleaseVersion {
    /// Parses `0.1.4` or `v0.1.4` (optional `-beta.1` / `-rc.1`), rejecting build metadata,
    /// whitespace, control characters, path traversal (`..`), and shell metacharacters.
    ///
    /// # Errors
    ///
    /// `raw` is not a canonical safe semver release version.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        if raw.is_empty() {
            bail!("version must not be empty");
        }
        let stripped = raw.strip_prefix('v').unwrap_or(raw);
        if stripped.is_empty()
            || stripped.contains("..")
            || !stripped
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            bail!(
                "invalid version {raw:?}: expected X.Y.Z or X.Y.Z-pre (optional single leading 'v')"
            );
        }
        let version =
            Version::parse(stripped).with_context(|| format!("invalid semver version {raw:?}"))?;
        if !version.build.is_empty() {
            bail!("version {raw:?} must not include build metadata (+...)");
        }
        if version.to_string() != stripped {
            bail!("version {raw:?} is not canonical semver (expected {version})");
        }
        Ok(Self { version })
    }

    /// Underlying semver [`Version`].
    #[must_use]
    pub fn version(&self) -> &Version {
        &self.version
    }

    /// Git release tag (`v<version>`).
    #[must_use]
    pub fn tag(&self) -> String {
        format!("v{}", self.version)
    }

    /// Whether this version carries a pre-release suffix.
    #[must_use]
    pub fn is_prerelease(&self) -> bool {
        !self.version.pre.is_empty()
    }
}

impl std::fmt::Display for ReleaseVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.version)
    }
}

/// Strictly validated GitHub `owner/name` repository slug.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoSlug {
    owner: String,
    name: String,
}

impl RepoSlug {
    /// Parses `owner/name`, rejecting shell metacharacters, whitespace, and path traversal.
    ///
    /// # Errors
    ///
    /// `raw` is not a valid `owner/name` GitHub repository slug.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let Some((owner, name)) = raw.split_once('/') else {
            bail!("invalid repository {raw:?}: expected owner/name");
        };
        if name.contains('/') {
            bail!("invalid repository {raw:?}: expected a single '/'");
        }
        let owner_ok = !owner.is_empty()
            && owner.len() <= 100
            && !owner.starts_with('-')
            && !owner.ends_with('-')
            && owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let name_ok = !name.is_empty()
            && name.len() <= 100
            && name != "."
            && name != ".."
            && !name.contains("..")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if !owner_ok || !name_ok {
            bail!("invalid repository {raw:?}: unsafe owner or repository name");
        }
        Ok(Self {
            owner: owner.to_owned(),
            name: name.to_owned(),
        })
    }

    /// Canonical `owner/name` string.
    #[must_use]
    pub fn as_str(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }

    /// GitHub Pages TUF repository URL for this repository.
    #[must_use]
    pub fn pages_tuf_url(&self) -> String {
        format!(
            "https://{}.github.io/{}/tuf/v1/",
            self.owner.to_ascii_lowercase(),
            self.name
        )
    }
}

impl std::fmt::Display for RepoSlug {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.owner, self.name)
    }
}

/// Safely wraps `value` in a Windows PowerShell 5.1 single-quoted literal (`'...'`),
/// doubling embedded `'` characters and rejecting control characters or Unicode curly single
/// quotes that PowerShell's lexer also treats as single-quote delimiters.
///
/// # Errors
///
/// `value` contains ASCII/Unicode control characters or PowerShell smart-quote delimiters.
pub fn ps_single_quote(value: &str) -> anyhow::Result<String> {
    if let Some(bad) = value
        .chars()
        .find(|c| c.is_control() || matches!(*c, '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}'))
    {
        bail!(
            "value cannot be safely quoted for PowerShell 5.1 (disallowed character U+{:04X})",
            u32::from(bad)
        );
    }
    Ok(format!("'{}'", value.replace('\'', "''")))
}

/// Expected release assets derived from `.github/workflows/release.yml` and `xtask::package`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedAssets {
    /// Assets every `v<version>` release MUST attach.
    pub required: BTreeSet<String>,
    /// Optional assets permitted when present (Velopack delta packages and legacy `RELEASES-*`).
    pub optional: BTreeSet<String>,
}

/// Computes the exact required and optional release assets of `version`.
#[must_use]
pub fn expected_assets(version: &Version) -> ExpectedAssets {
    let mut required = BTreeSet::new();
    let mut optional = BTreeSet::new();

    // Checksums, built-in sums, SBOM, Arch package, browser extensions.
    required.insert("SHA256SUMS".to_owned());
    required.insert("builtins-SHA256SUMS".to_owned());
    required.insert(format!("openncalayer-{version}.cdx.json"));
    required.insert(format!(
        "openncalayer-bin-{}-1-x86_64.pkg.tar.zst",
        arch::pkgver(version)
    ));
    required.insert(index::chromium_name(version));
    required.insert(index::firefox_name(version));

    // Six desktop archives (`release-binaries-*`).
    required.insert(format!("openncalayer-{version}-x86_64-pc-windows-msvc.zip"));
    required.insert(format!("openncalayer-{version}-i686-pc-windows-msvc.zip"));
    required.insert(format!("openncalayer-{version}-win7-x64.zip"));
    required.insert(format!("openncalayer-{version}-win7-x86.zip"));
    required.insert(arch::tarball_name(version));
    required.insert(format!(
        "openncalayer-{version}-universal-apple-darwin.tar.gz"
    ));

    // Windows installers (`Setup.exe` + WinGet entries for win-x64 and win-x86).
    for wf in windows::FLAVORS {
        required.insert(windows::setup_name(version, &wf));
        if !wf.win7 {
            required.insert(windows::winget_setup_name(version, &wf));
        }
    }

    // Linux AppImage and macOS `.pkg` + `.zip`.
    required.insert(linux::appimage_name(version));
    required.insert(macos::pkg_name(version));
    required.insert(macos::zip_name(version));

    // Velopack full packages + feeds (required) and deltas + legacy RELEASES (optional).
    for flavor in Flavor::ALL {
        let name = flavor.as_str();
        required.insert(index::full_package_name(version, name));
        required.insert(format!("releases.{name}.json"));
        optional.insert(index::delta_package_name(version, name));
        optional.insert(format!("RELEASES-{name}"));
    }

    ExpectedAssets { required, optional }
}

/// A detected likely filename mismatch between an expected asset and an actual file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AssetMismatch {
    pub expected: String,
    pub found: String,
    pub reason: String,
}

/// Comparison result of actual release assets against [`expected_assets`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AssetDiff {
    pub required_total: usize,
    pub required_present: usize,
    pub optional_present: usize,
    pub missing: Vec<String>,
    pub unexpected: Vec<String>,
    pub mismatches: Vec<AssetMismatch>,
}

/// Replaces the version token in an OpenNCALayer artifact filename with `<VER>` (lowercased)
/// so filenames differing only by version number or a leading `v` can be matched reliably.
fn version_template(name: &str) -> Option<(String, bool)> {
    let lower = name.to_ascii_lowercase();
    const PREFIXES: [&str; 4] = [
        "openncalayer-chromium-",
        "openncalayer-firefox-",
        "openncalayer-bin-",
        "openncalayer-",
    ];
    let prefix = PREFIXES.iter().find(|p| lower.starts_with(**p))?;
    let rest = &lower[prefix.len()..];
    let (has_v, after_v) = match rest.strip_prefix('v') {
        Some(tail) if tail.as_bytes().first().is_some_and(u8::is_ascii_digit) => (true, tail),
        _ => (false, rest),
    };
    if !after_v.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let bytes = after_v.as_bytes();
    let mut i = 0;
    let mut dots = 0u8;
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
        if bytes[i] == b'.' {
            dots += 1;
            if dots > 2 {
                break;
            }
        }
        i += 1;
    }
    if dots < 2 {
        return None;
    }
    let tail = &after_v[i..];
    let pre_len = prerelease_prefix_len(tail);
    let end = i + pre_len;
    let suffix = &after_v[end..];
    Some((format!("{prefix}<VER>{suffix}"), has_v))
}

fn prerelease_prefix_len(tail: &str) -> usize {
    const TAGS: [&str; 3] = ["alpha", "beta", "rc"];
    let (lead, rest) = match tail.strip_prefix('-') {
        Some(r) => (1, r),
        None => (0, tail),
    };
    for tag in TAGS {
        if let Some(after_tag) = rest.strip_prefix(tag) {
            let mut n = lead + tag.len();
            if let Some(after_dot) = after_tag.strip_prefix('.') {
                let digits = after_dot.bytes().take_while(u8::is_ascii_digit).count();
                if digits > 0 {
                    n += 1 + digits;
                }
            }
            return n;
        }
    }
    0
}

fn classify_mismatch(version: &Version, expected: &str, found: &str) -> Option<String> {
    if expected.eq_ignore_ascii_case(found) {
        return Some("case mismatch".to_owned());
    }
    let ver_str = version.to_string();
    let with_v = expected.replace(&ver_str, &format!("v{ver_str}"));
    if with_v.eq_ignore_ascii_case(found) {
        return Some("unexpected 'v' prefix before version".to_owned());
    }
    let (exp_tpl, _) = version_template(expected)?;
    let (found_tpl, has_v) = version_template(found)?;
    if exp_tpl == found_tpl {
        if has_v {
            return Some("unexpected 'v' prefix or wrong version in filename".to_owned());
        }
        return Some("wrong version in filename".to_owned());
    }
    None
}

/// Compares `actual` release asset names against the exact expected inventory of `version`.
#[must_use]
pub fn compare_assets(version: &Version, actual: &[String]) -> AssetDiff {
    let expected = expected_assets(version);
    let actual_set: BTreeSet<&str> = actual.iter().map(String::as_str).collect();

    let missing: Vec<String> = expected
        .required
        .iter()
        .filter(|req| !actual_set.contains(req.as_str()))
        .cloned()
        .collect();
    let unexpected: Vec<String> = actual_set
        .iter()
        .filter(|name| !expected.required.contains(**name) && !expected.optional.contains(**name))
        .map(|name| (*name).to_owned())
        .collect();
    let required_present = expected.required.len().saturating_sub(missing.len());
    let optional_present = expected
        .optional
        .iter()
        .filter(|opt| actual_set.contains(opt.as_str()))
        .count();

    let mut mismatches = Vec::new();
    let mut paired_unexpected = BTreeSet::new();
    for exp in &missing {
        for cand in &unexpected {
            if paired_unexpected.contains(cand.as_str()) {
                continue;
            }
            if let Some(reason) = classify_mismatch(version, exp, cand) {
                paired_unexpected.insert(cand.as_str());
                mismatches.push(AssetMismatch {
                    expected: exp.clone(),
                    found: cand.clone(),
                    reason,
                });
                break;
            }
        }
    }

    AssetDiff {
        required_total: expected.required.len(),
        required_present,
        optional_present,
        missing,
        unexpected,
        mismatches,
    }
}

/// Scans a local artifact directory's filenames for likely mismatches against `version`.
#[must_use]
pub fn find_lab_filename_mismatches(version: &Version, filenames: &[String]) -> Vec<AssetMismatch> {
    let expected = expected_assets(version);
    let all_expected: Vec<&String> = expected
        .required
        .iter()
        .chain(expected.optional.iter())
        .collect();
    let mut mismatches = Vec::new();
    for name in filenames {
        if expected.required.contains(name) || expected.optional.contains(name) {
            continue;
        }
        for exp in &all_expected {
            if let Some(reason) = classify_mismatch(version, exp, name) {
                mismatches.push(AssetMismatch {
                    expected: (*exp).clone(),
                    found: name.clone(),
                    reason,
                });
                break;
            }
        }
    }
    mismatches
}

/// Outcome of a single release gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum GateState {
    Pass,
    Fail,
    Pending,
    Missing,
}

impl std::fmt::Display for GateState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            GateState::Pass => "PASS",
            GateState::Fail => "FAIL",
            GateState::Pending => "PENDING",
            GateState::Missing => "MISSING",
        })
    }
}

/// Status of one named release gate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GateReport {
    pub name: String,
    pub required: bool,
    pub state: GateState,
    pub detail: String,
}

/// One GitHub commit status entry from `commits/<tag>/status`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct CommitStatusEntry {
    pub context: String,
    pub state: String,
    #[serde(default)]
    pub description: Option<String>,
}

/// One GitHub Actions job / check entry.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct CheckRunEntry {
    #[serde(default)]
    pub id: u64,
    pub name: String,
    pub status: String,
    #[serde(default)]
    pub conclusion: Option<String>,
}

/// Tag-scoped `mac-smoke.yml` observation resolved via tag-named artifacts
/// (`mac-smoke-apple-silicon-<tag>`, `mac-smoke-intel-<tag>`) and active `mac-smoke.yml` runs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacSmokeSnapshot {
    /// Jobs from the newest tag-matched `mac-smoke.yml` workflow run(s).
    pub jobs: Vec<CheckRunEntry>,
    /// True when at least one `mac-smoke` arch has no tag-matched job yet while
    /// `mac-smoke.yml` currently has a queued / in-progress run in flight.
    pub active_run_in_flight: bool,
    /// Optional run ID(s) matched via tag-named artifacts (for diagnostics).
    pub matched_run_ids: Vec<u64>,
}

/// Snapshot of the GitHub release for `v<version>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReleaseSnapshot {
    pub tag_name: String,
    pub is_draft: bool,
    pub is_prerelease: bool,
    pub target_commitish: String,
    pub assets: Vec<String>,
}

/// Data collected from GitHub for `v<version>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitHubSnapshot {
    pub release: ReleaseSnapshot,
    pub commit_sha: Option<String>,
    pub statuses: Vec<CommitStatusEntry>,
    /// The `check` job from `.github/workflows/ci.yml` on `commit_sha` (never `plugins.yml`).
    pub ci_check: Option<CheckRunEntry>,
    /// Tag-scoped `mac-smoke.yml` jobs (never read from `commits/<tag>/check-runs`).
    pub mac_smoke: MacSmokeSnapshot,
    /// Whether `updates/<tag>` branch exists on the remote repository.
    pub updates_branch_exists: Option<bool>,
    /// Status of `release.yml`'s `index` job when `updates/<tag>` is absent.
    pub release_index_job: Option<CheckRunEntry>,
    /// Partial query diagnostics preserved so asset auditing still completes on untagged drafts
    /// or partial API failures.
    pub commit_status_error: Option<String>,
    pub ci_error: Option<String>,
    pub mac_smoke_error: Option<String>,
    pub updates_branch_error: Option<String>,
}

fn classify_job(label: &str, job: &CheckRunEntry, required: bool, suffix: &str) -> GateReport {
    if job.status != "completed" {
        return GateReport {
            name: label.to_owned(),
            required,
            state: GateState::Pending,
            detail: format!("status={}{suffix}", job.status),
        };
    }
    match job.conclusion.as_deref() {
        Some("success") => GateReport {
            name: label.to_owned(),
            required,
            state: GateState::Pass,
            detail: format!("completed/success{suffix}"),
        },
        other => GateReport {
            name: label.to_owned(),
            required,
            state: GateState::Fail,
            detail: format!("completed/{}{suffix}", other.unwrap_or("none")),
        },
    }
}

/// Classifies all release gates from commit statuses, `ci.yml`'s `check` job, and tag-matched
/// `mac-smoke.yml` jobs for `channel`. Unattributed `smoke (*)` check-runs from
/// `commits/<tag>/check-runs` are never accepted.
#[must_use]
pub fn evaluate_gates(
    channel: Channel,
    statuses: &[CommitStatusEntry],
    ci_check: Option<&CheckRunEntry>,
    mac_smoke: &MacSmokeSnapshot,
) -> Vec<GateReport> {
    let mut latest_mac: BTreeMap<&str, &CheckRunEntry> = BTreeMap::new();
    for job in &mac_smoke.jobs {
        latest_mac
            .entry(job.name.as_str())
            .and_modify(|existing| {
                if job.id >= existing.id {
                    *existing = job;
                }
            })
            .or_insert(job);
    }

    let ci_gate = match ci_check {
        Some(job) => classify_job("ci (check)", job, true, ""),
        None => GateReport {
            name: "ci (check)".to_owned(),
            required: true,
            state: GateState::Missing,
            detail: "no ci.yml check run on tag commit (note: release/* branch tags may not trigger ci.yml push on main)".to_owned(),
        },
    };

    let run_suffix = if mac_smoke.matched_run_ids.is_empty() {
        String::new()
    } else {
        let ids: Vec<String> = mac_smoke
            .matched_run_ids
            .iter()
            .map(u64::to_string)
            .collect();
        format!(" [mac-smoke run {}]", ids.join(","))
    };

    let mac_gate = |label: &str, job_name: &str| -> GateReport {
        match latest_mac.get(job_name) {
            Some(job) => classify_job(label, job, true, &run_suffix),
            None if mac_smoke.active_run_in_flight => GateReport {
                name: label.to_owned(),
                required: true,
                state: GateState::Pending,
                detail: "mac-smoke.yml run in flight; awaiting tag-named artifact".to_owned(),
            },
            None => GateReport {
                name: label.to_owned(),
                required: true,
                state: GateState::Missing,
                detail: format!("no tag-matched mac-smoke artifact/job {job_name:?}"),
            },
        }
    };

    let status_gate = |context: &str, required: bool| -> GateReport {
        match statuses.iter().find(|s| s.context == context) {
            None => GateReport {
                name: context.to_owned(),
                required,
                state: GateState::Missing,
                detail: if required {
                    format!("no {context:?} commit status on tag commit")
                } else {
                    "not set (not required for beta)".to_owned()
                },
            },
            Some(entry) => {
                let state = match entry.state.as_str() {
                    "success" => GateState::Pass,
                    "pending" => GateState::Pending,
                    _ => GateState::Fail,
                };
                let detail = match entry.description.as_deref().filter(|d| !d.is_empty()) {
                    Some(desc) => format!("{} ({desc})", entry.state),
                    None => entry.state.clone(),
                };
                GateReport {
                    name: context.to_owned(),
                    required,
                    state,
                    detail,
                }
            }
        }
    };

    let stable = channel == Channel::Stable;
    vec![
        ci_gate,
        mac_gate("mac-smoke (apple-silicon)", CHECK_MAC_ARM64),
        mac_gate("mac-smoke (intel)", CHECK_MAC_INTEL),
        status_gate(VM_SMOKE, stable),
        status_gate(CONFORMANCE, stable),
    ]
}

/// Local repository and directory hygiene facts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LocalHygiene {
    pub current_branch: Option<String>,
    pub is_dirty: bool,
    pub dirty_entries: usize,
    pub channel_index_path: String,
    pub channel_index_exists: bool,
    pub version_in_channel_index: bool,
    pub tuf_repo_exists: bool,
    pub sdk_revision_recorded: bool,
    pub keys_dir_exists: Option<bool>,
    pub lab_dir_exists: Option<bool>,
    pub lab_dir_mismatches: Vec<AssetMismatch>,
}

/// Loaded GitHub release, branch, asset, and gate report payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GitHubLoadedReport {
    pub release: ReleaseSnapshot,
    pub commit_sha: Option<String>,
    pub updates_branch_exists: Option<bool>,
    pub assets: AssetDiff,
    pub gates: Vec<GateReport>,
}

/// GitHub evaluation outcome included in the report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum GitHubReport {
    Offline,
    Unavailable { error: String },
    Loaded(Box<GitHubLoadedReport>),
}

/// Overall handoff readiness status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Readiness {
    Ready,
    Blocked,
    Offline,
}

/// Complete structured report produced by `cargo xtask release-handoff`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HandoffReport {
    pub version: String,
    pub tag: String,
    pub channel: String,
    pub repo: String,
    pub readiness: Readiness,
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
    pub github: GitHubReport,
    pub local: LocalHygiene,
    pub powershell: String,
}

/// Inputs to the pure evaluation core [`build_report`].
#[derive(Clone, Debug)]
pub struct EvalInput {
    pub version: ReleaseVersion,
    pub channel: Channel,
    pub repo: RepoSlug,
    pub keys_arg: Option<String>,
    pub lab_dir_arg: Option<String>,
    pub github: Result<Option<GitHubSnapshot>, String>,
    pub local: LocalHygiene,
}

/// Pure evaluation core: validates channel/release/assets/gates/local hygiene and renders the
/// Windows PowerShell 5.1 handoff block without touching the network or filesystem.
///
/// # Errors
///
/// An argument value cannot be safely quoted for PowerShell 5.1.
pub fn build_report(input: EvalInput) -> anyhow::Result<HandoffReport> {
    let mut blockers = Vec::new();
    let mut warnings = Vec::new();

    if input.channel == Channel::Stable && input.version.is_prerelease() {
        blockers.push(format!(
            "prerelease version {} cannot target channel stable (use --channel beta)",
            input.version
        ));
    }
    if input.channel == Channel::Beta && !input.version.is_prerelease() {
        blockers.push(format!(
            "non-prerelease version {} publishes to both stable and beta (per release.yml and index-check.yml); audit with --channel stable so vm-smoke and conformance are enforced",
            input.version
        ));
    }

    if input.local.is_dirty {
        blockers.push(format!(
            "local working tree is dirty ({} changed path(s)); clean or stash before running handoff commands",
            input.local.dirty_entries
        ));
    }
    if !input.local.channel_index_exists {
        warnings.push(format!(
            "{} does not exist in this checkout yet",
            input.local.channel_index_path
        ));
    } else if input.local.version_in_channel_index {
        warnings.push(format!(
            "{} is already listed in {}: the updates/{} PR may already be merged",
            input.version,
            input.local.channel_index_path,
            input.version.tag()
        ));
    }
    if !input.local.tuf_repo_exists {
        warnings.push(format!(
            "{} does not exist in this checkout (TUF signing skipped before ceremony)",
            tuf::REPO_DIR
        ));
    }
    if input.keys_arg.is_none() {
        warnings.push(format!(
            "--keys not supplied: replace {KEYS_PLACEHOLDER} with your local TUF keys directory before running"
        ));
    }
    if input.local.keys_dir_exists == Some(false) {
        blockers.push("supplied --keys directory does not exist on this host".to_owned());
    }
    if input.local.lab_dir_exists == Some(false) {
        blockers.push("supplied --lab-dir directory does not exist on this host".to_owned());
    }
    for m in &input.local.lab_dir_mismatches {
        blockers.push(format!(
            "lab-dir filename mismatch ({}): expected {:?}, found {:?}",
            m.reason, m.expected, m.found
        ));
    }

    let mut release_already_published = false;
    let github_report = match input.github {
        Ok(None) => {
            warnings.push(
                "offline mode: GitHub release assets, updates branch, and smoke/conformance gates were NOT verified"
                    .to_owned(),
            );
            GitHubReport::Offline
        }
        Err(error) => {
            blockers.push(format!("GitHub query unavailable: {error}"));
            GitHubReport::Unavailable { error }
        }
        Ok(Some(snapshot)) => {
            release_already_published = !snapshot.release.is_draft;
            if snapshot.release.tag_name != input.version.tag() {
                blockers.push(format!(
                    "GitHub release tag {:?} does not match expected {:?}",
                    snapshot.release.tag_name,
                    input.version.tag()
                ));
            }
            if snapshot.release.is_prerelease != input.version.is_prerelease() {
                blockers.push(format!(
                    "GitHub release prerelease flag ({}) does not match version {}",
                    snapshot.release.is_prerelease, input.version
                ));
            }

            let assets = compare_assets(input.version.version(), &snapshot.release.assets);
            for mismatch in &assets.mismatches {
                blockers.push(format!(
                    "release asset filename mismatch ({}): expected {:?}, found {:?}",
                    mismatch.reason, mismatch.expected, mismatch.found
                ));
            }
            if !assets.missing.is_empty() {
                blockers.push(format!(
                    "{} required release asset(s) missing: {}",
                    assets.missing.len(),
                    assets.missing.join(", ")
                ));
            }
            if !assets.unexpected.is_empty() {
                blockers.push(format!(
                    "{} unexpected release asset(s): {}",
                    assets.unexpected.len(),
                    assets.unexpected.join(", ")
                ));
            }

            if let Some(err) = &snapshot.commit_status_error {
                blockers.push(format!(
                    "tag commit status lookup failed for {}: {err}",
                    input.version.tag()
                ));
            }
            if let Some(err) = &snapshot.ci_error {
                blockers.push(format!("ci.yml workflow lookup failed: {err}"));
            }
            if let Some(err) = &snapshot.mac_smoke_error {
                blockers.push(format!("mac-smoke artifact/job lookup failed: {err}"));
            }

            let already_shipped = release_already_published && input.local.version_in_channel_index;
            if let Some(err) = &snapshot.updates_branch_error {
                if already_shipped {
                    warnings.push(format!(
                        "remote branch updates/{} lookup failed ({err}); release is already published and in {}",
                        input.version.tag(),
                        input.local.channel_index_path
                    ));
                } else {
                    blockers.push(format!(
                        "remote branch updates/{} lookup failed: {err}",
                        input.version.tag()
                    ));
                }
            } else if snapshot.updates_branch_exists == Some(false) {
                if already_shipped {
                    warnings.push(format!(
                        "remote branch updates/{} is absent (release is already published and listed in {}; PR likely merged and deleted)",
                        input.version.tag(),
                        input.local.channel_index_path
                    ));
                } else {
                    let index_detail = match &snapshot.release_index_job {
                        Some(job) if job.status != "completed" => {
                            format!(" (release.yml 'index' job status={})", job.status)
                        }
                        Some(job) => format!(
                            " (release.yml 'index' job completed/{})",
                            job.conclusion.as_deref().unwrap_or("none")
                        ),
                        None => String::new(),
                    };
                    blockers.push(format!(
                        "remote branch updates/{} does not exist yet{index_detail}; wait for release.yml 'index' job before publishing the irreversible draft release",
                        input.version.tag()
                    ));
                }
            }

            let gates = evaluate_gates(
                input.channel,
                &snapshot.statuses,
                snapshot.ci_check.as_ref(),
                &snapshot.mac_smoke,
            );
            for gate in &gates {
                if (gate.required && gate.state != GateState::Pass)
                    || (!gate.required && gate.state == GateState::Fail)
                {
                    blockers.push(format!(
                        "gate {} is {} ({})",
                        gate.name, gate.state, gate.detail
                    ));
                }
            }

            GitHubReport::Loaded(Box::new(GitHubLoadedReport {
                release: snapshot.release,
                commit_sha: snapshot.commit_sha,
                updates_branch_exists: snapshot.updates_branch_exists,
                assets,
                gates,
            }))
        }
    };

    let readiness = if !blockers.is_empty() {
        Readiness::Blocked
    } else if matches!(github_report, GitHubReport::Offline) {
        Readiness::Offline
    } else {
        Readiness::Ready
    };

    let powershell = render_powershell_handoff(&PowerShellContext {
        version: &input.version,
        channel: input.channel,
        repo: &input.repo,
        keys_path: input.keys_arg.as_deref(),
        lab_dir: input.lab_dir_arg.as_deref(),
        release_already_published,
        sdk_revision_recorded: input.local.sdk_revision_recorded,
        tuf_repo_exists: input.local.tuf_repo_exists,
        readiness,
    })?;

    Ok(HandoffReport {
        version: input.version.to_string(),
        tag: input.version.tag(),
        channel: input.channel.as_str().to_owned(),
        repo: input.repo.as_str(),
        readiness,
        blockers,
        warnings,
        github: github_report,
        local: input.local,
        powershell,
    })
}

struct PowerShellContext<'a> {
    version: &'a ReleaseVersion,
    channel: Channel,
    repo: &'a RepoSlug,
    keys_path: Option<&'a str>,
    lab_dir: Option<&'a str>,
    release_already_published: bool,
    sdk_revision_recorded: bool,
    tuf_repo_exists: bool,
    readiness: Readiness,
}

fn push_ps_step(out: &mut String, cmd: &str, label: &str) {
    let _ = writeln!(out, "{cmd}");
    let _ = writeln!(
        out,
        "if ($LASTEXITCODE -ne 0) {{ throw '{label} failed (exit ' + $LASTEXITCODE + ')' }}"
    );
}

/// Renders one verified, copy-pasteable Windows PowerShell 5.1 handoff block (no `&&`, no `||`,
/// single-quoted safe arguments, explicit `$LASTEXITCODE` checks).
fn render_powershell_handoff(ctx: &PowerShellContext<'_>) -> anyhow::Result<String> {
    let tag = ctx.version.tag();
    let tag_q = ps_single_quote(&tag)?;
    let repo_q = ps_single_quote(&ctx.repo.as_str())?;
    let branch = format!("updates/{tag}");
    let branch_q = ps_single_quote(&branch)?;
    let origin_branch_q = ps_single_quote(&format!("origin/{branch}"))?;
    let keys_q = ps_single_quote(ctx.keys_path.unwrap_or(KEYS_PLACEHOLDER))?;
    let sdk_msg_q = ps_single_quote(&format!("chore(publishers): SDK {tag}"))?;
    let tuf_msg_q = ps_single_quote(&format!("chore(tuf): sign metadata for {tag}"))?;
    let tuf_url_q = ps_single_quote(&ctx.repo.pages_tuf_url())?;

    let mut out = String::new();
    match ctx.readiness {
        Readiness::Ready => {
            let _ = writeln!(out, "# Release handoff for {tag} ({})", ctx.channel);
        }
        Readiness::Offline => {
            let _ = writeln!(
                out,
                "# OFFLINE PREVIEW for {tag} ({}): re-run without --offline before executing",
                ctx.channel
            );
        }
        Readiness::Blocked => {
            let _ = writeln!(
                out,
                "# BLOCKED for {tag} ({}): resolve all blockers above before executing",
                ctx.channel
            );
        }
    }
    if let Some(lab) = ctx.lab_dir {
        let lab_q = ps_single_quote(lab)?;
        let _ = writeln!(out, "# Local lab artifacts dir: {lab_q}");
    }
    let _ = writeln!(out, "$ErrorActionPreference = 'Stop'");
    let _ = writeln!(out);

    // Step 1: Publish draft release (skipped if already published).
    if ctx.release_already_published {
        let _ = writeln!(
            out,
            "# Step 1: Release {tag} is already published; skipping draft publish."
        );
    } else {
        let _ = writeln!(out, "# Step 1: Publish the draft GitHub release");
        push_ps_step(
            &mut out,
            &format!("gh release edit {tag_q} --repo {repo_q} --draft=false"),
            "gh release edit",
        );
    }
    let _ = writeln!(out);

    // Step 2: Fetch tags and reset/switch cleanly to the origin updates PR branch.
    let _ = writeln!(out, "# Step 2: Fetch tags and switch to {branch}");
    push_ps_step(&mut out, "git fetch origin --tags", "git fetch");
    push_ps_step(
        &mut out,
        &format!("git switch -B {branch_q} {origin_branch_q}"),
        "git switch",
    );
    let _ = writeln!(out);

    // Step 3: Record SDK tag commit in publishers/sdk-revisions.toml (if not already recorded).
    if ctx.sdk_revision_recorded {
        let _ = writeln!(
            out,
            "# Step 3: {tag} is already recorded in publishers/sdk-revisions.toml."
        );
    } else {
        let _ = writeln!(
            out,
            "# Step 3: Record the released SDK tag commit in publishers/sdk-revisions.toml"
        );
        push_ps_step(
            &mut out,
            &format!("cargo xtask sdk revision add {tag_q}"),
            "sdk revision add",
        );
        push_ps_step(
            &mut out,
            "git add 'publishers/sdk-revisions.toml'",
            "git add sdk-revisions",
        );
        push_ps_step(
            &mut out,
            &format!("git commit -S -m {sdk_msg_q}"),
            "git commit sdk-revisions",
        );
    }
    let _ = writeln!(out);

    // Step 4: Sign TUF metadata locally and verify offline.
    if ctx.tuf_repo_exists {
        let _ = writeln!(
            out,
            "# Step 4: Sign TUF metadata locally and verify offline"
        );
        push_ps_step(
            &mut out,
            &format!("cargo xtask tuf update --keys {keys_q}"),
            "tuf update",
        );
        push_ps_step(
            &mut out,
            "cargo xtask tuf check --no-timestamp --base origin/main",
            "tuf check",
        );
    } else {
        let _ = writeln!(
            out,
            "# Step 4: No tuf/v1 repository in this checkout; skipping tuf update/check."
        );
    }
    let _ = writeln!(out);

    // Step 5: Verify update indexes online (HEAD 200 + stable gates).
    let _ = writeln!(out, "# Step 5: Verify update indexes online");
    push_ps_step(
        &mut out,
        "$env:GITHUB_TOKEN = (gh auth token)",
        "gh auth token",
    );
    let _ = writeln!(
        out,
        "if (-not $env:GITHUB_TOKEN) {{ throw 'GITHUB_TOKEN is empty' }}"
    );
    let index_check_cmd = match ctx.channel {
        Channel::Stable => {
            "cargo xtask index check updates/v1 --base origin/main --vm-smoke --conformance"
        }
        Channel::Beta => "cargo xtask index check updates/v1 --base origin/main",
    };
    push_ps_step(&mut out, index_check_cmd, "index check");
    let _ = writeln!(out);

    // Step 6: Commit and push the updates PR branch.
    let _ = writeln!(
        out,
        "# Step 6: Commit signed TUF metadata and push {branch}"
    );
    if ctx.tuf_repo_exists {
        push_ps_step(&mut out, "git add updates/v1 tuf/v1", "git add");
        push_ps_step(
            &mut out,
            &format!("git commit -S -m {tuf_msg_q}"),
            "git commit tuf",
        );
    }
    push_ps_step(&mut out, &format!("git push origin {branch_q}"), "git push");
    let _ = writeln!(out);

    // Step 7: Post-merge verification reminders (commented).
    let _ = writeln!(
        out,
        "# Step 7 (after merging {branch} PR and Pages deploy completes):"
    );
    let _ = writeln!(out, "# gh release verify {tag_q} --repo {repo_q}");
    let _ = writeln!(out, "# cargo xtask tuf verify-published --url {tuf_url_q}");

    Ok(out)
}

/// Formats `report` as concise, operator-friendly plain text.
#[must_use]
pub fn format_text_report(report: &HandoffReport) -> String {
    let mut out = String::new();
    match report.readiness {
        Readiness::Ready => {
            let _ = writeln!(
                out,
                "READINESS: READY ({}, channel {}, repo {})",
                report.tag, report.channel, report.repo
            );
        }
        Readiness::Offline => {
            let _ = writeln!(
                out,
                "READINESS: OFFLINE (UNVERIFIED AGAINST GITHUB — {}, channel {}, repo {})",
                report.tag, report.channel, report.repo
            );
        }
        Readiness::Blocked => {
            let _ = writeln!(
                out,
                "READINESS: BLOCKED ({}, channel {}, repo {}): {}",
                report.tag,
                report.channel,
                report.repo,
                report.blockers.join("; ")
            );
        }
    }

    if !report.blockers.is_empty() {
        let _ = writeln!(out, "\nBlockers:");
        for b in &report.blockers {
            let _ = writeln!(out, "  - {b}");
        }
    }
    if !report.warnings.is_empty() {
        let _ = writeln!(out, "\nWarnings:");
        for w in &report.warnings {
            let _ = writeln!(out, "  - {w}");
        }
    }

    let _ = writeln!(out, "\nGitHub Release & Gates:");
    match &report.github {
        GitHubReport::Offline => {
            let _ = writeln!(out, "  status: skipped (--offline)");
        }
        GitHubReport::Unavailable { error } => {
            let _ = writeln!(out, "  status: unavailable ({error})");
        }
        GitHubReport::Loaded(loaded) => {
            let GitHubLoadedReport {
                release,
                commit_sha,
                updates_branch_exists,
                assets,
                gates,
            } = loaded.as_ref();
            let state = if release.is_draft {
                "DRAFT"
            } else {
                "PUBLISHED"
            };
            let kind = if release.is_prerelease {
                "prerelease"
            } else {
                "release"
            };
            let _ = writeln!(
                out,
                "  release: {} ({state}, {kind}, targetCommitish={}, sha={})",
                release.tag_name,
                release.target_commitish,
                commit_sha.as_deref().unwrap_or("unknown")
            );
            let branch_str = match updates_branch_exists {
                Some(true) => "present",
                Some(false) => "absent",
                None => "unknown",
            };
            let _ = writeln!(
                out,
                "  updates branch (updates/{}): {branch_str}",
                report.tag
            );
            let _ = writeln!(
                out,
                "  assets: {}/{} required present, {} optional present, {} missing, {} unexpected",
                assets.required_present,
                assets.required_total,
                assets.optional_present,
                assets.missing.len(),
                assets.unexpected.len()
            );
            for m in &assets.mismatches {
                let _ = writeln!(
                    out,
                    "    mismatch ({}): expected {} | found {}",
                    m.reason, m.expected, m.found
                );
            }
            for missing in &assets.missing {
                let _ = writeln!(out, "    missing: {missing}");
            }
            for extra in &assets.unexpected {
                let _ = writeln!(out, "    unexpected: {extra}");
            }
            let _ = writeln!(out, "  gates:");
            for gate in gates {
                let req = if gate.required {
                    "required"
                } else {
                    "optional"
                };
                let _ = writeln!(
                    out,
                    "    - {:<26} {:<7} ({req}) — {}",
                    gate.name, gate.state, gate.detail
                );
            }
        }
    }

    let _ = writeln!(out, "\nLocal Repository Hygiene:");
    let _ = writeln!(
        out,
        "  branch: {}",
        report
            .local
            .current_branch
            .as_deref()
            .unwrap_or("(detached or unknown)")
    );
    let _ = writeln!(
        out,
        "  working tree: {}",
        if report.local.is_dirty {
            format!("DIRTY ({} path(s))", report.local.dirty_entries)
        } else {
            "clean".to_owned()
        }
    );
    let _ = writeln!(
        out,
        "  index ({}): {}{}",
        report.local.channel_index_path,
        if report.local.channel_index_exists {
            "exists"
        } else {
            "missing"
        },
        if report.local.version_in_channel_index {
            " (version already listed)"
        } else {
            ""
        }
    );
    let _ = writeln!(
        out,
        "  tuf/v1: {}",
        if report.local.tuf_repo_exists {
            "exists"
        } else {
            "absent"
        }
    );
    let _ = writeln!(
        out,
        "  publishers/sdk-revisions.toml: {}",
        if report.local.sdk_revision_recorded {
            "tag recorded"
        } else {
            "tag not recorded yet"
        }
    );
    if let Some(ok) = report.local.keys_dir_exists {
        let _ = writeln!(
            out,
            "  --keys dir: {}",
            if ok { "exists" } else { "MISSING" }
        );
    }
    if let Some(ok) = report.local.lab_dir_exists {
        let _ = writeln!(
            out,
            "  --lab-dir: {} ({} mismatch(es))",
            if ok { "exists" } else { "MISSING" },
            report.local.lab_dir_mismatches.len()
        );
    }

    let _ = writeln!(out, "\nPowerShell 5.1 Handoff Commands:");
    let _ = writeln!(out, "```powershell");
    out.push_str(&report.powershell);
    if !report.powershell.ends_with('\n') {
        out.push('\n');
    }
    let _ = writeln!(out, "```");
    out
}

/// Writes `report` (pure valid JSON when `json` is true, or plain text otherwise) to `out`,
/// then returns an error when `report.readiness == Readiness::Blocked` so callers exit non-zero.
///
/// # Errors
///
/// Formatting/writing fails, or `report.readiness == Readiness::Blocked`.
pub fn emit_report(
    report: &HandoffReport,
    json: bool,
    out: &mut dyn std::io::Write,
) -> anyhow::Result<()> {
    if json {
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(report).context("serializing handoff report as JSON")?
        )
        .context("writing JSON handoff report")?;
    } else {
        write!(out, "{}", format_text_report(report)).context("writing handoff report")?;
    }
    if report.readiness == Readiness::Blocked {
        bail!(
            "release handoff is BLOCKED ({} blocker(s))",
            report.blockers.len()
        );
    }
    Ok(())
}

// ---- Thin I/O adapters ----

/// Read-only adapter for querying GitHub release and commit gate data.
pub trait GitHubClient {
    /// Fetches the release metadata and gate data for `tag` in `repo`.
    ///
    /// # Errors
    ///
    /// `gh` is unavailable, unauthenticated, or `gh release view` fails.
    fn fetch(&self, repo: &RepoSlug, tag: &str) -> anyhow::Result<GitHubSnapshot>;
}

/// Real `gh` CLI read-only adapter.
pub struct GhCliClient;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GhReleaseView {
    tag_name: String,
    is_draft: bool,
    is_prerelease: bool,
    target_commitish: String,
    #[serde(default)]
    assets: Vec<GhReleaseAsset>,
}

#[derive(Deserialize)]
struct GhReleaseAsset {
    name: String,
}

#[derive(Deserialize)]
struct GhCommitStatusResponse {
    #[serde(default)]
    sha: Option<String>,
    #[serde(default)]
    statuses: Vec<CommitStatusEntry>,
}

#[derive(Deserialize)]
struct GhWorkflowRunsResponse {
    #[serde(default)]
    workflow_runs: Vec<GhWorkflowRun>,
}

#[derive(Deserialize)]
struct GhWorkflowRun {
    id: u64,
    #[serde(default)]
    head_branch: Option<String>,
    status: String,
    #[serde(default)]
    conclusion: Option<String>,
}

#[derive(Deserialize)]
struct GhJobsResponse {
    #[serde(default)]
    jobs: Vec<CheckRunEntry>,
}

#[derive(Deserialize)]
struct GhArtifactsResponse {
    #[serde(default)]
    artifacts: Vec<GhArtifact>,
}

#[derive(Deserialize)]
struct GhArtifact {
    name: String,
    #[serde(default)]
    workflow_run: Option<GhArtifactRun>,
}

#[derive(Deserialize)]
struct GhArtifactRun {
    id: u64,
}

enum GhOutput {
    Ok(Vec<u8>),
    NotFound(String),
}

fn run_gh_raw(args: &[&str]) -> anyhow::Result<GhOutput> {
    let output = Command::new("gh").args(args).output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            anyhow::anyhow!("`gh` CLI was not found on PATH (install GitHub CLI or pass --offline)")
        } else {
            anyhow::anyhow!("failed to execute `gh {}`: {e}", args.join(" "))
        }
    })?;
    if output.status.success() {
        return Ok(GhOutput::Ok(output.stdout));
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if stderr.contains("HTTP 404") || stdout.contains("\"status\":\"404\"") {
        return Ok(GhOutput::NotFound(stderr));
    }
    if stderr.is_empty() {
        bail!("`gh {}` exited with {}", args.join(" "), output.status);
    }
    bail!("`gh {}` failed: {stderr}", args.join(" "));
}

fn run_gh(args: &[&str]) -> anyhow::Result<Vec<u8>> {
    match run_gh_raw(args)? {
        GhOutput::Ok(bytes) => Ok(bytes),
        GhOutput::NotFound(msg) => {
            if msg.is_empty() {
                bail!("`gh {}`: HTTP 404 Not Found", args.join(" "));
            }
            bail!("`gh {}` failed: {msg}", args.join(" "));
        }
    }
}

fn fetch_workflow_jobs(repo_str: &str, run_id: u64) -> anyhow::Result<Vec<CheckRunEntry>> {
    let endpoint = format!("repos/{repo_str}/actions/runs/{run_id}/jobs?per_page=100");
    let raw = run_gh(&["api", &endpoint])?;
    let resp: GhJobsResponse =
        serde_json::from_slice(&raw).context("parsing workflow run jobs JSON")?;
    Ok(resp.jobs)
}

fn newest_artifact_run_id(repo_str: &str, artifact_name: &str) -> anyhow::Result<Option<u64>> {
    let endpoint = format!("repos/{repo_str}/actions/artifacts?name={artifact_name}&per_page=100");
    let raw = run_gh(&["api", &endpoint])?;
    let resp: GhArtifactsResponse =
        serde_json::from_slice(&raw).context("parsing actions artifacts JSON")?;
    let newest = resp
        .artifacts
        .into_iter()
        .filter(|a| a.name == artifact_name)
        .filter_map(|a| a.workflow_run.map(|r| r.id))
        .max();
    Ok(newest)
}

/// Resolves tag-matched `mac-smoke.yml` jobs via tag-named artifacts (`mac-smoke-apple-silicon-<tag>`
/// and `mac-smoke-intel-<tag>`) and active `mac-smoke.yml` runs when an arch has no artifact yet.
fn fetch_mac_smoke(repo_str: &str, tag: &str) -> anyhow::Result<MacSmokeSnapshot> {
    let arm_artifact = format!("{MAC_SMOKE_ARTIFACT_ARM64_PREFIX}{tag}");
    let intel_artifact = format!("{MAC_SMOKE_ARTIFACT_INTEL_PREFIX}{tag}");

    let mut run_ids = BTreeSet::new();
    if let Some(id) = newest_artifact_run_id(repo_str, &arm_artifact)? {
        run_ids.insert(id);
    }
    if let Some(id) = newest_artifact_run_id(repo_str, &intel_artifact)? {
        run_ids.insert(id);
    }

    let mut jobs = Vec::new();
    for &run_id in &run_ids {
        jobs.extend(fetch_workflow_jobs(repo_str, run_id)?);
    }

    let has_arm = jobs.iter().any(|j| j.name == CHECK_MAC_ARM64);
    let has_intel = jobs.iter().any(|j| j.name == CHECK_MAC_INTEL);
    let active_run_in_flight = if !has_arm || !has_intel {
        let runs_endpoint =
            format!("repos/{repo_str}/actions/workflows/mac-smoke.yml/runs?per_page=10");
        let raw = run_gh(&["api", &runs_endpoint])?;
        let resp: GhWorkflowRunsResponse =
            serde_json::from_slice(&raw).context("parsing mac-smoke workflow runs JSON")?;
        resp.workflow_runs.iter().any(|r| r.status != "completed")
    } else {
        false
    };

    Ok(MacSmokeSnapshot {
        jobs,
        active_run_in_flight,
        matched_run_ids: run_ids.into_iter().collect(),
    })
}

/// Resolves `.github/workflows/ci.yml`'s `check` job for `sha`, completely disambiguated from
/// `plugins.yml`'s `check` job.
fn fetch_ci_check(repo_str: &str, sha: &str) -> anyhow::Result<Option<CheckRunEntry>> {
    let endpoint =
        format!("repos/{repo_str}/actions/workflows/ci.yml/runs?head_sha={sha}&per_page=10");
    let raw = run_gh(&["api", &endpoint])?;
    let resp: GhWorkflowRunsResponse =
        serde_json::from_slice(&raw).context("parsing ci.yml workflow runs JSON")?;
    let Some(newest) = resp.workflow_runs.into_iter().max_by_key(|r| r.id) else {
        return Ok(None);
    };
    let jobs = fetch_workflow_jobs(repo_str, newest.id)?;
    if let Some(check_job) = jobs
        .into_iter()
        .filter(|j| j.name == CHECK_CI)
        .max_by_key(|j| j.id)
    {
        return Ok(Some(check_job));
    }
    // `ci.yml` run exists for this SHA, but the aggregate `check` job has not been instantiated
    // yet (or the run finished without creating it): reflect the workflow run's own state.
    Ok(Some(CheckRunEntry {
        id: newest.id,
        name: CHECK_CI.to_owned(),
        status: newest.status,
        conclusion: newest.conclusion,
    }))
}

/// Best-effort lookup of `release.yml`'s `index` job for `tag` to explain why `updates/<tag>`
/// does not exist yet.
fn fetch_release_index_job(repo_str: &str, tag: &str) -> Option<CheckRunEntry> {
    let endpoint =
        format!("repos/{repo_str}/actions/workflows/release.yml/runs?branch={tag}&per_page=10");
    let raw = run_gh(&["api", &endpoint]).ok()?;
    let resp: GhWorkflowRunsResponse = serde_json::from_slice(&raw).ok()?;
    let newest = resp
        .workflow_runs
        .into_iter()
        .filter(|r| r.head_branch.as_deref() == Some(tag))
        .max_by_key(|r| r.id)?;
    let jobs = fetch_workflow_jobs(repo_str, newest.id).ok()?;
    jobs.into_iter()
        .filter(|j| j.name == JOB_RELEASE_INDEX)
        .max_by_key(|j| j.id)
}

impl GitHubClient for GhCliClient {
    fn fetch(&self, repo: &RepoSlug, tag: &str) -> anyhow::Result<GitHubSnapshot> {
        let repo_str = repo.as_str();
        let release_raw = run_gh(&[
            "release",
            "view",
            tag,
            "--repo",
            &repo_str,
            "--json",
            "tagName,isDraft,isPrerelease,targetCommitish,assets",
        ])?;
        let view: GhReleaseView =
            serde_json::from_slice(&release_raw).context("parsing `gh release view` JSON")?;
        let release = ReleaseSnapshot {
            tag_name: view.tag_name,
            is_draft: view.is_draft,
            is_prerelease: view.is_prerelease,
            target_commitish: view.target_commitish,
            assets: view.assets.into_iter().map(|a| a.name).collect(),
        };

        // Keep `release` even if `commits/{tag}/status` fails (e.g., an untagged draft) so
        // asset validation still runs and reports missing/mismatched files.
        let status_endpoint = format!("repos/{repo_str}/commits/{tag}/status");
        let (commit_sha, statuses, commit_status_error) = match run_gh(&["api", &status_endpoint]) {
            Ok(raw) => match serde_json::from_slice::<GhCommitStatusResponse>(&raw) {
                Ok(resp) => {
                    let valid_sha = resp.sha.filter(|s| is_git_sha40(s));
                    (valid_sha, resp.statuses, None)
                }
                Err(err) => (
                    None,
                    Vec::new(),
                    Some(format!("parsing commit status JSON: {err}")),
                ),
            },
            Err(err) => (None, Vec::new(), Some(err.to_string())),
        };

        let (ci_check, ci_error) = match commit_sha.as_deref() {
            Some(sha) => match fetch_ci_check(&repo_str, sha) {
                Ok(job) => (job, None),
                Err(err) => (None, Some(err.to_string())),
            },
            None => (None, None),
        };

        let (mac_smoke, mac_smoke_error) = match fetch_mac_smoke(&repo_str, tag) {
            Ok(smoke) => (smoke, None),
            Err(err) => (MacSmokeSnapshot::default(), Some(err.to_string())),
        };

        let branch_endpoint = format!("repos/{repo_str}/branches/updates/{tag}");
        let (updates_branch_exists, updates_branch_error) =
            match run_gh_raw(&["api", &branch_endpoint]) {
                Ok(GhOutput::Ok(_)) => (Some(true), None),
                Ok(GhOutput::NotFound(_)) => (Some(false), None),
                Err(err) => (None, Some(err.to_string())),
            };

        let release_index_job = if updates_branch_exists == Some(false) {
            fetch_release_index_job(&repo_str, tag)
        } else {
            None
        };

        Ok(GitHubSnapshot {
            release,
            commit_sha,
            statuses,
            ci_check,
            mac_smoke,
            updates_branch_exists,
            release_index_job,
            commit_status_error,
            ci_error,
            mac_smoke_error,
            updates_branch_error,
        })
    }
}

/// Checks whether `publishers/sdk-revisions.toml` already lists `tag` (and `sha`, when known),
/// reusing the bounded, schema-validated [`SdkRevisions::in_dir`] loader.
fn sdk_revision_recorded(root: &Path, tag: &str, expected_sha: Option<&str>) -> bool {
    let Ok(revisions) = SdkRevisions::in_dir(&root.join(PUBLISHERS_DIR)) else {
        return false;
    };
    revisions
        .iter()
        .any(|entry| entry.tag == tag && expected_sha.is_none_or(|sha| entry.commit == sha))
}

/// Probes local repository hygiene (read-only `git` and filesystem metadata checks).
pub fn probe_local_hygiene(
    root: &Path,
    version: &ReleaseVersion,
    channel: Channel,
    keys: Option<&Path>,
    lab_dir: Option<&Path>,
    commit_sha: Option<&str>,
) -> anyhow::Result<LocalHygiene> {
    let current_branch = index::git(root, &["rev-parse", "--abbrev-ref", "HEAD"])
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|b| !b.is_empty() && b != "HEAD");

    let (is_dirty, dirty_entries) = match index::git(root, &["status", "--porcelain"]) {
        Ok(out) if out.status.success() => {
            let count = String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count();
            (count > 0, count)
        }
        _ => (false, 0),
    };

    let rel_index = format!("{INDEX_DIR}/{channel}.json");
    let full_index = root.join(&rel_index);
    let channel_index_exists = full_index.is_file();
    let version_in_channel_index = if channel_index_exists {
        oncl_pack::read_limited(&full_index, MAX_INDEX_LEN)
            .ok()
            .and_then(|bytes| Index::from_json(&bytes).ok())
            .is_some_and(|idx| idx.release(version.version()).is_some())
    } else {
        false
    };

    let tuf_repo_exists = root.join(tuf::REPO_DIR).is_dir();
    let sdk_recorded = sdk_revision_recorded(root, &version.tag(), commit_sha);

    // Metadata-only check on `--keys`: NEVER inspect or read key file contents.
    let keys_dir_exists = keys.map(Path::is_dir);

    let (lab_dir_exists, lab_dir_mismatches) = match lab_dir {
        None => (None, Vec::new()),
        Some(dir) if !dir.is_dir() => (Some(false), Vec::new()),
        Some(dir) => {
            let mut names = Vec::new();
            for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
                let entry = entry.with_context(|| format!("reading {}", dir.display()))?;
                if entry.file_type()?.is_file()
                    && let Ok(name) = entry.file_name().into_string()
                {
                    names.push(name);
                }
            }
            names.sort();
            (
                Some(true),
                find_lab_filename_mismatches(version.version(), &names),
            )
        }
    };

    Ok(LocalHygiene {
        current_branch,
        is_dirty,
        dirty_entries,
        channel_index_path: rel_index,
        channel_index_exists,
        version_in_channel_index,
        tuf_repo_exists,
        sdk_revision_recorded: sdk_recorded,
        keys_dir_exists,
        lab_dir_exists,
        lab_dir_mismatches,
    })
}

/// Converts an optional CLI `PathBuf` into UTF-8 text suitable for PowerShell quoting.
fn path_to_str(flag: &str, path: Option<&Path>) -> anyhow::Result<Option<String>> {
    path.map(|p| {
        p.to_str()
            .map(str::to_owned)
            .with_context(|| format!("{flag} path is not valid UTF-8"))
    })
    .transpose()
}

/// Executes `cargo xtask release-handoff` using `client` (or offline when `args.offline`).
///
/// # Errors
///
/// Invalid paths for PowerShell quoting or local filesystem read failure.
pub fn run_with_client(
    root: &Path,
    args: &Args,
    client: &dyn GitHubClient,
) -> anyhow::Result<HandoffReport> {
    let keys_arg = path_to_str("--keys", args.keys.as_deref())?;
    let lab_dir_arg = path_to_str("--lab-dir", args.lab_dir.as_deref())?;

    let github = if args.offline {
        Ok(None)
    } else {
        match client.fetch(&args.repo, &args.version.tag()) {
            Ok(snapshot) => Ok(Some(snapshot)),
            Err(err) => Err(err.to_string()),
        }
    };
    let commit_sha = github
        .as_ref()
        .ok()
        .and_then(|opt| opt.as_ref())
        .and_then(|s| s.commit_sha.as_deref());

    let local = probe_local_hygiene(
        root,
        &args.version,
        args.channel,
        args.keys.as_deref(),
        args.lab_dir.as_deref(),
        commit_sha,
    )?;

    build_report(EvalInput {
        version: args.version.clone(),
        channel: args.channel,
        repo: args.repo.clone(),
        keys_arg,
        lab_dir_arg,
        github,
        local,
    })
}

/// CLI entry point for `cargo xtask release-handoff`.
///
/// Writes the full report (or pure valid JSON when `--json` is set) to stdout, then exits
/// non-zero when `report.readiness == Readiness::Blocked`.
///
/// # Errors
///
/// Invalid arguments, local I/O errors, or `Readiness::Blocked`.
pub fn run(root: &Path, args: Args) -> anyhow::Result<()> {
    let report = run_with_client(root, &args, &GhCliClient)?;
    let mut stdout = std::io::stdout().lock();
    emit_report(&report, args.json, &mut stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_local() -> LocalHygiene {
        LocalHygiene {
            current_branch: Some("main".to_owned()),
            is_dirty: false,
            dirty_entries: 0,
            channel_index_path: "updates/v1/stable.json".to_owned(),
            channel_index_exists: true,
            version_in_channel_index: false,
            tuf_repo_exists: true,
            sdk_revision_recorded: false,
            keys_dir_exists: Some(true),
            lab_dir_exists: None,
            lab_dir_mismatches: Vec::new(),
        }
    }

    fn full_assets_for(ver: &str) -> Vec<String> {
        let v = Version::parse(ver).unwrap();
        let exp = expected_assets(&v);
        exp.required.into_iter().chain(exp.optional).collect()
    }

    fn passing_ci() -> CheckRunEntry {
        CheckRunEntry {
            id: 10,
            name: CHECK_CI.to_owned(),
            status: "completed".to_owned(),
            conclusion: Some("success".to_owned()),
        }
    }

    fn passing_mac_smoke() -> MacSmokeSnapshot {
        MacSmokeSnapshot {
            jobs: vec![
                CheckRunEntry {
                    id: 11,
                    name: CHECK_MAC_ARM64.to_owned(),
                    status: "completed".to_owned(),
                    conclusion: Some("success".to_owned()),
                },
                CheckRunEntry {
                    id: 12,
                    name: CHECK_MAC_INTEL.to_owned(),
                    status: "completed".to_owned(),
                    conclusion: Some("success".to_owned()),
                },
            ],
            active_run_in_flight: false,
            matched_run_ids: vec![45_622_728_488],
        }
    }

    fn passing_statuses() -> Vec<CommitStatusEntry> {
        vec![
            CommitStatusEntry {
                context: VM_SMOKE.to_owned(),
                state: "success".to_owned(),
                description: Some("win/win7/linux green".to_owned()),
            },
            CommitStatusEntry {
                context: CONFORMANCE.to_owned(),
                state: "success".to_owned(),
                description: Some("confirmed".to_owned()),
            },
        ]
    }

    fn passing_snapshot(ver: &str, is_draft: bool, is_prerelease: bool) -> GitHubSnapshot {
        GitHubSnapshot {
            release: ReleaseSnapshot {
                tag_name: format!("v{ver}"),
                is_draft,
                is_prerelease,
                target_commitish: "main".to_owned(),
                assets: full_assets_for(ver),
            },
            commit_sha: Some("0123456789abcdef0123456789abcdef01234567".to_owned()),
            statuses: passing_statuses(),
            ci_check: Some(passing_ci()),
            mac_smoke: passing_mac_smoke(),
            updates_branch_exists: Some(true),
            release_index_job: None,
            commit_status_error: None,
            ci_error: None,
            mac_smoke_error: None,
            updates_branch_error: None,
        }
    }

    #[test]
    fn release_version_accepts_valid_and_rejects_shell_injection() {
        let v = ReleaseVersion::parse("0.1.4").unwrap();
        assert_eq!(v.to_string(), "0.1.4");
        assert_eq!(v.tag(), "v0.1.4");
        assert!(!v.is_prerelease());

        let with_v = ReleaseVersion::parse("v0.1.5-beta.1").unwrap();
        assert_eq!(with_v.to_string(), "0.1.5-beta.1");
        assert_eq!(with_v.tag(), "v0.1.5-beta.1");
        assert!(with_v.is_prerelease());

        let rc = ReleaseVersion::parse("0.2.0-rc.1").unwrap();
        assert!(rc.is_prerelease());

        for bad in [
            "",
            "v",
            "vv0.1.4",
            "V0.1.4",
            "0.1.4; calc",
            "0.1.4$(whoami)",
            "0.1.4`id`",
            "0.1.4' --draft=false",
            "0.1.4\" --draft=false",
            "0.1.4 | tee",
            "0.1.4 && echo hi",
            "0.1.4\nwhoami",
            "../0.1.4",
            "0.1.4+build.1",
            "01.2.3",
            " 0.1.4",
            "0.1.4 ",
        ] {
            assert!(ReleaseVersion::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn repo_slug_and_sha40_validation_reject_unsafe_inputs() {
        let slug = RepoSlug::parse(DEFAULT_REPO).unwrap();
        assert_eq!(slug.as_str(), DEFAULT_REPO);
        assert_eq!(
            slug.pages_tuf_url(),
            "https://arynyklas.github.io/OpenNCALayer/tuf/v1/"
        );
        for bad in [
            "",
            "onlyowner",
            "a/b/c",
            "owner/..",
            "owner/repo..x",
            "-owner/repo",
            "owner/repo;whoami",
            "owner/repo name",
            "owner/$repo",
        ] {
            assert!(RepoSlug::parse(bad).is_err(), "accepted {bad:?}");
        }

        assert!(is_git_sha40("e5a9309459d3485daafbfc8d7856bfe273284fbb"));
        assert!(!is_git_sha40("E5A9309459D3485DAAFbfc8d7856bfe273284fbb"));
        assert!(!is_git_sha40("e5a93094"));
        assert!(!is_git_sha40("e5a9309459d3485daafbfc8d7856bfe273284fb/"));
    }

    #[test]
    fn powershell_quoting_escapes_quotes_and_rejects_control_or_smart_quotes() {
        assert_eq!(
            ps_single_quote("/srv/tuf keys/o'reilly").unwrap(),
            "'/srv/tuf keys/o''reilly'"
        );
        assert_eq!(
            ps_single_quote("$(whoami); $env:SECRET").unwrap(),
            "'$(whoami); $env:SECRET'"
        );
        for bad in [
            "line1\nline2",
            "a\rb",
            "a\0b",
            "curly\u{2018}quote",
            "curly\u{2019}quote",
        ] {
            assert!(ps_single_quote(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn asset_comparison_accepts_full_v014_inventory_and_detects_mismatches() {
        let v = Version::parse("0.1.4").unwrap();
        let full = full_assets_for("0.1.4");
        assert_eq!(full.len(), 45);
        let diff = compare_assets(&v, &full);
        assert_eq!(diff.required_total, 33);
        assert_eq!(diff.required_present, 33);
        assert_eq!(diff.optional_present, 12);
        assert!(diff.missing.is_empty());
        assert!(diff.unexpected.is_empty());
        assert!(diff.mismatches.is_empty());

        let mut broken: Vec<String> = full
            .into_iter()
            .filter(|a| a != "SHA256SUMS")
            .map(|a| match a.as_str() {
                "openncalayer-0.1.4-win-x64-setup.exe" => {
                    "openncalayer-v0.1.4-win-x64-setup.exe".to_owned()
                }
                "openncalayer-0.1.4-win-x86-setup.exe" => {
                    "openncalayer-0.1.3-win-x86-setup.exe".to_owned()
                }
                "openncalayer-0.1.4-win7-x64-setup.exe" => {
                    "OpenNCALayer-0.1.4-win7-x64-setup.exe".to_owned()
                }
                _ => a,
            })
            .collect();
        broken.push("stray-debug.log".to_owned());

        let diff = compare_assets(&v, &broken);
        assert_eq!(diff.missing.len(), 4);
        assert_eq!(diff.unexpected.len(), 4);
        assert_eq!(diff.mismatches.len(), 3);
        assert!(diff.mismatches.iter().any(|m| {
            m.expected == "openncalayer-0.1.4-win-x64-setup.exe"
                && m.found == "openncalayer-v0.1.4-win-x64-setup.exe"
                && m.reason.contains("'v' prefix")
        }));
        assert!(diff.mismatches.iter().any(|m| {
            m.expected == "openncalayer-0.1.4-win-x86-setup.exe"
                && m.found == "openncalayer-0.1.3-win-x86-setup.exe"
                && m.reason.contains("wrong version")
        }));
        assert!(diff.mismatches.iter().any(|m| {
            m.expected == "openncalayer-0.1.4-win7-x64-setup.exe"
                && m.found == "OpenNCALayer-0.1.4-win7-x64-setup.exe"
                && m.reason.contains("case mismatch")
        }));
    }

    #[test]
    fn mac_smoke_uses_tag_matched_artifacts_not_commit_check_runs() {
        // (a) Tag-matched mac-smoke run (whose head_sha was main tip, different from the tag SHA)
        // passes both mac-smoke gates even when the tag commit itself has no smoke check runs.
        let passed = evaluate_gates(
            Channel::Stable,
            &passing_statuses(),
            Some(&passing_ci()),
            &passing_mac_smoke(),
        );
        for g in &passed {
            assert_eq!(g.state, GateState::Pass, "{g:?}");
        }

        // (b) No tag-matched mac-smoke artifacts and no active run -> MISSING (BLOCKED), even if
        // unrelated smoke check-runs exist on some commit.
        let missing = evaluate_gates(
            Channel::Stable,
            &passing_statuses(),
            Some(&passing_ci()),
            &MacSmokeSnapshot::default(),
        );
        let find = |gates: &[GateReport], name: &str| {
            gates.iter().find(|g| g.name == name).unwrap().clone()
        };
        assert_eq!(
            find(&missing, "mac-smoke (apple-silicon)").state,
            GateState::Missing
        );
        assert_eq!(
            find(&missing, "mac-smoke (intel)").state,
            GateState::Missing
        );

        let mut snap = passing_snapshot("0.1.5", true, false);
        snap.mac_smoke = MacSmokeSnapshot::default();
        let blocked = build_report(EvalInput {
            version: ReleaseVersion::parse("0.1.5").unwrap(),
            channel: Channel::Stable,
            repo: RepoSlug::parse(DEFAULT_REPO).unwrap(),
            keys_arg: Some("/srv/keys".to_owned()),
            lab_dir_arg: None,
            github: Ok(Some(snap)),
            local: clean_local(),
        })
        .unwrap();
        assert_eq!(blocked.readiness, Readiness::Blocked);
        assert!(
            blocked
                .blockers
                .iter()
                .any(|b| b.contains("mac-smoke (apple-silicon) is MISSING"))
        );

        // (c) No tag-matched artifacts yet, but mac-smoke.yml has an active run in flight -> PENDING.
        let pending = evaluate_gates(
            Channel::Stable,
            &passing_statuses(),
            Some(&passing_ci()),
            &MacSmokeSnapshot {
                jobs: Vec::new(),
                active_run_in_flight: true,
                matched_run_ids: Vec::new(),
            },
        );
        assert_eq!(
            find(&pending, "mac-smoke (apple-silicon)").state,
            GateState::Pending
        );
        assert_eq!(
            find(&pending, "mac-smoke (intel)").state,
            GateState::Pending
        );
    }

    #[test]
    fn gate_classification_handles_retries_missing_ci_branch_note_and_channel_rules() {
        let mac = MacSmokeSnapshot {
            jobs: vec![
                CheckRunEntry {
                    id: 1,
                    name: CHECK_MAC_ARM64.to_owned(),
                    status: "completed".to_owned(),
                    conclusion: Some("failure".to_owned()),
                },
                CheckRunEntry {
                    id: 2,
                    name: CHECK_MAC_ARM64.to_owned(),
                    status: "completed".to_owned(),
                    conclusion: Some("success".to_owned()),
                },
                CheckRunEntry {
                    id: 3,
                    name: "smoke (${{ matrix.name }})".to_owned(),
                    status: "completed".to_owned(),
                    conclusion: Some("skipped".to_owned()),
                },
                CheckRunEntry {
                    id: 4,
                    name: CHECK_MAC_INTEL.to_owned(),
                    status: "in_progress".to_owned(),
                    conclusion: None,
                },
            ],
            active_run_in_flight: false,
            matched_run_ids: vec![99],
        };
        let statuses = vec![CommitStatusEntry {
            context: VM_SMOKE.to_owned(),
            state: "failure".to_owned(),
            description: Some("win7 failed".to_owned()),
        }];

        let stable = evaluate_gates(Channel::Stable, &statuses, None, &mac);
        let find = |gates: &[GateReport], name: &str| {
            gates.iter().find(|g| g.name == name).unwrap().clone()
        };
        let ci = find(&stable, "ci (check)");
        assert_eq!(ci.state, GateState::Missing);
        assert!(ci.detail.contains("release/*"), "{}", ci.detail);
        assert_eq!(
            find(&stable, "mac-smoke (apple-silicon)").state,
            GateState::Pass
        );
        assert_eq!(find(&stable, "mac-smoke (intel)").state, GateState::Pending);
        assert_eq!(find(&stable, VM_SMOKE).state, GateState::Fail);
        assert!(find(&stable, VM_SMOKE).required);
        assert_eq!(find(&stable, CONFORMANCE).state, GateState::Missing);
        assert!(find(&stable, CONFORMANCE).required);

        let beta = evaluate_gates(
            Channel::Beta,
            &[],
            Some(&passing_ci()),
            &passing_mac_smoke(),
        );
        assert!(!find(&beta, VM_SMOKE).required);
        assert_eq!(find(&beta, VM_SMOKE).state, GateState::Missing);
        assert!(!find(&beta, CONFORMANCE).required);
        assert_eq!(find(&beta, CONFORMANCE).state, GateState::Missing);
    }

    #[test]
    fn non_prerelease_version_with_beta_channel_is_blocked() {
        let mut snap = passing_snapshot("0.1.5", true, false);
        snap.statuses.clear();
        let report = build_report(EvalInput {
            version: ReleaseVersion::parse("0.1.5").unwrap(),
            channel: Channel::Beta,
            repo: RepoSlug::parse(DEFAULT_REPO).unwrap(),
            keys_arg: Some("/srv/keys".to_owned()),
            lab_dir_arg: None,
            github: Ok(Some(snap)),
            local: clean_local(),
        })
        .unwrap();

        assert_eq!(report.readiness, Readiness::Blocked);
        assert!(
            report
                .blockers
                .iter()
                .any(|b| b.contains("non-prerelease version 0.1.5")
                    && b.contains("--channel stable")),
            "{:?}",
            report.blockers
        );
    }

    #[test]
    fn missing_updates_branch_blocks_prepublish_but_warns_after_release_shipped() {
        // Pre-publish draft without `updates/v0.1.5` branch MUST block before irreversible publish.
        let mut snap = passing_snapshot("0.1.5", true, false);
        snap.updates_branch_exists = Some(false);
        snap.release_index_job = Some(CheckRunEntry {
            id: 77,
            name: JOB_RELEASE_INDEX.to_owned(),
            status: "in_progress".to_owned(),
            conclusion: None,
        });
        let blocked = build_report(EvalInput {
            version: ReleaseVersion::parse("0.1.5").unwrap(),
            channel: Channel::Stable,
            repo: RepoSlug::parse(DEFAULT_REPO).unwrap(),
            keys_arg: Some("/srv/keys".to_owned()),
            lab_dir_arg: None,
            github: Ok(Some(snap)),
            local: clean_local(),
        })
        .unwrap();
        assert_eq!(blocked.readiness, Readiness::Blocked);
        assert!(
            blocked.blockers.iter().any(|b| {
                b.contains("updates/v0.1.5 does not exist yet") && b.contains("status=in_progress")
            }),
            "{:?}",
            blocked.blockers
        );

        // Already published AND already listed in `updates/v1/stable.json`: absent `updates/v0.1.4`
        // branch emits a warning instead of falsely blocking.
        let mut shipped_snap = passing_snapshot("0.1.4", false, false);
        shipped_snap.updates_branch_exists = Some(false);
        let mut shipped_local = clean_local();
        shipped_local.version_in_channel_index = true;
        shipped_local.sdk_revision_recorded = true;
        let ready = build_report(EvalInput {
            version: ReleaseVersion::parse("0.1.4").unwrap(),
            channel: Channel::Stable,
            repo: RepoSlug::parse(DEFAULT_REPO).unwrap(),
            keys_arg: Some("/srv/keys".to_owned()),
            lab_dir_arg: None,
            github: Ok(Some(shipped_snap)),
            local: shipped_local,
        })
        .unwrap();
        assert_eq!(ready.readiness, Readiness::Ready, "{:?}", ready.blockers);
        assert!(
            ready
                .warnings
                .iter()
                .any(|w| w.contains("updates/v0.1.4 is absent")),
            "{:?}",
            ready.warnings
        );
        assert!(
            ready
                .warnings
                .iter()
                .any(|w| w.contains("already listed in updates/v1/stable.json")),
            "{:?}",
            ready.warnings
        );
    }

    #[test]
    fn untagged_draft_retains_release_snapshot_and_still_audits_assets() {
        let mut assets = full_assets_for("0.1.5");
        assets.retain(|a| a != "openncalayer-0.1.5-win-x64-setup.exe");
        assets.push("openncalayer-v0.1.5-win-x64-setup.exe".to_owned());

        let snap = GitHubSnapshot {
            release: ReleaseSnapshot {
                tag_name: "v0.1.5".to_owned(),
                is_draft: true,
                is_prerelease: false,
                target_commitish: "main".to_owned(),
                assets,
            },
            commit_sha: None,
            statuses: Vec::new(),
            ci_check: None,
            mac_smoke: MacSmokeSnapshot::default(),
            updates_branch_exists: Some(false),
            release_index_job: None,
            commit_status_error: Some("No commit found for SHA: v0.1.5".to_owned()),
            ci_error: None,
            mac_smoke_error: None,
            updates_branch_error: None,
        };
        let report = build_report(EvalInput {
            version: ReleaseVersion::parse("0.1.5").unwrap(),
            channel: Channel::Stable,
            repo: RepoSlug::parse(DEFAULT_REPO).unwrap(),
            keys_arg: Some("/srv/keys".to_owned()),
            lab_dir_arg: None,
            github: Ok(Some(snap)),
            local: clean_local(),
        })
        .unwrap();

        assert_eq!(report.readiness, Readiness::Blocked);
        assert!(
            matches!(report.github, GitHubReport::Loaded(_)),
            "release snapshot must be retained"
        );
        assert!(
            report
                .blockers
                .iter()
                .any(|b| b.contains("release asset filename mismatch")),
            "{:?}",
            report.blockers
        );
        assert!(
            report
                .blockers
                .iter()
                .any(|b| b.contains("tag commit status lookup failed for v0.1.5")),
            "{:?}",
            report.blockers
        );
    }

    #[test]
    fn emit_report_returns_error_on_blocked_and_keeps_stdout_valid_json() {
        let ready = build_report(EvalInput {
            version: ReleaseVersion::parse("0.1.5").unwrap(),
            channel: Channel::Stable,
            repo: RepoSlug::parse(DEFAULT_REPO).unwrap(),
            keys_arg: Some("/srv/keys".to_owned()),
            lab_dir_arg: None,
            github: Ok(Some(passing_snapshot("0.1.5", true, false))),
            local: clean_local(),
        })
        .unwrap();
        let mut buf = Vec::new();
        emit_report(&ready, true, &mut buf).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(parsed["readiness"], "READY");

        let offline = build_report(EvalInput {
            version: ReleaseVersion::parse("0.1.5").unwrap(),
            channel: Channel::Stable,
            repo: RepoSlug::parse(DEFAULT_REPO).unwrap(),
            keys_arg: None,
            lab_dir_arg: None,
            github: Ok(None),
            local: clean_local(),
        })
        .unwrap();
        buf.clear();
        emit_report(&offline, false, &mut buf).unwrap();
        assert!(String::from_utf8(buf.clone()).unwrap().contains("OFFLINE"));

        let mut dirty = clean_local();
        dirty.is_dirty = true;
        dirty.dirty_entries = 1;
        let blocked = build_report(EvalInput {
            version: ReleaseVersion::parse("0.1.5").unwrap(),
            channel: Channel::Stable,
            repo: RepoSlug::parse(DEFAULT_REPO).unwrap(),
            keys_arg: None,
            lab_dir_arg: None,
            github: Ok(None),
            local: dirty,
        })
        .unwrap();
        buf.clear();
        let err = emit_report(&blocked, true, &mut buf).unwrap_err();
        assert!(err.to_string().contains("BLOCKED"), "{err}");
        // Even when Blocked exits non-zero, stdout stays 100% pure valid JSON.
        let parsed: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(parsed["readiness"], "BLOCKED");
    }

    #[test]
    fn draft_ready_release_emits_valid_powershell_51_block_without_double_ampersand() {
        let report = build_report(EvalInput {
            version: ReleaseVersion::parse("0.1.5").unwrap(),
            channel: Channel::Stable,
            repo: RepoSlug::parse(DEFAULT_REPO).unwrap(),
            keys_arg: Some("/srv/tuf keys/owner's".to_owned()),
            lab_dir_arg: None,
            github: Ok(Some(passing_snapshot("0.1.5", true, false))),
            local: clean_local(),
        })
        .unwrap();

        assert_eq!(report.readiness, Readiness::Ready);
        assert!(report.blockers.is_empty(), "{:?}", report.blockers);
        assert!(!report.powershell.contains("&&"), "{}", report.powershell);
        assert!(!report.powershell.contains("||"), "{}", report.powershell);
        assert!(
            report
                .powershell
                .contains("gh release edit 'v0.1.5' --repo 'arynyklas/OpenNCALayer' --draft=false"),
            "{}",
            report.powershell
        );
        assert!(
            report
                .powershell
                .contains("git switch -B 'updates/v0.1.5' 'origin/updates/v0.1.5'"),
            "{}",
            report.powershell
        );
        assert!(
            report
                .powershell
                .contains("cargo xtask tuf update --keys '/srv/tuf keys/owner''s'"),
            "{}",
            report.powershell
        );
        assert!(
            report.powershell.contains(
                "cargo xtask index check updates/v1 --base origin/main --vm-smoke --conformance"
            ),
            "{}",
            report.powershell
        );
        assert!(
            report.powershell.contains("$LASTEXITCODE -ne 0"),
            "{}",
            report.powershell
        );
    }

    #[test]
    fn published_release_skips_draft_publish_and_beta_omits_stable_gates() {
        let mut local = clean_local();
        local.sdk_revision_recorded = true;
        let mut snap = passing_snapshot("0.1.5-beta.1", false, true);
        snap.statuses.clear();
        let report = build_report(EvalInput {
            version: ReleaseVersion::parse("0.1.5-beta.1").unwrap(),
            channel: Channel::Beta,
            repo: RepoSlug::parse(DEFAULT_REPO).unwrap(),
            keys_arg: Some("/srv/keys".to_owned()),
            lab_dir_arg: None,
            github: Ok(Some(snap)),
            local,
        })
        .unwrap();

        assert_eq!(report.readiness, Readiness::Ready);
        assert!(!report.powershell.contains("gh release edit"));
        assert!(!report.powershell.contains("sdk revision add"));
        assert!(!report.powershell.contains("--vm-smoke"));
        assert!(!report.powershell.contains("--conformance"));
        assert!(
            report
                .powershell
                .contains("cargo xtask index check updates/v1 --base origin/main")
        );
    }

    #[test]
    fn prerelease_on_stable_and_dirty_tree_and_github_error_block_readiness() {
        let mut local = clean_local();
        local.is_dirty = true;
        local.dirty_entries = 2;
        local.keys_dir_exists = Some(false);
        let report = build_report(EvalInput {
            version: ReleaseVersion::parse("0.1.5-beta.1").unwrap(),
            channel: Channel::Stable,
            repo: RepoSlug::parse(DEFAULT_REPO).unwrap(),
            keys_arg: Some("/missing/keys".to_owned()),
            lab_dir_arg: None,
            github: Err("gh auth required".to_owned()),
            local,
        })
        .unwrap();

        assert_eq!(report.readiness, Readiness::Blocked);
        assert!(
            report
                .blockers
                .iter()
                .any(|b| b.contains("cannot target channel stable"))
        );
        assert!(report.blockers.iter().any(|b| b.contains("dirty")));
        assert!(report.blockers.iter().any(|b| b.contains("--keys")));
        assert!(
            report
                .blockers
                .iter()
                .any(|b| b.contains("gh auth required"))
        );
        let text = format_text_report(&report);
        assert!(text.starts_with("READINESS: BLOCKED"), "{text}");
    }

    #[test]
    fn offline_mode_marks_report_unverified_and_never_calls_client() {
        struct PanicClient;
        impl GitHubClient for PanicClient {
            fn fetch(&self, _repo: &RepoSlug, _tag: &str) -> anyhow::Result<GitHubSnapshot> {
                bail!("offline mode must never invoke GitHubClient")
            }
        }

        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join(tuf::REPO_DIR)).unwrap();
        let lab = dir.path().join("lab");
        fs::create_dir_all(&lab).unwrap();
        fs::write(lab.join("openncalayer-0.1.4-win-x64-setup.exe"), b"ok").unwrap();

        let args = Args {
            version: ReleaseVersion::parse("0.1.4").unwrap(),
            channel: Channel::Stable,
            keys: None,
            lab_dir: Some(lab),
            repo: RepoSlug::parse(DEFAULT_REPO).unwrap(),
            offline: true,
            json: false,
        };
        let report = run_with_client(dir.path(), &args, &PanicClient).unwrap();
        assert_eq!(report.readiness, Readiness::Offline);
        assert!(matches!(report.github, GitHubReport::Offline));
        assert!(report.powershell.contains(KEYS_PLACEHOLDER));
        assert!(!report.powershell.contains("&&"));
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"readiness\":\"OFFLINE\""), "{json}");

        // Now place a mismatched filename in `--lab-dir` and verify it blocks readiness.
        fs::write(
            args.lab_dir
                .as_ref()
                .unwrap()
                .join("openncalayer-v0.1.4-win-x86-setup.exe"),
            b"bad",
        )
        .unwrap();
        let blocked = run_with_client(dir.path(), &args, &PanicClient).unwrap();
        assert_eq!(blocked.readiness, Readiness::Blocked);
        assert!(
            blocked
                .blockers
                .iter()
                .any(|b| b.contains("lab-dir filename mismatch"))
        );
    }

    #[test]
    fn explicit_optional_gate_failure_and_prerelease_flag_mismatch_block_beta() {
        let mut snap = passing_snapshot("0.1.5-beta.1", true, false);
        snap.statuses = vec![CommitStatusEntry {
            context: VM_SMOKE.to_owned(),
            state: "failure".to_owned(),
            description: Some("regression".to_owned()),
        }];
        let report = build_report(EvalInput {
            version: ReleaseVersion::parse("0.1.5-beta.1").unwrap(),
            channel: Channel::Beta,
            repo: RepoSlug::parse(DEFAULT_REPO).unwrap(),
            keys_arg: Some("/srv/keys".to_owned()),
            lab_dir_arg: None,
            github: Ok(Some(snap)),
            local: clean_local(),
        })
        .unwrap();

        assert_eq!(report.readiness, Readiness::Blocked);
        assert!(
            report
                .blockers
                .iter()
                .any(|b| b.contains("prerelease flag"))
        );
        assert!(
            report
                .blockers
                .iter()
                .any(|b| b.contains("gate vm-smoke is FAIL"))
        );
    }
}
