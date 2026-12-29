//! The macOS packages: one universal `.app` (x86_64 and arm64 joined by `lipo`) for every
//! Mac, the flavor `osx`. `vpk bundle` makes the `.app`, the documents go into its
//! `Contents/Resources`, and `vpk pack` makes the update packages of it (signed and notarized
//! when the workflow sets Velopack's `VPK_*` signing variables); it is published as a `.zip`
//! and in a `.pkg` of our own: Velopack's `.pkg` would ask Rosetta on Intel-less hosts, and
//! its postinstall runs as root without integrating anything.
//!
//! The documents must not be in `Contents/MacOS`: `codesign` keeps the signature of a text
//! file there in extended attributes, which an update package does not carry, so the app
//! would not verify after an update. What is signed is therefore checked as it is installed:
//! from the `.zip`, from the update package and from the `.pkg` ([`check_signature`]).
//!
//! The `.pkg` ([`distribution`], [`POSTINSTALL`]) installs into `/Applications`, or into
//! `~/Applications` with "Install for me only", on x86_64 and arm64 hosts. Its postinstall
//! integrates the app for the user at the console, as that user
//! (`openncalayer integration install`: the browsers' relay, our LaunchAgent, the original's
//! autostart; never certificates), then starts it. Other users of the Mac get the same at the
//! app's first start.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, bail};
use oncl_update::Version;

use super::{PACK_ID, collect_velopack, copy, copy_docs, publish, run, scratch, vpk, vpk_pack};
use crate::index::full_package_name;

/// The flavor of every Mac.
const FLAVOR: &str = "osx";
/// vpk 1.3.39 takes no runtime for both architectures (`--runtime osx` is refused):
/// `osx-arm64` only labels the package; the binaries stay universal ([`check_universal`]).
const RUNTIME: &str = "osx-arm64";
/// The installer package's identifier.
pub const PKG_ID: &str = "io.github.arynyklas.openncalayer";
/// The programs of the bundle.
const PROGRAMS: [&str; 2] = ["openncalayer", "nmhost"];
/// Velopack's updater, which `vpk pack` adds to the programs.
const UPDATER: &str = "UpdateMac";
/// The entitlements every program is signed with: none. `vpk` has a wide set of its own when
/// it is given no file.
const ENTITLEMENTS: &str = "xtask/assets/macos/openncalayer.entitlements";

/// The published archive: `openncalayer-<version>-osx.zip`.
pub fn zip_name(version: &Version) -> String {
    format!("openncalayer-{version}-{FLAVOR}.zip")
}

/// The published installer: `openncalayer-<version>-osx.pkg`.
pub fn pkg_name(version: &Version) -> String {
    format!("openncalayer-{version}-{FLAVOR}.pkg")
}

/// How the `.pkg` is signed and notarized; all optional.
#[derive(Clone, Debug, Default)]
pub struct PkgSigning {
    /// A "Developer ID Installer" identity: `productbuild --sign`.
    pub identity: Option<String>,
    /// The keychain holding it.
    pub keychain: Option<PathBuf>,
    /// A `notarytool` keychain profile: the `.pkg` is notarized and stapled.
    pub notary_profile: Option<String>,
}

/// How `vpk pack` signs the `.app`, from the variables it reads itself.
#[derive(Clone, Copy, Debug)]
struct AppSigning {
    /// `VPK_SIGN_APP_IDENTITY`: a "Developer ID Application" identity, or `-` (ad hoc: CI
    /// checks the signing without a certificate).
    signed: bool,
    /// `VPK_NOTARY_PROFILE` too: the app is notarized and stapled.
    notarized: bool,
}

impl AppSigning {
    fn from_env() -> AppSigning {
        let set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
        let signed = set("VPK_SIGN_APP_IDENTITY");
        AppSigning {
            signed,
            notarized: signed && set("VPK_NOTARY_PROFILE"),
        }
    }
}

/// Packs the universal programs in `bin` as `version` into Velopack's output `packages`,
/// builds the `.pkg` from the `.app` vpk made, checks both, and copies what is published
/// into `dist`: the update packages, [`zip_name`] and [`pkg_name`]. Returns them. macOS
/// only (`codesign`, `ditto`, `pkgbuild`, `productbuild`, `pkgutil`).
///
/// # Errors
///
/// A program is not universal, a tool fails, a signature that was asked for does not verify
/// as installed, or the result is not as described.
pub fn package(
    root: &Path,
    bin: &Path,
    version: &Version,
    packages: &Path,
    dist: &Path,
    signing: &PkgSigning,
) -> anyhow::Result<Vec<PathBuf>> {
    let work = scratch(root, "osx-")?;
    let pack = work.path().join("pack");
    for program in PROGRAMS {
        let path = bin.join(program);
        check_universal(&path)?;
        copy(&path, &pack.join(program))?;
    }
    // vpk takes only an .icns icon on macOS, and there is none yet.
    let bundles = work.path().join("bundle");
    run(&mut vpk("bundle", &pack, PROGRAMS[0], version, &bundles))?;
    let bundle = bundles.join(format!("{PACK_ID}.app"));
    copy_docs(root, &bundle.join("Contents").join("Resources"))?;

    fs::create_dir_all(packages).with_context(|| format!("creating {}", packages.display()))?;
    let extra: Vec<OsString> = vec![
        "--noInst".into(),
        "--signEntitlements".into(),
        root.join(ENTITLEMENTS).into(),
    ];
    vpk_pack(
        &bundle,
        PROGRAMS[0],
        version,
        FLAVOR,
        RUNTIME,
        packages,
        &extra,
    )?;

    // The .app as vpk made it (and signed it, if asked), from its portable zip.
    let portable = packages.join(format!("{PACK_ID}-{FLAVOR}-Portable.zip"));
    let payload = work.path().join("payload");
    fs::create_dir_all(&payload)?;
    run(Command::new("ditto")
        .args(["-x", "-k"])
        .arg(&portable)
        .arg(&payload))?;
    let app_signing = AppSigning::from_env();
    check_app(&payload.join(format!("{PACK_ID}.app")), app_signing)?;

    // And as an installed copy gets it from the update package.
    let updated = work.path().join("updated").join(format!("{PACK_ID}.app"));
    unpack_update(&packages.join(full_package_name(version, FLAVOR)), &updated)?;
    check_app(&updated, app_signing)?;

    let pkg = build_pkg(
        &payload,
        version,
        &work.path().join("pkg"),
        signing,
        app_signing,
    )?;
    fs::create_dir_all(dist).with_context(|| format!("creating {}", dist.display()))?;
    let mut published = collect_velopack(packages, dist, version, FLAVOR)?;
    published.push(publish(&portable, dist, &zip_name(version))?);
    published.push(publish(&pkg, dist, &pkg_name(version))?);
    Ok(published)
}

/// Builds the `.pkg` of the `.app` in `payload` in `work`, signs and notarizes it as
/// `signing` says, and checks its distribution, its signature and the app in it (signed as
/// `app_signing` says); returns it.
fn build_pkg(
    payload: &Path,
    version: &Version,
    work: &Path,
    signing: &PkgSigning,
    app_signing: AppSigning,
) -> anyhow::Result<PathBuf> {
    let scripts = work.join("scripts");
    let components = work.join("components");
    fs::create_dir_all(&scripts)?;
    fs::create_dir_all(&components)?;
    let postinstall = scripts.join("postinstall");
    fs::write(&postinstall, POSTINSTALL)?;
    make_executable(&postinstall)?;
    let plist = work.join("component.plist");
    fs::write(&plist, component_plist())?;
    let distribution_file = work.join("distribution.xml");
    fs::write(&distribution_file, distribution(version))?;

    run(Command::new("pkgbuild")
        .arg("--root")
        .arg(payload)
        .arg("--component-plist")
        .arg(&plist)
        .arg("--scripts")
        .arg(&scripts)
        .args(["--identifier", PKG_ID, "--version"])
        .arg(version.to_string())
        .args(["--install-location", "/Applications"])
        .arg(components.join(COMPONENT)))?;

    let pkg = work.join(pkg_name(version));
    let mut productbuild = Command::new("productbuild");
    productbuild
        .arg("--distribution")
        .arg(&distribution_file)
        .arg("--package-path")
        .arg(&components);
    if let Some(identity) = &signing.identity {
        productbuild.args(["--sign", identity]);
        if let Some(keychain) = &signing.keychain {
            productbuild.arg("--keychain").arg(keychain);
        }
    } else {
        println!("the .pkg is not signed: no installer identity");
    }
    run(productbuild.arg(&pkg))?;

    if signing.identity.is_some() {
        run(Command::new("pkgutil").arg("--check-signature").arg(&pkg))?;
    }
    if let Some(profile) = &signing.notary_profile {
        notarize(&pkg, profile, signing.keychain.as_deref())?;
        run(Command::new("xcrun").args(["stapler", "staple"]).arg(&pkg))?;
        check_notarized(&pkg, "install")?;
    }

    // What Installer reads and installs: the distribution as built and the app.
    let expanded = work.join("expanded");
    run(Command::new("pkgutil")
        .arg("--expand-full")
        .arg(&pkg)
        .arg(&expanded))?;
    let built = fs::read_to_string(expanded.join("Distribution"))
        .context("reading the Distribution of the built .pkg")?;
    check_distribution(&built)?;
    let installed = expanded.join(COMPONENT).join("Payload");
    check_app(&installed.join(format!("{PACK_ID}.app")), app_signing)?;
    Ok(pkg)
}

/// Has Apple notarize `file` with the `notarytool` credentials `profile` (in `keychain`, if
/// it is not the user's) and waits for the answer.
///
/// # Errors
///
/// The submission fails, or Apple does not accept the file; Apple's log is then printed.
fn notarize(file: &Path, profile: &str, keychain: Option<&Path>) -> anyhow::Result<()> {
    let notarytool = |subcommand: &str, subject: &OsStr| {
        let mut command = Command::new("xcrun");
        command
            .args(["notarytool", subcommand])
            .arg(subject)
            .args(["--keychain-profile", profile]);
        if let Some(keychain) = keychain {
            command.arg("--keychain").arg(keychain);
        }
        command
    };
    let mut submit = notarytool("submit", file.as_os_str());
    submit.args(["--wait", "--output-format", "json"]);
    let output = submit
        .stderr(Stdio::inherit())
        .output()
        .with_context(|| format!("starting {submit:?}"))?;
    let answer = String::from_utf8_lossy(&output.stdout);
    println!("{}", answer.trim());
    // The exit code does not tell a rejected file: the status does.
    let submission = Submission::parse(&answer)
        .with_context(|| format!("notarytool submit: {}", output.status))?;
    if !submission.accepted() {
        // Why: best effort, the submission has failed anyway.
        let _ = run(&mut notarytool("log", submission.id.as_ref()));
        bail!(
            "Apple did not notarize {}: {}",
            file.display(),
            submission.status
        );
    }
    Ok(())
}

/// Apple's answer to a notarization, `notarytool submit --wait --output-format json`.
#[derive(Debug, serde::Deserialize)]
struct Submission {
    id: String,
    /// `Accepted`, `Invalid`, `Rejected`; `In Progress` if the wait ended first.
    status: String,
}

impl Submission {
    fn parse(json: &str) -> anyhow::Result<Submission> {
        serde_json::from_str(json).context("notarytool gave no submission id and status")
    }

    /// Whether the file is notarized: only then is there a ticket to staple.
    fn accepted(&self) -> bool {
        self.status == "Accepted"
    }
}

/// Checks the `.app` at `app`, laid out as it is installed: universal programs and, if it
/// was signed, its signature.
fn check_app(app: &Path, signing: AppSigning) -> anyhow::Result<()> {
    for program in PROGRAMS {
        check_universal(&app.join("Contents").join("MacOS").join(program))?;
    }
    if signing.signed {
        check_signature(app)?;
    }
    if signing.notarized {
        check_notarized(app, "execute")?;
    }
    Ok(())
}

/// Checks that the signature of the `.app` at `app` is whole, and that its programs run
/// with the hardened runtime and without entitlements.
fn check_signature(app: &Path) -> anyhow::Result<()> {
    run(Command::new("codesign")
        .args(["--verify", "--deep", "--strict", "--verbose=2"])
        .arg(app))?;
    for program in PROGRAMS.into_iter().chain([UPDATER]) {
        let path = app.join("Contents").join("MacOS").join(program);
        let output = Command::new("codesign")
            .args(["--display", "--verbose", "--entitlements", "-", "--xml"])
            .arg(&path)
            .output()
            .context("starting codesign")?;
        if !output.status.success() {
            bail!("codesign --display {}: {}", path.display(), output.status);
        }
        // The signature goes to stderr, the entitlements to stdout.
        check_runtime(
            &String::from_utf8_lossy(&output.stderr),
            &String::from_utf8_lossy(&output.stdout),
        )
        .with_context(|| path.display().to_string())?;
    }
    Ok(())
}

/// Checks what `codesign --display` says of a program: `signature` has the hardened runtime,
/// and `entitlements` (a property list, or nothing) grants none.
fn check_runtime(signature: &str, entitlements: &str) -> anyhow::Result<()> {
    let flags = signature
        .split_whitespace()
        .find_map(|word| word.strip_prefix("flags="))
        .context("codesign shows no flags")?;
    let hardened = flags.split(['(', ')', ',']).any(|flag| flag == "runtime");
    if !hardened {
        bail!("not signed with the hardened runtime: {flags}");
    }
    if entitlements.contains("<key>") {
        bail!("signed with entitlements: {entitlements}");
    }
    Ok(())
}

/// Checks that `path` has Apple's notarization ticket and that Gatekeeper lets it `kind`
/// (`execute` an app, `install` a `.pkg`).
fn check_notarized(path: &Path, kind: &str) -> anyhow::Result<()> {
    run(Command::new("xcrun")
        .args(["stapler", "validate"])
        .arg(path))?;
    run(Command::new("spctl")
        .args(["--assess", "--verbose=2", "--type", kind])
        .arg(path))
}

/// The component package inside the product package.
const COMPONENT: &str = "OpenNCALayer-app.pkg";

/// The distribution of the `.pkg`: both host architectures (an Intel Mac opens it, an
/// Apple silicon Mac does not ask for Rosetta), the system or the user's home, one hidden
/// choice with the app.
pub fn distribution(version: &Version) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>OpenNCALayer</title>
    <options customize="never" require-scripts="false" hostArchitectures="x86_64,arm64"/>
    <domains enable_anywhere="false" enable_currentUserHome="true" enable_localSystem="true"/>
    <choices-outline>
        <line choice="default">
            <line choice="{PKG_ID}"/>
        </line>
    </choices-outline>
    <choice id="default"/>
    <choice id="{PKG_ID}" visible="false">
        <pkg-ref id="{PKG_ID}"/>
    </choice>
    <pkg-ref id="{PKG_ID}" version="{version}" onConclusion="none">{COMPONENT}</pkg-ref>
</installer-gui-script>
"#
    )
}

/// Checks that the distribution `xml` lets both architectures install and has our
/// component.
///
/// # Errors
///
/// It does not.
pub fn check_distribution(xml: &str) -> anyhow::Result<()> {
    let hosts = xml
        .split("hostArchitectures=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .context("the distribution has no hostArchitectures")?;
    let hosts: Vec<&str> = hosts.split(',').map(str::trim).collect();
    for arch in ["x86_64", "arm64"] {
        if !hosts.contains(&arch) {
            bail!("the distribution does not let {arch} hosts install: {hosts:?}");
        }
    }
    if !xml.contains(COMPONENT) {
        bail!("the distribution does not install {COMPONENT}");
    }
    Ok(())
}

/// The component property list: the app is installed where the package says, never
/// relocated to another copy found on disk.
pub fn component_plist() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
    <dict>
        <key>BundleHasStrictIdentifier</key>
        <true/>
        <key>BundleIsRelocatable</key>
        <false/>
        <key>BundleIsVersionChecked</key>
        <false/>
        <key>BundleOverwriteAction</key>
        <string>upgrade</string>
        <key>RootRelativeBundlePath</key>
        <string>{PACK_ID}.app</string>
    </dict>
</array>
</plist>
"#
    )
}

/// The `.pkg`'s postinstall. Installer runs it after copying the app, as root for
/// `/Applications` and as the user for "Install for me only"; `$2` is the directory the app
/// went into. It never writes into a user's home as root: the integration runs as the user
/// at the console (`launchctl asuser` + `sudo -u`), in their session. Without one (a remote
/// or managed installation) every user gets it at the app's first start. A failed
/// integration fails the installation, after the app is started (it finishes the
/// integration at its start).
pub const POSTINSTALL: &str = r#"#!/bin/sh
# OpenNCALayer: integrate the app for the user at the console, as that user, and start it.
app="$2/OpenNCALayer.app"
exe="$app/Contents/MacOS/openncalayer"
if [ ! -x "$exe" ]; then
    echo "OpenNCALayer: $exe is missing" >&2
    exit 1
fi
if [ "$(/usr/bin/id -u)" -eq 0 ]; then
    user="$(/usr/bin/stat -f %Su /dev/console)"
    case "$user" in
        "" | root | loginwindow | _mbsetupuser)
            echo "OpenNCALayer: nobody is logged in at the console; the app integrates itself at its first start"
            exit 0
            ;;
    esac
    uid="$(/usr/bin/id -u "$user")" || exit 1
    as_user() {
        /bin/launchctl asuser "$uid" /usr/bin/sudo -u "$user" -H "$@"
    }
else
    as_user() {
        "$@"
    }
fi
# Packages an older version downloaded (Velopack keeps them in the user's caches) must not be
# applied over this one.
as_user /bin/sh -c 'exec /bin/rm -rf "$HOME/Library/Caches/velopack/OpenNCALayer"'
status=0
as_user "$exe" integration install || status=$?
as_user /usr/bin/open "$app" || true
exit "$status"
"#;

#[cfg(unix)]
fn make_executable(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("making {} executable", path.display()))
}

#[cfg(not(unix))]
fn make_executable(_: &Path) -> anyhow::Result<()> {
    Ok(())
}

/// `CPU_TYPE_X86_64` of a Mach-O header.
const CPU_X86_64: u32 = 0x0100_0007;
/// `CPU_TYPE_ARM64` of a Mach-O header.
const CPU_ARM64: u32 = 0x0100_000c;

/// The architectures of the Mach-O file `bytes`: the slices of a universal (fat) binary, or
/// the one of a thin binary; unknown CPU types are left out.
///
/// # Errors
///
/// `bytes` is not a Mach-O file.
pub fn mach_o_archs(bytes: &[u8]) -> anyhow::Result<Vec<&'static str>> {
    let word = |at: usize, big: bool| -> anyhow::Result<u32> {
        let b: [u8; 4] = bytes
            .get(at..at + 4)
            .context("the Mach-O file is cut short")?
            .try_into()?;
        Ok(if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    let name = |cpu: u32| match cpu {
        CPU_X86_64 => Some("x86_64"),
        CPU_ARM64 => Some("arm64"),
        _ => None,
    };
    match word(0, true)? {
        // FAT_MAGIC, FAT_MAGIC_64: big-endian headers of 20 or 32 bytes per slice.
        magic @ (0xcafe_babe | 0xcafe_babf) => {
            let count = word(4, true)? as usize;
            if count > 16 {
                bail!("{count} slices: not a universal binary");
            }
            let size = if magic == 0xcafe_babe { 20 } else { 32 };
            (0..count)
                .map(|i| word(8 + i * size, true))
                .filter_map(|cpu| cpu.map(name).transpose())
                .collect()
        }
        // MH_MAGIC_64 as written by a little-endian CPU.
        0xcffa_edfe => Ok(name(word(4, false)?).into_iter().collect()),
        other => bail!("not a Mach-O file (magic {other:#010x})"),
    }
}

/// Checks that the program at `path` is universal: x86_64 and arm64.
///
/// # Errors
///
/// It is not, or cannot be read.
pub fn check_universal(path: &Path) -> anyhow::Result<()> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let archs = mach_o_archs(&bytes).with_context(|| path.display().to_string())?;
    println!("{}: {}", path.display(), archs.join(" "));
    for arch in ["x86_64", "arm64"] {
        if !archs.contains(&arch) {
            bail!("{} is not universal: {}", path.display(), archs.join(" "));
        }
    }
    Ok(())
}

/// Unpacks the app of the update package `full` to `app` as Velopack's updater does: the
/// files of `lib/<framework>/` by name and content, all of them executable, and an entry
/// `<name>.__symlink` as a link to the path it holds. Nothing else survives an update:
/// neither extended attributes nor modes.
fn unpack_update(full: &Path, app: &Path) -> anyhow::Result<()> {
    let file = fs::File::open(full).with_context(|| format!("opening {}", full.display()))?;
    let mut zip =
        zip::ZipArchive::new(file).with_context(|| format!("reading {}", full.display()))?;
    let mut links = Vec::new();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i)?;
        let Some(name) = entry.enclosed_name() else {
            bail!("{} has an entry outside of it", full.display());
        };
        let Ok(name) = name.strip_prefix("lib") else {
            continue;
        };
        let name: PathBuf = name.components().skip(1).collect();
        if entry.is_dir() || name.as_os_str().is_empty() {
            continue;
        }
        let path = app.join(name);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        if path.extension().is_some_and(|e| e == "__symlink") {
            let mut target = String::new();
            entry.read_to_string(&mut target)?;
            links.push((path.with_extension(""), target));
            continue;
        }
        let mut out =
            fs::File::create(&path).with_context(|| format!("creating {}", path.display()))?;
        std::io::copy(&mut entry, &mut out)?;
        make_executable(&path)?;
    }
    for (link, target) in links {
        symlink(&target, &link)?;
    }
    Ok(())
}

#[cfg(unix)]
fn symlink(target: &str, link: &Path) -> anyhow::Result<()> {
    std::os::unix::fs::symlink(target, link)
        .with_context(|| format!("linking {} to {target}", link.display()))
}

#[cfg(not(unix))]
fn symlink(_: &str, link: &Path) -> anyhow::Result<()> {
    bail!("cannot link {}: not a Unix system", link.display())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fat(slices: &[u32]) -> Vec<u8> {
        let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
        bytes.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        for cpu in slices {
            bytes.extend_from_slice(&cpu.to_be_bytes());
            bytes.extend_from_slice(&[0; 16]);
        }
        bytes
    }

    #[test]
    fn universal_binaries_are_told_from_thin_ones() {
        assert_eq!(
            mach_o_archs(&fat(&[CPU_X86_64, CPU_ARM64])).unwrap(),
            ["x86_64", "arm64"]
        );
        // lipo's order does not matter, an unknown slice is left out.
        assert_eq!(
            mach_o_archs(&fat(&[CPU_ARM64, 7, CPU_X86_64])).unwrap(),
            ["arm64", "x86_64"]
        );
        let mut thin = vec![0xcf, 0xfa, 0xed, 0xfe];
        thin.extend_from_slice(&CPU_ARM64.to_le_bytes());
        assert_eq!(mach_o_archs(&thin).unwrap(), ["arm64"]);
        assert!(mach_o_archs(b"\x7fELF\x02\x01\x01").is_err());
        assert!(mach_o_archs(&fat(&[CPU_X86_64])[..10]).is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("openncalayer");
        fs::write(&path, fat(&[CPU_ARM64])).unwrap();
        let err = check_universal(&path).unwrap_err().to_string();
        assert!(err.contains("not universal"), "{err}");
        fs::write(&path, fat(&[CPU_ARM64, CPU_X86_64])).unwrap();
        check_universal(&path).unwrap();
    }

    #[test]
    fn only_an_accepted_notarization_passes() {
        let answer = r#"{"id":"2efe2717","message":"Processing complete","status":"Accepted"}"#;
        assert!(Submission::parse(answer).unwrap().accepted());
        for status in ["Invalid", "Rejected", "In Progress"] {
            let refused = Submission::parse(&answer.replace("Accepted", status)).unwrap();
            assert!(!refused.accepted(), "{status}");
            // Apple's log is asked for by the id.
            assert_eq!(refused.id, "2efe2717");
        }
        // Bad credentials: notarytool prints no JSON.
        assert!(Submission::parse("").is_err());
    }

    #[test]
    fn the_hardened_runtime_without_entitlements_is_required() {
        let signed = "CodeDirectory v=20500 size=511 flags=0x10000(runtime) hashes=1+7";
        let empty = r#"<plist version="1.0"><dict></dict></plist>"#;
        check_runtime(signed, "").unwrap();
        check_runtime(signed, empty).unwrap();
        check_runtime(&signed.replace("runtime", "adhoc,runtime"), empty).unwrap();
        for flags in ["none", "adhoc,linker-signed"] {
            assert!(check_runtime(&signed.replace("runtime", flags), empty).is_err());
        }
        let wide = "<dict><key>com.apple.security.cs.allow-jit</key><true/></dict>";
        assert!(check_runtime(signed, wide).is_err());
        assert!(check_runtime("", empty).is_err());
    }

    /// Writes the app in `dir` as an update package the way vpk does: names and contents,
    /// links as `<name>.__symlink`.
    #[cfg(unix)]
    fn update_package(dir: &Path, full: &Path) {
        use std::io::Write as _;
        let mut zip = zip::ZipWriter::new(fs::File::create(full).unwrap());
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file("OpenNCALayer.nuspec", options).unwrap();
        let mut dirs = vec![dir.to_path_buf()];
        while let Some(at) = dirs.pop() {
            for entry in fs::read_dir(&at).unwrap() {
                let path = entry.unwrap().path();
                let name = path.strip_prefix(dir).unwrap().to_str().unwrap();
                if path.is_symlink() {
                    zip.start_file(format!("lib/app/{name}.__symlink"), options)
                        .unwrap();
                    let target = fs::read_link(&path).unwrap();
                    zip.write_all(target.to_str().unwrap().as_bytes()).unwrap();
                } else if path.is_dir() {
                    dirs.push(path);
                } else {
                    zip.start_file(format!("lib/app/{name}"), options).unwrap();
                    zip.write_all(&fs::read(&path).unwrap()).unwrap();
                }
            }
        }
        zip.finish().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_update_package_is_unpacked_as_the_updater_does() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("made.app");
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::create_dir_all(app.join("Contents/Resources")).unwrap();
        fs::write(app.join("Contents/MacOS/nmhost"), "program").unwrap();
        fs::write(app.join("Contents/Resources/sq.version"), "manifest").unwrap();
        symlink(
            "../Resources/sq.version",
            &app.join("Contents/MacOS/sq.version"),
        )
        .unwrap();
        let full = dir.path().join("full.nupkg");
        update_package(&app, &full);

        let updated = dir.path().join("updated.app");
        unpack_update(&full, &updated).unwrap();
        let program = updated.join("Contents/MacOS/nmhost");
        assert_eq!(fs::read_to_string(&program).unwrap(), "program");
        assert_eq!(
            fs::metadata(&program).unwrap().permissions().mode() & 0o777,
            0o755
        );
        let link = updated.join("Contents/MacOS/sq.version");
        assert!(link.is_symlink());
        assert_eq!(fs::read_to_string(&link).unwrap(), "manifest");
        // The package's own manifest is not part of the app.
        assert_eq!(fs::read_dir(&updated).unwrap().count(), 1);
    }

    /// An app signed with a document in `Contents/MacOS` verifies where it was signed and no
    /// longer after an update; with the document in `Contents/Resources` it always does.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_signature_survives_an_update_only_without_documents_among_the_programs() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        for (documents, survives) in [("Resources", true), ("MacOS", false)] {
            let dir = tempfile::tempdir().unwrap();
            let app = dir.path().join("OpenNCALayer.app");
            let contents = app.join("Contents");
            for program in PROGRAMS.into_iter().chain([UPDATER]) {
                copy(
                    Path::new("/usr/bin/true"),
                    &contents.join("MacOS").join(program),
                )
                .unwrap();
            }
            fs::write(
                contents.join("Info.plist"),
                r#"<plist version="1.0"><dict><key>CFBundleExecutable</key>
                   <string>openncalayer</string><key>CFBundleIdentifier</key>
                   <string>test.openncalayer</string></dict></plist>"#,
            )
            .unwrap();
            fs::create_dir_all(contents.join("Resources")).unwrap();
            fs::write(contents.join(documents).join("LICENSE"), "text").unwrap();
            // As vpk signs, ad hoc.
            run(Command::new("codesign")
                .args(["--sign", "-", "--force", "--deep", "--options", "runtime"])
                .arg("--entitlements")
                .arg(root.join(ENTITLEMENTS))
                .arg(&app))
            .unwrap();
            let signing = AppSigning {
                signed: true,
                notarized: false,
            };
            check_app(&app, signing).unwrap();

            let full = dir.path().join("full.nupkg");
            update_package(&app, &full);
            let updated = dir.path().join("updated").join("OpenNCALayer.app");
            unpack_update(&full, &updated).unwrap();
            assert_eq!(
                check_app(&updated, signing).is_ok(),
                survives,
                "{documents}"
            );
        }
    }

    #[test]
    fn the_pkg_installs_on_both_architectures() {
        let version = Version::parse("0.2.0-beta.1").unwrap();
        let xml = distribution(&version);
        check_distribution(&xml).unwrap();
        assert!(xml.contains(r#"version="0.2.0-beta.1""#), "{xml}");
        assert!(xml.contains(r#"enable_currentUserHome="true""#), "{xml}");
        // productbuild --synthesize writes no hostArchitectures: refused.
        let synthesized = xml.replace(r#" hostArchitectures="x86_64,arm64""#, "");
        assert!(check_distribution(&synthesized).is_err());
        let arm_only = xml.replace("x86_64,arm64", "arm64");
        let err = check_distribution(&arm_only).unwrap_err().to_string();
        assert!(err.contains("x86_64"), "{err}");
        assert_eq!(pkg_name(&version), "openncalayer-0.2.0-beta.1-osx.pkg");
        assert_eq!(zip_name(&version), "openncalayer-0.2.0-beta.1-osx.zip");
        assert!(component_plist().contains("<string>OpenNCALayer.app</string>"));
    }

    #[test]
    fn the_postinstall_integrates_as_the_console_user_only() {
        // Never as root in a user's home: every command for the user goes through as_user.
        for line in POSTINSTALL.lines().map(str::trim) {
            if line.contains("integration install")
                || line.contains("/usr/bin/open")
                || line.contains("$HOME")
            {
                assert!(line.starts_with("as_user "), "{line}");
            }
        }
        assert!(
            POSTINSTALL.contains("/bin/launchctl asuser \"$uid\" /usr/bin/sudo -u \"$user\" -H")
        );
        assert!(POSTINSTALL.contains("stat -f %Su /dev/console"));
        // No certificate or trust tool anywhere.
        for tool in ["security", "certutil", "trust"] {
            assert!(!POSTINSTALL.contains(&format!("{tool} ")), "{tool}");
        }
        assert!(POSTINSTALL.starts_with("#!/bin/sh\n"));
        // Nothing in a world-writable directory: root would follow a user's symlink there.
        assert!(!POSTINSTALL.contains("/tmp"));
    }

    /// The postinstall runs under `sh` with what Installer passes; as a user it integrates
    /// with the user's own commands (stubbed here) and exits with their status.
    #[cfg(unix)]
    #[test]
    fn the_postinstall_runs_as_the_installing_user() {
        if unsafe { libc::geteuid() } == 0 {
            // Root would take the console-user branch, which needs macOS' tools.
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let macos = dir.path().join("OpenNCALayer.app/Contents/MacOS");
        fs::create_dir_all(&macos).unwrap();
        let log = dir.path().join("log");
        let exe = macos.join("openncalayer");
        fs::write(
            &exe,
            format!("#!/bin/sh\necho \"$@\" >> '{}'\nexit 3\n", log.display()),
        )
        .unwrap();
        make_executable(&exe).unwrap();
        let script = dir.path().join("postinstall");
        // `open` (macOS', `openvt` on some Linux) becomes a command that records what it
        // would start.
        let opened = dir.path().join("opened");
        let sandboxed = POSTINSTALL.replace(
            "/usr/bin/open",
            &format!("/bin/sh -c 'echo \"$0\" > {}'", opened.display()),
        );
        fs::write(&script, sandboxed).unwrap();
        let home = dir.path().join("home");
        let cache = home.join("Library/Caches/velopack/OpenNCALayer");
        fs::create_dir_all(&cache).unwrap();
        let status = std::process::Command::new("/bin/sh")
            .arg(&script)
            .arg("pkg")
            .arg(dir.path())
            .env("HOME", &home)
            .status()
            .unwrap();
        // The integration's failure is the installation's, after the app is started.
        assert_eq!(status.code(), Some(3));
        assert_eq!(fs::read_to_string(&log).unwrap(), "integration install\n");
        assert_eq!(
            fs::read_to_string(&opened).unwrap().trim(),
            dir.path().join("OpenNCALayer.app").to_str().unwrap()
        );
        // Velopack's leftovers of an older version are gone.
        assert!(!cache.exists());
    }
}
