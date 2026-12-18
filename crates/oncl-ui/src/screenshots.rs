//! Screenshots of the settings, TLS wizard and About windows and of the key dialog and busy
//! indicator without a display: Slint's software renderer draws them into PNG files under
//! `target/screenshots/`. The settings window shows `target/screenshots/settings.json` and
//! this user's autostart entry (read only). The TLS wizard shows `target/screenshots/tls` (a
//! certificate is issued there if there is none) and this user's trust stores, read only;
//! its install question is shown without its button being pressed, and nothing is
//! installed. The key dialog shows made-up certificates. No button is pressed.
//!
//! `cargo test -p oncl-ui --lib screenshots -- --ignored`

use std::cell::Cell;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use oncl_desktop::original::Unavailable;
use oncl_desktop::{BrowserExtension, ExtensionError, ExtensionStatus};
use oncl_flows::{Action, Availability, KeyCandidate, KeyPrompt, LiveAvailability, Locale};
use oncl_pki::info::{CertInfo, KeyUsageBits};
use slint::{ComponentHandle, PhysicalSize, Rgb8Pixel};
use time::macros::datetime;

use crate::about_view::{self, AboutInfo, AboutTab};
use crate::offscreen::{self, Last};
use crate::prompter::{fill_keys, select_language, update_key};
use crate::settings_view::{self, SettingsServices};
use crate::tls_wizard::{self, Applied, IssueForm, Source, SystemTrust, TlsWizardServices};
use crate::ui::{BusyDialog, KeyDialog, SettingsWindow};
use crate::view;
use crate::windows::Desktop;

/// The extension as `nm status` shows it after registration in two browsers.
struct Registered;

impl BrowserExtension for Registered {
    fn status(&self) -> ExtensionStatus {
        ExtensionStatus {
            installed: true,
            browsers: vec!["Chrome".to_owned(), "Firefox".to_owned()],
            broken: false,
        }
    }

    fn register(&self) -> Result<ExtensionStatus, ExtensionError> {
        unreachable!("no button is pressed")
    }

    fn unregister(&self) -> Result<ExtensionStatus, ExtensionError> {
        unreachable!("no button is pressed")
    }
}

fn out_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/screenshots")
}

/// Verifies that a rendered screenshot buffer is non-empty, contains at least two distinct
/// pixel colors, and has non-zero luminance variance so silent blank renders fail the test.
fn assert_non_blank(pixels: &[Rgb8Pixel], name: &str) {
    assert!(
        !pixels.is_empty(),
        "screenshot {name} rendered blank/uniform: pixel buffer is empty"
    );
    let first = pixels[0];
    let has_distinct_color = pixels
        .iter()
        .any(|p| p.r != first.r || p.g != first.g || p.b != first.b);
    assert!(
        has_distinct_color,
        "screenshot {name} rendered blank/uniform: single solid color rgb({}, {}, {})",
        first.r, first.g, first.b
    );

    let luma = |p: Rgb8Pixel| -> f64 {
        f64::from(2126 * u32::from(p.r) + 7152 * u32::from(p.g) + 722 * u32::from(p.b))
    };
    let count = pixels.len() as f64;
    let mean = pixels.iter().copied().map(luma).sum::<f64>() / count;
    let variance = pixels
        .iter()
        .copied()
        .map(|p| {
            let d = luma(p) - mean;
            d * d
        })
        .sum::<f64>()
        / count;
    assert!(
        variance > 0.0,
        "screenshot {name} rendered blank/uniform: zero luminance variance"
    );
}

fn write_png(pixels: &[Rgb8Pixel], width: u32, height: u32, name: &str) {
    assert_non_blank(pixels, name);
    let path = out_dir().join(format!("{name}.png"));
    let file = std::fs::File::create(&path).unwrap();
    let mut encoder = png::Encoder::new(std::io::BufWriter::new(file), width, height);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let bytes: Vec<u8> = pixels.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
    encoder
        .write_header()
        .unwrap()
        .write_image_data(&bytes)
        .unwrap();
    println!("{}", path.display());
}

/// Draws the last created window at `width` × `height` into `<out>/<name>.png`.
fn save(last: &Last, width: u32, height: u32, name: &str) {
    let window = last.borrow().clone().expect("a window");
    window.set_size(PhysicalSize::new(width, height));
    slint::platform::update_timers_and_animations();
    let mut pixels = vec![Rgb8Pixel::default(); (width * height) as usize];
    window.request_redraw();
    window.draw_if_needed(|renderer| {
        renderer.render(&mut pixels, width as usize);
    });
    write_png(&pixels, width, height, name);
}

#[test]
#[ignore = "writes screenshots to target/screenshots"]
fn screenshots() {
    std::fs::create_dir_all(out_dir()).unwrap();
    let last = offscreen::install();

    let services = SettingsServices {
        settings_path: out_dir().join("settings.json"),
        exe: std::env::current_exe().unwrap(),
        autostart: oncl_desktop::autostart::current_user().unwrap(),
        original: Box::new(Unavailable),
        extension: Box::new(Registered),
        updates: Box::new(settings_view::fakes::FakeUpdates {
            status: std::sync::Mutex::new(settings_view::UpdateStatus::UpToDate),
            found: settings_view::UpdateStatus::UpToDate,
        }),
    };
    let snapshot = services.load();
    for (locale, code) in [(Locale::Ru, "ru"), (Locale::Kk, "kk"), (Locale::En, "en")] {
        let ui = SettingsWindow::new().unwrap();
        select_language(locale);
        settings_view::show_snapshot(&ui, &snapshot, locale);
        ui.show().unwrap();
        save(&last, 620, 900, &format!("settings-{code}"));
        ui.hide().unwrap();
    }

    let bundles = [
        ("org.apache.felix.framework", "7.0.3"),
        ("kz.gov.pki.api.layer.NCALayerServices", "0.8.5"),
        ("kz.gov.pki.knca.applet.knca_applet", "0.5.1"),
        (
            "io.github.arynyklas.openncalayer",
            env!("CARGO_PKG_VERSION"),
        ),
    ];
    let desktop = Rc::new(Desktop {
        locale: Cell::new(Locale::Ru),
        settings: Arc::new(services),
        about: AboutInfo {
            commit: "0123456789ab".to_owned(),
            bundles: bundles.map(|(s, v)| (s.to_owned(), v.to_owned())).to_vec(),
            modules: [
                "kz.gov.pki.knca.applet.Applet",
                "kz.gov.pki.knca.basics",
                "kz.gov.pki.knca.commonUtils",
                "kz.gov.pki.ncalayerservices.accessory",
            ]
            .map(str::to_owned)
            .to_vec(),
        },
        tls: Arc::new(wizard_services()),
        plugins: Arc::new(Box::new(crate::plugins_view::fakes::FakePlugins::default())),
        on_saved: Box::new(|_| {}),
    });
    about_view::open(&desktop, AboutTab::Program);
    save(&last, 760, 640, "about-program");
    about_view::open(&desktop, AboutTab::Modules);
    save(&last, 760, 640, "about-modules");
    about_view::current().expect("the About window").set_tab(2);
    save(&last, 760, 640, "about-licences");

    // The TLS wizard: its four tabs, then the question an install button asks.
    if desktop.tls.load().info.unwrap_or_default().is_none() {
        let own = IssueForm {
            source: Source::Own,
            mkcert_consent: false,
            chain: String::new(),
            key: String::new(),
        };
        desktop
            .tls
            .issue(&own, time::OffsetDateTime::now_utc())
            .unwrap();
    }
    desktop.tls.reports.record(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
        time::OffsetDateTime::now_utc(),
    );
    for (locale, code) in [(Locale::Ru, "ru"), (Locale::En, "en")] {
        desktop.locale.set(locale);
        let ui = tls_wizard::open_loaded(&desktop);
        for (tab, name) in [(0, "status"), (1, "source"), (2, "install"), (3, "check")] {
            ui.set_tab(tab);
            save(&last, 760, 640, &format!("tls-{name}-{code}"));
        }
        ui.set_tab(1);
        ui.set_source(1);
        save(&last, 760, 640, &format!("tls-mkcert-{code}"));
        ui.set_tab(2);
        tls_wizard::preview_install_question(&desktop);
        save(&last, 760, 640, &format!("tls-confirm-{code}"));
        ui.invoke_cancel_confirm();
        ui.invoke_dismiss();
    }
}

#[test]
#[ignore = "writes screenshots to target/screenshots"]
fn key_dialog_screenshots() {
    std::fs::create_dir_all(out_dir()).unwrap();
    let last = offscreen::install();
    let info = |serial: &str| CertInfo {
        subject_cn: Some("ТЕСТОВ ТЕСТ".to_owned()),
        iin: Some("123456789011".to_owned()),
        bin: None,
        organization: None,
        serial_hex: serial.to_owned(),
        not_before: datetime!(2026-03-01 12:00 UTC),
        not_after: datetime!(2027-03-01 12:00 UTC),
        ext_key_usages: BTreeSet::new(),
        key_usage: KeyUsageBits::default(),
        signature_alg_oid: "1.2.398.3.10.1.1.2.3.2".to_owned(),
        spki_alg_oid: "1.2.398.3.10.1.1.2.3.2".to_owned(),
        ocsp_no_check: false,
    };
    let checked = [
        Availability::Enabled,
        Availability::Revoked {
            time: datetime!(2026-10-20 09:30 UTC),
        },
    ];
    for (locale, code) in [(Locale::Ru, "ru"), (Locale::Kk, "kk"), (Locale::En, "en")] {
        // Both keys still being checked.
        let p = KeyPrompt::new(
            "https://idp.egov.kz".to_owned(),
            locale,
            Action::Authenticate,
            [("auth", info("4105a0")), ("old", info("39c1f2"))]
                .map(|(alias, info)| (alias.to_owned(), info)),
            LiveAvailability::settled(vec![Availability::Pending; 2]),
        );
        let ui = KeyDialog::new().unwrap();
        select_language(locale);
        fill_keys(&ui, &p);
        ui.show().unwrap();
        save(&last, 560, 420, &format!("keys-pending-{code}"));
        // The checks end: the first key is good, the second revoked.
        for (i, availability) in checked.iter().enumerate() {
            let candidate = KeyCandidate {
                availability: availability.clone(),
                ..p.candidates[i].clone()
            };
            update_key(&ui, i, view::key_row(&candidate, locale));
        }
        save(&last, 560, 420, &format!("keys-revoked-{code}"));
        ui.hide().unwrap();

        let busy = BusyDialog::new().unwrap();
        busy.set_origin("https://idp.egov.kz".into());
        busy.show().unwrap();
        save(&last, 380, 110, &format!("busy-{code}"));
        busy.hide().unwrap();
    }
}

/// The install window and the «Плагины» window of a publisher's plugin: its publisher, the
/// note that its code was not reviewed, and its source link; beside it a port and a file.
/// Then the publisher's plugin replacing a port (Р11): its window, and the port's row once
/// the replacement was declined.
#[test]
#[ignore = "writes screenshots to target/screenshots"]
fn publisher_screenshots() {
    use crate::install_plugin::{self, InstallPluginRequest};
    use crate::plugins_view::{
        self, AvailablePlugin, CatalogLine, InstalledPlugin, LocalizedText, PluginOrigin,
        PluginStatus, PluginsView, PublisherOrigin, SourceArchive,
    };
    use crate::ui::{InstallPluginWindow, PluginsWindow};
    use oncl_flows::capabilities::CapabilityLine;

    std::fs::create_dir_all(out_dir()).unwrap();
    let last = offscreen::install();
    let text = |ru: &str, kk: &str, en: &str| LocalizedText {
        ru: ru.to_owned(),
        kk: kk.to_owned(),
        en: en.to_owned(),
    };
    let acme = PluginOrigin::Publisher(PublisherOrigin {
        display: text("ТОО «Акме»", "«Акме» ЖШС", "Acme LLP"),
        source: Some(SourceArchive {
            file: "kz.acme.market-1.2.0.src.tar.gz".to_owned(),
            url: concat!(
                env!("CARGO_PKG_REPOSITORY"),
                "/releases/download/pub-acme-0909/kz.acme.market-1.2.0.src.tar.gz"
            )
            .to_owned(),
            license: "Apache-2.0".to_owned(),
        }),
    });
    let market = text("Маркет", "Маркет", "Market");
    for (locale, code) in [(Locale::Ru, "ru"), (Locale::Kk, "kk"), (Locale::En, "en")] {
        let request = InstallPluginRequest {
            origin: Some("https://market.acme.kz".to_owned()),
            name: market.clone(),
            version: "1.2.0".to_owned(),
            replaces: None,
            replacing: None,
            capabilities: vec![
                CapabilityLine::Keys,
                CapabilityLine::Http(vec!["https://api.acme.kz/".to_owned()]),
            ],
            operations: Vec::new(),
            kind: install_plugin::RequestKind::Install,
            window: None,
            origin_kind: acme.clone(),
            decide: Box::new(|_| {}),
        };
        let ui = InstallPluginWindow::new().unwrap();
        select_language(locale);
        install_plugin::fill(&ui, &request, locale);
        ui.show().unwrap();
        save(&last, 560, 520, &format!("install-publisher-{code}"));
        ui.hide().unwrap();

        let view = PluginsView {
            catalog: CatalogLine::Ready {
                channel: "stable".to_owned(),
                generated: datetime!(2026-11-19 09:00 UTC),
                error: None,
            },
            installed: vec![
                InstalledPlugin {
                    id: "kz.acme.market".to_owned(),
                    name: market.clone(),
                    version: "1.2.0".to_owned(),
                    replaces: None,
                    origin: acme.clone(),
                    state: PluginStatus::Enabled,
                    pending_update: None,
                    replacement: None,
                },
                InstalledPlugin {
                    id: "kz.example.file".to_owned(),
                    name: text("Из файла", "Файлдан", "From a file"),
                    version: "0.1.0".to_owned(),
                    replaces: None,
                    origin: PluginOrigin::LocalFile,
                    state: PluginStatus::Disabled,
                    pending_update: None,
                    replacement: None,
                },
            ],
            available: vec![AvailablePlugin {
                id: "io.github.arynyklas.openncalayer.port.commonutils".to_owned(),
                name: text("commonUtils", "commonUtils", "commonUtils"),
                version: "1.0.0".to_owned(),
                replaces: None,
                origin: PluginOrigin::Project,
                needed: false,
                needed_by: None,
            }],
        };
        let ui = PluginsWindow::new().unwrap();
        select_language(locale);
        plugins_view::fill(&ui, &view, locale);
        ui.show().unwrap();
        save(&last, 640, 560, &format!("plugins-publisher-{code}"));
        ui.hide().unwrap();

        let port = text("Маркет (порт)", "Маркет (порт)", "Market (port)");
        let request = InstallPluginRequest {
            origin: None,
            name: market.clone(),
            version: "1.2.0".to_owned(),
            replaces: None,
            replacing: None,
            capabilities: vec![
                CapabilityLine::Keys,
                CapabilityLine::Http(vec!["https://api.acme.kz/".to_owned()]),
            ],
            operations: Vec::new(),
            kind: install_plugin::RequestKind::ReplacePort {
                port: port.clone(),
                version: "1.0.0".to_owned(),
            },
            window: None,
            origin_kind: acme.clone(),
            decide: Box::new(|_| {}),
        };
        let ui = InstallPluginWindow::new().unwrap();
        select_language(locale);
        install_plugin::fill(&ui, &request, locale);
        ui.show().unwrap();
        save(&last, 560, 560, &format!("replace-port-{code}"));
        ui.hide().unwrap();

        let view = PluginsView {
            catalog: CatalogLine::Ready {
                channel: "stable".to_owned(),
                generated: datetime!(2026-11-19 09:00 UTC),
                error: None,
            },
            installed: vec![InstalledPlugin {
                id: "io.github.arynyklas.openncalayer.port.market".to_owned(),
                name: port.clone(),
                version: "1.0.0".to_owned(),
                replaces: None,
                origin: PluginOrigin::Project,
                state: PluginStatus::Enabled,
                pending_update: None,
                replacement: Some(text("ТОО «Акме»", "«Акме» ЖШС", "Acme LLP")),
            }],
            available: Vec::new(),
        };
        let ui = PluginsWindow::new().unwrap();
        select_language(locale);
        plugins_view::fill(&ui, &view, locale);
        ui.show().unwrap();
        save(&last, 640, 420, &format!("plugins-replacement-{code}"));
        ui.hide().unwrap();
    }
}

/// The wizard on `target/screenshots/tls` with this user's trust stores (read only here: no
/// button is pressed) and a server that is not running.
fn wizard_services() -> TlsWizardServices {
    TlsWizardServices {
        files: oncl_tls::TlsFiles {
            dir: out_dir().join("tls"),
        },
        port: 13579,
        label: "screenshots".to_owned(),
        reports: Arc::new(oncl_tls::SelftestReports::new()),
        trust: Box::new(SystemTrust),
        mkcert: Box::new(oncl_tls::mkcert_caroot),
        apply: Box::new(|| Applied::AfterRestart),
    }
}

/// Screenshots of the redesigned StorageDialog and WorkspaceWindow ("Инструменты") pages:
/// Overview, Sign (setup, confirmation, result), Verify with ReportView, Hash, Inspect, and
/// Plugins (list and consent).
///
/// `cargo test -p oncl-ui --lib workspace_screenshots -- --ignored`
#[test]
#[ignore = "writes screenshots to target/screenshots"]
fn workspace_screenshots() {
    use crate::ui::{
        PluginGroupRow, PluginOperationRow, PluginsState, RecentStoreRow, ReportRow, SigningState,
        StorageDialog, StorageRow, ToolState, WorkspaceWindow,
    };
    use slint::{ModelRc, SharedString, StandardListViewItem, VecModel};

    std::fs::create_dir_all(out_dir()).unwrap();
    let last = offscreen::install();

    let rows = |items: &[&str]| {
        ModelRc::new(VecModel::from(
            items
                .iter()
                .map(|s| StandardListViewItem::from(SharedString::from(*s)))
                .collect::<Vec<_>>(),
        ))
    };
    let strings = |items: &[&str]| {
        ModelRc::new(VecModel::from(
            items
                .iter()
                .map(|s| SharedString::from(*s))
                .collect::<Vec<_>>(),
        ))
    };

    // StorageDialog: signing (RU), authentication (RU), and error state (EN).
    for (locale, code, auth, error) in [
        (Locale::Ru, "ru-sign", false, ""),
        (Locale::Ru, "ru-auth", true, ""),
        (
            Locale::En,
            "en-error",
            false,
            "Wrong password or damaged key store file.",
        ),
    ] {
        let ui = StorageDialog::new().unwrap();
        select_language(locale);
        ui.set_origin(if auth {
            "https://idp.egov.kz".into()
        } else {
            "https://esf.gov.kz".into()
        });
        ui.set_authenticate(auth);
        ui.set_storages(ModelRc::new(VecModel::from(vec![
            StorageRow {
                label: if locale == Locale::Ru {
                    "PKCS12 (файл ключа)"
                } else {
                    "PKCS12 (key file)"
                }
                .into(),
                supported: true,
                token: false,
            },
            StorageRow {
                label: "Kaztoken".into(),
                supported: false,
                token: true,
            },
        ])));
        ui.set_selected(0);
        ui.set_path("keys/GOST512_test.p12".into());
        ui.set_error(error.into());
        ui.show().unwrap();
        save(&last, 520, 480, &format!("storage-{code}"));
        ui.hide().unwrap();
    }

    // StorageDialog with recent key stores (RU).
    {
        let ui = StorageDialog::new().unwrap();
        select_language(Locale::Ru);
        ui.set_origin("https://esf.gov.kz".into());
        ui.set_authenticate(false);
        ui.set_storages(ModelRc::new(VecModel::from(vec![
            StorageRow {
                label: "Файл PKCS#12 (.p12, .pfx)".into(),
                supported: true,
                token: false,
            },
            StorageRow {
                label: "Файл Java KeyStore (.jks)".into(),
                supported: true,
                token: false,
            },
            StorageRow {
                label: "Kaztoken".into(),
                supported: false,
                token: true,
            },
        ])));
        ui.set_selected(0);
        ui.set_path("keys/GOST512_corp.p12".into());
        ui.set_can_remove_recent(true);
        ui.set_recent_stores(ModelRc::new(VecModel::from(vec![
            RecentStoreRow {
                title: "ТЕСТОВ ТЕСТ".into(),
                subtitle: "ТОО «Акме Инжиниринг и Информационные Технологии Казахстан» · 01.03.2026 – 01.03.2027".into(),
                path: "keys/GOST512_corp.p12".into(),
            },
            RecentStoreRow {
                title: "ТЕСТОВ ТЕСТ".into(),
                subtitle: "15.01.2026 – 15.01.2027".into(),
                path: "keys/GOST512_personal.p12".into(),
            },
            RecentStoreRow {
                title: "keys/legacy_store.jks".into(),
                subtitle: "".into(),
                path: "keys/legacy_store.jks".into(),
            },
        ])));
        ui.show().unwrap();
        save(&last, 520, 720, "storage-recent-ru");
        ui.hide().unwrap();
    }

    // WorkspaceWindow: Overview in RU and EN.
    for (locale, code) in [(Locale::Ru, "ru"), (Locale::En, "en")] {
        let ui = WorkspaceWindow::new().unwrap();
        select_language(locale);
        ui.set_section(0);
        ui.set_status_kind(0);
        ui.set_status_text(if locale == Locale::Ru {
            "Готово".into()
        } else {
            "Ready".into()
        });
        ui.show().unwrap();
        save(&last, 920, 600, &format!("workspace-overview-{code}"));
        ui.hide().unwrap();
    }

    // WorkspaceWindow: Sign, Verify, Hash, Inspect, and Plugins (RU).
    let ui = WorkspaceWindow::new().unwrap();
    select_language(Locale::Ru);
    ui.set_status_kind(2);
    ui.set_status_text("Готово".into());
    ui.show().unwrap();

    // Sign step 0 (setup)
    ui.set_section(1);
    {
        let s = ui.global::<SigningState>();
        s.set_step(0);
        s.set_step_title("Подписать документы".into());
        s.set_trust_line("Запрос от: локальный оператор · Действие: подпись".into());
        s.set_doc_path("documents/contract-2026.pdf".into());
        s.set_docs(rows(&[
            "contract-2026.pdf (128.4 КиБ)",
            "invoice-042.xml (14.2 КиБ)",
        ]));
        s.set_store_path("keys/GOST512_test.p12".into());
    }
    save(&last, 920, 680, "workspace-sign-step0-ru");

    // Sign step 2 (confirmation)
    {
        let s = ui.global::<SigningState>();
        s.set_step(2);
        s.set_step_title("Подтверждение подписи".into());
        s.set_cert_line("ТЕСТОВ ТЕСТ · БИН 123456789021 · ТОО «Акме»".into());
        s.set_outputs("Результаты: рядом с каждым документом".into());
        s.set_profile_line("Формат: CMS / CAdES · уровень T (с меткой времени)".into());
        s.set_frozen(rows(&[
            "contract-2026.pdf · SHA-256: 9f86d081…",
            "invoice-042.xml · SHA-256: 4b227777…",
        ]));
        s.set_confirm_label("Подписать 2 документа".into());
        s.set_confirm_enabled(true);
    }
    save(&last, 920, 620, "workspace-sign-step2-ru");

    // Sign step 4 (result with ReportView)
    {
        let s = ui.global::<SigningState>();
        s.set_step(4);
        s.set_step_title("Результат подписи".into());
        s.set_report_headline("Подписано документов: 2 из 2".into());
        s.set_report_tone(0);
        s.set_report_rows(ModelRc::new(VecModel::from(vec![
            ReportRow {
                depth: 0,
                tone: 0,
                text: "contract-2026.pdf.p7s".into(),
                detail: "CAdES-T · подпись создана и сохранена".into(),
            },
            ReportRow {
                depth: 1,
                tone: 0,
                text: "Подписант: ТЕСТОВ ТЕСТ".into(),
                detail: "ИИН 123456789011 · БИН 123456789021".into(),
            },
            ReportRow {
                depth: 2,
                tone: 0,
                text: "Метка времени получена".into(),
                detail: "TSA НУЦ РК · 19.11.2026 09:00 UTC".into(),
            },
        ])));
    }
    save(&last, 920, 600, "workspace-sign-result-ru");

    // Verify (ToolPage + ReportView with mixed valid/caution/invalid rows)
    ui.set_section(2);
    {
        let t = ui.global::<ToolState>();
        t.set_title("Проверка подписей".into());
        t.set_hint("Проверяет подписи CMS, CAdES, XML, XAdES, PDF, PAdES, JWS и JWT.".into());
        t.set_format_label("Формат подписи".into());
        t.set_formats(strings(&[
            "CMS / CAdES (файл подписи)",
            "XML (XMLDSig / XAdES)",
            "PDF (PAdES)",
        ]));
        t.set_first_label("Файл подписи".into());
        t.set_docs(rows(&["contract-2026.pdf.p7s", "old-act.pdf.p7s"]));
        t.set_action_label("Проверить подписи".into());
        t.set_report_headline("Проверено: 1 действительна, 1 требует внимания".into());
        t.set_report_tone(1);
        t.set_report_rows(ModelRc::new(VecModel::from(vec![
            ReportRow {
                depth: 0,
                tone: 0,
                text: "contract-2026.pdf.p7s — действительна".into(),
                detail: "CAdES-T · цепочка до корня НУЦ РК проверена".into(),
            },
            ReportRow {
                depth: 1,
                tone: 0,
                text: "ТЕСТОВ ТЕСТ · ТОО «Акме»".into(),
                detail: "Статус по OCSP: действителен".into(),
            },
            ReportRow {
                depth: 0,
                tone: 2,
                text: "old-act.pdf.p7s — сертификат отозван".into(),
                detail: "Отзыв подтверждён списком CRL".into(),
            },
            ReportRow {
                depth: 2,
                tone: 1,
                text: "Метка времени отсутствует".into(),
                detail: "Невозможно подтвердить время создания подписи".into(),
            },
        ])));
    }
    save(&last, 920, 680, "workspace-verify-ru");

    // Hash page with digest result
    ui.set_section(6);
    ui.set_hash_path("documents/contract-2026.pdf".into());
    ui.set_hash_algorithm(0);
    ui.set_hash_digest("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".into());
    ui.set_hash_summary("contract-2026.pdf (131482 байт), алгоритм SHA-256".into());
    save(&last, 920, 600, "workspace-hash-ru");

    // Inspect page with certificate report
    ui.set_section(7);
    ui.set_inspect_kind(0);
    ui.set_inspect_path("certs/signer.cer".into());
    ui.set_inspect_report(
        "Сертификатов: 1\n\nВладелец (CN): ТЕСТОВ ТЕСТ\nСерийный номер: 4105a0\nСрок действия: 01.03.2026 12:00 UTC — 01.03.2027 12:00 UTC\nОтпечаток SHA-256: 7a3f...91c2\n"
            .into(),
    );
    save(&last, 920, 600, "workspace-inspect-ru");

    // Plugins page: list step
    ui.set_section(8);
    {
        let p = ui.global::<PluginsState>();
        p.set_step(0);
        p.set_title("Плагины".into());
        p.set_intro("Операции установленных плагинов, доступные в ручном окне.".into());
        p.set_open_label("Открыть".into());
        p.set_refresh_label("Обновить".into());
        p.set_groups(ModelRc::new(VecModel::from(vec![PluginGroupRow {
            heading: "Плагин kz.acme.market, 1.2.0".into(),
            name_caption: "Плагин называет себя:".into(),
            name: "Маркет".into(),
            operations: ModelRc::new(VecModel::from(vec![PluginOperationRow {
                heading: "Операция sign-cms".into(),
                key_line: "Применяет закрытый ключ".into(),
                label_caption: "Плагин называет операцию:".into(),
                label: "Подписать накладную".into(),
                open_label: "Открыть sign-cms".into(),
                can_open: true,
            }])),
        }])));
    }
    save(&last, 920, 600, "workspace-plugins-list-ru");

    // Plugins page: consent step
    {
        let p = ui.global::<PluginsState>();
        p.set_step(3);
        p.set_title("Подтверждение операции плагина".into());
        p.set_c_lead("Проверьте сведения хоста перед подтверждением применения ключа.".into());
        p.set_c_trusted(strings(&[
            "Плагин: kz.acme.market 1.2.0",
            "Операция: sign-cms (CMS подпись, отсоединённая)",
        ]));
        p.set_c_key_heading("Ключ и сертификат".into());
        p.set_c_key_lines(strings(&["Владелец: ТЕСТОВ ТЕСТ · ИИН 123456789011"]));
        p.set_c_fingerprint_caption("Отпечаток сертификата (SHA-256)".into());
        p.set_c_fingerprint("7a3f91c200112233445566778899aabb".into());
        p.set_c_file_lines(strings(&["Файл: contract-2026.pdf (128.4 КиБ)"]));
        p.set_c_file_sha_caption("SHA-256 документа".into());
        p.set_c_file_sha("9f86d081884c7d659a2feaa0c55ad015".into());
        p.set_c_package_caption("SHA-256 пакета плагина".into());
        p.set_c_package_sha("04040404040404040404040404040404".into());
        p.set_c_ttl("Разрешение действует один раз и истекает через 120 с.".into());
        p.set_c_trust_note("Слова самого плагина показаны ниже в отдельной рамке.".into());
        p.set_c_frame_name_caption("Плагин называет себя:".into());
        p.set_c_frame_name("Маркет".into());
        p.set_c_frame_caption("Плагин называет операцию:".into());
        p.set_c_frame_label("Подписать накладную".into());
        p.set_c_frame_lines(strings(&[]));
        p.set_confirm_label("Подтвердить sign-cms".into());
        p.set_confirm_enabled(true);
        p.set_cancel_label("Отмена".into());
    }
    save(&last, 920, 640, "workspace-plugins-consent-ru");

    ui.hide().unwrap();
}

/// Renders the current window without resizing it (so an open `PopupWindow` stays open).
fn save_as_is(last: &Last, width: u32, height: u32, name: &str) {
    use slint::platform::WindowAdapter as _;

    let window = last.borrow().clone().expect("a window");
    assert_eq!(
        window.size(),
        PhysicalSize::new(width, height),
        "screenshot {name}: window must already be sized to {width}x{height} before save_as_is"
    );
    slint::platform::update_timers_and_animations();
    let mut pixels = vec![Rgb8Pixel::default(); (width * height) as usize];
    window.request_redraw();
    window.draw_if_needed(|renderer| {
        renderer.render(&mut pixels, width as usize);
    });
    write_png(&pixels, width, height, name);
}

/// Dark-mode, popup, mkcert, expanded-settings, and busy-workspace screenshots verifying every
/// visual/layout/dark-mode fix across the dialogs and tools window.
///
/// `cargo test -p oncl-ui --lib dark_and_popup_screenshots -- --ignored --test-threads=1`
#[test]
#[ignore = "writes screenshots to target/screenshots"]
fn dark_and_popup_screenshots() {
    use crate::ui::{
        AboutWindow, Palette, RecentStoreRow, StorageDialog, StorageRow, TlsWizardWindow,
        WorkspaceWindow,
    };
    use slint::private_unstable_api::re_exports::ColorScheme;
    use slint::{ModelRc, SharedString, StandardListViewItem, VecModel};

    std::fs::create_dir_all(out_dir()).unwrap();
    let last = offscreen::install();

    // 1 & 2. StorageDialog in Dark mode + AboutSlint popup open.
    {
        let ui = StorageDialog::new().unwrap();
        ui.global::<Palette>().set_color_scheme(ColorScheme::Dark);
        select_language(Locale::Ru);
        ui.set_origin("https://esf.gov.kz".into());
        ui.set_authenticate(false);
        ui.set_storages(ModelRc::new(VecModel::from(vec![
            StorageRow {
                label: "PKCS12 (файл ключа)".into(),
                supported: true,
                token: false,
            },
            StorageRow {
                label: "Kaztoken".into(),
                supported: false,
                token: true,
            },
        ])));
        ui.set_selected(0);
        ui.set_path("keys/GOST512_test.p12".into());
        ui.show().unwrap();
        save(&last, 520, 480, "dark-storage-sign");

        ui.invoke_open_about();
        save_as_is(&last, 520, 480, "dark-storage-about-popup");
        ui.hide().unwrap();
    }

    // 3. KeyDialog with revoked key in Dark mode.
    {
        let info = |serial: &str| CertInfo {
            subject_cn: Some("ТЕСТОВ ТЕСТ".to_owned()),
            iin: Some("123456789011".to_owned()),
            bin: None,
            organization: None,
            serial_hex: serial.to_owned(),
            not_before: datetime!(2026-03-01 12:00 UTC),
            not_after: datetime!(2027-03-01 12:00 UTC),
            ext_key_usages: BTreeSet::new(),
            key_usage: KeyUsageBits::default(),
            signature_alg_oid: "1.2.398.3.10.1.1.2.3.2".to_owned(),
            spki_alg_oid: "1.2.398.3.10.1.1.2.3.2".to_owned(),
            ocsp_no_check: false,
        };
        let p = KeyPrompt::new(
            "https://idp.egov.kz".to_owned(),
            Locale::Ru,
            Action::Authenticate,
            [("auth", info("4105a0")), ("old", info("39c1f2"))]
                .map(|(alias, info)| (alias.to_owned(), info)),
            LiveAvailability::settled(vec![
                Availability::Enabled,
                Availability::Revoked {
                    time: datetime!(2026-10-20 09:30 UTC),
                },
            ]),
        );
        let ui = KeyDialog::new().unwrap();
        ui.global::<Palette>().set_color_scheme(ColorScheme::Dark);
        select_language(Locale::Ru);
        fill_keys(&ui, &p);
        ui.show().unwrap();
        save(&last, 560, 420, "dark-keys-revoked");
        ui.hide().unwrap();
    }

    // 4 & 5. WorkspaceWindow Overview + Busy ProgressIndicator in Dark mode.
    {
        let ui = WorkspaceWindow::new().unwrap();
        ui.global::<Palette>().set_color_scheme(ColorScheme::Dark);
        select_language(Locale::Ru);
        ui.set_section(0);
        ui.set_status_kind(0);
        ui.set_status_text("Готово".into());
        ui.show().unwrap();
        save(&last, 920, 600, "dark-workspace-overview");

        ui.set_busy(true);
        ui.set_status_kind(1);
        ui.set_status_text("Вычисление хэша файла… 45%".into());
        ui.set_progress(0.45);
        save(&last, 920, 600, "dark-workspace-busy");
        ui.hide().unwrap();
    }

    // 6. TlsWizardWindow Source tab with mkcert (source: 1) in Dark mode.
    {
        let ui = TlsWizardWindow::new().unwrap();
        ui.global::<Palette>().set_color_scheme(ColorScheme::Dark);
        select_language(Locale::Ru);
        ui.set_tab(1);
        ui.set_source(1);
        ui.set_mkcert_found(true);
        ui.set_mkcert_text("Корневой сертификат mkcert найден: mkcert/rootCA.pem".into());
        ui.set_mkcert_consent(true);
        ui.show().unwrap();
        save(&last, 760, 640, "dark-tls-mkcert");
        ui.hide().unwrap();
    }

    // 7. SettingsWindow with Advanced expanded in Kazakh at min-width 480px in Dark mode.
    {
        let services = SettingsServices {
            settings_path: out_dir().join("settings.json"),
            exe: std::env::current_exe().unwrap(),
            autostart: oncl_desktop::autostart::current_user().unwrap(),
            original: Box::new(Unavailable),
            extension: Box::new(Registered),
            updates: Box::new(settings_view::fakes::FakeUpdates {
                status: std::sync::Mutex::new(settings_view::UpdateStatus::UpToDate),
                found: settings_view::UpdateStatus::UpToDate,
            }),
        };
        let snapshot = services.load();
        let ui = SettingsWindow::new().unwrap();
        ui.global::<Palette>().set_color_scheme(ColorScheme::Dark);
        select_language(Locale::Kk);
        settings_view::show_snapshot(&ui, &snapshot, Locale::Kk);
        ui.set_can_disable_original(true);
        ui.set_can_restore_original(true);
        ui.set_advanced_open(true);
        ui.show().unwrap();
        save(&last, 480, 1280, "dark-settings-expanded");
        ui.hide().unwrap();
    }

    // 8. AboutWindow Tab 0 in Dark mode (verifying 200x120 AboutSlint without clipping).
    {
        let ui = AboutWindow::new().unwrap();
        ui.global::<Palette>().set_color_scheme(ColorScheme::Dark);
        select_language(Locale::Ru);
        ui.set_tab(0);
        ui.set_version(env!("CARGO_PKG_VERSION").into());
        ui.set_commit("0123456789ab".into());
        ui.set_repository(env!("CARGO_PKG_REPOSITORY").into());
        ui.set_chat("https://t.me/openncalayer".into());
        ui.set_bundles(ModelRc::new(VecModel::from(vec![
            StandardListViewItem::from(SharedString::from("org.apache.felix.framework 7.0.3")),
        ])));
        ui.show().unwrap();
        save(&last, 760, 640, "dark-about-program");
        ui.hide().unwrap();
    }

    // 9. Light-mode StorageDialog in authenticate mode with AboutSlint popup open.
    {
        let ui = StorageDialog::new().unwrap();
        ui.global::<Palette>().set_color_scheme(ColorScheme::Light);
        select_language(Locale::Ru);
        ui.set_origin("https://idp.egov.kz".into());
        ui.set_authenticate(true);
        ui.set_storages(ModelRc::new(VecModel::from(vec![
            StorageRow {
                label: "PKCS12 (файл ключа)".into(),
                supported: true,
                token: false,
            },
            StorageRow {
                label: "Kaztoken".into(),
                supported: false,
                token: true,
            },
        ])));
        ui.set_selected(0);
        ui.set_path("keys/GOST512_auth_test.p12".into());
        ui.show().unwrap();
        // Lay out at the target size before opening the popup so `PopupWindow` binds to it.
        let window = last.borrow().clone().expect("a window");
        window.set_size(PhysicalSize::new(520, 480));
        slint::platform::update_timers_and_animations();
        let mut scratch = vec![Rgb8Pixel::default(); 520 * 480];
        window.request_redraw();
        window.draw_if_needed(|renderer| {
            renderer.render(&mut scratch, 520);
        });

        ui.invoke_open_about();
        save_as_is(&last, 520, 480, "light-storage-auth-about-popup");
        ui.hide().unwrap();
    }

    // 10 & 11. StorageDialog with 5 long-label recent stores and an active error callout
    // in both Light and Dark themes to catch elision and overflow regressions.
    for (scheme, name) in [
        (ColorScheme::Light, "storage-recent-long-light"),
        (ColorScheme::Dark, "dark-storage-recent-long"),
    ] {
        let ui = StorageDialog::new().unwrap();
        ui.global::<Palette>().set_color_scheme(scheme);
        select_language(Locale::Ru);
        ui.set_origin("https://esf.gov.kz".into());
        ui.set_authenticate(false);
        ui.set_storages(ModelRc::new(VecModel::from(vec![
            StorageRow {
                label: "Файл PKCS#12 (.p12, .pfx)".into(),
                supported: true,
                token: false,
            },
            StorageRow {
                label: "Файл Java KeyStore (.jks)".into(),
                supported: true,
                token: false,
            },
            StorageRow {
                label: "Kaztoken".into(),
                supported: false,
                token: true,
            },
        ])));
        ui.set_selected(0);
        ui.set_path(
            "keys/organizations/very_long_organization_name_2026_gost512_signing_primary.p12"
                .into(),
        );
        ui.set_can_remove_recent(true);
        ui.set_recent_stores(ModelRc::new(VecModel::from(vec![
            RecentStoreRow {
                title: "АБДУРАХМАНОВ МУХАММЕД-АЛИ КОНСТАНТИНОВИЧ".into(),
                subtitle: "ТОО «Научно-Производственное Объединение Информационных Систем и Цифровых Технологий Казахстан» · 01.03.2026 – 01.03.2027".into(),
                path: "keys/organizations/very_long_organization_name_2026_gost512_signing_primary.p12".into(),
            },
            RecentStoreRow {
                title: "КАСЫМЖОМАРТОВА АЙГЕРИМ БАКЫТЖАНОВНА".into(),
                subtitle: "АО «Республиканский Центр Электронного Документооборота и Удостоверяющих Сервисов» · 15.01.2026 – 15.01.2027".into(),
                path: "keys/organizations/central_accounting_department_archive_2026_gost512_auth.p12".into(),
            },
            RecentStoreRow {
                title: "ТЕСТОВ ТЕСТ ТЕСТОВИЧ (ЛИЧНЫЙ КЛЮЧ ПОДПИСИ)".into(),
                subtitle: "keys/personal/backup_copies/very_long_personal_qualified_signature_key_2026.p12 · 10.02.2026 – 10.02.2027".into(),
                path: "keys/personal/backup_copies/very_long_personal_qualified_signature_key_2026.p12".into(),
            },
            RecentStoreRow {
                title: "СУЛЕЙМЕНОВ ДАУЛЕТХАН ЕРМЕКОВИЧ".into(),
                subtitle: "Филиал ТОО «Международная Логистическая и Торговая Компания Север-Юг» в г. Алматы · 20.04.2026 – 20.04.2027".into(),
                path: "keys/branches/regional_office_almaty_procurement_portal_key_store_2026.p12".into(),
            },
            RecentStoreRow {
                title: "keys/legacy/external_reporting_system_multi_certificate_container_2026.jks".into(),
                subtitle: "keys/legacy/external_reporting_system_multi_certificate_container_2026.jks".into(),
                path: "keys/legacy/external_reporting_system_multi_certificate_container_2026.jks".into(),
            },
        ])));
        ui.set_error(
            "Неверный пароль или повреждённый файл хранилища ключей: проверьте раскладку клавиатуры, Caps Lock и повторите попытку."
                .into(),
        );
        ui.show().unwrap();
        save(&last, 520, 780, name);
        assert!(
            ui.get_actions_reachable(),
            "{name}: footer actions pushed out of window"
        );
        assert!(
            ui.get_banner_visible(),
            "{name}: pinned request banner pushed out of window"
        );
        ui.hide().unwrap();
    }

    select_language(Locale::En);
}

#[test]
#[should_panic(expected = "screenshot empty-test rendered blank/uniform")]
fn assert_non_blank_rejects_empty_buffer() {
    assert_non_blank(&[], "empty-test");
}

#[test]
#[should_panic(expected = "screenshot solid-test rendered blank/uniform")]
fn assert_non_blank_rejects_uniform_buffer() {
    let solid = vec![Rgb8Pixel::new(24, 30, 38); 64];
    assert_non_blank(&solid, "solid-test");
}

#[test]
#[should_panic(
    expected = "screenshot isoluminant-test rendered blank/uniform: zero luminance variance"
)]
fn assert_non_blank_rejects_isoluminant_colors() {
    // 2126*100 + 7152*100 + 722*100 == 2126*52 + 7152*107 + 722*172 == 1_000_000.
    let pixels = vec![Rgb8Pixel::new(100, 100, 100), Rgb8Pixel::new(52, 107, 172)];
    assert_non_blank(&pixels, "isoluminant-test");
}

#[test]
fn assert_non_blank_accepts_varied_pixels() {
    let pixels = vec![
        Rgb8Pixel::new(19, 23, 29),
        Rgb8Pixel::new(240, 244, 248),
        Rgb8Pixel::new(15, 82, 186),
    ];
    assert_non_blank(&pixels, "varied-test");
}
