//! End-to-end WASM integration tests for AdES signing (`"cades"`, `"xades"`, `"pades"`) in
//! `kz.gov.pki.knca.basics` / `PKIExtras.sign`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use oncl_builtin_tests::basics::{Basics, MODULE_NAME};
use oncl_builtin_tests::scripted::{MemoryRecentPath, ScriptedPrompter, Step};
use oncl_flows::Availability;
use oncl_pdf::PdfLimits;
use oncl_pki::cert::Certificate;
use oncl_pki::cms::ades::{AdesServices, ValidationMaterial};
use oncl_pki::evidence::{AdesLevel, EvidenceLimits};
use oncl_pki::http::deadline::{DeadlineTransport, NetworkPolicy};
use oncl_pki::http::{
    HttpError, HttpReply, HttpRequest, HttpTransport, ProtocolTarget, RedirectPolicy,
    ResponseBudget, ScopedHttpReply,
};
use oncl_pki::io::{Source, TemporaryStore};
use oncl_pki::key::SigAlg;
use oncl_pki::pkcs12::{KeyEntry, load};
use oncl_pki::pkix::CaSet;
use oncl_pki::resource::{
    OperationControl, ProcessingError, Progress, ResourceLimits, ResourceScope, SharedBudget,
};
use oncl_pki::validation::{ValidationContext, ValidationPolicy, Verdict};
use oncl_pki::{crl, ocsp};
use oncl_pki_testing::{MockCrl, MockOcsp, MockTsa, RouteTransport, TestCertSpec, issue_cert};
use oncl_protocol::{AddInfo, Module};
use oncl_testkit::{read, synthetic, synthetic_cert};
use oncl_xml::XmlVerifyProfile;
use serde_json::{Value, json};
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use time::macros::datetime;

const NOW: OffsetDateTime = datetime!(2026-11-03 12:00 UTC);
const ADES_ALLOWED_ALGS: &[SigAlg] = &[SigAlg::RsaSha256, SigAlg::Gost2004, SigAlg::Gost2015_512];

fn fixed_clock() -> OffsetDateTime {
    NOW
}

fn load_entry(name: &str) -> KeyEntry {
    let key = synthetic(name);
    load(&read(&key.path), &key.password).unwrap().remove(0)
}

fn minimal_pdf() -> Vec<u8> {
    padded_pdf(0)
}

fn padded_pdf(min_bytes: usize) -> Vec<u8> {
    let mut pdf = b"%PDF-1.7\n".to_vec();
    while pdf.len() < min_bytes {
        pdf.extend_from_slice(
            b"% 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
        );
    }
    let o1 = pdf.len();
    pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    let o2 = pdf.len();
    pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
    let o3 = pdf.len();
    pdf.extend_from_slice(
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n",
    );
    let xref = pdf.len();
    pdf.extend_from_slice(b"xref\n0 4\n");
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    pdf.extend_from_slice(format!("{o1:010} 00000 n \n").as_bytes());
    pdf.extend_from_slice(format!("{o2:010} 00000 n \n").as_bytes());
    pdf.extend_from_slice(format!("{o3:010} 00000 n \n").as_bytes());
    pdf.extend_from_slice(
        format!("trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
    );
    pdf
}

struct Unattended;

impl OperationControl for Unattended {
    fn checkpoint(&self, _: Progress) -> Result<(), ProcessingError> {
        Ok(())
    }
}

/// Bridges `RouteTransport` with `DeadlineTransport` when `NetworkPolicy` carries no static IP
/// pins for synthetic DNS hostnames.
struct UnpinnedHttp<'a>(&'a dyn HttpTransport);

impl HttpTransport for UnpinnedHttp<'_> {
    fn send(&self, request: &HttpRequest<'_>) -> Result<HttpReply, HttpError> {
        self.0.send(request)
    }

    fn send_pinned(
        &self,
        request: &HttpRequest<'_>,
        pins: &[SocketAddr],
    ) -> Result<HttpReply, HttpError> {
        if pins.is_empty() {
            self.0.send(request)
        } else {
            self.0.send_pinned(request, pins)
        }
    }

    fn send_scoped<'a>(
        &'a self,
        request: &HttpRequest<'_>,
    ) -> Result<ScopedHttpReply<'a>, HttpError> {
        self.0.send_scoped(request)
    }

    fn send_scoped_with<'a>(
        &'a self,
        request: &HttpRequest<'_>,
        budget: ResponseBudget<'a>,
    ) -> Result<ScopedHttpReply<'a>, HttpError> {
        self.0.send_scoped_with(request, budget)
    }

    fn send_pinned_scoped<'a>(
        &'a self,
        request: &HttpRequest<'_>,
        pins: &[SocketAddr],
        budget: ResponseBudget<'a>,
    ) -> Result<ScopedHttpReply<'a>, HttpError> {
        if pins.is_empty() {
            self.0.send_scoped_with(request, budget)
        } else {
            self.0.send_pinned_scoped(request, pins, budget)
        }
    }

    fn redirect_policy(&self) -> RedirectPolicy {
        self.0.redirect_policy()
    }

    fn send_protocol(
        &self,
        request: &HttpRequest<'_>,
        target: &ProtocolTarget<'_>,
    ) -> Result<HttpReply, HttpError> {
        self.0.send_protocol(request, target)
    }

    fn send_pinned_protocol(
        &self,
        request: &HttpRequest<'_>,
        target: &ProtocolTarget<'_>,
        pins: &[SocketAddr],
    ) -> Result<HttpReply, HttpError> {
        if pins.is_empty() {
            self.0.send_protocol(request, target)
        } else {
            self.0.send_pinned_protocol(request, target, pins)
        }
    }

    fn send_protocol_scoped<'a>(
        &'a self,
        request: &HttpRequest<'_>,
        target: &ProtocolTarget<'_>,
    ) -> Result<ScopedHttpReply<'a>, HttpError> {
        self.0.send_protocol_scoped(request, target)
    }

    fn send_protocol_scoped_with<'a>(
        &'a self,
        request: &HttpRequest<'_>,
        target: &ProtocolTarget<'_>,
        budget: ResponseBudget<'a>,
    ) -> Result<ScopedHttpReply<'a>, HttpError> {
        self.0.send_protocol_scoped_with(request, target, budget)
    }

    fn send_pinned_protocol_scoped<'a>(
        &'a self,
        request: &HttpRequest<'_>,
        target: &ProtocolTarget<'_>,
        pins: &[SocketAddr],
        budget: ResponseBudget<'a>,
    ) -> Result<ScopedHttpReply<'a>, HttpError> {
        if pins.is_empty() {
            self.0.send_protocol_scoped_with(request, target, budget)
        } else {
            self.0
                .send_pinned_protocol_scoped(request, target, pins, budget)
        }
    }

    fn resource_scope(&self) -> Option<&ResourceScope> {
        self.0.resource_scope()
    }

    fn resource_failure(&self, error: ProcessingError) -> HttpError {
        self.0.resource_failure(error)
    }
}

fn resource_scope() -> ResourceScope {
    let limits = ResourceLimits::default();
    let budget = SharedBudget::new(limits.clone()).unwrap();
    Arc::new(budget)
        .begin(limits, Arc::new(Unattended))
        .unwrap()
}

fn evidence_limits() -> EvidenceLimits {
    EvidenceLimits {
        max_items: 256,
        max_bytes: 16 * 1024 * 1024,
        max_item_bytes: 1024 * 1024,
        max_crl_bytes: 32 * 1024 * 1024,
        max_crl_item_bytes: 32 * 1024 * 1024,
        max_total_bytes: 48 * 1024 * 1024,
        max_chain_len: 16,
        max_proofs: 16,
        max_coverage_parts: 65536,
        max_coverage_bytes: ResourceLimits::default().output_bytes,
    }
}

struct AdesFixture {
    http: Arc<dyn HttpTransport>,
    cas: Arc<CaSet>,
    anchors: CaSet,
    intermediates: Vec<Certificate>,
    signer_cert: Certificate,
}

impl AdesFixture {
    fn new() -> Self {
        let root = load_entry("root-gost2015.key");
        let inter = load_entry("inter-gost2015.key");
        let signer = load_entry("inter-user-gost2015-sign");
        let mut tsa_entry = load_entry("tsa-gost2015");
        let signer_crl_urls = crl::crl_urls(&signer.cert);
        let inter_crl_urls = crl::crl_urls(&inter.cert);
        if crl::crl_urls(&tsa_entry.cert).is_empty() && ocsp::ocsp_url(&tsa_entry.cert).is_none() {
            let mut spec = TestCertSpec::from_cert(&tsa_entry.cert);
            if let Some(cdp) = inter
                .cert
                .tbs_certificate()
                .extensions()
                .into_iter()
                .flatten()
                .find(|e| e.extn_id.to_string() == "2.5.29.31")
            {
                spec.extensions.push(cdp.clone());
            }
            tsa_entry.cert = issue_cert(&root, spec);
        }
        let ocsp_entry = load_entry("ocsp-gost2015");

        let ocsp_svc = Arc::new(MockOcsp::new(ocsp_entry).with_now(NOW));
        let inter_crl = Arc::new(
            MockCrl::new(inter.clone())
                .with_this_update(NOW - time::Duration::MINUTE)
                .next_update(Some(NOW + time::Duration::HOUR)),
        );
        let root_crl = Arc::new(
            MockCrl::new(root.clone())
                .with_this_update(NOW - time::Duration::MINUTE)
                .next_update(Some(NOW + time::Duration::HOUR)),
        );
        let tsa = Arc::new(MockTsa::new(tsa_entry.clone()).with_gen_time(NOW));

        let mut routes: Vec<(String, Arc<dyn HttpTransport>)> = Vec::new();
        if let Some(url) = ocsp::ocsp_url(&signer.cert) {
            routes.push((url, Arc::clone(&ocsp_svc) as Arc<dyn HttpTransport>));
        }
        routes.push((
            "http://ocsp.pki.gov.kz".to_owned(),
            Arc::clone(&ocsp_svc) as Arc<dyn HttpTransport>,
        ));
        for url in signer_crl_urls {
            routes.push((url, Arc::clone(&inter_crl) as Arc<dyn HttpTransport>));
        }
        for url in inter_crl_urls {
            routes.push((url, Arc::clone(&root_crl) as Arc<dyn HttpTransport>));
        }
        for url in crl::crl_urls(&tsa_entry.cert) {
            routes.push((url, Arc::clone(&root_crl) as Arc<dyn HttpTransport>));
        }
        routes.push(("http://tsp.pki.gov.kz".to_owned(), tsa));

        let http: Arc<dyn HttpTransport> = Arc::new(RouteTransport::new(routes));
        let cas = Arc::new(CaSet::new(vec![root.cert.clone(), inter.cert.clone()]));
        Self {
            http,
            cas,
            anchors: CaSet::new(vec![root.cert]),
            intermediates: vec![inter.cert],
            signer_cert: signer.cert,
        }
    }

    fn basics(&self, steps: Vec<Step>) -> (Basics, Arc<ScriptedPrompter>) {
        let prompter = Arc::new(ScriptedPrompter::new(steps));
        let basics = Basics::new(
            prompter.clone(),
            Arc::new(MemoryRecentPath::new(None)),
            Arc::clone(&self.http),
        )
        .with_clock(fixed_clock)
        .with_cas(Arc::clone(&self.cas));
        (basics, prompter)
    }

    fn verify_network(&self) -> NetworkPolicy {
        let mut urls: Vec<String> = vec![
            "http://tsp.pki.gov.kz".to_owned(),
            "http://ocsp.pki.gov.kz".to_owned(),
            "http://crl.pki.gov.kz".to_owned(),
        ];
        for cert in self
            .anchors
            .certs()
            .iter()
            .chain(&self.intermediates)
            .chain(std::iter::once(&self.signer_cert))
        {
            if let Some(u) = ocsp::ocsp_url(cert) {
                urls.push(u);
            }
            urls.extend(crl::crl_urls(cert));
        }
        NetworkPolicy::only_endpoints(&urls).unwrap()
    }
}

fn sign_steps(store: &str) -> Vec<Step> {
    let key = synthetic(store);
    vec![
        Step::Storage {
            path: key.path,
            password: key.password,
        },
        Step::Key(0),
    ]
}

fn synthetic_chain() -> Value {
    json!([
        STANDARD.encode(synthetic_cert("inter-gost2015")),
        STANDARD.encode(synthetic_cert("root-gost2015")),
    ])
}

fn call_sign(basics: &Basics, format: &str, data: Value, signing_params: Value) -> Value {
    let request = json!({
        "module": MODULE_NAME,
        "method": "sign",
        "args": {
            "format": format,
            "data": data,
            "signingParams": signing_params,
            "signerParams": {
                "extKeyUsageOids": [],
                "chain": synthetic_chain(),
            },
        },
    })
    .to_string();
    let reply = basics.process(
        &request,
        &AddInfo {
            origin: Some("https://ades.example.kz".to_owned()),
            ..AddInfo::default()
        },
    );
    serde_json::from_str(reply.text().expect("text reply")).unwrap()
}

fn verify_cades(
    fixture: &AdesFixture,
    der: &[u8],
    detached_payload: Option<&[u8]>,
    expected: AdesLevel,
) {
    let temp = TemporaryStore::new(&std::env::temp_dir()).unwrap();
    let network = fixture.verify_network();
    let scope = resource_scope();
    let adapter = UnpinnedHttp(fixture.http.as_ref());
    let transport = DeadlineTransport::new(&adapter, &network, &scope);
    let validation = ValidationContext {
        policy: ValidationPolicy::StrictOnline,
        now: NOW,
        anchors: &fixture.anchors,
        intermediates: &fixture.intermediates,
        http: &transport,
    };
    let services = AdesServices {
        validation: &validation,
        network: &network,
        temporary: &temp,
        limits: evidence_limits(),
        tsa: None,
        material: ValidationMaterial {
            certificates: &[],
            ocsp: &[],
            crls: &[],
        },
        host_clock: None,
    };
    let mut der_cursor = Cursor::new(der);
    let mut payload_cursor = detached_payload.map(Cursor::new);
    let detached_src = payload_cursor
        .as_mut()
        .map(|c| Source::sequential(c, Some(detached_payload.unwrap().len() as u64)));
    let report = oncl_pki::cms::ades::verify(
        expected,
        Source::sequential(&mut der_cursor, Some(der.len() as u64)),
        detached_src,
        &services,
        ADES_ALLOWED_ALGS,
        &scope,
    )
    .unwrap();
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(report.level(), Some(expected));
}

fn verify_xades(fixture: &AdesFixture, xml: &[u8], expected: AdesLevel) -> usize {
    let temp = TemporaryStore::new(&std::env::temp_dir()).unwrap();
    let network = fixture.verify_network();
    let mut scope = resource_scope();
    let adapter = UnpinnedHttp(fixture.http.as_ref());
    let transport = DeadlineTransport::new(&adapter, &network, &scope);
    let validation = ValidationContext {
        policy: ValidationPolicy::StrictOnline,
        now: NOW,
        anchors: &fixture.anchors,
        intermediates: &fixture.intermediates,
        http: &transport,
    };
    let profile = XmlVerifyProfile {
        required_level: Some(expected),
        allowed_signature_algorithms: ADES_ALLOWED_ALGS,
        evidence_limits: Some(evidence_limits()),
        ..Default::default()
    };
    let mut cursor = Cursor::new(xml);
    let report = oncl_xml::verify_source(
        Source::sequential(&mut cursor, Some(xml.len() as u64)),
        &profile,
        &temp,
        &validation,
        &network,
        &mut scope,
    )
    .unwrap();
    assert_eq!(report.validation.verdict, Verdict::Valid);
    assert_eq!(report.minimum_level(), Some(expected));
    report.signatures().len()
}

fn verify_pades(fixture: &AdesFixture, pdf: &[u8], expected: AdesLevel) {
    let temp = TemporaryStore::new(&std::env::temp_dir()).unwrap();
    let network = fixture.verify_network();
    let mut scope = resource_scope();
    let adapter = UnpinnedHttp(fixture.http.as_ref());
    let transport = DeadlineTransport::new(&adapter, &network, &scope);
    let validation = ValidationContext {
        policy: ValidationPolicy::StrictOnline,
        now: NOW,
        anchors: &fixture.anchors,
        intermediates: &fixture.intermediates,
        http: &transport,
    };
    let services = AdesServices {
        validation: &validation,
        network: &network,
        temporary: &temp,
        limits: evidence_limits(),
        tsa: None,
        material: ValidationMaterial {
            certificates: &[],
            ocsp: &[],
            crls: &[],
        },
        host_clock: None,
    };
    let mut cursor = Cursor::new(pdf);
    let report = oncl_pdf::ades::verify(
        expected,
        Source::sequential(&mut cursor, Some(pdf.len() as u64)),
        &PdfLimits::default(),
        &services,
        ADES_ALLOWED_ALGS,
        &mut scope,
    )
    .unwrap();
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(report.level(), Some(expected));
}

#[test]
fn cades_all_levels_enveloping_and_detached() {
    let fixture = AdesFixture::new();
    let payload = "Hello CAdES AdES payload";

    for (level_str, expected) in [
        ("B", AdesLevel::B),
        ("T", AdesLevel::T),
        ("LT", AdesLevel::Lt),
        ("LTA", AdesLevel::Lta),
    ] {
        // Enveloping (default detached = false).
        let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
        let r = call_sign(&b, "cades", json!(payload), json!({ "level": level_str }));
        assert_eq!(r["status"], true, "CAdES {level_str}: {r}");
        let results = r["body"]["result"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        let b64 = results[0].as_str().unwrap();
        assert!(
            !b64.starts_with("-----BEGIN"),
            "CAdES output must be Base64 DER, not PEM"
        );
        let der = STANDARD.decode(b64).expect("valid Base64 DER");
        verify_cades(&fixture, &der, None, expected);
    }

    // Detached B with `decode: true`.
    let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
    let raw_bytes = b"binary detached payload";
    let r = call_sign(
        &b,
        "cades",
        json!(STANDARD.encode(raw_bytes)),
        json!({ "level": "b", "detached": true, "decode": true }),
    );
    assert_eq!(r["status"], true, "{r}");
    let b64 = r["body"]["result"][0].as_str().unwrap();
    assert!(!b64.starts_with("-----BEGIN"));
    let der = STANDARD.decode(b64).expect("valid Base64 DER");
    verify_cades(&fixture, &der, Some(raw_bytes), AdesLevel::B);
}

#[test]
fn xades_all_levels_and_multi_signable() {
    let fixture = AdesFixture::new();
    let xml = "<doc><item>Hello XAdES</item></doc>";

    let mut signed_single = String::new();
    for (level_str, expected) in [
        ("B", AdesLevel::B),
        ("T", AdesLevel::T),
        ("LT", AdesLevel::Lt),
        ("LTA", AdesLevel::Lta),
    ] {
        let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
        let r = call_sign(&b, "xades", json!(xml), json!({ "level": level_str }));
        assert_eq!(r["status"], true, "XAdES {level_str}: {r}");
        let results = r["body"]["result"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        let out = results[0].as_str().unwrap();
        assert!(out.contains("QualifyingProperties"));
        assert_eq!(verify_xades(&fixture, out.as_bytes(), expected), 1);
        if level_str == "B" {
            signed_single = out.to_owned();
        }
    }

    // Re-signing already signed XML with multiSignable: false -> ALREADY_SIGNED.
    let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
    let r = call_sign(
        &b,
        "xades",
        json!(signed_single),
        json!({ "level": "B", "multiSignable": false }),
    );
    assert_eq!(r["status"], false, "{r}");
    assert_eq!(r["code"], "ALREADY_SIGNED", "{r}");

    // Re-signing non-multi-signable XML with multiSignable: true -> NOT_MULTI_SIGNABLE.
    let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
    let r = call_sign(
        &b,
        "xades",
        json!(signed_single),
        json!({ "level": "B", "multiSignable": true }),
    );
    assert_eq!(r["status"], false, "{r}");
    assert_eq!(r["code"], "NOT_MULTI_SIGNABLE", "{r}");

    // Sequential whole-document XAdES co-signing with multiSignable: true:
    // sign plain XML with multiSignable: true, then sign that exact output again with
    // multiSignable: true, and verify both signatures validate.
    let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
    let r_first = call_sign(
        &b,
        "xades",
        json!(xml),
        json!({ "level": "B", "multiSignable": true }),
    );
    assert_eq!(r_first["status"], true, "{r_first}");
    let signed_multi_1 = r_first["body"]["result"][0].as_str().unwrap().to_owned();
    assert_eq!(
        verify_xades(&fixture, signed_multi_1.as_bytes(), AdesLevel::B),
        1
    );

    // Re-signing a multi-signable document with multiSignable: false -> ALREADY_SIGNED.
    let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
    let r_refused = call_sign(
        &b,
        "xades",
        json!(signed_multi_1),
        json!({ "level": "B", "multiSignable": false }),
    );
    assert_eq!(r_refused["status"], false, "{r_refused}");
    assert_eq!(r_refused["code"], "ALREADY_SIGNED", "{r_refused}");

    // Second sequential whole-document co-signature on `signed_multi_1` succeeds and both
    // signatures validate with `oncl_xml::verify_source`.
    let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
    let r_cosigned = call_sign(
        &b,
        "xades",
        json!(signed_multi_1),
        json!({ "level": "B", "multiSignable": true }),
    );
    assert_eq!(r_cosigned["status"], true, "{r_cosigned}");
    let cosigned = r_cosigned["body"]["result"][0].as_str().unwrap();
    assert_eq!(verify_xades(&fixture, cosigned.as_bytes(), AdesLevel::B), 2);
}

#[test]
fn pades_all_levels_options_and_validation() {
    let fixture = AdesFixture::new();
    let pdf_b64 = STANDARD.encode(minimal_pdf());

    // All 4 levels verify; decode is forced true even when omitted or false; Cyrillic reason is
    // encoded; all 3 placement values (and case-insensitive spelling) are accepted.
    let cases = [
        (
            "B",
            AdesLevel::B,
            json!({ "level": "B", "placement": "newPage" }),
        ),
        (
            "T",
            AdesLevel::T,
            json!({
                "level": "T",
                "decode": false,
                "reason": "Құжатқа қол қою / Подпись",
                "placement": "lastPage",
            }),
        ),
        (
            "LT",
            AdesLevel::Lt,
            json!({ "level": "LT", "placement": "lastPageForced" }),
        ),
        (
            "LTA",
            AdesLevel::Lta,
            json!({ "level": " lta ", "placement": " LASTPAGE " }),
        ),
    ];
    for (label, expected, params) in cases {
        let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
        let r = call_sign(&b, "pades", json!(pdf_b64), params);
        assert_eq!(r["status"], true, "PAdES {label}: {r}");
        let results = r["body"]["result"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        let signed_pdf = STANDARD
            .decode(results[0].as_str().unwrap())
            .expect("PAdES output is Base64 PDF");
        assert!(signed_pdf.starts_with(b"%PDF-"));
        if label == "T" {
            assert!(
                signed_pdf
                    .windows(b"/Reason <FEFF".len())
                    .any(|w| w == b"/Reason <FEFF"),
                "Cyrillic/Kazakh /Reason must be UTF-16BE hex encoded"
            );
        }
        verify_pades(&fixture, &signed_pdf, expected);
    }

    // Valid logo (including a > 16 KiB Base64 logo AND a > 16 KiB PDF data payload in the same
    // request, exercising selective `data::restore` in `guest.rs` with two large markers).
    let large_pdf_b64 = STANDARD.encode(padded_pdf(20_000));
    let large_logo_b64 = STANDARD.encode(vec![0x89u8; 20_000]);
    assert!(large_pdf_b64.len() > 16_384);
    assert!(large_logo_b64.len() > 16_384 && large_logo_b64.len() <= 200_000);
    let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
    let r = call_sign(
        &b,
        "pades",
        json!(large_pdf_b64),
        json!({ "logo": large_logo_b64 }),
    );
    assert_eq!(r["status"], true, "{r}");
    let signed_pdf = STANDARD
        .decode(r["body"]["result"][0].as_str().unwrap())
        .unwrap();
    verify_pades(&fixture, &signed_pdf, AdesLevel::B);

    // Invalid signingParams fail before any dialog.
    let check_invalid = |params: Value, expect_details: bool| {
        let (b, p) = fixture.basics(vec![]);
        let r = call_sign(&b, "pades", json!(pdf_b64), params);
        assert_eq!(r["status"], false, "{r}");
        assert_eq!(r["code"], "INVALID_SIGNING_PARAMS", "{r}");
        assert_eq!(r["message"], "Invalid signing parameters provided.", "{r}");
        assert_eq!(r.get("details").is_some(), expect_details, "{r}");
        assert!(p.storage_prompts().is_empty(), "no dialog before error");
    };
    // Oversized logo (> 200_000 chars) -> no details.
    check_invalid(json!({ "logo": "A".repeat(200_001) }), false);
    // Invalid Base64 logo -> IllegalArgumentException details.
    check_invalid(json!({ "logo": "not!base64" }), true);
    // Invalid placement -> no details.
    check_invalid(json!({ "placement": "firstPage" }), false);
    // Invalid level -> IllegalArgumentException details.
    check_invalid(json!({ "level": "UNKNOWN" }), true);

    // Invalid Base64 in PAdES `data` (since decode is forced true) -> SIGNING_FAILURE.
    let (b, p) = fixture.basics(vec![]);
    let r = call_sign(&b, "pades", json!("not!base64"), json!({}));
    assert_eq!(r["status"], false, "{r}");
    assert_eq!(r["code"], "SIGNING_FAILURE", "{r}");
    assert!(p.storage_prompts().is_empty());

    // Valid Base64 that is not a PDF -> FORMAT_FAILURE after key selection.
    let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
    let r = call_sign(&b, "pades", json!(STANDARD.encode(b"not a pdf")), json!({}));
    assert_eq!(r["status"], false, "{r}");
    assert_eq!(r["code"], "FORMAT_FAILURE", "{r}");
}

#[test]
fn ades_batch_and_single_data_always_return_array() {
    let fixture = AdesFixture::new();

    // Single string data -> 1-element array.
    let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
    let r = call_sign(&b, "cades", json!("single"), json!({}));
    assert_eq!(r["status"], true, "{r}");
    assert_eq!(r["body"]["result"].as_array().unwrap().len(), 1);

    // Batch CAdES -> 2-element array, each valid.
    let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
    let r = call_sign(&b, "cades", json!(["first", "second"]), json!({}));
    assert_eq!(r["status"], true, "{r}");
    let results = r["body"]["result"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    for item in results {
        let der = STANDARD.decode(item.as_str().unwrap()).unwrap();
        verify_cades(&fixture, &der, None, AdesLevel::B);
    }

    // Batch XAdES -> 2-element array, each valid.
    let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
    let r = call_sign(&b, "xades", json!(["<a/>", "<b/>"]), json!({}));
    assert_eq!(r["status"], true, "{r}");
    let results = r["body"]["result"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    for item in results {
        assert_eq!(
            verify_xades(&fixture, item.as_str().unwrap().as_bytes(), AdesLevel::B),
            1
        );
    }

    // Batch PAdES -> 2-element array, each valid.
    let pdf_b64 = STANDARD.encode(minimal_pdf());
    let (b, _) = fixture.basics(sign_steps("inter-user-gost2015-sign"));
    let r = call_sign(&b, "pades", json!([pdf_b64, pdf_b64]), json!({}));
    assert_eq!(r["status"], true, "{r}");
    let results = r["body"]["result"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    for item in results {
        let pdf = STANDARD.decode(item.as_str().unwrap()).unwrap();
        verify_pades(&fixture, &pdf, AdesLevel::B);
    }
}

#[test]
fn ades_allow_revoked_and_allow_expired_control_key_selection() {
    let fixture = AdesFixture::new();

    // Expired key is disabled/expired by default, enabled when allowExpired = true.
    let expired_key = synthetic("inter-expired-gost2015-sign");
    let (b, p) = fixture.basics(vec![
        Step::Storage {
            path: expired_key.path.clone(),
            password: expired_key.password.clone(),
        },
        Step::CancelKey,
    ]);
    let r = call_sign(&b, "cades", json!("x"), json!({}));
    assert_eq!(r, json!({ "body": {}, "status": true }));
    assert_eq!(
        p.key_prompts()[0].candidates[0].availability,
        Availability::Expired
    );

    let (b, p) = fixture.basics(vec![
        Step::Storage {
            path: expired_key.path,
            password: expired_key.password,
        },
        Step::CancelKey,
    ]);
    let r = call_sign(&b, "cades", json!("x"), json!({ "allowExpired": true }));
    assert_eq!(r, json!({ "body": {}, "status": true }));
    assert_eq!(
        p.key_prompts()[0].candidates[0].availability,
        Availability::Enabled
    );

    // Revoked key: OCSP marks it revoked unless allowRevoked = true.
    let revoked_key = synthetic("inter-revoked-gost2015-sign");
    let revoked_serial =
        oncl_pki::info::cert_info(&load_entry("inter-revoked-gost2015-sign").cert).serial_hex;
    let ocsp_revoked = Arc::new(
        MockOcsp::new(load_entry("ocsp-gost2015"))
            .with_now(NOW)
            .status(
                &revoked_serial,
                oncl_pki::ocsp::CertStatus::Revoked {
                    time: NOW - Duration::from_secs(3600),
                    reason: Some(1),
                },
            ),
    );
    let make_basics = |steps| {
        let prompter = Arc::new(ScriptedPrompter::new(steps));
        let b = Basics::new(
            prompter.clone(),
            Arc::new(MemoryRecentPath::new(None)),
            ocsp_revoked.clone(),
        )
        .with_clock(fixed_clock)
        .with_cas(Arc::clone(&fixture.cas));
        (b, prompter)
    };

    let (b, p) = make_basics(vec![
        Step::Storage {
            path: revoked_key.path.clone(),
            password: revoked_key.password.clone(),
        },
        Step::CancelKey,
    ]);
    let _ = call_sign(
        &b,
        "pades",
        json!(STANDARD.encode(minimal_pdf())),
        json!({}),
    );
    assert!(matches!(
        p.key_prompts()[0].candidates[0].availability,
        Availability::Revoked { .. }
    ));

    let (b, p) = make_basics(vec![
        Step::Storage {
            path: revoked_key.path,
            password: revoked_key.password,
        },
        Step::CancelKey,
    ]);
    let _ = call_sign(
        &b,
        "pades",
        json!(STANDARD.encode(minimal_pdf())),
        json!({ "allowRevoked": true }),
    );
    assert_eq!(
        p.key_prompts()[0].candidates[0].availability,
        Availability::Enabled
    );
}

#[test]
fn ades_offline_level_b_all_formats() {
    let fixture = AdesFixture::new();
    let offline_http: Arc<dyn HttpTransport> = Arc::new(RouteTransport::new(vec![]));
    let make_offline_basics = |steps| {
        let prompter = Arc::new(ScriptedPrompter::new(steps));
        Basics::new(
            prompter,
            Arc::new(MemoryRecentPath::new(None)),
            Arc::clone(&offline_http),
        )
        .with_clock(fixed_clock)
        .with_cas(Arc::clone(&fixture.cas))
    };

    // Offline CAdES-B (enveloping and detached).
    let b = make_offline_basics(sign_steps("inter-user-gost2015-sign"));
    let r = call_sign(&b, "cades", json!("offline cades"), json!({ "level": "B" }));
    assert_eq!(r["status"], true, "offline CAdES-B: {r}");
    let der = STANDARD
        .decode(r["body"]["result"][0].as_str().unwrap())
        .unwrap();
    verify_cades(&fixture, &der, None, AdesLevel::B);

    let b = make_offline_basics(sign_steps("inter-user-gost2015-sign"));
    let detached_payload = b"offline detached payload";
    let r = call_sign(
        &b,
        "cades",
        json!(STANDARD.encode(detached_payload)),
        json!({ "level": "B", "detached": true, "decode": true }),
    );
    assert_eq!(r["status"], true, "offline detached CAdES-B: {r}");
    let der = STANDARD
        .decode(r["body"]["result"][0].as_str().unwrap())
        .unwrap();
    verify_cades(&fixture, &der, Some(detached_payload), AdesLevel::B);

    // Offline XAdES-B.
    let b = make_offline_basics(sign_steps("inter-user-gost2015-sign"));
    let r = call_sign(
        &b,
        "xades",
        json!("<doc><item>offline xades</item></doc>"),
        json!({ "level": "B" }),
    );
    assert_eq!(r["status"], true, "offline XAdES-B: {r}");
    let xml = r["body"]["result"][0].as_str().unwrap();
    assert_eq!(verify_xades(&fixture, xml.as_bytes(), AdesLevel::B), 1);

    // Offline PAdES-B.
    let b = make_offline_basics(sign_steps("inter-user-gost2015-sign"));
    let r = call_sign(
        &b,
        "pades",
        json!(STANDARD.encode(minimal_pdf())),
        json!({ "level": "B" }),
    );
    assert_eq!(r["status"], true, "offline PAdES-B: {r}");
    let pdf = STANDARD
        .decode(r["body"]["result"][0].as_str().unwrap())
        .unwrap();
    verify_pades(&fixture, &pdf, AdesLevel::B);
}
