//! D2: an Add whose new signature would change bytes an existing signature's reference
//! covers is refused from the existing signatures alone, before any key use. Manifest
//! members are followed exactly as verification follows them.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use der::Encode;
use oncl_pki::{
    io::{Source, TemporaryStore},
    resource::{OperationControl, ProcessingError, Progress, ResourceLimits, SharedBudget},
};
use oncl_testkit::{read, synthetic};
use oncl_xml::{C14nProfile, XmlSignMode, XmlSignProfile, XmlSourceError, sign_source};
use std::{io::Cursor, sync::Arc};

struct Control;
impl OperationControl for Control {
    fn checkpoint(&self, _: Progress) -> Result<(), ProcessingError> {
        Ok(())
    }
}
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

fn key() -> oncl_pki::pkcs12::KeyEntry {
    let f = synthetic("user-rsa-sign");
    oncl_pki::pkcs12::load(&read(&f.path), &f.password)
        .unwrap()
        .remove(0)
}
/// A signature whose SignedInfo references a Manifest whose single member is `member_uri`.
/// Digests are not meaningful: the preflight reads structure only.
fn with_manifest(member_uri: &str) -> String {
    let key = key();
    let manifest = format!(
        "<ds:Manifest xmlns:ds=\"{DS}\" Id=\"m\"><ds:Reference URI=\"{member_uri}\"><ds:DigestMethod Algorithm=\"{SHA256}\"/><ds:DigestValue>{0}</ds:DigestValue></ds:Reference></ds:Manifest>",
        STANDARD.encode([0u8; 32])
    );
    let info = format!(
        "<ds:SignedInfo xmlns:ds=\"{DS}\"><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/><ds:Reference Type=\"{DS}Manifest\" URI=\"#m\"><ds:DigestMethod Algorithm=\"{SHA256}\"/><ds:DigestValue>{0}</ds:DigestValue></ds:Reference></ds:SignedInfo>",
        STANDARD.encode(oncl_pki::key::HashAlg::Sha256.digest(manifest.as_bytes()))
    );
    let value = STANDARD.encode(
        key.key
            .sign(oncl_pki::key::SigAlg::RsaSha256, info.as_bytes())
            .unwrap(),
    );
    let certificate = STANDARD.encode(key.cert.to_der().unwrap());
    format!(
        "<r Id=\"root\"><a Id=\"data\">payload</a>{manifest}<ds:Signature xmlns:ds=\"{DS}\">{info}<ds:SignatureValue>{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{certificate}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature></r>"
    )
}
fn add(xml: &str, canonicalization: C14nProfile) -> Result<Vec<u8>, XmlSourceError> {
    let limits = ResourceLimits::default();
    let budget = Arc::new(SharedBudget::new(limits.clone()).unwrap());
    let mut scope = budget.begin(limits, Arc::new(Control)).unwrap();
    let store = TemporaryStore::new(&std::env::temp_dir()).unwrap();
    let mut signer = key();
    let mut output = Vec::new();
    sign_source(
        Source::sequential(&mut Cursor::new(xml.as_bytes().to_vec()), None),
        &XmlSignProfile {
            mode: XmlSignMode::Add,
            target: Some("data"),
            canonicalization,
            ..Default::default()
        },
        &mut signer,
        &store,
        &mut output,
        &mut scope,
    )
    .map(|_| output)
}
fn refused_before_key_use(result: Result<Vec<u8>, XmlSourceError>) -> bool {
    matches!(result, Err(XmlSourceError::Unsupported(m)) if m.starts_with("Add would change"))
}

#[test]
fn a_manifest_member_covering_the_insertion_point_is_refused_before_key_use() {
    // The member covers the whole document element, in which the new signature goes.
    assert!(refused_before_key_use(add(
        &with_manifest("#root"),
        C14nProfile::Standard
    )));
}

#[test]
fn a_manifest_member_elsewhere_still_allows_the_add() {
    let added = add(&with_manifest("#data"), C14nProfile::Standard).expect("add");
    assert_eq!(
        String::from_utf8(added)
            .unwrap()
            .matches("<ds:SignatureValue")
            .count(),
        2
    );
}

#[test]
fn kalkan_legacy_excludes_later_signatures_so_the_add_is_not_refused() {
    // Same covering member, but the legacy canonicalization drops later signatures from
    // the digest, exactly as its verification does: the preflight must not refuse.
    let result = add(&with_manifest("#root"), C14nProfile::KalkanLegacy);
    assert!(!refused_before_key_use(result));
}

struct Offline;
impl oncl_pki::http::HttpTransport for Offline {
    fn send(
        &self,
        _: &oncl_pki::http::HttpRequest<'_>,
    ) -> Result<oncl_pki::http::HttpReply, oncl_pki::http::HttpError> {
        panic!("offline XAdES test must not fetch")
    }
}

fn xades_b_sign(
    xml: &[u8],
    mode: XmlSignMode,
    multi_signable: bool,
    signature_id: &str,
) -> Result<Vec<u8>, XmlSourceError> {
    use oncl_pki::{
        evidence::AdesLevel,
        validation::{NetworkPolicy, ValidationContext, ValidationPolicy},
    };
    use oncl_xml::xades::{XadesServices, XadesSourceSpec};

    let limits = ResourceLimits::default();
    let budget = Arc::new(SharedBudget::new(limits.clone()).unwrap());
    let mut scope = budget.begin(limits, Arc::new(Control)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = TemporaryStore::new(dir.path()).unwrap();
    let mut signer = key();
    let anchors = oncl_pki::pkix::CaSet::new(vec![
        oncl_pki::cert::parse(&oncl_testkit::synthetic_cert("root-rsa")).unwrap(),
    ]);
    let now = time::macros::datetime!(2026-11-02 12:00 UTC);
    let context = ValidationContext {
        policy: ValidationPolicy::OfflineReport,
        now,
        anchors: &anchors,
        intermediates: &[],
        http: &Offline,
    };
    let network = NetworkPolicy::deny_all();
    let services = XadesServices {
        validation: &context,
        network: &network,
        temporary: &store,
        tsa: None,
        material: oncl_pki::cms::ades::ValidationMaterial {
            certificates: &[],
            ocsp: &[],
            crls: &[],
        },
        evidence_limits: None,
        host_clock: None,
    };
    let spec = XadesSourceSpec {
        xml: XmlSignProfile {
            mode,
            signature_id: Some(signature_id),
            ..Default::default()
        }
        .with_multi_signable(multi_signable),
        level: AdesLevel::B,
        signing_time: now,
    };
    let mut out = Vec::new();
    oncl_xml::xades::sign_source(
        Source::sequential(&mut Cursor::new(xml), Some(xml.len() as u64)),
        &spec,
        &mut signer,
        &services,
        &mut out,
        &mut scope,
    )?;
    Ok(out)
}

#[test]
fn xades_multi_signable_allows_cosigning_and_both_verify() {
    use oncl_pki::{
        evidence::AdesLevel,
        validation::{CheckStatus, NetworkPolicy, ValidationContext, ValidationPolicy},
    };
    use oncl_xml::{XmlVerifyProfile, verify_source};

    let doc = b"<document><item>contract payload</item></document>";
    let signed_once = xades_b_sign(doc, XmlSignMode::Create, true, "sig-1").expect("sign #1");
    let xml_once = std::str::from_utf8(&signed_once).unwrap();
    assert!(xml_once.contains("http://www.w3.org/TR/1999/REC-xpath-19991116"));
    assert!(xml_once.contains("not(ancestor-or-self::ds:Signature)"));

    let anchors = oncl_pki::pkix::CaSet::new(vec![
        oncl_pki::cert::parse(&oncl_testkit::synthetic_cert("root-rsa")).unwrap(),
    ]);
    let now = time::macros::datetime!(2026-11-02 12:00 UTC);
    let context = ValidationContext {
        policy: ValidationPolicy::OfflineReport,
        now,
        anchors: &anchors,
        intermediates: &[],
        http: &Offline,
    };
    let network = NetworkPolicy::deny_all();
    let limits = ResourceLimits::default();
    let budget = Arc::new(SharedBudget::new(limits.clone()).unwrap());
    let mut scope = budget.begin(limits, Arc::new(Control)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = TemporaryStore::new(dir.path()).unwrap();

    // Signature #1 verifies cleanly on its own.
    let report1 = verify_source(
        Source::sequential(&mut Cursor::new(&signed_once), None),
        &XmlVerifyProfile::default(),
        &store,
        &context,
        &network,
        &mut scope,
    )
    .expect("verify #1");
    assert_eq!(report1.signatures().len(), 1);
    assert_eq!(report1.signatures()[0].level, Some(AdesLevel::B));
    assert_eq!(report1.validation.signers[0].signature, CheckStatus::Passed);
    assert!(
        report1.signatures()[0]
            .references()
            .iter()
            .all(|r| r.digest_matches)
    );
    drop(report1);

    // Co-signing with Add + multi_signable succeeds and verifies BOTH signatures.
    let signed_twice =
        xades_b_sign(&signed_once, XmlSignMode::Add, true, "sig-2").expect("sign #2");
    let report2 = verify_source(
        Source::sequential(&mut Cursor::new(&signed_twice), None),
        &XmlVerifyProfile::default(),
        &store,
        &context,
        &network,
        &mut scope,
    )
    .expect("verify both");
    assert_eq!(report2.signatures().len(), 2);
    assert_eq!(report2.validation.signers.len(), 2);
    for (sig, signer) in report2
        .signatures()
        .iter()
        .zip(report2.validation.signers.iter())
    {
        assert_eq!(sig.level, Some(AdesLevel::B));
        assert_eq!(signer.signature, CheckStatus::Passed);
        assert_eq!(signer.chain, CheckStatus::Passed);
        assert!(sig.references().iter().all(|r| r.digest_matches));
    }
    drop(report2);

    // Tampering with the signed payload breaks BOTH signatures.
    let tampered = String::from_utf8(signed_twice).unwrap().replacen(
        "contract payload",
        "tampered payload",
        1,
    );
    let bad = verify_source(
        Source::sequential(&mut Cursor::new(tampered), None),
        &XmlVerifyProfile::default(),
        &store,
        &context,
        &network,
        &mut scope,
    )
    .expect("verify tampered");
    assert_eq!(bad.validation.signers.len(), 2);
    assert!(
        bad.validation
            .signers
            .iter()
            .all(|s| s.signature == CheckStatus::Failed)
    );
}

#[test]
fn xades_non_multi_signable_still_rejects_cosigning() {
    let doc = b"<document><item>contract payload</item></document>";
    let signed_once = xades_b_sign(doc, XmlSignMode::Create, false, "sig-1").expect("sign #1");
    let result = xades_b_sign(&signed_once, XmlSignMode::Add, true, "sig-2");
    assert!(
        refused_before_key_use(result),
        "non-multi-signable XAdES signature must reject Add before key use"
    );
}
