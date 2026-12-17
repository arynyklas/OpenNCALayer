//! AdES baseline signing (`data_sign_ades`, capability `builtin`) for CAdES, XAdES and PAdES
//! at conformance levels B, T, LT and LTA.

use super::{DEFAULT_OCSP, DEFAULT_TSA, failed, invalid};
use crate::host::HostState;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use der::asn1::ObjectIdentifier;
use oncl_pdf::{PdfError, PdfSignProfile};
use oncl_pdk::abi::{AdesFormat, AdesLevel, DataSignAdesArgs, HostError, HostResult, cause};
use oncl_pki::cert::Certificate;
use oncl_pki::cms::ades::{AdesError, AdesServices, ValidationMaterial};
use oncl_pki::cms::stream::{CmsSignRequest, CmsSignServices, StreamError};
use oncl_pki::cms::{self, CmsError, ReportSpec};
use oncl_pki::digest::DigestValue;
use oncl_pki::evidence::{AdesLevel as PkiAdesLevel, EvidenceError, EvidenceLimits};
use oncl_pki::http::deadline::{DeadlineTransport, NetworkPolicy};
use oncl_pki::http::{
    GetOptions, HttpError, HttpMethod, HttpReply, HttpRequest, HttpTransport, NonceSpec, PkiMethod,
    ProtocolTarget, RedirectPolicy, ResponseBudget, ScopedHttpReply,
};
use oncl_pki::io::{Source, TemporaryStore};
use oncl_pki::key::{DigestSigner, HashAlg, KeyError, SigAlg, leaf_signature_algorithm};
use oncl_pki::pkcs12::KeyEntry;
use oncl_pki::pkix::{self, CaSet};
use oncl_pki::resource::{
    OperationControl, ProcessingError, Progress, ResourceLimits, ResourceScope, SharedBudget,
};
use oncl_pki::tsp::{self, SignerSel, StampMode, TokenForm, TsaMethod, TsaProfile, TsaSpec};
use oncl_pki::validation::{CheckStatus, ValidationContext, ValidationPolicy, Verdict};
use oncl_pki::{crl, info, ocsp, oid};
use oncl_xml::xades::{XadesServices, XadesSourceSpec};
use oncl_xml::{XmlError, XmlSignMode, XmlSignProfile, XmlSourceError, XmlVerifyProfile};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use url::Url;

/// Signature algorithms accepted for AdES baseline signing (SHA-1 is excluded).
const ADES_ALLOWED_ALGS: &[SigAlg] = &[SigAlg::RsaSha256, SigAlg::Gost2004, SigAlg::Gost2015_512];

/// Largest decoded visible stamp logo payload accepted for PAdES: 200,000 Base64
/// characters (`MAX_STAMP_LOGO_LENGTH` in upstream) decode to at most 150,000 bytes.
const MAX_STAMP_LOGO_BYTES: usize = 150_000;

/// NCA TSA policy for GOST 34.310-2004 / GOST 34.311-95 (`TSA_GOST`).
const TSA_GOST2004_POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.398.3.3.2.6.3");

/// XMLDSig and XAdES 1.3.2 namespace URIs used when extracting embedded timestamp tokens.
const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XADES_NS: &str = "http://uri.etsi.org/01903/v1.3.2#";

/// Operation control that never cancels on its own; deadline and byte quotas still apply.
struct Unattended;

impl OperationControl for Unattended {
    fn checkpoint(&self, _: Progress) -> Result<(), ProcessingError> {
        Ok(())
    }
}

/// Borrows a held [`KeyEntry`] as a [`DigestSigner`] without cloning private key material.
struct RefSigner<'a>(&'a KeyEntry);

impl DigestSigner for RefSigner<'_> {
    fn certificate(&self) -> &Certificate {
        &self.0.cert
    }

    fn algorithm(&self) -> SigAlg {
        leaf_signature_algorithm(self.0.key.alg())
    }

    fn sign_digest(&mut self, digest: &DigestValue) -> Result<Vec<u8>, KeyError> {
        self.0.key.sign_digest(self.algorithm(), digest)
    }
}

/// Adapter bridging the host's [`HttpTransport`] with [`DeadlineTransport`]: when
/// [`NetworkPolicy`] carries no static IP pins for a DNS hostname (e.g. `tsp.pki.gov.kz`),
/// delegates to the host transport's normal unpinned path so `UreqTransport` resolves it via
/// system DNS while literal-IP endpoints and test doubles use pinned dispatch directly.
struct AdesHttp<'a>(&'a dyn HttpTransport);

impl HttpTransport for AdesHttp<'_> {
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

/// Restricts HTTP requests during level-T signing to the configured TSA URL only so no
/// OCSP or CRL traffic can leave the process even if a revocation endpoint shares the
/// TSA's host and port.
struct TsaOnlyHttp<'a> {
    inner: &'a dyn HttpTransport,
    tsa_url: &'a str,
}

fn tsa_urls_equal(candidate: &str, configured: &str) -> bool {
    let Ok(a) = Url::parse(candidate) else {
        return false;
    };
    let Ok(b) = Url::parse(configured) else {
        return false;
    };
    a.scheme() == b.scheme()
        && a.host() == b.host()
        && a.port_or_known_default() == b.port_or_known_default()
        && a.path().trim_end_matches('/') == b.path().trim_end_matches('/')
        && a.query() == b.query()
}

impl TsaOnlyHttp<'_> {
    fn deny() -> HttpError {
        HttpError::other("non-TSA revocation request disabled at level T")
    }

    fn check_protocol(
        &self,
        request: &HttpRequest<'_>,
        target: &ProtocolTarget<'_>,
    ) -> Result<(), HttpError> {
        if !target.matches(request) {
            return Err(Self::deny());
        }
        if request.content_type == Some("application/ocsp-request") {
            return Err(Self::deny());
        }
        let target_base = match request.method {
            HttpMethod::Post => {
                if request.content_type != Some("application/timestamp-query") {
                    return Err(Self::deny());
                }
                request.url
            }
            HttpMethod::Get => target.generated_get_base(request).ok_or_else(Self::deny)?,
        };
        if tsa_urls_equal(target_base, self.tsa_url) {
            Ok(())
        } else {
            Err(Self::deny())
        }
    }
}

impl HttpTransport for TsaOnlyHttp<'_> {
    fn send(&self, _request: &HttpRequest<'_>) -> Result<HttpReply, HttpError> {
        Err(Self::deny())
    }

    fn send_pinned(
        &self,
        _request: &HttpRequest<'_>,
        _pins: &[SocketAddr],
    ) -> Result<HttpReply, HttpError> {
        Err(Self::deny())
    }

    fn send_scoped<'a>(
        &'a self,
        _request: &HttpRequest<'_>,
    ) -> Result<ScopedHttpReply<'a>, HttpError> {
        Err(Self::deny())
    }

    fn send_scoped_with<'a>(
        &'a self,
        _request: &HttpRequest<'_>,
        _budget: ResponseBudget<'a>,
    ) -> Result<ScopedHttpReply<'a>, HttpError> {
        Err(Self::deny())
    }

    fn send_pinned_scoped<'a>(
        &'a self,
        _request: &HttpRequest<'_>,
        _pins: &[SocketAddr],
        _budget: ResponseBudget<'a>,
    ) -> Result<ScopedHttpReply<'a>, HttpError> {
        Err(Self::deny())
    }

    fn redirect_policy(&self) -> RedirectPolicy {
        self.inner.redirect_policy()
    }

    fn send_protocol(
        &self,
        request: &HttpRequest<'_>,
        target: &ProtocolTarget<'_>,
    ) -> Result<HttpReply, HttpError> {
        self.check_protocol(request, target)?;
        self.inner.send_protocol(request, target)
    }

    fn send_pinned_protocol(
        &self,
        request: &HttpRequest<'_>,
        target: &ProtocolTarget<'_>,
        pins: &[SocketAddr],
    ) -> Result<HttpReply, HttpError> {
        self.check_protocol(request, target)?;
        self.inner.send_pinned_protocol(request, target, pins)
    }

    fn send_protocol_scoped<'a>(
        &'a self,
        request: &HttpRequest<'_>,
        target: &ProtocolTarget<'_>,
    ) -> Result<ScopedHttpReply<'a>, HttpError> {
        self.check_protocol(request, target)?;
        self.inner.send_protocol_scoped(request, target)
    }

    fn send_protocol_scoped_with<'a>(
        &'a self,
        request: &HttpRequest<'_>,
        target: &ProtocolTarget<'_>,
        budget: ResponseBudget<'a>,
    ) -> Result<ScopedHttpReply<'a>, HttpError> {
        self.check_protocol(request, target)?;
        self.inner
            .send_protocol_scoped_with(request, target, budget)
    }

    fn send_pinned_protocol_scoped<'a>(
        &'a self,
        request: &HttpRequest<'_>,
        target: &ProtocolTarget<'_>,
        pins: &[SocketAddr],
        budget: ResponseBudget<'a>,
    ) -> Result<ScopedHttpReply<'a>, HttpError> {
        self.check_protocol(request, target)?;
        self.inner
            .send_pinned_protocol_scoped(request, target, pins, budget)
    }

    fn resource_scope(&self) -> Option<&ResourceScope> {
        self.inner.resource_scope()
    }

    fn resource_failure(&self, error: ProcessingError) -> HttpError {
        self.inner.resource_failure(error)
    }
}

/// Owned validation material acquired for CAdES/XAdES/PAdES LT and LTA embedding.
#[derive(Default)]
struct OwnedMaterial {
    certificates: Vec<Certificate>,
    ocsp: Vec<Vec<u8>>,
    crls: Vec<Vec<u8>>,
}

impl OwnedMaterial {
    fn push_cert(&mut self, cert: Certificate) {
        if !self.certificates.contains(&cert) {
            self.certificates.push(cert);
        }
    }

    fn push_ocsp(&mut self, bytes: Vec<u8>) {
        if !self.ocsp.contains(&bytes) {
            self.ocsp.push(bytes);
        }
    }

    fn push_crl(&mut self, bytes: Vec<u8>) {
        if !self.crls.contains(&bytes) {
            self.crls.push(bytes);
        }
    }

    fn ocsp_slices(&self) -> Vec<&[u8]> {
        self.ocsp.iter().map(Vec::as_slice).collect()
    }

    fn crl_slices(&self) -> Vec<&[u8]> {
        self.crls.iter().map(Vec::as_slice).collect()
    }
}

/// Executes `data_sign_ades` on resolved document bytes and returns the UTF-8 output bytes
/// to keep in [`super::CallData`]: Base64 DER for CAdES, UTF-8 XML for XAdES, Base64 PDF for
/// PAdES.
pub(crate) fn sign_ades(
    state: &HostState,
    args: &DataSignAdesArgs,
    data: &[u8],
) -> HostResult<Vec<u8>> {
    let (entry, store_certs) = state
        .keys
        .key_and_certs(args.handle)
        .map_err(|e| e.with_cause(cause::ADES_KEYSTORE_ERROR))?;
    let level = pki_level(args.level);
    let now = (state.services.clock)();
    let (anchors, intermediates) = split_trust_store(state.services.cas.certs(), store_certs);
    let mut signer = RefSigner(entry);
    let tsa_spec =
        (level >= PkiAdesLevel::T).then(|| build_tsa_spec(state, args.format, signer.algorithm()));
    let temporary = TemporaryStore::new(&std::env::temp_dir()).map_err(processing_error)?;
    let limits = evidence_limits();

    match args.format {
        AdesFormat::Cades => sign_cades(
            state,
            args,
            data,
            level,
            now,
            &anchors,
            &intermediates,
            tsa_spec.as_ref(),
            &temporary,
            limits,
            &mut signer,
        ),
        AdesFormat::Xades => sign_xades(
            state,
            args,
            data,
            level,
            now,
            &anchors,
            &intermediates,
            tsa_spec.as_ref(),
            &temporary,
            limits,
            &mut signer,
        ),
        AdesFormat::Pades => sign_pades(
            state,
            args,
            data,
            level,
            now,
            &anchors,
            &intermediates,
            tsa_spec.as_ref(),
            &temporary,
            limits,
            &mut signer,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_cades(
    state: &HostState,
    args: &DataSignAdesArgs,
    data: &[u8],
    level: PkiAdesLevel,
    now: OffsetDateTime,
    anchors: &CaSet,
    intermediates: &[Certificate],
    tsa_spec: Option<&TsaSpec>,
    temporary: &TemporaryStore,
    limits: EvidenceLimits,
    signer: &mut RefSigner<'_>,
) -> HostResult<Vec<u8>> {
    let encapsulate = !args.detached;
    let request = CmsSignRequest::create(encapsulate)
        .with_signing_time(now)
        .with_allowed_algorithms(ADES_ALLOWED_ALGS);
    let clock = state.services.clock;
    let http_adapter = AdesHttp(state.services.http.as_ref());

    // Step 1a: sign CAdES-B completely offline (no network requests).
    let scope = resource_scope()?;
    let offline_network = NetworkPolicy::deny_all();
    let offline_transport = DeadlineTransport::new(&http_adapter, &offline_network, &scope);
    let offline_validation = ValidationContext {
        policy: ValidationPolicy::OfflineReport,
        now,
        anchors,
        intermediates,
        http: &offline_transport,
    };
    let cms_services = CmsSignServices::new(Some(&offline_validation), Some(temporary));
    let b_services = AdesServices {
        validation: &offline_validation,
        network: &offline_network,
        temporary,
        limits,
        tsa: None,
        material: ValidationMaterial {
            certificates: &[],
            ocsp: &[],
            crls: &[],
        },
        host_clock: Some(&clock),
    };

    let mut b_der = Vec::new();
    let mut cursor = Cursor::new(data);
    let mut signers: [&mut dyn DigestSigner; 1] = [signer];
    let res = oncl_pki::cms::ades::sign(
        &request,
        PkiAdesLevel::B,
        Source::sequential(&mut cursor, Some(data.len() as u64)),
        None,
        &mut signers,
        &cms_services,
        Some(&b_services),
        &mut b_der,
        &scope,
    );
    offline_transport.finish().map_err(processing_error)?;
    res.map_err(cades_error)?;

    if level == PkiAdesLevel::B {
        let encoded = STANDARD.encode(&b_der).into_bytes();
        drop(b_der);
        return Ok(encoded);
    }

    // Step 1b: add signature timestamp using TSA only (no OCSP/CRL requests).
    let tsa = tsa_spec.ok_or_else(|| {
        failed("CAdES timestamp configuration missing").with_cause(cause::ADES_TIMESTAMP_FAILED)
    })?;
    let tsa_network = tsa_network_policy(tsa)?;
    let tsa_transport = DeadlineTransport::new(&http_adapter, &tsa_network, &scope);
    let t_res = tsp::stamp(
        &b_der,
        SignerSel::Last,
        tsa,
        StampMode::Replace,
        TokenForm::Token,
        &tsa_transport,
    );
    tsa_transport.finish().map_err(processing_error)?;
    drop(b_der);
    let initial_der = t_res.map_err(|e| cades_error(AdesError::Timestamp(e)))?;

    if level == PkiAdesLevel::T {
        // Offline verification checks signature, signer chain, validity, key usage,
        // timestamp imprint, genTime <= now, and TSA chain without touching OCSP/CRL.
        let verify_now = (state.services.clock)();
        let verify_scope = resource_scope()?;
        let verify_transport =
            DeadlineTransport::new(&http_adapter, &offline_network, &verify_scope);
        let verify_validation = ValidationContext {
            policy: ValidationPolicy::OfflineReport,
            now: verify_now,
            anchors,
            intermediates,
            http: &verify_transport,
        };
        let verify_services = AdesServices {
            validation: &verify_validation,
            network: &offline_network,
            temporary,
            limits,
            tsa: None,
            material: ValidationMaterial {
                certificates: &[],
                ocsp: &[],
                crls: &[],
            },
            host_clock: None,
        };
        let mut cms_cursor = Cursor::new(initial_der.as_slice());
        let mut detached_cursor = Cursor::new(data);
        let detached_src = args
            .detached
            .then(|| Source::sequential(&mut detached_cursor, Some(data.len() as u64)));
        let verify_res = oncl_pki::cms::ades::verify(
            PkiAdesLevel::T,
            Source::sequential(&mut cms_cursor, Some(initial_der.len() as u64)),
            detached_src,
            &verify_services,
            ADES_ALLOWED_ALGS,
            &verify_scope,
        );
        verify_transport.finish().map_err(processing_error)?;
        let report = verify_res.map_err(cades_error)?;
        if report.verdict == Verdict::Invalid {
            let tsa_failed = report
                .reports()
                .iter()
                .flat_map(|r| &r.signers)
                .any(|s| s.timestamp == CheckStatus::Failed);
            let cause_code = if tsa_failed {
                cause::ADES_TIMESTAMP_FAILED
            } else {
                cause::ADES_VALIDATION_FAILED
            };
            return Err(failed("CAdES-T signature failed verification").with_cause(cause_code));
        }
        let encoded = STANDARD.encode(&initial_der).into_bytes();
        drop(initial_der);
        return Ok(encoded);
    }

    // Step 2 (LT / LTA): extract the TSA certificate(s) without re-copying encapsulated
    // content or hashing detached data, acquire revocation material for signer + TSA chains,
    // and extend without touching the private key again.
    let tsa_certs = extract_cades_tsa_certs(&initial_der);
    let tsa_cert_refs: Vec<&Certificate> = tsa_certs.iter().collect();
    let ext_now = (state.services.clock)();
    let ext_network = build_network_policy(
        state,
        Some(tsa.url.as_str()),
        anchors,
        intermediates,
        &[signer.certificate()],
        &tsa_cert_refs,
        ext_now,
    )?;
    let ext_scope = resource_scope()?;
    let ext_transport = DeadlineTransport::new(&http_adapter, &ext_network, &ext_scope);
    let mut owned = OwnedMaterial::default();
    acquire_path_material(
        signer.certificate(),
        anchors,
        intermediates,
        ext_now,
        &http_adapter,
        &ext_transport,
        &ext_scope,
        &mut owned,
    )?;
    for tsa_cert in &tsa_certs {
        acquire_path_material(
            tsa_cert,
            anchors,
            intermediates,
            ext_now,
            &http_adapter,
            &ext_transport,
            &ext_scope,
            &mut owned,
        )?;
    }

    let ocsp_slices = owned.ocsp_slices();
    let crl_slices = owned.crl_slices();
    let ext_validation = ValidationContext {
        policy: ValidationPolicy::StrictOnline,
        now: ext_now,
        anchors,
        intermediates,
        http: &ext_transport,
    };
    let ext_services = AdesServices {
        validation: &ext_validation,
        network: &ext_network,
        temporary,
        limits,
        tsa: Some(tsa),
        material: ValidationMaterial {
            certificates: &owned.certificates,
            ocsp: &ocsp_slices,
            crls: &crl_slices,
        },
        host_clock: Some(&clock),
    };

    let mut extended_der = Vec::new();
    let mut cms_cursor = Cursor::new(initial_der.as_slice());
    let mut detached_cursor = Cursor::new(data);
    let detached = args
        .detached
        .then(|| Source::sequential(&mut detached_cursor, Some(data.len() as u64)));
    let res = oncl_pki::cms::ades::extend(
        level,
        Source::sequential(&mut cms_cursor, Some(initial_der.len() as u64)),
        detached,
        &ext_services,
        ADES_ALLOWED_ALGS,
        &mut extended_der,
        &ext_scope,
    );
    ext_transport.finish().map_err(processing_error)?;
    drop(initial_der);
    res.map_err(cades_error)?;

    let encoded = STANDARD.encode(&extended_der).into_bytes();
    drop(extended_der);
    Ok(encoded)
}

#[allow(clippy::too_many_arguments)]
fn sign_xades(
    state: &HostState,
    args: &DataSignAdesArgs,
    data: &[u8],
    level: PkiAdesLevel,
    now: OffsetDateTime,
    anchors: &CaSet,
    intermediates: &[Certificate],
    tsa_spec: Option<&TsaSpec>,
    temporary: &TemporaryStore,
    limits: EvidenceLimits,
    signer: &mut RefSigner<'_>,
) -> HostResult<Vec<u8>> {
    let sig_id = unique_signature_id()?;
    let initial_level = level.min(PkiAdesLevel::T);
    let profile = XmlSignProfile {
        mode: if args.multi_signable {
            XmlSignMode::Add
        } else {
            XmlSignMode::Create
        },
        signature_id: Some(&sig_id),
        allowed_signature_algorithms: ADES_ALLOWED_ALGS,
        evidence_limits: Some(limits),
        ..XmlSignProfile::default()
    }
    .with_multi_signable(args.multi_signable);
    let spec = XadesSourceSpec {
        xml: profile,
        level: initial_level,
        signing_time: now,
    };
    let clock = state.services.clock;
    let http_adapter = AdesHttp(state.services.http.as_ref());
    let mut scope = resource_scope()?;

    let mut initial_xml = Vec::new();
    let mut cursor = Cursor::new(data);
    if initial_level == PkiAdesLevel::B {
        // Level B: completely offline, no network requests.
        let offline_network = NetworkPolicy::deny_all();
        let transport = DeadlineTransport::new(&http_adapter, &offline_network, &scope);
        let validation = ValidationContext {
            policy: ValidationPolicy::OfflineReport,
            now,
            anchors,
            intermediates,
            http: &transport,
        };
        let services = XadesServices {
            validation: &validation,
            network: &offline_network,
            temporary,
            tsa: None,
            material: ValidationMaterial {
                certificates: &[],
                ocsp: &[],
                crls: &[],
            },
            evidence_limits: Some(limits),
            host_clock: Some(&clock),
        };
        let res = oncl_xml::xades::sign_source(
            Source::sequential(&mut cursor, Some(data.len() as u64)),
            &spec,
            signer,
            &services,
            &mut initial_xml,
            &mut scope,
        );
        transport.finish().map_err(processing_error)?;
        res.map_err(xades_error)?;
        return Ok(initial_xml);
    }

    // Level T (and step 1 of LT / LTA): TSA-only transport, no OCSP/CRL requests.
    // `validate_timestamp_configuration` forbids `OfflineReport` for timestamp issuance, so
    // we pair `NcalayerCompatibility` with `TsaOnlyHttp` + a TSA-only `NetworkPolicy`:
    // signature, references, signer chain, and TSA chain still fail on `Verdict::Invalid`
    // while zero OCSP/CRL requests can leave the process.
    let tsa = tsa_spec.ok_or_else(|| {
        failed("XAdES timestamp configuration missing").with_cause(cause::ADES_TIMESTAMP_FAILED)
    })?;
    let tsa_network = tsa_network_policy(tsa)?;
    let tsa_only_http = TsaOnlyHttp {
        inner: &http_adapter,
        tsa_url: &tsa.url,
    };
    let transport = DeadlineTransport::new(&tsa_only_http, &tsa_network, &scope);
    let validation = ValidationContext {
        policy: ValidationPolicy::NcalayerCompatibility,
        now,
        anchors,
        intermediates,
        http: &transport,
    };
    let services = XadesServices {
        validation: &validation,
        network: &tsa_network,
        temporary,
        tsa: Some(tsa),
        material: ValidationMaterial {
            certificates: &[],
            ocsp: &[],
            crls: &[],
        },
        evidence_limits: Some(limits),
        host_clock: Some(&clock),
    };
    let res = oncl_xml::xades::sign_source(
        Source::sequential(&mut cursor, Some(data.len() as u64)),
        &spec,
        signer,
        &services,
        &mut initial_xml,
        &mut scope,
    );
    transport.finish().map_err(processing_error)?;
    res.map_err(xades_error)?;

    if level <= PkiAdesLevel::T {
        return Ok(initial_xml);
    }

    // Step 2 (LT / LTA): extract signer and TSA certificate(s) from the level-T XML,
    // rebuild `ext_network` including anchored TSA certs' AIA/CDP URLs, acquire any
    // delegated-responder CRL material, and extend without touching the private key again.
    let mut extract_scope = resource_scope()?;
    let (mut signer_certs, tsa_certs) =
        extract_xades_certs(&initial_xml, temporary, &mut extract_scope);
    if !signer_certs.contains(signer.certificate()) {
        signer_certs.push(signer.certificate().clone());
    }
    let signer_refs: Vec<&Certificate> = signer_certs.iter().collect();
    let tsa_refs: Vec<&Certificate> = tsa_certs.iter().collect();

    let ext_now = (state.services.clock)();
    let acquire_network = build_network_policy(
        state,
        Some(tsa.url.as_str()),
        anchors,
        intermediates,
        &signer_refs,
        &tsa_refs,
        ext_now,
    )?;
    let mut ext_scope = resource_scope()?;
    let acquire_transport = DeadlineTransport::new(&http_adapter, &acquire_network, &ext_scope);
    let mut owned = OwnedMaterial::default();
    for cert in &signer_certs {
        acquire_path_material(
            cert,
            anchors,
            intermediates,
            ext_now,
            &http_adapter,
            &acquire_transport,
            &ext_scope,
            &mut owned,
        )?;
    }
    for tsa_cert in &tsa_certs {
        acquire_path_material(
            tsa_cert,
            anchors,
            intermediates,
            ext_now,
            &http_adapter,
            &acquire_transport,
            &ext_scope,
            &mut owned,
        )?;
    }
    acquire_transport.finish().map_err(processing_error)?;
    drop(acquire_transport);

    let extra_refs: Vec<&Certificate> = tsa_certs.iter().chain(owned.certificates.iter()).collect();
    let ext_network = build_network_policy(
        state,
        Some(tsa.url.as_str()),
        anchors,
        intermediates,
        &signer_refs,
        &extra_refs,
        ext_now,
    )?;
    let ext_transport = DeadlineTransport::new(&http_adapter, &ext_network, &ext_scope);
    let ocsp_slices = owned.ocsp_slices();
    let crl_slices = owned.crl_slices();
    let ext_validation = ValidationContext {
        policy: ValidationPolicy::StrictOnline,
        now: ext_now,
        anchors,
        intermediates,
        http: &ext_transport,
    };
    let ext_services = XadesServices {
        validation: &ext_validation,
        network: &ext_network,
        temporary,
        tsa: Some(tsa),
        material: ValidationMaterial {
            certificates: &owned.certificates,
            ocsp: &ocsp_slices,
            crls: &crl_slices,
        },
        evidence_limits: Some(limits),
        host_clock: Some(&clock),
    };
    let verify_profile = XmlVerifyProfile {
        allowed_signature_algorithms: ADES_ALLOWED_ALGS,
        evidence_limits: Some(limits),
        ..Default::default()
    };

    let mut extended_xml = Vec::new();
    let mut xml_cursor = Cursor::new(initial_xml.as_slice());
    let res = oncl_xml::xades::extend_source(
        Source::sequential(&mut xml_cursor, Some(initial_xml.len() as u64)),
        level,
        &verify_profile,
        &ext_services,
        &mut extended_xml,
        &mut ext_scope,
    );
    ext_transport.finish().map_err(processing_error)?;
    drop(initial_xml);
    res.map_err(xades_error)?;
    Ok(extended_xml)
}

#[allow(clippy::too_many_arguments)]
fn sign_pades(
    state: &HostState,
    args: &DataSignAdesArgs,
    data: &[u8],
    level: PkiAdesLevel,
    now: OffsetDateTime,
    anchors: &CaSet,
    intermediates: &[Certificate],
    tsa_spec: Option<&TsaSpec>,
    temporary: &TemporaryStore,
    limits: EvidenceLimits,
    signer: &mut RefSigner<'_>,
) -> HostResult<Vec<u8>> {
    if let Some(logo) = &args.logo
        && logo.len() > MAX_STAMP_LOGO_BYTES
    {
        return Err(
            invalid("PAdES logo exceeds maximum size").with_cause(cause::ADES_INVALID_PARAMETER)
        );
    }

    let mut profile = PdfSignProfile::default().with_allowed_algorithms(ADES_ALLOWED_ALGS);
    if let Some(name) = signer_common_name(signer.certificate()) {
        profile = profile.with_signer_name(name);
    }
    if let Some(reason) = args.reason.as_deref().map(str::trim)
        && !reason.is_empty()
    {
        profile = profile.with_reason(reason);
    }

    let clock = state.services.clock;
    let http_adapter = AdesHttp(state.services.http.as_ref());
    let initial_level = level.min(PkiAdesLevel::T);
    let initial_network = if initial_level == PkiAdesLevel::B {
        NetworkPolicy::deny_all()
    } else {
        let tsa = tsa_spec.ok_or_else(|| {
            failed("PAdES timestamp configuration missing").with_cause(cause::ADES_TIMESTAMP_FAILED)
        })?;
        tsa_network_policy(tsa)?
    };
    let mut scope = resource_scope()?;
    let transport = DeadlineTransport::new(&http_adapter, &initial_network, &scope);
    let validation = ValidationContext {
        policy: ValidationPolicy::OfflineReport,
        now,
        anchors,
        intermediates,
        http: &transport,
    };
    let services = AdesServices {
        validation: &validation,
        network: &initial_network,
        temporary,
        limits,
        tsa: (initial_level >= PkiAdesLevel::T)
            .then_some(tsa_spec)
            .flatten(),
        material: ValidationMaterial {
            certificates: &[],
            ocsp: &[],
            crls: &[],
        },
        host_clock: Some(&clock),
    };

    let mut staged = temporary.stage(&mut scope).map_err(processing_error)?;
    let mut cursor = Cursor::new(data);
    let res = oncl_pdf::ades::sign(
        initial_level,
        Source::sequential(&mut cursor, Some(data.len() as u64)),
        &profile,
        signer,
        &services,
        &mut staged,
        &scope,
    );
    transport.finish().map_err(processing_error)?;
    res.map_err(pades_error)?;

    let mut initial_pdf = Vec::new();
    staged.copy_to(&mut initial_pdf).map_err(processing_error)?;

    if level <= PkiAdesLevel::T {
        let encoded = STANDARD.encode(&initial_pdf).into_bytes();
        drop(initial_pdf);
        return Ok(encoded);
    }

    // LT / LTA: extract signer and TSA certificates from ALL document signatures in the PDF,
    // acquire revocation material for every chain (supporting co-signing), and extend with
    // DSS (+ DocTimeStamp for LTA).
    let mut cms_scope = resource_scope()?;
    let mut pdf_cursor = Cursor::new(initial_pdf.as_slice());
    let cms_blobs = oncl_pdf::ades::all_signature_cms(
        Source::seekable(&mut pdf_cursor, Some(initial_pdf.len() as u64)),
        &profile.limits,
        &mut cms_scope,
    )
    .map_err(pades_error)?;

    let mut signer_certs: Vec<Certificate> = vec![signer.certificate().clone()];
    let mut tsa_certs: Vec<Certificate> = Vec::new();
    let mut all_intermediates: Vec<Certificate> = intermediates.to_vec();
    for cms_der in &cms_blobs {
        if let Ok(certs) = cms::certificates(cms_der) {
            for cert in certs {
                let tbs = cert.tbs_certificate();
                if tbs.subject() != tbs.issuer() && !all_intermediates.contains(&cert) {
                    all_intermediates.push(cert);
                }
            }
        }
        if let Ok(report) = cms::report(cms_der, None, &ReportSpec::default()) {
            for s in report.signers {
                if let Some(cert) = s.certificate
                    && !signer_certs.contains(&cert)
                {
                    signer_certs.push(cert);
                }
                if let Some(tsa) = s.tsp.and_then(|t| t.tsa_cert)
                    && !tsa_certs.contains(&tsa)
                {
                    tsa_certs.push(tsa);
                }
            }
        }
    }
    drop(cms_blobs);

    let signer_refs: Vec<&Certificate> = signer_certs.iter().collect();
    let tsa_refs: Vec<&Certificate> = tsa_certs.iter().collect();
    let ext_now = (state.services.clock)();
    let ext_network = build_network_policy(
        state,
        tsa_spec.map(|t| t.url.as_str()),
        anchors,
        &all_intermediates,
        &signer_refs,
        &tsa_refs,
        ext_now,
    )?;
    let mut ext_scope = resource_scope()?;
    let ext_transport = DeadlineTransport::new(&http_adapter, &ext_network, &ext_scope);
    let mut owned = OwnedMaterial::default();
    for cert in &signer_certs {
        acquire_path_material(
            cert,
            anchors,
            &all_intermediates,
            ext_now,
            &http_adapter,
            &ext_transport,
            &ext_scope,
            &mut owned,
        )?;
    }
    for tsa_cert in &tsa_certs {
        acquire_path_material(
            tsa_cert,
            anchors,
            &all_intermediates,
            ext_now,
            &http_adapter,
            &ext_transport,
            &ext_scope,
            &mut owned,
        )?;
    }

    let ocsp_slices = owned.ocsp_slices();
    let crl_slices = owned.crl_slices();
    let ext_validation = ValidationContext {
        policy: ValidationPolicy::StrictOnline,
        now: ext_now,
        anchors,
        intermediates: &all_intermediates,
        http: &ext_transport,
    };
    let ext_services = AdesServices {
        validation: &ext_validation,
        network: &ext_network,
        temporary,
        limits,
        tsa: tsa_spec,
        material: ValidationMaterial {
            certificates: &owned.certificates,
            ocsp: &ocsp_slices,
            crls: &crl_slices,
        },
        host_clock: Some(&clock),
    };

    let mut ext_staged = temporary.stage(&mut ext_scope).map_err(processing_error)?;
    let mut ext_cursor = Cursor::new(initial_pdf.as_slice());
    let res = oncl_pdf::ades::extend(
        level,
        Source::sequential(&mut ext_cursor, Some(initial_pdf.len() as u64)),
        &profile.limits,
        &ext_services,
        ADES_ALLOWED_ALGS,
        &mut ext_staged,
        &ext_scope,
    );
    ext_transport.finish().map_err(processing_error)?;
    drop(initial_pdf);
    res.map_err(pades_error)?;

    let mut extended_pdf = Vec::new();
    ext_staged
        .copy_to(&mut extended_pdf)
        .map_err(processing_error)?;
    let encoded = STANDARD.encode(&extended_pdf).into_bytes();
    drop(extended_pdf);
    Ok(encoded)
}

fn pki_level(level: AdesLevel) -> PkiAdesLevel {
    match level {
        AdesLevel::B => PkiAdesLevel::B,
        AdesLevel::T => PkiAdesLevel::T,
        AdesLevel::Lt => PkiAdesLevel::Lt,
        AdesLevel::Lta => PkiAdesLevel::Lta,
    }
}

/// Splits CA certificates into self-signed trust anchors and non-self-signed intermediates
/// (matching upstream `PKIExtras.buildVerifier`), also appending non-self-signed certificates
/// from the opened key store.
fn split_trust_store(
    cas: &[Certificate],
    store_certs: &[Certificate],
) -> (CaSet, Vec<Certificate>) {
    let mut roots = Vec::new();
    let mut intermediates = Vec::new();
    for cert in cas {
        let tbs = cert.tbs_certificate();
        if tbs.subject() == tbs.issuer() {
            if !roots.contains(cert) {
                roots.push(cert.clone());
            }
        } else if !intermediates.contains(cert) {
            intermediates.push(cert.clone());
        }
    }
    for cert in store_certs {
        let tbs = cert.tbs_certificate();
        if tbs.subject() != tbs.issuer() && !intermediates.contains(cert) {
            intermediates.push(cert.clone());
        }
    }
    (CaSet::new(roots), intermediates)
}

/// Builds the [`TsaSpec`] for `format` and `signer_alg`:
///
/// - For XAdES with the default NCA TSA profile, chooses the matching algorithm & policy by
///   signing key (`Gost2015_512` -> `Streebog512` + `1.2.398.3.3.2.6.4`; `Gost2004` ->
///   `Gost34311` + `1.2.398.3.3.2.6.3`; RSA -> `Sha256` + `1.2.398.3.3.2.6.2`). Custom host
///   TSA profiles keep their `(hash, policy)` pair intact.
/// - For CAdES and PAdES (whose baseline engines require SHA-256), preserves `(Sha256,
///   host_tsa.policy)` when `host_tsa.hash` is already SHA-256, and otherwise forces BOTH
///   `Sha256` and `TsaProfile::kalkan_default().policy` (`1.2.398.3.3.2.6.2`) so a mismatched
///   `(SHA-256 imprint, GOST policy)` request is never sent.
fn build_tsa_spec(state: &HostState, format: AdesFormat, signer_alg: SigAlg) -> TsaSpec {
    let host_tsa = &state.services.tsa;
    let url = if host_tsa.url.is_empty() {
        DEFAULT_TSA.to_owned()
    } else {
        host_tsa.url.clone()
    };
    let is_default_tsa = *host_tsa == TsaProfile::basics_default()
        || *host_tsa == TsaProfile::kalkan_default()
        || host_tsa.url.is_empty();
    let (hash, policy) = match format {
        AdesFormat::Xades => {
            if is_default_tsa {
                match signer_alg {
                    SigAlg::Gost2015_512 => {
                        (HashAlg::Streebog512, TsaProfile::basics_default().policy)
                    }
                    SigAlg::Gost2004 => (HashAlg::Gost34311, TSA_GOST2004_POLICY),
                    SigAlg::RsaSha256 | SigAlg::RsaSha1 => {
                        (HashAlg::Sha256, TsaProfile::kalkan_default().policy)
                    }
                }
            } else {
                (host_tsa.hash.hash_alg(), host_tsa.policy)
            }
        }
        AdesFormat::Cades | AdesFormat::Pades => {
            if host_tsa.hash.hash_alg() == HashAlg::Sha256 {
                (HashAlg::Sha256, host_tsa.policy)
            } else {
                (HashAlg::Sha256, TsaProfile::kalkan_default().policy)
            }
        }
    };
    TsaSpec {
        url,
        method: match host_tsa.method {
            TsaMethod::Get => PkiMethod::GetUrlEncoded,
            TsaMethod::Post => PkiMethod::Post { content_type: None },
        },
        hash,
        policy: Some(policy),
        nonce: NonceSpec::Random(8),
        cert_req: true,
        retries: 0,
        timeout: GetOptions::default().timeout,
        check_skew: None,
        require_tsa_eku: true,
    }
}

fn is_http_url(url: &str) -> bool {
    Url::parse(url).is_ok_and(|u| matches!(u.scheme(), "http" | "https"))
}

fn url_matches_pki_hosts(url: &str, pki_hosts: &[String]) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    pki_hosts.iter().any(|pki| {
        let pki = pki.to_ascii_lowercase();
        host == pki
            || host
                .strip_suffix(pki.as_str())
                .is_some_and(|sub| sub.ends_with('.'))
    })
}

fn tsa_network_policy(tsa: &TsaSpec) -> HostResult<NetworkPolicy> {
    if !is_http_url(&tsa.url) {
        return Err(
            failed("TSA URL must use http or https").with_cause(cause::ADES_INVALID_PARAMETER)
        );
    }
    NetworkPolicy::only_endpoints([tsa.url.as_str()])
        .map_err(|e| failed(e).with_cause(cause::ADES_INVALID_PARAMETER))
}

/// Authorizes PKI endpoints for LT/LTA operations (configured TSA URL, default NCA PKI hosts,
/// and OCSP/CRL URLs from certificates that cryptographically chain to `anchors` or whose
/// host is already in `state.services.pki_hosts`). Unverified certificates never smuggle
/// arbitrary AIA/CDP URLs into the network policy.
fn build_network_policy(
    state: &HostState,
    tsa_url: Option<&str>,
    anchors: &CaSet,
    intermediates: &[Certificate],
    signer_certs: &[&Certificate],
    tsa_certs: &[&Certificate],
    now: OffsetDateTime,
) -> HostResult<NetworkPolicy> {
    let mut endpoints = BTreeSet::new();
    let mut push = |url: &str| {
        if is_http_url(url) {
            endpoints.insert(url.to_owned());
        }
    };
    if let Some(url) = tsa_url {
        push(url);
    }
    push(DEFAULT_TSA);
    push(DEFAULT_OCSP);
    for host in state.services.pki_hosts.iter() {
        push(&format!("http://{host}"));
        push(&format!("https://{host}"));
    }

    let mut push_cert_urls = |cert: &Certificate, anchored: bool| {
        let mut maybe_push = |url: String| {
            if anchored {
                if is_http_url(&url) {
                    endpoints.insert(url);
                }
            } else if url_matches_pki_hosts(&url, &state.services.pki_hosts) {
                endpoints.insert(url);
            }
        };
        if let Some(url) = ocsp::ocsp_url(cert) {
            maybe_push(url);
        }
        for url in crl::crl_urls(cert) {
            maybe_push(url);
        }
        for url in crl::freshest_urls(cert) {
            maybe_push(url);
        }
    };

    for cert in anchors.certs() {
        push_cert_urls(cert, true);
    }
    for cert in intermediates {
        let anchored = pkix::build_anchored_path(cert, anchors, intermediates, now).is_ok();
        push_cert_urls(cert, anchored);
    }
    for cert in signer_certs {
        let at = pkix::validation_time(cert, now);
        match pkix::build_anchored_path(cert, anchors, intermediates, at) {
            Ok(path) => {
                for c in &path {
                    push_cert_urls(c, true);
                }
            }
            Err(_) => push_cert_urls(cert, false),
        }
    }
    for cert in tsa_certs {
        match pkix::build_anchored_path(cert, anchors, intermediates, now) {
            Ok(path) => {
                for c in &path {
                    push_cert_urls(c, true);
                }
            }
            Err(_) => push_cert_urls(cert, false),
        }
    }

    // Filter out any malformed AIA/CDP URLs from certificates so one bad extension URI does
    // not block valid endpoints.
    let valid: Vec<String> = endpoints
        .into_iter()
        .filter(|u| NetworkPolicy::only_endpoints([u.as_str()]).is_ok())
        .collect();
    NetworkPolicy::only_endpoints(&valid)
        .map_err(|e| failed(e).with_cause(cause::ADES_INVALID_PARAMETER))
}

/// Extracts TSA signer certificates from `id-aa-timeStampToken` unsigned attributes of a DER
/// CMS `ContentInfo{SignedData}` without copying `encapContentInfo` or hashing detached data.
fn extract_cades_tsa_certs(cms_der: &[u8]) -> Vec<Certificate> {
    use der::asn1::AnyRef;
    use der::{Decode, Reader, SliceReader, Tag, TagNumber};

    let mut out = Vec::new();
    let Ok(ci) = AnyRef::from_der(cms_der) else {
        return out;
    };
    if ci.header().tag() != Tag::Sequence {
        return out;
    }
    let Ok(mut ci_rd) = SliceReader::new(ci.value()) else {
        return out;
    };
    let Ok(content_type): Result<ObjectIdentifier, _> = ci_rd.decode() else {
        return out;
    };
    if content_type != oid::SIGNED_DATA {
        return out;
    }
    let Ok(content_ctx): Result<AnyRef<'_>, _> = ci_rd.decode() else {
        return out;
    };
    let Ok(sd) = AnyRef::from_der(content_ctx.value()) else {
        return out;
    };
    if sd.header().tag() != Tag::Sequence {
        return out;
    }
    let Ok(mut sd_rd) = SliceReader::new(sd.value()) else {
        return out;
    };
    // Skip version, digestAlgorithms, encapContentInfo (zero-copy).
    if sd_rd.decode::<AnyRef<'_>>().is_err()
        || sd_rd.decode::<AnyRef<'_>>().is_err()
        || sd_rd.decode::<AnyRef<'_>>().is_err()
    {
        return out;
    }
    // Skip optional [0] certificates and [1] crls to reach signerInfos SET.
    let mut signer_infos_raw = None;
    while !sd_rd.is_finished() {
        let Ok(field): Result<AnyRef<'_>, _> = sd_rd.decode() else {
            break;
        };
        if field.header().tag() == Tag::Set {
            signer_infos_raw = Some(field.value());
            break;
        }
    }
    let Some(signer_infos_bytes) = signer_infos_raw else {
        return out;
    };
    let Ok(mut si_set_rd) = SliceReader::new(signer_infos_bytes) else {
        return out;
    };
    while !si_set_rd.is_finished() {
        let Ok(si): Result<AnyRef<'_>, _> = si_set_rd.decode() else {
            break;
        };
        if si.header().tag() != Tag::Sequence {
            continue;
        }
        let Ok(mut si_rd) = SliceReader::new(si.value()) else {
            continue;
        };
        while !si_rd.is_finished() {
            let Ok(field): Result<AnyRef<'_>, _> = si_rd.decode() else {
                break;
            };
            if field.header().tag()
                != (Tag::ContextSpecific {
                    constructed: true,
                    number: TagNumber(1),
                })
            {
                continue;
            }
            // unsignedAttrs [1] IMPLICIT SET OF Attribute
            let Ok(mut attr_rd) = SliceReader::new(field.value()) else {
                continue;
            };
            while !attr_rd.is_finished() {
                let Ok(attr): Result<AnyRef<'_>, _> = attr_rd.decode() else {
                    break;
                };
                if attr.header().tag() != Tag::Sequence {
                    continue;
                }
                let Ok(mut a_rd) = SliceReader::new(attr.value()) else {
                    continue;
                };
                let Ok(attr_oid): Result<ObjectIdentifier, _> = a_rd.decode() else {
                    continue;
                };
                if attr_oid != oid::TIME_STAMP_TOKEN {
                    continue;
                }
                let Ok(values_set): Result<AnyRef<'_>, _> = a_rd.decode() else {
                    continue;
                };
                let Ok(mut val_rd) = SliceReader::new(values_set.value()) else {
                    continue;
                };
                while !val_rd.is_finished() {
                    let Ok(token_any): Result<AnyRef<'_>, _> = val_rd.decode() else {
                        break;
                    };
                    let Ok(token_der) = der::Encode::to_der(&token_any) else {
                        continue;
                    };
                    if let Ok(report) = cms::report(&token_der, None, &ReportSpec::default()) {
                        for s in report.signers {
                            if let Some(cert) = s.certificate
                                && !out.contains(&cert)
                            {
                                out.push(cert);
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

/// Extracts `<ds:X509Certificate>` signer certificates and `<xades:EncapsulatedTimeStamp>`
/// TSA certificates from a XAdES XML document.
fn extract_xades_certs(
    xml: &[u8],
    temporary: &TemporaryStore,
    scope: &mut ResourceScope,
) -> (Vec<Certificate>, Vec<Certificate>) {
    let mut signer_certs = Vec::new();
    let mut tsa_certs = Vec::new();
    let mut cursor = Cursor::new(xml);
    let Ok(mut doc) = oncl_xml::XmlDocument::index(
        Source::sequential(&mut cursor, Some(xml.len() as u64)),
        &oncl_xml::XmlLimits::default(),
        temporary,
        scope,
    ) else {
        return (signer_certs, tsa_certs);
    };
    let mut kind_stack: Vec<u8> = Vec::new();
    let mut active_regions: Vec<(u8, Vec<oncl_pki::io::Region>)> = Vec::new();
    {
        let mut events = doc.events();
        while let Ok(Some(ev)) = events.next_event() {
            match ev.kind {
                oncl_xml::XmlEventKind::Start => {
                    let kind = match ev.name.as_ref().map(|n| (n.namespace(), n.local())) {
                        Some((Some(XADES_NS), "EncapsulatedTimeStamp")) => 1,
                        Some((Some(DSIG_NS), "X509Certificate")) => 2,
                        _ => 0,
                    };
                    kind_stack.push(kind);
                    if kind != 0 {
                        active_regions.push((kind, Vec::new()));
                    }
                }
                oncl_xml::XmlEventKind::Text => {
                    if let Some(&k) = kind_stack.last()
                        && k != 0
                        && let Some((_, spans)) = active_regions.last_mut()
                    {
                        spans.push(ev.region);
                    }
                }
                oncl_xml::XmlEventKind::End => {
                    kind_stack.pop();
                }
                _ => {}
            }
        }
    }
    for (kind, spans) in active_regions {
        let mut b64 = Vec::new();
        for region in spans {
            let start = region.offset as usize;
            let end = start.saturating_add(region.len as usize);
            if let Some(slice) = xml.get(start..end) {
                b64.extend(slice.iter().copied().filter(|b| !b.is_ascii_whitespace()));
            }
        }
        let Ok(der) = STANDARD.decode(&b64) else {
            continue;
        };
        if kind == 1 {
            if let Ok(report) = cms::report(&der, None, &ReportSpec::default()) {
                for s in report.signers {
                    if let Some(cert) = s.certificate
                        && !tsa_certs.contains(&cert)
                    {
                        tsa_certs.push(cert);
                    }
                }
            }
        } else if kind == 2
            && let Ok(cert) = oncl_pki::cert::parse(&der)
            && !signer_certs.contains(&cert)
        {
            signer_certs.push(cert);
        }
    }
    (signer_certs, tsa_certs)
}

/// Extracts the responder certificate embedded in a DER `BasicOCSPResponse` matching its
/// `ResponderID` (`byName` or `byKey`).
fn extract_ocsp_responder_cert(basic_der: &[u8]) -> Option<Certificate> {
    use der::asn1::{AnyRef, OctetStringRef};
    use der::{Decode, Encode, Reader, SliceReader, Tag, TagNumber};

    let basic_seq = AnyRef::from_der(basic_der).ok()?;
    if basic_seq.header().tag() != Tag::Sequence {
        return None;
    }
    let mut reader = SliceReader::new(basic_seq.value()).ok()?;
    let tbs_response_data: AnyRef<'_> = reader.decode().ok()?;
    let _sig_alg: AnyRef<'_> = reader.decode().ok()?;
    let _signature: AnyRef<'_> = reader.decode().ok()?;
    if reader.is_finished() {
        return None;
    }
    let certs_wrapper: AnyRef<'_> = reader.decode().ok()?;
    if certs_wrapper.header().tag()
        != (Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(0),
        })
    {
        return None;
    }
    let certs_seq = AnyRef::from_der(certs_wrapper.value()).ok()?;
    if certs_seq.header().tag() != Tag::Sequence {
        return None;
    }
    let mut certs = Vec::new();
    let mut cert_reader = SliceReader::new(certs_seq.value()).ok()?;
    while !cert_reader.is_finished() {
        let cert_any: AnyRef<'_> = cert_reader.decode().ok()?;
        let cert_der = cert_any.to_der().ok()?;
        if let Ok(cert) = oncl_pki::cert::parse(&cert_der) {
            certs.push(cert);
        }
    }
    if certs.is_empty() {
        return None;
    }

    if tbs_response_data.header().tag() != Tag::Sequence {
        return None;
    }
    let mut rd = SliceReader::new(tbs_response_data.value()).ok()?;
    let first: AnyRef<'_> = rd.decode().ok()?;
    let responder_id = if first.header().tag()
        == (Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(0),
        }) {
        rd.decode::<AnyRef<'_>>().ok()?
    } else {
        first
    };

    match responder_id.header().tag() {
        Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(1),
        } => {
            let name_der = responder_id.value();
            certs.into_iter().find(|c| {
                c.tbs_certificate()
                    .subject()
                    .to_der()
                    .is_ok_and(|s| s == name_der)
            })
        }
        Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(2),
        } => {
            let key_hash = <&OctetStringRef>::from_der(responder_id.value())
                .ok()?
                .as_bytes();
            certs
                .into_iter()
                .find(|c| ocsp::key_hash(c).as_slice() == key_hash)
        }
        _ => None,
    }
}

/// Acquires chain certificates and revocation status (OCSP with CRL fallback for leaf and
/// intermediate CAs, plus CRL for delegated OCSP responders lacking `id-pkix-ocsp-nocheck`)
/// for `leaf` into `out`.
#[allow(clippy::too_many_arguments)]
fn acquire_path_material(
    leaf: &Certificate,
    anchors: &CaSet,
    intermediates: &[Certificate],
    now: OffsetDateTime,
    raw_http: &dyn HttpTransport,
    transport: &dyn HttpTransport,
    scope: &ResourceScope,
    out: &mut OwnedMaterial,
) -> HostResult<()> {
    let path = pkix::build_anchored_path(
        leaf,
        anchors,
        intermediates,
        pkix::validation_time(leaf, now),
    )
    .map_err(|e| {
        failed(format!("certificate chain build failed: {e}"))
            .with_cause(cause::ADES_CHAIN_BUILD_FAILED)
    })?;

    for cert in &path {
        out.push_cert(cert.clone());
    }

    for pair in path.windows(2) {
        let cert = &pair[0];
        let issuer = &pair[1];
        let has_crl = !crl::crl_urls(cert).is_empty();
        if ocsp::ocsp_url(cert).is_some() {
            let req = ocsp::RequestSpec {
                cert_id_hash: HashAlg::Sha1,
                nonce: NonceSpec::None,
                method: PkiMethod::Post { content_type: None },
                url: None,
                timeout: Duration::from_secs(10),
            };
            match ocsp::fetch(cert, issuer, &req, transport, None) {
                Ok(fetched) if fetched.response_status == 0 => {
                    // Check whether a delegated responder lacks `id-pkix-ocsp-nocheck`;
                    // if so, embed the responder cert and fetch its CRL using its issuer.
                    let mut responder_ok = true;
                    if let Some(basic) = fetched.basic.as_deref()
                        && let Some(responder) = extract_ocsp_responder_cert(basic)
                        && &responder != issuer
                    {
                        let has_nocheck = responder
                            .tbs_certificate()
                            .extensions()
                            .into_iter()
                            .flatten()
                            .any(|e| e.extn_id == oid::OCSP_NOCHECK);
                        if !has_nocheck {
                            let resp_path =
                                pkix::build_anchored_path(&responder, anchors, intermediates, now);
                            let resp_issuer = resp_path.as_ref().ok().and_then(|p| p.get(1));
                            let resp_crls = crl::crl_urls(&responder);
                            match (resp_issuer, resp_crls.is_empty()) {
                                (Some(resp_issuer), false) => {
                                    let valid_urls: Vec<String> = resp_crls
                                        .into_iter()
                                        .filter(|u| {
                                            is_http_url(u)
                                                && NetworkPolicy::only_endpoints([u.as_str()])
                                                    .is_ok()
                                        })
                                        .collect();
                                    let resp_net = NetworkPolicy::only_endpoints(&valid_urls)
                                        .unwrap_or_else(|_| NetworkPolicy::deny_all());
                                    let resp_transport =
                                        DeadlineTransport::new(raw_http, &resp_net, scope);
                                    let crl_res = crl::fetch_for(
                                        &responder,
                                        resp_issuer,
                                        &resp_transport,
                                        crl::TIMEOUT,
                                        now,
                                    );
                                    resp_transport.finish().map_err(processing_error)?;
                                    match crl_res {
                                        Ok((crls, _)) if !crls.is_empty() => {
                                            out.push_cert(responder.clone());
                                            for bytes in crls {
                                                out.push_crl(bytes);
                                            }
                                        }
                                        Ok(_) if !has_crl => {
                                            return Err(failed(
                                                "delegated OCSP responder CRL distribution point returned no CRL",
                                            )
                                            .with_cause(cause::ADES_REVOCATION_DATA_MISSING));
                                        }
                                        Err(e) if !has_crl => {
                                            return Err(failed(format!(
                                                "delegated OCSP responder CRL fetch failed: {e}"
                                            ))
                                            .with_cause(cause::ADES_REVOCATION_DATA_MISSING));
                                        }
                                        _ => {
                                            responder_ok = false;
                                        }
                                    }
                                }
                                _ if !has_crl => {
                                    return Err(failed(
                                        "delegated OCSP responder lacks id-pkix-ocsp-nocheck and usable CRL",
                                    )
                                    .with_cause(cause::ADES_REVOCATION_DATA_MISSING));
                                }
                                _ => {
                                    responder_ok = false;
                                }
                            }
                        }
                    }
                    if responder_ok {
                        out.push_ocsp(fetched.response);
                        continue;
                    }
                }
                Ok(fetched) if !has_crl => {
                    return Err(failed(format!(
                        "OCSP responder returned status {}",
                        fetched.response_status
                    ))
                    .with_cause(cause::ADES_OCSP_FAILED));
                }
                Err(e) if !has_crl => {
                    return Err(failed(format!("OCSP fetch failed: {e}"))
                        .with_cause(cause::ADES_OCSP_FAILED));
                }
                _ => {}
            }
        }
        if has_crl {
            let (crls, _) =
                crl::fetch_for(cert, issuer, transport, crl::TIMEOUT, now).map_err(|e| {
                    failed(format!("CRL fetch failed: {e}")).with_cause(cause::ADES_CRL_FAILED)
                })?;
            if crls.is_empty() {
                return Err(failed("CRL distribution point returned no CRL")
                    .with_cause(cause::ADES_REVOCATION_DATA_MISSING));
            }
            for bytes in crls {
                out.push_crl(bytes);
            }
        } else {
            return Err(failed("no OCSP or CRL endpoint available for certificate")
                .with_cause(cause::ADES_REVOCATION_DATA_MISSING));
        }
    }
    Ok(())
}

fn signer_common_name(cert: &Certificate) -> Option<String> {
    let subject = cert.tbs_certificate().subject();
    info::common_name(subject)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let dn = info::kalkan_dn(subject);
            (!dn.is_empty()).then_some(dn)
        })
}

fn unique_signature_id() -> HostResult<String> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|e| {
        failed(format!("random bytes failed: {e}")).with_cause(cause::ADES_IO_ERROR)
    })?;
    let mut id = String::with_capacity("Signature-".len() + 32);
    id.push_str("Signature-");
    for b in nonce {
        let _ = write!(&mut id, "{b:02x}");
    }
    Ok(id)
}

fn resource_limits() -> ResourceLimits {
    let max_kept = crate::BUILTIN_MAX_KEPT as u64;
    let defaults = ResourceLimits::default();
    ResourceLimits {
        input_bytes: defaults.input_bytes.min(max_kept),
        container_bytes: defaults.container_bytes.min(max_kept),
        output_bytes: defaults.output_bytes.min(max_kept),
        memory_bytes: defaults.memory_bytes.min(max_kept),
        temp_bytes: defaults.temp_bytes.min(max_kept.saturating_mul(4)),
        ..defaults
    }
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
        max_coverage_bytes: resource_limits().output_bytes,
    }
}

fn resource_scope() -> HostResult<ResourceScope> {
    let limits = resource_limits();
    let budget = SharedBudget::new(limits.clone()).map_err(processing_error)?;
    Arc::new(budget)
        .begin(limits, Arc::new(Unattended))
        .map_err(processing_error)
}

fn processing_error(e: ProcessingError) -> HostError {
    let c = match &e {
        ProcessingError::Io(_) => cause::ADES_IO_ERROR,
        ProcessingError::InvalidInput(_) | ProcessingError::InvalidLimits => {
            cause::ADES_INVALID_PARAMETER
        }
        _ => cause::ADES_SIGNING_FAILED,
    };
    failed(e).with_cause(c)
}

fn key_error(e: &KeyError) -> &'static str {
    match e {
        KeyError::UnknownKeyAlgorithm(_) | KeyError::UnsupportedAlgorithm => {
            cause::ADES_UNKNOWN_ALGORITHM
        }
        KeyError::WithAppliedState { source, .. } => key_error(source),
        _ => cause::ADES_SIGNING_FAILED,
    }
}

fn cms_error(e: &CmsError) -> &'static str {
    match e {
        CmsError::UnknownAlgorithm(_) => cause::ADES_UNKNOWN_ALGORITHM,
        CmsError::Key(k) => key_error(k),
        _ => cause::ADES_CMS_FAILED,
    }
}

fn stream_error(e: &StreamError) -> &'static str {
    match e {
        StreamError::Cms(c) => cms_error(c),
        StreamError::AfterKeyUse { source, .. } => stream_error(source),
        StreamError::Processing(ProcessingError::Io(_)) => cause::ADES_IO_ERROR,
        StreamError::Processing(_) => cause::ADES_CMS_FAILED,
        StreamError::MissingTemporaryStore => cause::ADES_IO_ERROR,
    }
}

fn cades_error(e: AdesError) -> HostError {
    let c = cades_cause(&e);
    failed(e).with_cause(c)
}

fn malformed_cades_cause(msg: &str) -> Option<&'static str> {
    if msg.contains("algorithm not authorized") {
        Some(cause::ADES_UNKNOWN_ALGORITHM)
    } else if msg.contains("did not validate")
        || msg.contains("must validate")
        || msg.contains("did not reach the requested level")
    {
        Some(cause::ADES_VALIDATION_FAILED)
    } else {
        None
    }
}

fn cades_cause(e: &AdesError) -> &'static str {
    match e {
        AdesError::AfterKeyUse { source, .. } => cades_cause(source),
        AdesError::Timestamp(_)
        | AdesError::Evidence(EvidenceError::Timestamp(_))
        | AdesError::MissingConfiguration => cause::ADES_TIMESTAMP_FAILED,
        AdesError::Evidence(EvidenceError::Processing(ProcessingError::Io(_)))
        | AdesError::Processing(ProcessingError::Io(_)) => cause::ADES_IO_ERROR,
        AdesError::Evidence(EvidenceError::InvalidBinding) => cause::ADES_VALIDATION_FAILED,
        AdesError::Evidence(_) => cause::ADES_VALIDATION_FAILED,
        AdesError::Cms(CmsError::Malformed(msg))
        | AdesError::Stream(StreamError::Cms(CmsError::Malformed(msg)))
            if malformed_cades_cause(msg).is_some() =>
        {
            malformed_cades_cause(msg).expect("checked is_some")
        }
        AdesError::Cms(c) => cms_error(c),
        AdesError::Stream(s) => stream_error(s),
        AdesError::Processing(_) => cause::ADES_CMS_FAILED,
    }
}

fn xades_error(e: XmlSourceError) -> HostError {
    let c = match &e {
        XmlSourceError::AlgorithmDenied => cause::ADES_UNKNOWN_ALGORITHM,
        XmlSourceError::Xml(XmlError::UnsupportedAlgorithm(_)) => cause::ADES_UNKNOWN_ALGORITHM,
        XmlSourceError::Xml(XmlError::Key(k)) => key_error(k),
        XmlSourceError::Xml(
            XmlError::Parse(_)
            | XmlError::NotWellFormed(_)
            | XmlError::Prolog { .. }
            | XmlError::Doctype
            | XmlError::TooLarge
            | XmlError::TooDeep,
        ) => cause::ADES_FORMAT_FAILURE,
        XmlSourceError::Xml(_) => cause::ADES_XML_FAILED,
        XmlSourceError::Malformed("Create cannot replace existing XML signatures") => {
            cause::ADES_ALREADY_SIGNED
        }
        XmlSourceError::Unsupported(
            "Add would change the bytes an existing signature reference covers",
        ) => cause::ADES_NOT_MULTI_SIGNABLE,
        XmlSourceError::Malformed("XAdES evidence issuer path")
        | XmlSourceError::Malformed("final XAdES validation failed: signer chain") => {
            cause::ADES_CHAIN_BUILD_FAILED
        }
        XmlSourceError::Malformed("XAdES OCSP unsuccessful") => cause::ADES_OCSP_FAILED,
        XmlSourceError::Malformed("final XAdES validation failed: signer revocation status") => {
            cause::ADES_REVOCATION_DATA_MISSING
        }
        XmlSourceError::Malformed("final XAdES validation failed: signature time-stamp") => {
            cause::ADES_TIMESTAMP_FAILED
        }
        XmlSourceError::Malformed(msg)
            if msg.starts_with("final XAdES validation failed")
                || msg.contains("validation failed") =>
        {
            cause::ADES_VALIDATION_FAILED
        }
        XmlSourceError::Malformed(_) => cause::ADES_XML_FAILED,
        XmlSourceError::Unsupported(_) => cause::ADES_UNSUPPORTED_OPERATION,
        XmlSourceError::Evidence(EvidenceError::Timestamp(_)) => cause::ADES_TIMESTAMP_FAILED,
        XmlSourceError::Evidence(EvidenceError::Processing(ProcessingError::Io(_)))
        | XmlSourceError::Processing(ProcessingError::Io(_)) => cause::ADES_IO_ERROR,
        XmlSourceError::Processing(ProcessingError::InvalidInput(_)) => cause::ADES_FORMAT_FAILURE,
        XmlSourceError::Evidence(_) => cause::ADES_VALIDATION_FAILED,
        XmlSourceError::Acquisition(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("no crl distribution point") || lower.contains("no ocsp") {
                cause::ADES_REVOCATION_DATA_MISSING
            } else if lower.contains("ocsp") {
                cause::ADES_OCSP_FAILED
            } else if lower.contains("crl") {
                cause::ADES_CRL_FAILED
            } else {
                cause::ADES_REVOCATION_DATA_MISSING
            }
        }
        XmlSourceError::Processing(_) => cause::ADES_XML_FAILED,
    };
    failed(e).with_cause(c)
}

fn pades_error(e: PdfError) -> HostError {
    if let PdfError::Processing(p) = e {
        return match p {
            ProcessingError::InvalidInput(_) => {
                failed(PdfError::Processing(p)).with_cause(cause::ADES_FORMAT_FAILURE)
            }
            other => processing_error(other),
        };
    }
    let c = match &e {
        PdfError::Io(_) => cause::ADES_IO_ERROR,
        PdfError::Malformed(_) | PdfError::Unsupported("PDF header") => cause::ADES_FORMAT_FAILURE,
        PdfError::Unsupported("signer algorithm disallowed") => cause::ADES_UNKNOWN_ALGORITHM,
        PdfError::Unsupported("PAdES extension requires acquired status material") => {
            cause::ADES_REVOCATION_DATA_MISSING
        }
        PdfError::Unsupported(msg)
            if msg.contains("did not validate")
                || msg.contains("must validate")
                || msg.contains("did not reach the requested level") =>
        {
            cause::ADES_VALIDATION_FAILED
        }
        PdfError::Unsupported(_) => cause::ADES_UNSUPPORTED_OPERATION,
        PdfError::Limit(_) => cause::ADES_INVALID_PARAMETER,
        PdfError::Cms(s) => stream_error(s),
        PdfError::Ades(a) => cades_cause(a),
        PdfError::Processing(_) => unreachable!(),
    };
    failed(e).with_cause(c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtins::Inert;
    use crate::caps::data::data_sign_ades;
    use crate::manifest::Capabilities;
    use crate::runtime::{GuestLimits, SessionContext, Trust};
    use crate::{HostServices, Localized};
    use oncl_flows::Locale;
    use oncl_pdk::abi::{AdesPlacement, Bytes, ErrorCode};
    use oncl_pki::pkcs12::load;
    use oncl_pki_testing::{MockCrl, MockOcsp, MockTsa, RouteTransport};
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-11-03 12:00 UTC);

    fn fixed_clock() -> OffsetDateTime {
        NOW
    }

    fn load_entry(name: &str) -> KeyEntry {
        let f = oncl_testkit::synthetic(name);
        load(&oncl_testkit::read(&f.path), &f.password)
            .unwrap()
            .remove(0)
    }

    fn minimal_pdf() -> Vec<u8> {
        let mut pdf = b"%PDF-1.7\n".to_vec();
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

    struct TestFixture {
        state: HostState,
        handle: u32,
        anchors: CaSet,
        intermediates: Vec<Certificate>,
        http: Arc<dyn HttpTransport>,
    }

    impl TestFixture {
        fn new(max_kept: usize, with_tsa: bool) -> Self {
            let root = load_entry("root-gost2015.key");
            let inter = load_entry("inter-gost2015.key");
            let signer = load_entry("inter-user-gost2015-sign");
            let mut tsa_entry = load_entry("tsa-gost2015");
            // Ensure TSA cert has a CRL distribution point signed by root so LT/LTA
            // revocation checks pass strictly.
            let signer_crl_urls = crl::crl_urls(&signer.cert);
            let inter_crl_urls = crl::crl_urls(&inter.cert);
            let tsa_crl_urls = crl::crl_urls(&tsa_entry.cert);
            if tsa_crl_urls.is_empty() && ocsp::ocsp_url(&tsa_entry.cert).is_none() {
                let mut spec = oncl_pki_testing::TestCertSpec::from_cert(&tsa_entry.cert);
                // Reuse inter's CDP extension (points to root's CRL).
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
                tsa_entry.cert = oncl_pki_testing::issue_cert(&root, spec);
            }
            let ocsp_entry = load_entry("ocsp-gost2015");

            let ocsp = Arc::new(MockOcsp::new(ocsp_entry).with_now(NOW));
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

            let mut routes: Vec<(String, Arc<dyn HttpTransport>)> = Vec::new();
            if let Some(url) = ocsp::ocsp_url(&signer.cert) {
                routes.push((url, Arc::clone(&ocsp) as Arc<dyn HttpTransport>));
            }
            routes.push((
                "http://ocsp.pki.gov.kz".to_owned(),
                Arc::clone(&ocsp) as Arc<dyn HttpTransport>,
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
            if with_tsa {
                let tsa = Arc::new(MockTsa::new(tsa_entry).with_gen_time(NOW));
                routes.push(("http://tsp.pki.gov.kz".to_owned(), tsa));
            }
            let http: Arc<dyn HttpTransport> = Arc::new(RouteTransport::new(routes));

            let mut services = HostServices::interactive(
                Arc::new(Inert),
                Arc::new(Inert),
                Arc::clone(&http),
                oncl_token::Tokens::disabled(),
            );
            services.cas = Arc::new(CaSet::new(vec![root.cert.clone(), inter.cert.clone()]));
            services.clock = fixed_clock;

            let session = SessionContext {
                session: 1,
                plugin_id: "test.ades".to_owned(),
                plugin_name: Localized {
                    ru: String::new(),
                    kk: String::new(),
                    en: String::new(),
                },
                shared: Arc::default(),
                trust: Trust::Builtin,
            };
            let mut state = HostState::new(
                GuestLimits::new(wasmi::StoreLimitsBuilder::new().build()),
                services,
                session,
                Arc::new(Capabilities {
                    builtin: true,
                    keys: true,
                    ..Capabilities::default()
                }),
                16 << 20,
                max_kept,
            );
            state.begin_call(Some("https://example.kz".to_owned()), Locale::Ru);
            // Insert signer directly into the KeyTable via a helper call.
            let handle = state
                .keys
                .insert_for_test(signer, Arc::from([inter.cert.clone()]));
            Self {
                state,
                handle,
                anchors: CaSet::new(vec![root.cert]),
                intermediates: vec![inter.cert],
                http,
            }
        }

        fn read_marker(&self, marker: &str) -> Vec<u8> {
            self.state
                .call
                .data
                .as_ref()
                .unwrap()
                .get(marker.as_bytes())
                .unwrap()
                .to_vec()
        }

        fn verify_network(&self) -> NetworkPolicy {
            let mut urls: Vec<String> = vec![
                "http://tsp.pki.gov.kz".to_owned(),
                "http://ocsp.pki.gov.kz".to_owned(),
                "http://crl.pki.gov.kz".to_owned(),
            ];
            for cert in self.anchors.certs().iter().chain(&self.intermediates) {
                if let Some(u) = ocsp::ocsp_url(cert) {
                    urls.push(u);
                }
                urls.extend(crl::crl_urls(cert));
            }
            if let Ok((entry, _)) = self.state.keys.key_and_certs(self.handle) {
                if let Some(u) = ocsp::ocsp_url(&entry.cert) {
                    urls.push(u);
                }
                urls.extend(crl::crl_urls(&entry.cert));
            }
            NetworkPolicy::only_endpoints(&urls).unwrap()
        }
    }

    #[test]
    fn cades_all_levels_attached_and_detached_verify() {
        let mut f = TestFixture::new(32 << 20, true);
        let payload = b"OpenNCALayer AdES CAdES payload";
        let temp = TemporaryStore::new(&std::env::temp_dir()).unwrap();
        let network = f.verify_network();

        for detached in [false, true] {
            for (abi_level, expected) in [
                (AdesLevel::B, PkiAdesLevel::B),
                (AdesLevel::T, PkiAdesLevel::T),
                (AdesLevel::Lt, PkiAdesLevel::Lt),
                (AdesLevel::Lta, PkiAdesLevel::Lta),
            ] {
                let marker = data_sign_ades(
                    &mut f.state,
                    DataSignAdesArgs {
                        handle: f.handle,
                        format: AdesFormat::Cades,
                        level: abi_level,
                        data: Bytes::from(payload.to_vec()),
                        detached,
                        multi_signable: false,
                        reason: None,
                        placement: AdesPlacement::NewPage,
                        logo: None,
                    },
                )
                .unwrap_or_else(|e| panic!("CAdES {abi_level:?} detached={detached}: {e}"));

                let b64 = f.read_marker(&marker);
                let der = STANDARD.decode(&b64).expect("CAdES output is Base64 DER");

                let scope = resource_scope().unwrap();
                let adapter = AdesHttp(f.http.as_ref());
                let transport = DeadlineTransport::new(&adapter, &network, &scope);
                let validation = ValidationContext {
                    policy: ValidationPolicy::StrictOnline,
                    now: NOW,
                    anchors: &f.anchors,
                    intermediates: &f.intermediates,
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
                let mut der_cursor = Cursor::new(der.as_slice());
                let mut payload_cursor = Cursor::new(payload.as_slice());
                let detached_src = detached
                    .then(|| Source::sequential(&mut payload_cursor, Some(payload.len() as u64)));
                let report = oncl_pki::cms::ades::verify(
                    expected,
                    Source::sequential(&mut der_cursor, Some(der.len() as u64)),
                    detached_src,
                    &services,
                    ADES_ALLOWED_ALGS,
                    &scope,
                )
                .unwrap();
                assert_eq!(report.verdict, oncl_pki::validation::Verdict::Valid);
                assert_eq!(report.level(), Some(expected));
            }
        }
    }

    #[test]
    fn xades_all_levels_and_multi_signable_errors() {
        let mut f = TestFixture::new(32 << 20, true);
        let xml = b"<doc><item>Hello AdES</item></doc>";
        let temp = TemporaryStore::new(&std::env::temp_dir()).unwrap();
        let network = f.verify_network();

        let mut signed_b_xml = Vec::new();
        for (abi_level, expected) in [
            (AdesLevel::B, PkiAdesLevel::B),
            (AdesLevel::T, PkiAdesLevel::T),
            (AdesLevel::Lt, PkiAdesLevel::Lt),
            (AdesLevel::Lta, PkiAdesLevel::Lta),
        ] {
            let marker = data_sign_ades(
                &mut f.state,
                DataSignAdesArgs {
                    handle: f.handle,
                    format: AdesFormat::Xades,
                    level: abi_level,
                    data: Bytes::from(xml.to_vec()),
                    detached: false,
                    multi_signable: false,
                    reason: None,
                    placement: AdesPlacement::NewPage,
                    logo: None,
                },
            )
            .unwrap_or_else(|e| panic!("XAdES {abi_level:?}: {e}"));

            let out = f.read_marker(&marker);
            let out_str = std::str::from_utf8(&out).expect("XAdES output is UTF-8 XML");
            assert!(out_str.contains("QualifyingProperties"));
            if abi_level == AdesLevel::B {
                signed_b_xml = out.clone();
            }

            let mut scope = resource_scope().unwrap();
            let adapter = AdesHttp(f.http.as_ref());
            let transport = DeadlineTransport::new(&adapter, &network, &scope);
            let validation = ValidationContext {
                policy: ValidationPolicy::StrictOnline,
                now: NOW,
                anchors: &f.anchors,
                intermediates: &f.intermediates,
                http: &transport,
            };
            let profile = oncl_xml::XmlVerifyProfile {
                required_level: Some(expected),
                allowed_signature_algorithms: ADES_ALLOWED_ALGS,
                evidence_limits: Some(evidence_limits()),
                ..Default::default()
            };
            let mut cursor = Cursor::new(out.as_slice());
            let report = oncl_xml::verify_source(
                Source::sequential(&mut cursor, Some(out.len() as u64)),
                &profile,
                &temp,
                &validation,
                &network,
                &mut scope,
            )
            .unwrap();
            assert_eq!(
                report.validation.verdict,
                oncl_pki::validation::Verdict::Valid
            );
            assert_eq!(report.minimum_level(), Some(expected));
        }

        // Re-signing already signed XML with multi_signable = false -> ALREADY_SIGNED
        let err = data_sign_ades(
            &mut f.state,
            DataSignAdesArgs {
                handle: f.handle,
                format: AdesFormat::Xades,
                level: AdesLevel::B,
                data: Bytes::from(signed_b_xml.clone()),
                detached: false,
                multi_signable: false,
                reason: None,
                placement: AdesPlacement::NewPage,
                logo: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.cause(), Some(cause::ADES_ALREADY_SIGNED));

        // Re-signing non-multi-signable XML with multi_signable = true -> NOT_MULTI_SIGNABLE
        let err = data_sign_ades(
            &mut f.state,
            DataSignAdesArgs {
                handle: f.handle,
                format: AdesFormat::Xades,
                level: AdesLevel::B,
                data: Bytes::from(signed_b_xml),
                detached: false,
                multi_signable: true,
                reason: None,
                placement: AdesPlacement::NewPage,
                logo: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.cause(), Some(cause::ADES_NOT_MULTI_SIGNABLE));
    }

    #[test]
    fn pades_all_levels_with_cyrillic_reason_and_marker_input_verify() {
        let mut f = TestFixture::new(32 << 20, true);
        let pdf = minimal_pdf();
        let pdf_marker = f
            .state
            .call
            .data
            .as_mut()
            .unwrap()
            .keep(pdf)
            .expect("keep input pdf");
        let temp = TemporaryStore::new(&std::env::temp_dir()).unwrap();
        let network = f.verify_network();

        for (abi_level, expected) in [
            (AdesLevel::B, PkiAdesLevel::B),
            (AdesLevel::T, PkiAdesLevel::T),
            (AdesLevel::Lt, PkiAdesLevel::Lt),
            (AdesLevel::Lta, PkiAdesLevel::Lta),
        ] {
            let marker = data_sign_ades(
                &mut f.state,
                DataSignAdesArgs {
                    handle: f.handle,
                    format: AdesFormat::Pades,
                    level: abi_level,
                    data: Bytes::from(pdf_marker.as_bytes().to_vec()),
                    detached: false,
                    multi_signable: false,
                    reason: Some("Құжатқа қол қою / Подпись".to_owned()),
                    placement: AdesPlacement::LastPage,
                    logo: None,
                },
            )
            .unwrap_or_else(|e| panic!("PAdES {abi_level:?}: {e}"));

            let b64 = f.read_marker(&marker);
            let signed_pdf = STANDARD.decode(&b64).expect("PAdES output is Base64 PDF");
            assert!(signed_pdf.starts_with(b"%PDF-"));
            assert!(
                signed_pdf
                    .windows(b"/Reason <FEFF".len())
                    .any(|w| w == b"/Reason <FEFF"),
                "Cyrillic/Kazakh /Reason should be UTF-16BE hex encoded"
            );

            let mut scope = resource_scope().unwrap();
            let adapter = AdesHttp(f.http.as_ref());
            let transport = DeadlineTransport::new(&adapter, &network, &scope);
            let validation = ValidationContext {
                policy: ValidationPolicy::StrictOnline,
                now: NOW,
                anchors: &f.anchors,
                intermediates: &f.intermediates,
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
            let mut cursor = Cursor::new(signed_pdf.as_slice());
            let report = oncl_pdf::ades::verify(
                expected,
                Source::sequential(&mut cursor, Some(signed_pdf.len() as u64)),
                &oncl_pdf::PdfLimits::default(),
                &services,
                ADES_ALLOWED_ALGS,
                &mut scope,
            )
            .unwrap();
            assert_eq!(report.verdict, oncl_pki::validation::Verdict::Valid);
            assert_eq!(report.level(), Some(expected));
        }
    }

    #[test]
    fn error_causes_and_over_limit_drops() {
        let mut f = TestFixture::new(32 << 20, false);

        // Unknown handle -> ADES_KEYSTORE_ERROR
        let err = data_sign_ades(
            &mut f.state,
            DataSignAdesArgs {
                handle: 9999,
                format: AdesFormat::Cades,
                level: AdesLevel::B,
                data: Bytes::from(b"hi".to_vec()),
                detached: false,
                multi_signable: false,
                reason: None,
                placement: AdesPlacement::NewPage,
                logo: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.cause(), Some(cause::ADES_KEYSTORE_ERROR));

        // Malformed XML -> ADES_FORMAT_FAILURE
        let err = data_sign_ades(
            &mut f.state,
            DataSignAdesArgs {
                handle: f.handle,
                format: AdesFormat::Xades,
                level: AdesLevel::B,
                data: Bytes::from(b"<broken".to_vec()),
                detached: false,
                multi_signable: false,
                reason: None,
                placement: AdesPlacement::NewPage,
                logo: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.cause(), Some(cause::ADES_FORMAT_FAILURE));

        // Malformed PDF -> ADES_FORMAT_FAILURE
        let err = data_sign_ades(
            &mut f.state,
            DataSignAdesArgs {
                handle: f.handle,
                format: AdesFormat::Pades,
                level: AdesLevel::B,
                data: Bytes::from(b"not a pdf".to_vec()),
                detached: false,
                multi_signable: false,
                reason: None,
                placement: AdesPlacement::NewPage,
                logo: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.cause(), Some(cause::ADES_FORMAT_FAILURE));

        // Oversized logo -> ADES_INVALID_PARAMETER
        let err = data_sign_ades(
            &mut f.state,
            DataSignAdesArgs {
                handle: f.handle,
                format: AdesFormat::Pades,
                level: AdesLevel::B,
                data: Bytes::from(minimal_pdf()),
                detached: false,
                multi_signable: false,
                reason: None,
                placement: AdesPlacement::NewPage,
                logo: Some(Bytes::from(vec![0u8; MAX_STAMP_LOGO_BYTES + 1])),
            },
        )
        .unwrap_err();
        assert_eq!(err.cause(), Some(cause::ADES_INVALID_PARAMETER));

        // Unreachable TSA -> ADES_TIMESTAMP_FAILED
        let err = data_sign_ades(
            &mut f.state,
            DataSignAdesArgs {
                handle: f.handle,
                format: AdesFormat::Cades,
                level: AdesLevel::T,
                data: Bytes::from(b"hi".to_vec()),
                detached: false,
                multi_signable: false,
                reason: None,
                placement: AdesPlacement::NewPage,
                logo: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.cause(), Some(cause::ADES_TIMESTAMP_FAILED));

        // Over CallData limit -> drops connection
        let mut tiny = TestFixture::new(16, true);
        let err = data_sign_ades(
            &mut tiny.state,
            DataSignAdesArgs {
                handle: tiny.handle,
                format: AdesFormat::Cades,
                level: AdesLevel::B,
                data: Bytes::from(b"payload".to_vec()),
                detached: false,
                multi_signable: false,
                reason: None,
                placement: AdesPlacement::NewPage,
                logo: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::Limit);
        assert!(tiny.state.call.drop);
    }

    struct CountingFailingHttp(std::sync::atomic::AtomicUsize);

    impl CountingFailingHttp {
        fn new() -> Self {
            Self(std::sync::atomic::AtomicUsize::new(0))
        }

        fn calls(&self) -> usize {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl HttpTransport for CountingFailingHttp {
        fn send(&self, request: &HttpRequest<'_>) -> Result<HttpReply, HttpError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(HttpError::other(format!(
                "offline transport: {}",
                request.url
            )))
        }
    }

    fn cdp_extension(url: &str) -> x509_cert::ext::Extension {
        use der::Encode as _;
        use der::asn1::Ia5String;
        use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
        use x509_cert::ext::pkix::{CrlDistributionPoints, crl::dp::DistributionPoint};

        let cdp = CrlDistributionPoints(vec![DistributionPoint {
            distribution_point: Some(DistributionPointName::FullName(vec![
                GeneralName::UniformResourceIdentifier(Ia5String::new(url).unwrap()),
            ])),
            reasons: None,
            crl_issuer: None,
        }]);
        x509_cert::ext::Extension {
            extn_id: ObjectIdentifier::new_unwrap("2.5.29.31"),
            critical: false,
            extn_value: der::asn1::OctetString::new(cdp.to_der().unwrap()).unwrap(),
        }
    }

    fn aia_ocsp_extension(url: &str) -> x509_cert::ext::Extension {
        use der::Encode as _;
        use der::asn1::Ia5String;
        use x509_cert::ext::pkix::name::GeneralName;
        use x509_cert::ext::pkix::{AccessDescription, AuthorityInfoAccessSyntax};

        let aia = AuthorityInfoAccessSyntax(vec![AccessDescription {
            access_method: oid::AD_OCSP,
            access_location: GeneralName::UniformResourceIdentifier(Ia5String::new(url).unwrap()),
        }]);
        x509_cert::ext::Extension {
            extn_id: ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1"),
            critical: false,
            extn_value: der::asn1::OctetString::new(aia.to_der().unwrap()).unwrap(),
        }
    }

    #[test]
    fn offline_level_b_and_tsa_only_level_t_succeed_for_all_formats() {
        let root = load_entry("root-gost2015.key");
        let inter = load_entry("inter-gost2015.key");
        let signer = load_entry("inter-user-gost2015-sign");
        let tsa_entry = load_entry("tsa-gost2015");

        // 1. Level B with a failing/offline HTTP transport: zero HTTP calls for all 3 formats.
        let offline_http = Arc::new(CountingFailingHttp::new());
        let make_state = |http: Arc<dyn HttpTransport>| {
            let mut services = HostServices::interactive(
                Arc::new(Inert),
                Arc::new(Inert),
                http,
                oncl_token::Tokens::disabled(),
            );
            services.cas = Arc::new(CaSet::new(vec![root.cert.clone(), inter.cert.clone()]));
            services.clock = fixed_clock;
            let session = SessionContext {
                session: 1,
                plugin_id: "test.offline".to_owned(),
                plugin_name: Localized {
                    ru: String::new(),
                    kk: String::new(),
                    en: String::new(),
                },
                shared: Arc::default(),
                trust: Trust::Builtin,
            };
            let mut state = HostState::new(
                GuestLimits::new(wasmi::StoreLimitsBuilder::new().build()),
                services,
                session,
                Arc::new(Capabilities {
                    builtin: true,
                    keys: true,
                    ..Capabilities::default()
                }),
                16 << 20,
                32 << 20,
            );
            state.begin_call(Some("https://example.kz".to_owned()), Locale::Ru);
            let handle = state
                .keys
                .insert_for_test(signer.clone(), Arc::from([inter.cert.clone()]));
            (state, handle)
        };

        let (mut state, handle) = make_state(Arc::clone(&offline_http) as Arc<dyn HttpTransport>);
        for (format, data, detached) in [
            (AdesFormat::Cades, b"offline cades".to_vec(), false),
            (AdesFormat::Cades, b"offline cades detached".to_vec(), true),
            (AdesFormat::Xades, b"<doc>offline</doc>".to_vec(), false),
            (AdesFormat::Pades, minimal_pdf(), false),
        ] {
            data_sign_ades(
                &mut state,
                DataSignAdesArgs {
                    handle,
                    format,
                    level: AdesLevel::B,
                    data: Bytes::from(data),
                    detached,
                    multi_signable: false,
                    reason: None,
                    placement: AdesPlacement::NewPage,
                    logo: None,
                },
            )
            .unwrap_or_else(|e| panic!("offline {format:?} B detached={detached}: {e}"));
        }
        assert_eq!(
            offline_http.calls(),
            0,
            "Level B must make zero HTTP requests"
        );

        // 2. Level T with TSA-only transport (no OCSP/CRL routes): succeeds for all 3 formats.
        let tsa = Arc::new(MockTsa::new(tsa_entry).with_gen_time(NOW));
        let tsa_only_http: Arc<dyn HttpTransport> = Arc::new(RouteTransport::new(vec![(
            "http://tsp.pki.gov.kz".to_owned(),
            Arc::clone(&tsa) as Arc<dyn HttpTransport>,
        )]));
        let (mut t_state, t_handle) = make_state(tsa_only_http);
        for (format, data, detached) in [
            (AdesFormat::Cades, b"tsa-only cades".to_vec(), false),
            (AdesFormat::Cades, b"tsa-only cades det".to_vec(), true),
            (AdesFormat::Xades, b"<doc>tsa-only</doc>".to_vec(), false),
            (AdesFormat::Pades, minimal_pdf(), false),
        ] {
            data_sign_ades(
                &mut t_state,
                DataSignAdesArgs {
                    handle: t_handle,
                    format,
                    level: AdesLevel::T,
                    data: Bytes::from(data),
                    detached,
                    multi_signable: false,
                    reason: None,
                    placement: AdesPlacement::NewPage,
                    logo: None,
                },
            )
            .unwrap_or_else(|e| panic!("TSA-only {format:?} T detached={detached}: {e}"));
        }
        assert_eq!(tsa.calls().len(), 4);
    }

    #[test]
    fn xades_multi_signable_sequential_whole_document_cosigning() {
        let mut f = TestFixture::new(32 << 20, true);
        let xml = b"<doc><item>Co-sign me</item></doc>";

        let m1 = data_sign_ades(
            &mut f.state,
            DataSignAdesArgs {
                handle: f.handle,
                format: AdesFormat::Xades,
                level: AdesLevel::B,
                data: Bytes::from(xml.to_vec()),
                detached: false,
                multi_signable: true,
                reason: None,
                placement: AdesPlacement::NewPage,
                logo: None,
            },
        )
        .expect("first multi_signable XAdES");
        let signed1 = f.read_marker(&m1);

        let m2 = data_sign_ades(
            &mut f.state,
            DataSignAdesArgs {
                handle: f.handle,
                format: AdesFormat::Xades,
                level: AdesLevel::B,
                data: Bytes::from(signed1),
                detached: false,
                multi_signable: true,
                reason: None,
                placement: AdesPlacement::NewPage,
                logo: None,
            },
        )
        .expect("second sequential multi_signable XAdES");
        let signed2 = f.read_marker(&m2);

        let temp = TemporaryStore::new(&std::env::temp_dir()).unwrap();
        let network = f.verify_network();
        let mut scope = resource_scope().unwrap();
        let adapter = AdesHttp(f.http.as_ref());
        let transport = DeadlineTransport::new(&adapter, &network, &scope);
        let validation = ValidationContext {
            policy: ValidationPolicy::StrictOnline,
            now: NOW,
            anchors: &f.anchors,
            intermediates: &f.intermediates,
            http: &transport,
        };
        let profile = XmlVerifyProfile {
            required_level: Some(PkiAdesLevel::B),
            allowed_signature_algorithms: ADES_ALLOWED_ALGS,
            evidence_limits: Some(evidence_limits()),
            ..Default::default()
        };
        let mut cursor = Cursor::new(signed2.as_slice());
        let report = oncl_xml::verify_source(
            Source::sequential(&mut cursor, Some(signed2.len() as u64)),
            &profile,
            &temp,
            &validation,
            &network,
            &mut scope,
        )
        .expect("verify co-signed XAdES");
        assert_eq!(report.validation.verdict, Verdict::Valid);
        assert_eq!(report.signatures().len(), 2);
        assert_eq!(report.minimum_level(), Some(PkiAdesLevel::B));
    }

    #[test]
    fn pades_lt_and_lta_cosign_of_existing_pades_b_pdf() {
        let mut f = TestFixture::new(32 << 20, true);
        let temp = TemporaryStore::new(&std::env::temp_dir()).unwrap();
        let network = f.verify_network();

        // First signature at PAdES-B.
        let m1 = data_sign_ades(
            &mut f.state,
            DataSignAdesArgs {
                handle: f.handle,
                format: AdesFormat::Pades,
                level: AdesLevel::B,
                data: Bytes::from(minimal_pdf()),
                detached: false,
                multi_signable: false,
                reason: Some("First".to_owned()),
                placement: AdesPlacement::NewPage,
                logo: None,
            },
        )
        .expect("initial PAdES-B");
        let first_pdf = STANDARD.decode(f.read_marker(&m1)).unwrap();

        // Co-sign that already-signed PAdES-B PDF to LT and to LTA.
        for (abi_level, expected) in [
            (AdesLevel::Lt, PkiAdesLevel::Lt),
            (AdesLevel::Lta, PkiAdesLevel::Lta),
        ] {
            let m2 = data_sign_ades(
                &mut f.state,
                DataSignAdesArgs {
                    handle: f.handle,
                    format: AdesFormat::Pades,
                    level: abi_level,
                    data: Bytes::from(first_pdf.clone()),
                    detached: false,
                    multi_signable: false,
                    reason: Some("Second".to_owned()),
                    placement: AdesPlacement::LastPage,
                    logo: None,
                },
            )
            .unwrap_or_else(|e| panic!("PAdES co-sign {abi_level:?}: {e}"));
            let cosigned_pdf = STANDARD.decode(f.read_marker(&m2)).unwrap();

            let mut scope = resource_scope().unwrap();
            let adapter = AdesHttp(f.http.as_ref());
            let transport = DeadlineTransport::new(&adapter, &network, &scope);
            let validation = ValidationContext {
                policy: ValidationPolicy::StrictOnline,
                now: NOW,
                anchors: &f.anchors,
                intermediates: &f.intermediates,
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
            let mut cursor = Cursor::new(cosigned_pdf.as_slice());
            let report = oncl_pdf::ades::verify(
                expected,
                Source::sequential(&mut cursor, Some(cosigned_pdf.len() as u64)),
                &oncl_pdf::PdfLimits::default(),
                &services,
                ADES_ALLOWED_ALGS,
                &mut scope,
            )
            .unwrap_or_else(|e| panic!("verify co-signed PAdES {abi_level:?}: {e}"));
            assert_eq!(report.verdict, Verdict::Valid);
            assert_eq!(report.signatures().len(), 2);
            assert_eq!(report.level(), Some(expected));
        }
    }

    #[test]
    fn ssrf_guard_blocks_untrusted_cert_urls_and_allows_anchored_uppercase_scheme() {
        let f = TestFixture::new(32 << 20, true);
        let root = load_entry("root-gost2015.key");
        let rogue_ca = load_entry("user-gost2015-sign");

        // Untrusted cert (signed by rogue_ca, NOT chaining to f.anchors) with localhost AIA/CDP.
        let mut rogue_spec = oncl_pki_testing::TestCertSpec::from_cert(&rogue_ca.cert);
        rogue_spec.extensions.retain(|e| {
            e.extn_id != ObjectIdentifier::new_unwrap("2.5.29.31")
                && e.extn_id != ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1")
        });
        rogue_spec
            .extensions
            .push(aia_ocsp_extension("http://127.0.0.1:18080/ocsp"));
        rogue_spec
            .extensions
            .push(cdp_extension("HTTP://127.0.0.1:18081/rogue.crl"));
        let untrusted_cert = oncl_pki_testing::issue_cert(&rogue_ca, rogue_spec);

        // Anchored cert (signed by root) with uppercase HTTP:// scheme CDP.
        let mut anchored_spec =
            oncl_pki_testing::TestCertSpec::from_cert(&load_entry("tsa-gost2015").cert);
        anchored_spec
            .extensions
            .retain(|e| e.extn_id != ObjectIdentifier::new_unwrap("2.5.29.31"));
        anchored_spec
            .extensions
            .push(cdp_extension("HTTP://127.0.0.1:18082/anchored.crl"));
        let anchored_cert = oncl_pki_testing::issue_cert(&root, anchored_spec);

        let policy = build_network_policy(
            &f.state,
            Some(DEFAULT_TSA),
            &f.anchors,
            &f.intermediates,
            &[&untrusted_cert],
            &[&untrusted_cert, &anchored_cert],
            NOW,
        )
        .expect("build_network_policy");

        let probe = CountingFailingHttp::new();
        let scope = resource_scope().unwrap();
        let transport = DeadlineTransport::new(&probe, &policy, &scope);

        for blocked in [
            "http://127.0.0.1:18080/ocsp",
            "http://127.0.0.1:18081/rogue.crl",
        ] {
            let err = transport
                .send(&HttpRequest::get(blocked, GetOptions::default()))
                .unwrap_err();
            assert!(
                err.to_string().contains("not authorized"),
                "expected not authorized for {blocked}, got {err}"
            );
        }
        assert_eq!(
            probe.calls(),
            0,
            "untrusted AIA/CDP must never reach inner transport"
        );

        // The anchored cert's uppercase-scheme CDP IS authorized (so it reaches `probe`).
        let _ = transport.send(&HttpRequest::get(
            "http://127.0.0.1:18082/anchored.crl",
            GetOptions::default(),
        ));
        assert_eq!(
            probe.calls(),
            1,
            "anchored cert uppercase HTTP:// CDP must be authorized"
        );
    }

    #[test]
    fn tsa_spec_selection_avoids_hash_policy_mismatch() {
        let mut f = TestFixture::new(32 << 20, true);

        // 1. Default NCA TSA profile (`TsaProfile::basics_default()`):
        // XAdES picks hash + policy by signing key; CAdES/PAdES use SHA-256 + TSA_RSA.
        let xades_g15 = build_tsa_spec(&f.state, AdesFormat::Xades, SigAlg::Gost2015_512);
        assert_eq!(xades_g15.hash, HashAlg::Streebog512);
        assert_eq!(xades_g15.policy, Some(TsaProfile::basics_default().policy));

        let xades_g04 = build_tsa_spec(&f.state, AdesFormat::Xades, SigAlg::Gost2004);
        assert_eq!(xades_g04.hash, HashAlg::Gost34311);
        assert_eq!(xades_g04.policy, Some(TSA_GOST2004_POLICY));

        let xades_rsa = build_tsa_spec(&f.state, AdesFormat::Xades, SigAlg::RsaSha256);
        assert_eq!(xades_rsa.hash, HashAlg::Sha256);
        assert_eq!(xades_rsa.policy, Some(TsaProfile::kalkan_default().policy));

        for fmt in [AdesFormat::Cades, AdesFormat::Pades] {
            let spec = build_tsa_spec(&f.state, fmt, SigAlg::Gost2015_512);
            assert_eq!(spec.hash, HashAlg::Sha256);
            assert_eq!(spec.policy, Some(TsaProfile::kalkan_default().policy));
        }

        // 2. Custom GOST-2004 TSA profile:
        // XAdES respects the custom (hash, policy) pair; CAdES/PAdES force BOTH SHA-256 and
        // TSA_RSA policy so we never send a mismatched (SHA-256 imprint, GOST policy) request.
        f.state.services.tsa = TsaProfile {
            url: "http://127.0.0.1:9999/tsp".to_owned(),
            method: TsaMethod::Post,
            hash: oncl_pki::tsp::TspHash::Gost34311,
            policy: TSA_GOST2004_POLICY,
        };
        let xades_custom = build_tsa_spec(&f.state, AdesFormat::Xades, SigAlg::RsaSha256);
        assert_eq!(xades_custom.hash, HashAlg::Gost34311);
        assert_eq!(xades_custom.policy, Some(TSA_GOST2004_POLICY));

        for fmt in [AdesFormat::Cades, AdesFormat::Pades] {
            let spec = build_tsa_spec(&f.state, fmt, SigAlg::Gost2004);
            assert_eq!(spec.url, "http://127.0.0.1:9999/tsp");
            assert_eq!(spec.hash, HashAlg::Sha256);
            assert_eq!(spec.policy, Some(TsaProfile::kalkan_default().policy));
        }

        // 3. Custom SHA-256 TSA profile with custom policy: all 3 formats keep it intact.
        let custom_policy = ObjectIdentifier::new_unwrap("1.2.3.4.5.6");
        f.state.services.tsa = TsaProfile {
            url: "http://127.0.0.1:9999/tsp".to_owned(),
            method: TsaMethod::Post,
            hash: oncl_pki::tsp::TspHash::Sha256,
            policy: custom_policy,
        };
        for fmt in [AdesFormat::Cades, AdesFormat::Pades, AdesFormat::Xades] {
            let spec = build_tsa_spec(&f.state, fmt, SigAlg::Gost2015_512);
            assert_eq!(spec.hash, HashAlg::Sha256);
            assert_eq!(spec.policy, Some(custom_policy));
        }
    }

    #[test]
    fn xades_lt_authorizes_anchored_tsa_cert_non_pki_host_crl() {
        let root = load_entry("root-gost2015.key");
        let inter = load_entry("inter-gost2015.key");
        let signer = load_entry("inter-user-gost2015-sign");
        let mut tsa_entry = load_entry("tsa-gost2015");
        let tsa_crl_url = "http://127.0.0.1:18099/tsa-custom.crl";
        let mut spec = oncl_pki_testing::TestCertSpec::from_cert(&tsa_entry.cert);
        spec.extensions
            .retain(|e| e.extn_id != ObjectIdentifier::new_unwrap("2.5.29.31"));
        spec.extensions.push(cdp_extension(tsa_crl_url));
        tsa_entry.cert = oncl_pki_testing::issue_cert(&root, spec);

        let ocsp_svc = Arc::new(MockOcsp::new(load_entry("ocsp-gost2015")).with_now(NOW));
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
        let tsa = Arc::new(MockTsa::new(tsa_entry).with_gen_time(NOW));

        let mut routes: Vec<(String, Arc<dyn HttpTransport>)> = Vec::new();
        if let Some(url) = ocsp::ocsp_url(&signer.cert) {
            routes.push((url, Arc::clone(&ocsp_svc) as Arc<dyn HttpTransport>));
        }
        routes.push((
            "http://ocsp.pki.gov.kz".to_owned(),
            Arc::clone(&ocsp_svc) as Arc<dyn HttpTransport>,
        ));
        for url in crl::crl_urls(&signer.cert) {
            routes.push((url, Arc::clone(&inter_crl) as Arc<dyn HttpTransport>));
        }
        for url in crl::crl_urls(&inter.cert) {
            routes.push((url, Arc::clone(&root_crl) as Arc<dyn HttpTransport>));
        }
        routes.push((
            tsa_crl_url.to_owned(),
            Arc::clone(&root_crl) as Arc<dyn HttpTransport>,
        ));
        routes.push(("http://tsp.pki.gov.kz".to_owned(), tsa));

        let http: Arc<dyn HttpTransport> = Arc::new(RouteTransport::new(routes));
        let mut services = HostServices::interactive(
            Arc::new(Inert),
            Arc::new(Inert),
            Arc::clone(&http),
            oncl_token::Tokens::disabled(),
        );
        services.cas = Arc::new(CaSet::new(vec![root.cert.clone(), inter.cert.clone()]));
        services.clock = fixed_clock;
        let session = SessionContext {
            session: 1,
            plugin_id: "test.xades.tsa.cdp".to_owned(),
            plugin_name: Localized {
                ru: String::new(),
                kk: String::new(),
                en: String::new(),
            },
            shared: Arc::default(),
            trust: Trust::Builtin,
        };
        let mut state = HostState::new(
            GuestLimits::new(wasmi::StoreLimitsBuilder::new().build()),
            services,
            session,
            Arc::new(Capabilities {
                builtin: true,
                keys: true,
                ..Capabilities::default()
            }),
            16 << 20,
            32 << 20,
        );
        state.begin_call(Some("https://example.kz".to_owned()), Locale::Ru);
        let handle = state
            .keys
            .insert_for_test(signer, Arc::from([inter.cert.clone()]));

        for abi_level in [AdesLevel::Lt, AdesLevel::Lta] {
            let marker = data_sign_ades(
                &mut state,
                DataSignAdesArgs {
                    handle,
                    format: AdesFormat::Xades,
                    level: abi_level,
                    data: Bytes::from(b"<doc>tsa custom cdp</doc>".to_vec()),
                    detached: false,
                    multi_signable: false,
                    reason: None,
                    placement: AdesPlacement::NewPage,
                    logo: None,
                },
            )
            .unwrap_or_else(|e| panic!("XAdES {abi_level:?} with custom TSA CDP failed: {e}"));
            let xml = state
                .call
                .data
                .as_ref()
                .unwrap()
                .get(marker.as_bytes())
                .unwrap()
                .to_vec();
            assert!(
                std::str::from_utf8(&xml)
                    .unwrap()
                    .contains("TimeStampValidationData")
            );
        }
    }

    #[test]
    fn delegated_ocsp_responder_without_nocheck_embeds_responder_cert_and_crl() {
        let root = load_entry("root-gost2015.key");
        let inter = load_entry("inter-gost2015.key");
        let signer = load_entry("inter-user-gost2015-sign");
        let mut resp_entry = load_entry("ocsp-nocheckless-gost2015");
        let resp_crl_url = "http://127.0.0.1:18100/responder.crl";
        let mut resp_spec = oncl_pki_testing::TestCertSpec::from_cert(&resp_entry.cert);
        resp_spec.extensions.retain(|e| {
            e.extn_id != oid::OCSP_NOCHECK && e.extn_id != ObjectIdentifier::new_unwrap("2.5.29.31")
        });
        resp_spec.extensions.push(cdp_extension(resp_crl_url));
        resp_entry.cert = oncl_pki_testing::issue_cert(&inter, resp_spec);

        let ocsp_svc = Arc::new(MockOcsp::new(resp_entry.clone()).with_now(NOW));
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

        let mut routes: Vec<(String, Arc<dyn HttpTransport>)> = Vec::new();
        if let Some(url) = ocsp::ocsp_url(&signer.cert) {
            routes.push((url, Arc::clone(&ocsp_svc) as Arc<dyn HttpTransport>));
        }
        routes.push((
            resp_crl_url.to_owned(),
            Arc::clone(&inter_crl) as Arc<dyn HttpTransport>,
        ));
        for url in crl::crl_urls(&inter.cert) {
            routes.push((url, Arc::clone(&root_crl) as Arc<dyn HttpTransport>));
        }
        let http = RouteTransport::new(routes);
        let adapter = AdesHttp(&http);
        let anchors = CaSet::new(vec![root.cert]);
        let intermediates = vec![inter.cert];

        let mut allowed_urls = Vec::new();
        if let Some(u) = ocsp::ocsp_url(&signer.cert) {
            allowed_urls.push(u);
        }
        allowed_urls.extend(crl::crl_urls(&intermediates[0]));
        let net = NetworkPolicy::only_endpoints(&allowed_urls).unwrap();
        let scope = resource_scope().unwrap();
        let transport = DeadlineTransport::new(&adapter, &net, &scope);

        let mut owned = OwnedMaterial::default();
        acquire_path_material(
            &signer.cert,
            &anchors,
            &intermediates,
            NOW,
            &adapter,
            &transport,
            &scope,
            &mut owned,
        )
        .expect("acquire_path_material with nocheckless responder");

        assert!(
            owned.certificates.contains(&resp_entry.cert),
            "delegated responder certificate must be embedded"
        );
        assert!(!owned.ocsp.is_empty(), "OCSP response must be embedded");
        assert!(
            owned.crls.len() >= 2,
            "both responder CRL and intermediate CA CRL must be embedded, got {}",
            owned.crls.len()
        );
    }

    #[test]
    fn error_mappings_cover_cades_xades_pades_fixes() {
        // CAdES
        assert_eq!(
            cades_cause(&AdesError::Cms(CmsError::Malformed(
                "signature did not reach the requested level".to_owned()
            ))),
            cause::ADES_VALIDATION_FAILED
        );
        assert_eq!(
            cades_cause(&AdesError::Stream(StreamError::Cms(CmsError::Malformed(
                "CAdES signer algorithm not authorized".to_owned()
            )))),
            cause::ADES_UNKNOWN_ALGORITHM
        );

        // PAdES
        assert_eq!(
            pades_error(PdfError::Processing(ProcessingError::InvalidInput(
                "bad pdf"
            )))
            .cause(),
            Some(cause::ADES_FORMAT_FAILURE)
        );
        assert_eq!(
            pades_error(PdfError::Processing(ProcessingError::DeadlineExceeded)).cause(),
            Some(cause::ADES_SIGNING_FAILED)
        );
        assert_eq!(
            pades_error(PdfError::Processing(ProcessingError::MemoryLimit)).cause(),
            Some(cause::ADES_SIGNING_FAILED)
        );
        assert_eq!(
            pades_error(PdfError::Processing(ProcessingError::Io(
                std::io::Error::other("disk")
            )))
            .cause(),
            Some(cause::ADES_IO_ERROR)
        );

        // XAdES
        assert_eq!(
            xades_error(XmlSourceError::Acquisition(
                "certificate has no CRL distribution point".to_owned()
            ))
            .cause(),
            Some(cause::ADES_REVOCATION_DATA_MISSING)
        );
        assert_eq!(
            xades_error(XmlSourceError::Acquisition(
                "certificate has no OCSP responder URL".to_owned()
            ))
            .cause(),
            Some(cause::ADES_REVOCATION_DATA_MISSING)
        );
        assert_eq!(
            xades_error(XmlSourceError::Acquisition("CRL HTTP 500".to_owned())).cause(),
            Some(cause::ADES_CRL_FAILED)
        );
        assert_eq!(
            xades_error(XmlSourceError::Acquisition("OCSP timeout".to_owned())).cause(),
            Some(cause::ADES_OCSP_FAILED)
        );
    }

    struct CountingTransport {
        inner: Arc<dyn HttpTransport>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl CountingTransport {
        fn new(inner: Arc<dyn HttpTransport>) -> Self {
            Self {
                inner,
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl HttpTransport for CountingTransport {
        fn send(&self, request: &HttpRequest<'_>) -> Result<HttpReply, HttpError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.send(request)
        }
    }

    #[test]
    fn xades_t_blocks_ocsp_and_crl_sharing_tsa_root_host() {
        let root = load_entry("root-gost2015.key");
        let mut inter = load_entry("inter-gost2015.key");
        let mut signer = load_entry("inter-user-gost2015-sign");
        let mut tsa_entry = load_entry("tsa-gost2015");

        let tsa_root_url = "http://127.0.0.1:18105";
        let shared_ocsp_url = "http://127.0.0.1:18105/ocsp";
        let shared_crl_url = "http://127.0.0.1:18105/ca.crl";

        let mut inter_spec = oncl_pki_testing::TestCertSpec::from_cert(&inter.cert);
        inter_spec
            .extensions
            .retain(|e| e.extn_id != ObjectIdentifier::new_unwrap("2.5.29.31"));
        inter_spec.extensions.push(cdp_extension(shared_crl_url));
        inter.cert = oncl_pki_testing::issue_cert(&root, inter_spec);

        let mut signer_spec = oncl_pki_testing::TestCertSpec::from_cert(&signer.cert);
        signer_spec.extensions.retain(|e| {
            e.extn_id != ObjectIdentifier::new_unwrap("2.5.29.31")
                && e.extn_id != ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1")
        });
        signer_spec
            .extensions
            .push(aia_ocsp_extension(shared_ocsp_url));
        signer_spec.extensions.push(cdp_extension(shared_crl_url));
        signer.cert = oncl_pki_testing::issue_cert(&inter, signer_spec);

        let mut tsa_spec = oncl_pki_testing::TestCertSpec::from_cert(&tsa_entry.cert);
        tsa_spec
            .extensions
            .retain(|e| e.extn_id != ObjectIdentifier::new_unwrap("2.5.29.31"));
        tsa_spec.extensions.push(cdp_extension(shared_crl_url));
        tsa_entry.cert = oncl_pki_testing::issue_cert(&root, tsa_spec);

        let ocsp_inner = Arc::new(MockOcsp::new(load_entry("ocsp-gost2015")).with_now(NOW));
        let crl_inner = Arc::new(
            MockCrl::new(inter.clone())
                .with_this_update(NOW - time::Duration::MINUTE)
                .next_update(Some(NOW + time::Duration::HOUR)),
        );
        let ocsp_probe = Arc::new(CountingTransport::new(ocsp_inner));
        let crl_probe = Arc::new(CountingTransport::new(crl_inner));
        let tsa = Arc::new(MockTsa::new(tsa_entry).with_gen_time(NOW));

        let http: Arc<dyn HttpTransport> = Arc::new(RouteTransport::new(vec![
            (
                shared_ocsp_url.to_owned(),
                Arc::clone(&ocsp_probe) as Arc<dyn HttpTransport>,
            ),
            (
                shared_crl_url.to_owned(),
                Arc::clone(&crl_probe) as Arc<dyn HttpTransport>,
            ),
            (
                tsa_root_url.to_owned(),
                Arc::clone(&tsa) as Arc<dyn HttpTransport>,
            ),
        ]));

        // Verify direct non-protocol calls and OCSP POST on the exact TSA URL are denied.
        let adapter = AdesHttp(http.as_ref());
        let guarded = TsaOnlyHttp {
            inner: &adapter,
            tsa_url: tsa_root_url,
        };
        assert!(
            guarded
                .send(&HttpRequest::get(shared_crl_url, GetOptions::default()))
                .is_err()
        );
        assert!(
            guarded
                .send_scoped(&HttpRequest::get(tsa_root_url, GetOptions::default()))
                .is_err()
        );
        assert!(
            oncl_pki::http::pki_send(
                &guarded,
                &PkiMethod::Post { content_type: None },
                tsa_root_url,
                "application/ocsp-request",
                b"dummy",
                GetOptions::default(),
            )
            .is_err()
        );

        // XAdES-T with root-path TSA (both GET and POST) must make zero OCSP/CRL requests.
        for method in [TsaMethod::Get, TsaMethod::Post] {
            let mut services = HostServices::interactive(
                Arc::new(Inert),
                Arc::new(Inert),
                Arc::clone(&http),
                oncl_token::Tokens::disabled(),
            );
            services.cas = Arc::new(CaSet::new(vec![root.cert.clone(), inter.cert.clone()]));
            services.clock = fixed_clock;
            services.tsa = TsaProfile {
                url: tsa_root_url.to_owned(),
                method,
                hash: oncl_pki::tsp::TspHash::Streebog512,
                policy: TsaProfile::basics_default().policy,
            };
            let session = SessionContext {
                session: 1,
                plugin_id: "test.xades.t.root".to_owned(),
                plugin_name: Localized {
                    ru: String::new(),
                    kk: String::new(),
                    en: String::new(),
                },
                shared: Arc::default(),
                trust: Trust::Builtin,
            };
            let mut state = HostState::new(
                GuestLimits::new(wasmi::StoreLimitsBuilder::new().build()),
                services,
                session,
                Arc::new(Capabilities {
                    builtin: true,
                    keys: true,
                    ..Capabilities::default()
                }),
                16 << 20,
                32 << 20,
            );
            state.begin_call(Some("https://example.kz".to_owned()), Locale::Ru);
            let handle = state
                .keys
                .insert_for_test(signer.clone(), Arc::from([inter.cert.clone()]));

            data_sign_ades(
                &mut state,
                DataSignAdesArgs {
                    handle,
                    format: AdesFormat::Xades,
                    level: AdesLevel::T,
                    data: Bytes::from(b"<doc>root tsa</doc>".to_vec()),
                    detached: false,
                    multi_signable: false,
                    reason: None,
                    placement: AdesPlacement::NewPage,
                    logo: None,
                },
            )
            .unwrap_or_else(|e| panic!("XAdES-T with root TSA ({method:?}) failed: {e}"));
        }

        assert_eq!(tsa.calls().len(), 2, "expected one TSA call per method");
        assert_eq!(
            ocsp_probe.calls(),
            0,
            "OCSP endpoint sharing TSA host:port must receive zero requests at level T"
        );
        assert_eq!(
            crl_probe.calls(),
            0,
            "CRL endpoint sharing TSA host:port must receive zero requests at level T"
        );
    }

    #[test]
    fn xades_lt_delegated_ocsp_responder_without_nocheck_embeds_responder_and_crl() {
        let root = load_entry("root-gost2015.key");
        let inter = load_entry("inter-gost2015.key");
        let signer = load_entry("inter-user-gost2015-sign");
        let mut tsa_entry = load_entry("tsa-gost2015");
        if crl::crl_urls(&tsa_entry.cert).is_empty() && ocsp::ocsp_url(&tsa_entry.cert).is_none() {
            let mut spec = oncl_pki_testing::TestCertSpec::from_cert(&tsa_entry.cert);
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
            tsa_entry.cert = oncl_pki_testing::issue_cert(&root, spec);
        }

        let mut resp_entry = load_entry("ocsp-nocheckless-gost2015");
        let resp_crl_url = "http://127.0.0.1:18110/xades-responder.crl";
        let mut resp_spec = oncl_pki_testing::TestCertSpec::from_cert(&resp_entry.cert);
        resp_spec.extensions.retain(|e| {
            e.extn_id != oid::OCSP_NOCHECK && e.extn_id != ObjectIdentifier::new_unwrap("2.5.29.31")
        });
        resp_spec.extensions.push(cdp_extension(resp_crl_url));
        resp_entry.cert = oncl_pki_testing::issue_cert(&inter, resp_spec);

        let ocsp_svc = Arc::new(MockOcsp::new(resp_entry.clone()).with_now(NOW));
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
        routes.push((
            resp_crl_url.to_owned(),
            Arc::clone(&inter_crl) as Arc<dyn HttpTransport>,
        ));
        for url in crl::crl_urls(&signer.cert) {
            routes.push((url, Arc::clone(&inter_crl) as Arc<dyn HttpTransport>));
        }
        for url in crl::crl_urls(&inter.cert) {
            routes.push((url, Arc::clone(&root_crl) as Arc<dyn HttpTransport>));
        }
        for url in crl::crl_urls(&tsa_entry.cert) {
            routes.push((url, Arc::clone(&root_crl) as Arc<dyn HttpTransport>));
        }
        routes.push(("http://tsp.pki.gov.kz".to_owned(), tsa));

        let http: Arc<dyn HttpTransport> = Arc::new(RouteTransport::new(routes));
        let mut services = HostServices::interactive(
            Arc::new(Inert),
            Arc::new(Inert),
            Arc::clone(&http),
            oncl_token::Tokens::disabled(),
        );
        services.cas = Arc::new(CaSet::new(vec![root.cert.clone(), inter.cert.clone()]));
        services.clock = fixed_clock;
        let session = SessionContext {
            session: 1,
            plugin_id: "test.xades.nocheckless".to_owned(),
            plugin_name: Localized {
                ru: String::new(),
                kk: String::new(),
                en: String::new(),
            },
            shared: Arc::default(),
            trust: Trust::Builtin,
        };
        let mut state = HostState::new(
            GuestLimits::new(wasmi::StoreLimitsBuilder::new().build()),
            services,
            session,
            Arc::new(Capabilities {
                builtin: true,
                keys: true,
                ..Capabilities::default()
            }),
            16 << 20,
            32 << 20,
        );
        state.begin_call(Some("https://example.kz".to_owned()), Locale::Ru);
        let handle = state
            .keys
            .insert_for_test(signer.clone(), Arc::from([inter.cert.clone()]));

        let marker = data_sign_ades(
            &mut state,
            DataSignAdesArgs {
                handle,
                format: AdesFormat::Xades,
                level: AdesLevel::Lt,
                data: Bytes::from(b"<doc>xades nocheckless</doc>".to_vec()),
                detached: false,
                multi_signable: false,
                reason: None,
                placement: AdesPlacement::NewPage,
                logo: None,
            },
        )
        .expect("XAdES-LT with nocheckless delegated OCSP responder");
        let xml = state
            .call
            .data
            .as_ref()
            .unwrap()
            .get(marker.as_bytes())
            .unwrap()
            .to_vec();
        let xml_str = std::str::from_utf8(&xml).unwrap();
        let resp_b64 = STANDARD.encode(der::Encode::to_der(&resp_entry.cert).unwrap());
        assert!(
            xml_str.contains(&resp_b64),
            "XAdES-LT output must embed the delegated OCSP responder certificate"
        );
        assert!(
            xml_str.contains("EncapsulatedCRLValue"),
            "XAdES-LT output must embed the delegated OCSP responder CRL"
        );

        let anchors = CaSet::new(vec![root.cert]);
        let intermediates = vec![inter.cert];
        let mut verify_urls = vec![
            "http://tsp.pki.gov.kz".to_owned(),
            "http://ocsp.pki.gov.kz".to_owned(),
            resp_crl_url.to_owned(),
        ];
        if let Some(u) = ocsp::ocsp_url(&signer.cert) {
            verify_urls.push(u);
        }
        verify_urls.extend(crl::crl_urls(&signer.cert));
        verify_urls.extend(crl::crl_urls(&intermediates[0]));
        verify_urls.extend(crl::crl_urls(&tsa_entry.cert));
        let verify_net = NetworkPolicy::only_endpoints(&verify_urls).unwrap();
        let temp = TemporaryStore::new(&std::env::temp_dir()).unwrap();
        let mut scope = resource_scope().unwrap();
        let adapter = AdesHttp(http.as_ref());
        let transport = DeadlineTransport::new(&adapter, &verify_net, &scope);
        let validation = ValidationContext {
            policy: ValidationPolicy::StrictOnline,
            now: NOW,
            anchors: &anchors,
            intermediates: &intermediates,
            http: &transport,
        };
        let profile = XmlVerifyProfile {
            required_level: Some(PkiAdesLevel::Lt),
            allowed_signature_algorithms: ADES_ALLOWED_ALGS,
            evidence_limits: Some(evidence_limits()),
            ..Default::default()
        };
        let mut cursor = Cursor::new(xml.as_slice());
        let report = oncl_xml::verify_source(
            Source::sequential(&mut cursor, Some(xml.len() as u64)),
            &profile,
            &temp,
            &validation,
            &verify_net,
            &mut scope,
        )
        .expect("verify XAdES-LT with nocheckless responder");
        assert_eq!(report.validation.verdict, Verdict::Valid);
        assert_eq!(report.minimum_level(), Some(PkiAdesLevel::Lt));
    }

    #[test]
    fn acquire_path_material_falls_back_to_crl_when_nocheckless_responder_has_no_usable_crl() {
        let root = load_entry("root-gost2015.key");
        let inter = load_entry("inter-gost2015.key");
        let signer = load_entry("inter-user-gost2015-sign");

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
        let anchors = CaSet::new(vec![root.cert.clone()]);
        let intermediates = vec![inter.cert.clone()];

        // Sub-case 1: nocheck-less responder with NO CRL URL; signer has working CRL -> falls back.
        // Sub-case 2: nocheck-less responder with FAILING CRL URL; signer has working CRL -> falls back.
        for resp_crl_url in [None, Some("http://127.0.0.1:18111/unreachable.crl")] {
            let mut resp_entry = load_entry("ocsp-nocheckless-gost2015");
            let mut resp_spec = oncl_pki_testing::TestCertSpec::from_cert(&resp_entry.cert);
            resp_spec.extensions.retain(|e| {
                e.extn_id != oid::OCSP_NOCHECK
                    && e.extn_id != ObjectIdentifier::new_unwrap("2.5.29.31")
            });
            if let Some(url) = resp_crl_url {
                resp_spec.extensions.push(cdp_extension(url));
            }
            resp_entry.cert = oncl_pki_testing::issue_cert(&inter, resp_spec);

            let ocsp_svc = Arc::new(MockOcsp::new(resp_entry.clone()).with_now(NOW));
            let mut routes: Vec<(String, Arc<dyn HttpTransport>)> = Vec::new();
            if let Some(url) = ocsp::ocsp_url(&signer.cert) {
                routes.push((url, Arc::clone(&ocsp_svc) as Arc<dyn HttpTransport>));
            }
            for url in crl::crl_urls(&signer.cert) {
                routes.push((url, Arc::clone(&inter_crl) as Arc<dyn HttpTransport>));
            }
            for url in crl::crl_urls(&inter.cert) {
                routes.push((url, Arc::clone(&root_crl) as Arc<dyn HttpTransport>));
            }
            let http = RouteTransport::new(routes);
            let adapter = AdesHttp(&http);

            let mut allowed_urls = Vec::new();
            if let Some(u) = ocsp::ocsp_url(&signer.cert) {
                allowed_urls.push(u);
            }
            allowed_urls.extend(crl::crl_urls(&signer.cert));
            allowed_urls.extend(crl::crl_urls(&inter.cert));
            let net = NetworkPolicy::only_endpoints(&allowed_urls).unwrap();
            let scope = resource_scope().unwrap();
            let transport = DeadlineTransport::new(&adapter, &net, &scope);

            let mut owned = OwnedMaterial::default();
            acquire_path_material(
                &signer.cert,
                &anchors,
                &intermediates,
                NOW,
                &adapter,
                &transport,
                &scope,
                &mut owned,
            )
            .unwrap_or_else(|e| panic!("fallback with resp_crl_url={resp_crl_url:?} failed: {e}"));

            assert!(
                !owned.certificates.contains(&resp_entry.cert),
                "unusable responder cert must not be embedded on fallback ({resp_crl_url:?})"
            );
            assert!(
                owned.ocsp.is_empty(),
                "unusable OCSP response must not be embedded on fallback ({resp_crl_url:?})"
            );
            assert!(
                owned.crls.len() >= 2,
                "signer CRL and intermediate CA CRL must be embedded on fallback"
            );

            // Sub-case 3: same unusable responder when signer has NO CRL URL -> ADES_REVOCATION_DATA_MISSING.
            let mut no_crl_spec = oncl_pki_testing::TestCertSpec::from_cert(&signer.cert);
            no_crl_spec
                .extensions
                .retain(|e| e.extn_id != ObjectIdentifier::new_unwrap("2.5.29.31"));
            let signer_no_crl = oncl_pki_testing::issue_cert(&inter, no_crl_spec);
            let mut owned_err = OwnedMaterial::default();
            let err = acquire_path_material(
                &signer_no_crl,
                &anchors,
                &intermediates,
                NOW,
                &adapter,
                &transport,
                &scope,
                &mut owned_err,
            )
            .unwrap_err();
            assert_eq!(
                err.cause(),
                Some(cause::ADES_REVOCATION_DATA_MISSING),
                "missing responder CRL without signer CRL fallback must report ADES_REVOCATION_DATA_MISSING ({resp_crl_url:?})"
            );
        }
    }
}
