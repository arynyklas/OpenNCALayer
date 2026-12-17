//! `PKIExtras.sign`: the arguments as the original reads them with org.json, then the
//! storage → key → sign flow of the core's windows.

use crate::args::{
    class_cast, decode_base64, default_sign_storages, encode_base64, get_array, get_object,
    get_string, json_exception, locale, null_pointer, opt_bool, pem, pem_or_base64, storage_list,
};
use crate::failures::{
    ades_failure, certificate_parsing_failure, cms_failure, invalid_signing_params,
    invalid_signing_params_with_details, key_failure, signing_failure, tsp_failure, xml_failure,
};
use crate::{CallResult, Core};
use oncl_pdk::abi::{
    Action, AdesFormat, AdesLevel, AdesPlacement, Bytes, CmsCerts, CmsContent, CmsOutcome,
    CmsOutput, CoSign, DataSignAdesArgs, Filter, FlowArgs, FlowChecks, FlowFile, FlowNone,
    FlowOrder, FlowReaders, FlowStart, SignCmsExArgs, SignedAttrs, SigningTime, TimeForm,
    TimeSource, TsaChoice,
};
use oncl_pdk::invoker::Failure;
use oncl_pdk::javaexc::Throwable;
use oncl_pdk::orgjson::opt_string;
use oncl_pdk::serde_json::{Map, Value, json};
use std::borrow::Cow;
use std::collections::BTreeSet;

/// clientAuth: asking for it makes the windows an authentication.
const CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";

/// Maximum length of the trimmed Base64 `signingParams.logo` string (`MAX_STAMP_LOGO_LENGTH`).
const MAX_STAMP_LOGO_LENGTH: usize = 200_000;

/// Parsed AdES signing parameters forwarded to `data_sign_ades`.
struct AdesParams {
    format: AdesFormat,
    level: AdesLevel,
    detached: bool,
    multi_signable: bool,
    reason: Option<String>,
    placement: AdesPlacement,
    logo: Option<Bytes>,
}

/// Output of `parse_ades_signing_params`: AdES signing options plus request-level flags.
struct ParsedAdesParams {
    params: AdesParams,
    decode: bool,
    allow_revoked: bool,
    allow_expired: bool,
}

/// What to produce.
enum Format {
    Cms {
        encapsulate: bool,
        digested: bool,
        timestamp: bool,
    },
    Raw {
        output_cert: bool,
    },
    /// Enveloped XMLDSig of each (UTF-8, never decoded) document.
    Xml,
    /// AdES baseline signature (CAdES, XAdES or PAdES).
    Ades(AdesParams),
}

/// A parsed `sign` request; `data` borrows from the request unless base64-decoded.
struct SignRequest<'a> {
    locale: oncl_pdk::Locale,
    flow: FlowArgs,
    format: Format,
    data: Vec<Cow<'a, [u8]>>,
}

/// `PKIExtras.sign`.
pub(crate) fn sign<C: Core>(core: &C, args: &Map<String, Value>) -> CallResult {
    let request = SignRequest::parse(core, args)?;
    core.set_locale(request.locale);
    let Some(key) = core.choose_key(&request.flow) else {
        return Ok(json!({}));
    };
    let result = match request.format {
        Format::Cms {
            encapsulate,
            digested,
            timestamp,
        } => {
            // One signingTime for every document, as the original signs them.
            let at = core.now();
            let pems = request
                .data
                .into_iter()
                .map(|data| {
                    let args = cms_args(data.into_owned(), encapsulate, digested, timestamp, at);
                    sign_cms(core, &key, args).map(Value::String)
                })
                .collect::<Result<Vec<_>, _>>()?;
            Value::Array(pems)
        }
        Format::Raw { output_cert } => sign_raw(core, &key, &request.data, output_cert)?,
        Format::Xml => Value::from(
            request
                .data
                .iter()
                .map(|xml| sign_xml(core, &key, xml))
                .collect::<Result<Vec<_>, _>>()?,
        ),
        Format::Ades(params) => {
            let signed = request
                .data
                .into_iter()
                .map(|data| {
                    let args = DataSignAdesArgs {
                        handle: 0,
                        format: params.format,
                        level: params.level,
                        data: Bytes::from(data.into_owned()),
                        detached: params.detached,
                        multi_signable: params.multi_signable,
                        reason: params.reason.clone(),
                        placement: params.placement,
                        logo: params.logo.clone(),
                    };
                    core.sign_ades(&key, args)
                        .map(Value::String)
                        .map_err(|e| ades_failure(&e))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Value::Array(signed)
        }
    };
    Ok(json!({ "result": result }))
}

impl<'a> SignRequest<'a> {
    /// Reads the arguments in the original's order, so the first missing one is reported.
    fn parse(core: &impl Core, args: &'a Map<String, Value>) -> Result<Self, Failure> {
        let storages = match args.get("allowedStorages") {
            Some(Value::Array(names)) => storage_list(names)?,
            _ => default_sign_storages(),
        };
        let locale = locale(args);

        let format = get_string(args, "format")?;
        let signing_params = get_object(args, "signingParams")?;
        let (format, decode, allow_revoked, allow_expired) = match format {
            "cms" => (
                Format::Cms {
                    encapsulate: opt_bool(signing_params, "encapsulate", true),
                    digested: opt_bool(signing_params, "digested", false),
                    // Only its presence counts; the profile is always the basics one.
                    timestamp: matches!(signing_params.get("tsaProfile"), Some(Value::Object(_))),
                },
                opt_bool(signing_params, "decode", false),
                opt_bool(signing_params, "allowRevoked", false),
                false,
            ),
            "raw" => (
                Format::Raw {
                    output_cert: opt_bool(signing_params, "outputCert", false),
                },
                opt_bool(signing_params, "decode", false),
                false,
                false,
            ),
            // xml reads only allowRevoked and allowExpired; its data is never decoded.
            "xml" => (
                Format::Xml,
                false,
                opt_bool(signing_params, "allowRevoked", false),
                opt_bool(signing_params, "allowExpired", false),
            ),
            "cades" | "xades" | "pades" => {
                let ades_format = match format {
                    "cades" => AdesFormat::Cades,
                    "xades" => AdesFormat::Xades,
                    _ => AdesFormat::Pades,
                };
                let parsed = parse_ades_signing_params(ades_format, signing_params)?;
                (
                    Format::Ades(parsed.params),
                    parsed.decode,
                    parsed.allow_revoked,
                    parsed.allow_expired,
                )
            }
            _ => return Err(invalid_signing_params()),
        };

        let data: Vec<&str> = match args.get("data") {
            Some(Value::Array(items)) => items
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    item.as_str()
                        .ok_or_else(|| json_exception(format!("JSONArray[{i}] is not a String.")))
                })
                .collect::<Result<_, _>>()?,
            _ => vec![get_string(args, "data")?],
        };

        let signer_params = get_object(args, "signerParams")?;
        let chain = parse_chain(core, signer_params)?;
        // `toList().stream().map(Object::toString)`: a null entry is a NullPointerException.
        let ext_key_usages = get_array(signer_params, "extKeyUsageOids")?
            .iter()
            .map(|oid| match oid {
                Value::String(s) => Ok(s.clone()),
                Value::Null => Err(null_pointer()),
                other => Ok(other.to_string()),
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        let action = if ext_key_usages.contains(CLIENT_AUTH) {
            Action::Authenticate
        } else {
            Action::Sign
        };
        let filter = Filter {
            ext_key_usages: ext_key_usages.into_iter().collect(),
            iin: opt_string(signer_params, "iin").unwrap_or_default(),
            bin: opt_string(signer_params, "bin").unwrap_or_default(),
            serial_number: opt_string(signer_params, "serialNumber").unwrap_or_default(),
            allow_expired,
            chain,
            allow_revoked,
        };

        // Invalid base64 fails before the windows (the original fails after them, with the
        // same code).
        let data = data
            .into_iter()
            .map(|item| {
                if decode {
                    core.decode(item)
                        .map(Cow::Owned)
                        .map_err(|message| signing_failure(Throwable::iae(message)))
                } else {
                    Ok(Cow::Borrowed(item.as_bytes()))
                }
            })
            .collect::<Result<_, _>>()?;

        Ok(SignRequest {
            locale,
            flow: FlowArgs {
                action,
                storages,
                readers: FlowReaders::Live,
                start: FlowStart::Recent,
                remember: true,
                detail: None,
                non_empty_password: false,
                inner_password_policy: false,
                same_storage: false,
                file: FlowFile::Open,
                knca_types: None,
                none: FlowNone::NoKeys,
                empty_is_none: false,
                order: FlowOrder::Store,
                checks: FlowChecks::Live {
                    filter: Box::new(filter),
                    more: Box::default(),
                },
                skip_blocked_reader: false,
            },
            format,
            data,
        })
    }
}

/// Parses `signingParams` for `"cades"`, `"xades"`, and `"pades"` in the exact order of
/// upstream `PKIExtras.parseAdesSigningParams`.
fn parse_ades_signing_params(
    format: AdesFormat,
    signing_params: &Map<String, Value>,
) -> Result<ParsedAdesParams, Failure> {
    let level_raw = opt_string(signing_params, "level");
    let upper = level_raw
        .as_deref()
        .unwrap_or("B")
        .trim()
        .to_ascii_uppercase();
    let level = match upper.as_str() {
        "B" => AdesLevel::B,
        "T" => AdesLevel::T,
        "LT" => AdesLevel::Lt,
        "LTA" => AdesLevel::Lta,
        _ => {
            return Err(invalid_signing_params_with_details(Throwable::iae(
                format!("No enum constant kz.gov.pki.ades.parameters.SignatureLevel.{upper}"),
            )));
        }
    };

    let reason = opt_string(signing_params, "reason")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let logo = match opt_string(signing_params, "logo") {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() > MAX_STAMP_LOGO_LENGTH {
                return Err(invalid_signing_params());
            } else {
                let bytes = decode_base64(trimmed)
                    .map_err(|err| invalid_signing_params_with_details(Throwable::iae(err)))?;
                Some(Bytes::from(bytes))
            }
        }
        None => None,
    };

    let placement_raw = opt_string(signing_params, "placement");
    let placement_trimmed = placement_raw.as_deref().unwrap_or("newPage").trim();
    let placement = if placement_trimmed.eq_ignore_ascii_case("newPage") {
        AdesPlacement::NewPage
    } else if placement_trimmed.eq_ignore_ascii_case("lastPage") {
        AdesPlacement::LastPage
    } else if placement_trimmed.eq_ignore_ascii_case("lastPageForced") {
        AdesPlacement::LastPageForced
    } else {
        return Err(invalid_signing_params());
    };

    let decode = format == AdesFormat::Pades || opt_bool(signing_params, "decode", false);
    let detached = opt_bool(signing_params, "detached", false);
    let multi_signable = opt_bool(signing_params, "multiSignable", false);
    let allow_revoked = opt_bool(signing_params, "allowRevoked", false);
    let allow_expired = opt_bool(signing_params, "allowExpired", false);

    Ok(ParsedAdesParams {
        params: AdesParams {
            format,
            level,
            detached,
            multi_signable,
            reason,
            placement,
            logo,
        },
        decode,
        allow_revoked,
        allow_expired,
    })
}

/// `signerParams.chain`, read like the original's `optJSONArray`: anything but an array
/// (absent, `null`, another type) is no chain (`None`: the NCA's CAs). Entries are
/// certificates as text ([`pem_or_base64`]); the first bad entry fails the request: an
/// unparsable string with CERTIFICATE_PARSING_FAILURE, any other value as the original's
/// `(String) e` and `X509Util.getX509Certificate` fail on it (INVOCATION_ERROR).
fn parse_chain(
    core: &impl Core,
    signer_params: &Map<String, Value>,
) -> Result<Option<Vec<Bytes>>, Failure> {
    let Some(Value::Array(entries)) = signer_params.get("chain") else {
        return Ok(None);
    };
    entries
        .iter()
        .map(|entry| match entry {
            Value::String(text) => pem_or_base64(text)
                .filter(|der| core.cert_info(der).is_some())
                .map(Bytes::from)
                .ok_or_else(certificate_parsing_failure),
            // `(String) null` passes; `pem.getBytes()` then dereferences it.
            Value::Null => Err(null_pointer()),
            other => Err(class_cast(other)),
        })
        .collect::<Result<_, _>>()
        .map(Some)
}

/// The CAdES of `createCAdES` over `data` signed at `at` (Unix ms), time-stamped on its new
/// signer by the basics TSA if asked; the core writes it as PEM.
fn cms_args(
    data: Vec<u8>,
    encapsulate: bool,
    digested: bool,
    timestamp: bool,
    at: i64,
) -> SignCmsExArgs {
    let data = Bytes::from(data);
    SignCmsExArgs {
        handle: 0,
        content: if digested {
            CmsContent::Digest(data)
        } else {
            CmsContent::Data(data)
        },
        encapsulate,
        cosign: if digested {
            CoSign::Never
        } else {
            CoSign::Auto
        },
        econtent_type: None,
        digest: None,
        attrs: SignedAttrs {
            content_type: true,
            message_digest: true,
            signing_certificate_v2: true,
            signing_time: Some(SigningTime {
                at: TimeSource::UnixMs(at),
                form: TimeForm::Auto,
            }),
            extra: Vec::new(),
        },
        certificates: CmsCerts::Signer,
        timestamp: timestamp.then_some(TsaChoice::Basics),
        output: CmsOutput::Pem,
    }
}

/// A CAdES PEM.
fn sign_cms<C: Core>(core: &C, key: &C::Key, args: SignCmsExArgs) -> Result<String, Failure> {
    match core.sign_cms(key, args) {
        Ok(CmsOutcome::Signed(pem)) => {
            Ok(String::from_utf8(pem.into_vec()).expect("the core writes PEM in ASCII"))
        }
        Ok(CmsOutcome::TspFailed(failure)) => Err(tsp_failure(&failure.detail)),
        Err(e) => Err(cms_failure(&e)),
    }
}

/// Raw signatures with the key's algorithm (RSA: SHA-256): one string for one input, an
/// array for several, `{signatures, certificate}` with `output_cert`.
fn sign_raw<C: Core>(
    core: &C,
    key: &C::Key,
    data: &[Cow<'_, [u8]>],
    output_cert: bool,
) -> CallResult {
    let mut signatures = data
        .iter()
        .map(|d| {
            core.sign_raw(key, d)
                .map(|sig| encode_base64(&sig))
                .map_err(|e| key_failure(&e))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(if output_cert {
        let certificate = pem("CERTIFICATE", core.certificate(key), &core.line_separator());
        json!({ "signatures": signatures, "certificate": certificate })
    } else if signatures.len() == 1 {
        Value::String(signatures.swap_remove(0))
    } else {
        Value::from(signatures)
    })
}

/// The document with an enveloped signature appended to its root element.
fn sign_xml<C: Core>(core: &C, key: &C::Key, xml: &[u8]) -> Result<String, Failure> {
    let signed = core.sign_xml(key, xml).map_err(|e| {
        let cert_alg = core
            .cert_info(core.certificate(key))
            .map(|info| info.signature_alg_oid)
            .unwrap_or_default();
        xml_failure(&e, &cert_alg)
    })?;
    // The input was UTF-8 text and only ASCII markup and base64 were spliced in.
    String::from_utf8(signed).map_err(signing_failure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oncl_pdk::Locale;
    use oncl_pdk::abi::{
        CertInfo, CsrChoice, CsrDialogArgs, ErrorCode, HostError, HostResult, ImportChoice,
        ImportDialogArgs, InstallCertArgs, InstalledCert, NewKey, NewKeyArgs, cause,
    };
    use std::cell::RefCell;

    #[derive(Default)]
    struct MockCore {
        flows: RefCell<Vec<FlowArgs>>,
        ades_calls: RefCell<Vec<DataSignAdesArgs>>,
        ades_error: RefCell<Option<HostError>>,
    }

    impl Core for MockCore {
        type Key = ();

        fn set_locale(&self, _: Locale) {}
        fn log(&self, _: &str) {}
        fn cert_info(&self, _: &[u8]) -> Option<CertInfo> {
            None
        }
        fn now(&self) -> i64 {
            0
        }
        fn line_separator(&self) -> String {
            "\n".to_owned()
        }
        fn choose_key(&self, flow: &FlowArgs) -> Option<()> {
            self.flows.borrow_mut().push(flow.clone());
            Some(())
        }
        fn certificate<'k>(&self, _: &'k ()) -> &'k [u8] {
            &[]
        }
        fn decode(&self, text: &str) -> Result<Vec<u8>, String> {
            decode_base64(text)
        }
        fn sign_cms(&self, _: &(), _: SignCmsExArgs) -> HostResult<CmsOutcome> {
            unimplemented!()
        }
        fn sign_raw(&self, _: &(), _: &[u8]) -> HostResult<Vec<u8>> {
            unimplemented!()
        }
        fn sign_xml(&self, _: &(), _: &[u8]) -> HostResult<Vec<u8>> {
            unimplemented!()
        }
        fn sign_ades(&self, _: &(), args: DataSignAdesArgs) -> HostResult<String> {
            self.ades_calls.borrow_mut().push(args.clone());
            if let Some(err) = self.ades_error.borrow().clone() {
                return Err(err);
            }
            Ok(format!("signed:{}:{}", args.format_tag(), args.data.len()))
        }
        fn dialog_csr(&self, _: &CsrDialogArgs) -> HostResult<Option<CsrChoice>> {
            unimplemented!()
        }
        fn dialog_import(&self, _: &ImportDialogArgs) -> Option<ImportChoice> {
            unimplemented!()
        }
        fn new_key(&self, _: &NewKeyArgs) -> HostResult<NewKey> {
            unimplemented!()
        }
        fn install_cert(&self, _: &InstallCertArgs) -> HostResult<InstalledCert> {
            unimplemented!()
        }
    }

    trait FormatTag {
        fn format_tag(&self) -> &'static str;
    }

    impl FormatTag for DataSignAdesArgs {
        fn format_tag(&self) -> &'static str {
            match self.format {
                AdesFormat::Cades => "cades",
                AdesFormat::Xades => "xades",
                AdesFormat::Pades => "pades",
            }
        }
    }

    fn base_args(format: &str, data: Value, signing_params: Value) -> Map<String, Value> {
        json!({
            "format": format,
            "data": data,
            "signingParams": signing_params,
            "signerParams": { "extKeyUsageOids": [] },
        })
        .as_object()
        .unwrap()
        .clone()
    }

    #[test]
    fn default_allowed_storages_excludes_jks_and_explicit_jks_is_accepted() {
        let core = MockCore::default();
        let default_args = base_args("cades", json!("hi"), json!({}));
        let req = SignRequest::parse(&core, &default_args).unwrap();
        assert!(!req.flow.storages.iter().any(|s| s == "JKS"));
        assert!(req.flow.storages.iter().any(|s| s == "PKCS12"));
        assert_eq!(req.flow.storages.len(), 8);

        // Non-array `allowedStorages` also falls back to default without JKS.
        let mut null_allowed = base_args("cades", json!("hi"), json!({}));
        null_allowed.insert("allowedStorages".to_owned(), Value::Null);
        let req = SignRequest::parse(&core, &null_allowed).unwrap();
        assert!(!req.flow.storages.iter().any(|s| s == "JKS"));

        // Explicit ["JKS"] is accepted.
        let mut explicit_jks = base_args("cades", json!("hi"), json!({}));
        explicit_jks.insert("allowedStorages".to_owned(), json!(["JKS"]));
        let req = SignRequest::parse(&core, &explicit_jks).unwrap();
        assert_eq!(req.flow.storages, vec!["JKS".to_owned()]);
    }

    #[test]
    fn ades_params_defaults_trimming_and_case_insensitivity() {
        let empty = Map::new();
        let cades = parse_ades_signing_params(AdesFormat::Cades, &empty).unwrap();
        assert_eq!(cades.params.format, AdesFormat::Cades);
        assert_eq!(cades.params.level, AdesLevel::B);
        assert_eq!(cades.params.reason, None);
        assert_eq!(cades.params.logo, None);
        assert_eq!(cades.params.placement, AdesPlacement::NewPage);
        assert!(!cades.decode);
        assert!(!cades.params.detached);
        assert!(!cades.params.multi_signable);
        assert!(!cades.allow_revoked);
        assert!(!cades.allow_expired);

        // PAdES forces decode = true even when omitted or explicitly false.
        let pades_default = parse_ades_signing_params(AdesFormat::Pades, &empty).unwrap();
        assert!(pades_default.decode);
        let pades_false = parse_ades_signing_params(
            AdesFormat::Pades,
            json!({"decode": false}).as_object().unwrap(),
        )
        .unwrap();
        assert!(pades_false.decode);

        // Case-insensitive + trimmed level and placement, trimmed reason, valid logo, booleans.
        let full = json!({
            "level": "  lta ",
            "reason": "  Қол қою  ",
            "logo": "  aGVsbG8= ",
            "placement": "  LASTPAGEFORCED ",
            "decode": true,
            "detached": true,
            "multiSignable": "TRUE",
            "allowRevoked": true,
            "allowExpired": true,
        });
        let parsed =
            parse_ades_signing_params(AdesFormat::Xades, full.as_object().unwrap()).unwrap();
        assert_eq!(parsed.params.level, AdesLevel::Lta);
        assert_eq!(parsed.params.reason.as_deref(), Some("Қол қою"));
        assert_eq!(parsed.params.logo, Some(Bytes::from(b"hello".to_vec())));
        assert_eq!(parsed.params.placement, AdesPlacement::LastPageForced);
        assert!(parsed.decode);
        assert!(parsed.params.detached);
        assert!(parsed.params.multi_signable);
        assert!(parsed.allow_revoked);
        assert!(parsed.allow_expired);

        // Whitespace-only reason and logo normalize to None; "lastPage" matches case-insensitively.
        let blanks = json!({
            "level": "lt",
            "reason": "   ",
            "logo": "   ",
            "placement": "lastpage",
        });
        let parsed =
            parse_ades_signing_params(AdesFormat::Cades, blanks.as_object().unwrap()).unwrap();
        assert_eq!(parsed.params.level, AdesLevel::Lt);
        assert_eq!(parsed.params.reason, None);
        assert_eq!(parsed.params.logo, None);
        assert_eq!(parsed.params.placement, AdesPlacement::LastPage);

        // Exactly 200_000 base64 chars is accepted.
        let max_logo = "A".repeat(MAX_STAMP_LOGO_LENGTH);
        let parsed = parse_ades_signing_params(
            AdesFormat::Pades,
            json!({"logo": max_logo}).as_object().unwrap(),
        )
        .unwrap();
        assert_eq!(parsed.params.logo.unwrap().len(), 150_000);
    }

    #[test]
    fn ades_params_validation_errors_and_order() {
        // Invalid level produces INVALID_SIGNING_PARAMS with IllegalArgumentException details.
        let err = parse_ades_signing_params(
            AdesFormat::Cades,
            json!({
                "level": " x ",
                "logo": "not!base64",
                "placement": "bogus",
            })
            .as_object()
            .unwrap(),
        )
        .err()
        .unwrap();
        assert_eq!(
            err,
            invalid_signing_params_with_details(
                "java.lang.IllegalArgumentException: No enum constant kz.gov.pki.ades.parameters.SignatureLevel.X"
            )
        );

        // Logo > 200_000 chars fails with INVALID_SIGNING_PARAMS (no details), before placement.
        let too_long = "A".repeat(MAX_STAMP_LOGO_LENGTH + 1);
        let err = parse_ades_signing_params(
            AdesFormat::Cades,
            json!({
                "level": "T",
                "logo": too_long,
                "placement": "bogus",
            })
            .as_object()
            .unwrap(),
        )
        .err()
        .unwrap();
        assert_eq!(err, invalid_signing_params());

        // Invalid base64 logo fails with INVALID_SIGNING_PARAMS and IAE details, before placement.
        let err = parse_ades_signing_params(
            AdesFormat::Cades,
            json!({
                "logo": "YQ-_",
                "placement": "bogus",
            })
            .as_object()
            .unwrap(),
        )
        .err()
        .unwrap();
        assert_eq!(
            err,
            invalid_signing_params_with_details(
                "java.lang.IllegalArgumentException: Illegal base64 character 2d"
            )
        );

        // Invalid placement fails with INVALID_SIGNING_PARAMS (no details).
        let err = parse_ades_signing_params(
            AdesFormat::Cades,
            json!({"placement": "firstPage"}).as_object().unwrap(),
        )
        .err()
        .unwrap();
        assert_eq!(err, invalid_signing_params());

        // Format matching is lowercase exact-match only.
        let core = MockCore::default();
        for upper in ["CADES", "XAdES", "PADES"] {
            assert_eq!(
                SignRequest::parse(&core, &base_args(upper, json!("x"), json!({}))).err(),
                Some(invalid_signing_params()),
                "{upper}"
            );
        }
    }

    #[test]
    fn ades_sign_returns_array_for_single_and_batch_and_propagates_filter_and_errors() {
        // Single string input still produces a JSON array in result.
        let core = MockCore::default();
        let args = base_args(
            "pades",
            json!("aGVsbG8="),
            json!({
                "level": "T",
                "reason": "OK",
                "placement": "lastPage",
                "allowRevoked": true,
                "allowExpired": true,
            }),
        );
        let out = sign(&core, &args).unwrap();
        assert_eq!(out, json!({"result": ["signed:pades:5"]}));
        let flows = core.flows.borrow();
        let FlowChecks::Live { filter, .. } = &flows[0].checks else {
            panic!("expected live checks");
        };
        assert!(filter.allow_revoked);
        assert!(filter.allow_expired);
        let calls = core.ades_calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].data.as_slice(), b"hello");
        assert_eq!(calls[0].level, AdesLevel::T);
        assert_eq!(calls[0].reason.as_deref(), Some("OK"));
        assert_eq!(calls[0].placement, AdesPlacement::LastPage);

        // Batch input signs each item in order.
        let core = MockCore::default();
        let args = base_args(
            "cades",
            json!(["one", "two"]),
            json!({"detached": true, "level": "B"}),
        );
        let out = sign(&core, &args).unwrap();
        assert_eq!(out, json!({"result": ["signed:cades:3", "signed:cades:3"]}));
        let calls = core.ades_calls.borrow();
        assert_eq!(calls.len(), 2);
        assert!(calls[0].detached);
        assert_eq!(calls[0].data.as_slice(), b"one");
        assert_eq!(calls[1].data.as_slice(), b"two");

        // AdES host error maps via ades_failure.
        let core = MockCore::default();
        *core.ades_error.borrow_mut() = Some(
            HostError::new(ErrorCode::Failed, "already signed")
                .with_cause(cause::ADES_ALREADY_SIGNED),
        );
        let err = sign(&core, &base_args("xades", json!("<a/>"), json!({}))).unwrap_err();
        assert_eq!(
            err,
            Failure::Custom {
                code: "ALREADY_SIGNED".to_owned(),
                message: Some("already signed".to_owned()),
                details: Some("already signed".to_owned()),
            }
        );
    }
}
