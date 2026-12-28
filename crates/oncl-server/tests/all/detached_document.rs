//! `verify` with a detached document, over HTTP against the real server process.

use crate::server_support::{Process, runtime, sandbox, toml_path};
use crate::telemetry_support::{pki::Pki, post};
use der::{Decode as _, Encode as _, asn1::AnyRef};
use oncl_pki::cms::stream::{self, CmsSignRequest, CmsSignServices};
use oncl_pki::io::{Source, TemporaryStore};
use oncl_pki::pkcs12::KeyEntry;
use oncl_pki::resource::{
    OperationControl, ProcessingError, Progress, ResourceLimits, SharedBudget,
};
use oncl_server::auth::TokenSecret;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;

struct Control;
impl OperationControl for Control {
    fn checkpoint(&self, _: Progress) -> Result<(), ProcessingError> {
        Ok(())
    }
}

/// A CMS of `document`, which it carries if `attached`.
fn sign(signer: &KeyEntry, document: &[u8], attached: bool) -> Vec<u8> {
    let parent = tempfile::tempdir().unwrap();
    let store = TemporaryStore::new(parent.path()).unwrap();
    let limits = ResourceLimits::default();
    let scope = Arc::new(SharedBudget::new(limits.clone()).unwrap())
        .begin(limits, Arc::new(Control))
        .unwrap();
    let mut cms = Vec::new();
    stream::sign(
        &CmsSignRequest::create(attached),
        Source::sequential(&mut Cursor::new(document), None),
        None,
        &mut [&mut signer.clone()],
        &CmsSignServices::new(None, Some(&store)),
        &mut cms,
        &scope,
    )
    .unwrap();
    cms
}

/// The DER `der` with the outer SEQUENCE in the indefinite form of BER.
fn indefinite(der: &[u8]) -> Vec<u8> {
    let contents = AnyRef::from_der(der).unwrap();
    [&[0x30, 0x80], contents.value(), &[0, 0]].concat()
}

/// The answer of `route` to a `verify` by `profile`, with the detached `document` if any.
fn verify(
    address: SocketAddr,
    token: &str,
    route: &str,
    profile: &str,
    cms: &[u8],
    document: Option<&[u8]>,
) -> (u16, String) {
    let (detached, part) = match document {
        Some(_) => (
            r#","detached":"document""#,
            r#",{"name":"document","item_id":"v","role":"document"}"#,
        ),
        None => ("", ""),
    };
    let metadata = format!(
        r#"{{"items":[{{"id":"v","operation":{{"kind":"verify","profile":"{profile}","input":"signature"{detached}}}}}],"parts":[{{"name":"signature","item_id":"v","role":"document"}}{part}]}}"#
    );
    let mut body = Vec::new();
    for (name, bytes) in [
        ("metadata", Some(metadata.as_bytes())),
        ("signature", Some(cms)),
        ("document", document),
    ] {
        let Some(bytes) = bytes else { continue };
        body.extend(
            format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n").bytes(),
        );
        body.extend(bytes);
        body.extend(b"\r\n");
    }
    body.extend(b"--b--\r\n");
    let (status, answer) = runtime().block_on(post(
        address,
        token,
        route,
        body,
        "multipart/form-data; boundary=b",
    ));
    (status, String::from_utf8(answer).unwrap())
}

/// Whoever sends the document asks about that document: a signature that carries its own is
/// refused with it, the same bytes or not, on every route and as the `cades_b` profile does.
#[test]
fn a_document_beside_a_signature_with_its_own_is_refused() {
    const DOCUMENT: &[u8] = b"one-time login string";
    let pki = Pki::start();
    let signer = pki.leaf("user-rsa-sign");
    let files = sandbox();
    let inter = files.path().join("inter.cer");
    std::fs::write(&inter, pki.inter.cert.to_der().unwrap()).unwrap();
    let secret = TokenSecret::generate().unwrap();
    let process = Process::start(&format!(
        "scratch_directory = {}\n[pki]\nanchors = [{}]\nintermediates = [{}]\n[[pki.endpoints]]\norigin = '{}'\naddresses = ['{}']\n[[tokens]]\nid = 'site'\nverifier = '{}'\nactions = ['verify', 'batch']\n",
        toml_path(&files.path().join("scratch")),
        toml_path(&oncl_testkit::fixture("synthetic/root-gost2015.cer")),
        toml_path(&inter),
        pki.origin,
        pki.address,
        secret.verifier().encoded(),
    ));
    let token = secret.bearer();
    let ask = |route: &str, profile: &str, cms: &[u8], document: Option<&[u8]>| {
        verify(process.address, &token, route, profile, cms, document)
    };

    // A detached signature is still verified with its document.
    let detached = sign(&signer, DOCUMENT, false);
    for (document, verdict) in [(DOCUMENT, "Valid"), (b"another document", "Invalid")] {
        let (status, answer) = ask("/v1/operations", "cms", &detached, Some(document));
        assert_eq!(status, 200, "{answer}");
        let verdict = format!(r#""verdict":"{verdict}""#);
        assert!(answer.contains(&verdict), "{answer}");
    }

    let of_other = sign(&signer, b"an old signed document", true);
    for (what, cms) in [
        ("another", of_other.clone()),
        ("the same", sign(&signer, DOCUMENT, true)),
        ("BER", indefinite(&of_other)),
        ("3 MiB", sign(&signer, &vec![7; 3 << 20], true)),
    ] {
        // Alone it is a good signature of its own content.
        let (status, answer) = ask("/v1/operations", "cms", &cms, None);
        assert_eq!(status, 200, "{what}: {answer}");
        assert!(answer.contains(r#""verdict":"Valid""#), "{what}: {answer}");

        for profile in ["cms", "cades_b"] {
            let (status, answer) = ask("/v1/operations", profile, &cms, Some(DOCUMENT));
            assert_eq!(status, 400, "{what}, {profile}: {answer}");
            assert!(answer.contains(r#""code":"InvalidRequest""#), "{answer}");
            assert!(answer.contains(r#""applied":"NotApplied""#), "{answer}");
        }
        let (_, answer) = ask("/v1/batch", "cms", &cms, Some(DOCUMENT));
        assert!(!answer.contains("verdict"), "{what}: {answer}");
        assert!(answer.contains("InvalidRequest"), "{what}: {answer}");
    }
    process.stop();
}
