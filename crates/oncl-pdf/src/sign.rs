//! Incremental, invisible detached CMS signatures. Original bytes are immutable.
use crate::{
    PdfDocument, PdfError, PdfLimits, Result,
    objects::{Value, get},
};
use oncl_pki::{
    cms::stream::{CmsSignServices, SignSummary},
    io::{PdfSignatureOutput, Region, Source, StagedArtifact},
    key::DigestSigner,
    resource::{IO_CHUNK_BYTES, ResourceScope},
    validation::Verdict,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
pub struct PdfSignProfile {
    pub limits: PdfLimits,
    reserved_cms_bytes: usize,
    pub(crate) allowed: &'static [oncl_pki::key::SigAlg],
    pub reason: Option<String>,
    pub signer_name: Option<String>,
}
impl Default for PdfSignProfile {
    fn default() -> Self {
        Self {
            limits: PdfLimits::default(),
            reserved_cms_bytes: 16384,
            allowed: &[
                oncl_pki::key::SigAlg::RsaSha256,
                oncl_pki::key::SigAlg::RsaSha1,
                oncl_pki::key::SigAlg::Gost2004,
                oncl_pki::key::SigAlg::Gost2015_512,
            ],
            reason: None,
            signer_name: None,
        }
    }
}
impl PdfSignProfile {
    pub fn new(reserved_cms_bytes: usize) -> Result<Self> {
        if reserved_cms_bytes == 0
            || reserved_cms_bytes > 16 * 1024 * 1024
            || reserved_cms_bytes.checked_mul(2).is_none()
        {
            return Err(PdfError::Limit("invalid CMS reservation"));
        }
        Ok(Self {
            reserved_cms_bytes,
            ..Self::default()
        })
    }
    pub fn reserved_cms_bytes(&self) -> usize {
        self.reserved_cms_bytes
    }
    pub fn with_allowed_algorithms(mut self, allowed: &'static [oncl_pki::key::SigAlg]) -> Self {
        self.allowed = allowed;
        self
    }
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
    pub fn with_signer_name(mut self, name: impl Into<String>) -> Self {
        self.signer_name = Some(name.into());
        self
    }
}
pub type PdfOperationReport = SignSummary;
pub(crate) struct Plan {
    pub(crate) root: (u32, u16),
    pub(crate) catalog: Value,
    pub(crate) form: Value,
    pub(crate) next: u32,
    pub(crate) previous: u64,
    pub(crate) extras: BTreeMap<Vec<u8>, Value>,
    pub(crate) signed: bool,
    pub(crate) existing_field_names: BTreeSet<Vec<u8>>,
}

impl Plan {
    /// Picks the first unused top-level AcroForm field name `"{prefix}{n}"`
    /// starting at `start`, incrementing `n` while it collides with an existing
    /// `/AcroForm /Fields` `/T` entry.
    pub(crate) fn unique_field_name(&self, prefix: &str, start: u32) -> Result<Vec<u8>> {
        // At most `existing_field_names.len()` distinct candidates can collide.
        for offset in 0..=self.existing_field_names.len() {
            let Some(n) = u32::try_from(offset)
                .ok()
                .and_then(|delta| start.checked_add(delta))
            else {
                break;
            };
            let candidate = format!("{prefix}{n}").into_bytes();
            if !self.existing_field_names.contains(&candidate) {
                return Ok(candidate);
            }
        }
        Err(PdfError::Unsupported("new signature field name collision"))
    }
}
pub(crate) fn plan(doc: &mut PdfDocument<'_, '_>, pades: bool) -> Result<Plan> {
    let revision = doc.revisions.len() - 1;
    if doc.revisions.len() >= doc.limits.max_revisions {
        return Err(PdfError::Limit("revision count"));
    }
    let root = doc.revisions[revision].root.clone();
    let Value::Ref(id, generation) = root else {
        return Err(PdfError::Malformed("root reference"));
    };
    let mut catalog = doc.resolve(revision, &root)?;
    let dictionary = catalog.dict()?;
    if !get(dictionary, b"Type")?.name(b"Catalog") {
        return Err(PdfError::Malformed("catalog type"));
    }
    if dictionary.contains_key(b"Perms".as_slice()) {
        return Err(PdfError::Unsupported("certification signature permissions"));
    }
    let mut form = match dictionary.get(b"AcroForm".as_slice()) {
        Some(v) => doc.resolve(revision, v)?,
        None => Value::Dict(BTreeMap::new()),
    };
    if form.dict()?.contains_key(b"XFA".as_slice()) {
        return Err(PdfError::Unsupported("XFA form"));
    }
    let fields = match form.dict()?.get(b"Fields".as_slice()) {
        Some(v) => doc.resolve(revision, v)?,
        None => Value::Array(Vec::new()),
    };
    fields.array()?;
    if fields.array()?.len() >= doc.limits.max_objects {
        return Err(PdfError::Limit("field count"));
    }
    let flags = form
        .dict()?
        .get(b"SigFlags".as_slice())
        .map(Value::int)
        .transpose()?
        .unwrap_or(0)
        | 3;
    if let Value::Dict(d) = &mut form {
        d.insert(b"Fields".to_vec(), fields);
        d.insert(b"SigFlags".to_vec(), Value::Int(flags));
    }
    let header = doc.input.read_at(0, 8, doc.scope)?;
    let version = if header == b"%PDF-2.0" {
        b"2.0".to_vec()
    } else {
        match catalog.dict()?.get(b"Version".as_slice()) {
            Some(Value::Name(v)) if matches!(v.as_slice(), b"1.5" | b"1.6" | b"1.7" | b"2.0") => {
                v.clone()
            }
            None => b"1.7".to_vec(),
            Some(Value::Name(v))
                if matches!(v.as_slice(), b"1.0" | b"1.1" | b"1.2" | b"1.3" | b"1.4") =>
            {
                b"1.7".to_vec()
            }
            _ => return Err(PdfError::Unsupported("catalog version")),
        }
    };
    if let Value::Dict(d) = &mut catalog {
        d.insert(b"Version".to_vec(), Value::Name(version));
    }
    let mut next = 0u64;
    let mut extras = BTreeMap::new();
    for r in &doc.revisions {
        next = next.max(get(&r.trailer, b"Size")?.int()?);
        for k in [b"Info".as_slice(), b"ID".as_slice()] {
            if let Some(v) = r.trailer.get(k) {
                extras.insert(k.to_vec(), v.clone());
            }
        }
        if let Some(highest) = r.entries.max_id() {
            next = next.max(u64::from(highest) + 1);
        }
    }
    let next = u32::try_from(next).map_err(|_| PdfError::Limit("object identifiers"))?;
    next.checked_add(4)
        .ok_or(PdfError::Limit("object identifiers"))?;
    let mut existing_field_names = BTreeSet::new();
    for field in get(form.dict()?, b"Fields")?.array()? {
        let field = doc.resolve(revision, field)?;
        if let Some(name) = field.dict()?.get(b"T".as_slice()) {
            let name = doc.resolve(revision, name)?;
            if let Value::Bytes(bytes, _) = name {
                if let Some(utf16) = bytes.strip_prefix(&[0xFE, 0xFF]) {
                    let (pairs, rem) = utf16.as_chunks::<2>();
                    if rem.is_empty() {
                        let units: Vec<u16> =
                            pairs.iter().map(|&pair| u16::from_be_bytes(pair)).collect();
                        if let Ok(decoded) = String::from_utf16(&units) {
                            existing_field_names.insert(decoded.into_bytes());
                        }
                    }
                }
                existing_field_names.insert(bytes);
            }
        }
    }
    let previous = doc.revisions[revision].xref;
    let signed = doc.has_signatures_mode(pades)?;
    Ok(Plan {
        root: (id, generation),
        catalog,
        form,
        next,
        previous,
        extras,
        signed,
        existing_field_names,
    })
}
pub(crate) fn name(bytes: &[u8], out: &mut Vec<u8>) {
    out.push(b'/');
    for b in bytes {
        out.push(b'#');
        out.push(b"0123456789ABCDEF"[(b >> 4) as usize]);
        out.push(b"0123456789ABCDEF"[(b & 15) as usize]);
    }
}
pub(crate) fn encode(v: &Value, out: &mut Vec<u8>) -> Result<()> {
    match v {
        Value::Int(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::Ref(n, g) => out.extend_from_slice(format!("{n} {g} R").as_bytes()),
        Value::Name(n) => name(n, out),
        Value::Bytes(bytes, _) => {
            out.push(b'<');
            for b in bytes {
                out.push(b"0123456789ABCDEF"[(b >> 4) as usize]);
                out.push(b"0123456789ABCDEF"[(b & 15) as usize]);
            }
            out.push(b'>');
        }
        Value::Scalar(bytes) => out.extend_from_slice(bytes),
        Value::Array(values) => {
            out.push(b'[');
            for value in values {
                encode(value, out)?;
                out.push(b' ');
            }
            out.push(b']');
        }
        Value::Dict(values) => {
            out.extend_from_slice(b"<<");
            for (k, v) in values {
                name(k, out);
                out.push(b' ');
                encode(v, out)?;
                out.push(b' ');
            }
            out.extend_from_slice(b">>");
        }
        Value::Other => return Err(PdfError::Unsupported("unrepresentable PDF object")),
    }
    Ok(())
}
pub(crate) fn object(
    output: &mut PdfSignatureOutput<'_>,
    id: u32,
    generation: u16,
    value: &Value,
    limit: usize,
) -> Result<u64> {
    let mut bytes = Vec::new();
    encode(value, &mut bytes)?;
    if bytes.len() > limit {
        return Err(PdfError::Limit("updated object size"));
    }
    let offset = output.len();
    output.append(format!("{id} {generation} obj\n").as_bytes())?;
    output.append(&bytes)?;
    output.append(b"\nendobj\n")?;
    Ok(offset)
}
/// Adds one signature to an existing PDF; no input source is mutated. Existing
/// signatures must all validate, with latest-revision coverage, before any use.
/// Failure leaves the OUTPUT stage poisoned and therefore unpublishable.
pub fn sign_source(
    input: Source<'_>,
    profile: &PdfSignProfile,
    signer: &mut dyn DigestSigner,
    services: &CmsSignServices<'_>,
    staged_output: &mut StagedArtifact,
    scope: &ResourceScope,
) -> Result<PdfOperationReport> {
    sign_impl(input, profile, signer, services, staged_output, scope, None)
}
pub(crate) fn sign_pades_source(
    level: oncl_pki::evidence::AdesLevel,
    input: Source<'_>,
    profile: &PdfSignProfile,
    signer: &mut dyn DigestSigner,
    services: &oncl_pki::cms::ades::AdesServices<'_>,
    staged_output: &mut StagedArtifact,
    scope: &ResourceScope,
) -> Result<PdfOperationReport> {
    let cms = CmsSignServices::new(Some(services.validation), Some(services.temporary));
    sign_impl(
        input,
        profile,
        signer,
        &cms,
        staged_output,
        scope,
        Some((level, services)),
    )
}
fn sign_impl(
    input: Source<'_>,
    profile: &PdfSignProfile,
    signer: &mut dyn DigestSigner,
    services: &CmsSignServices<'_>,
    staged_output: &mut StagedArtifact,
    scope: &ResourceScope,
    pades: Option<(
        oncl_pki::evidence::AdesLevel,
        &oncl_pki::cms::ades::AdesServices<'_>,
    )>,
) -> Result<PdfOperationReport> {
    // This precheck and poisoning borrow precede intake and private key use.
    let mut output = PdfSignatureOutput::new(staged_output, scope)?;
    if !profile.allowed.contains(&signer.algorithm()) {
        return Err(PdfError::Unsupported("signer algorithm disallowed"));
    }
    for meta in [profile.signer_name.as_deref(), profile.reason.as_deref()]
        .into_iter()
        .flatten()
    {
        if meta.len() > profile.limits.max_object_bytes {
            return Err(PdfError::Limit(
                "signature metadata exceeds signature object reader limit",
            ));
        }
    }
    let encoded_name = profile
        .signer_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(encode_pdf_text_string);
    let encoded_reason = profile
        .reason
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(encode_pdf_text_string);
    let extra_metadata = encoded_name
        .as_ref()
        .map_or(0usize, |b| b.len().saturating_add(7))
        .saturating_add(
            encoded_reason
                .as_ref()
                .map_or(0usize, |b| b.len().saturating_add(9)),
        );
    if profile
        .reserved_cms_bytes
        .checked_mul(2)
        .and_then(|n| n.checked_add(512))
        .and_then(|n| n.checked_add(extra_metadata))
        .is_none_or(|n| n > profile.limits.max_object_bytes)
    {
        return Err(PdfError::Limit(
            "CMS reservation exceeds signature object reader limit",
        ));
    }
    let before = scope.progress();
    let mut operation = scope.shared_view();
    let size = crate::budget::sign_reservation(&profile.limits)?;
    let metadata = crate::budget::sign_metadata(&profile.limits)?;
    let _memory = scope.reserve_memory(size)?;
    let _metadata = scope.reserve_metadata(metadata)?;
    let store = services
        .temporary()
        .ok_or(oncl_pki::cms::stream::StreamError::MissingTemporaryStore)?;
    let mut snapshot =
        crate::verify::capture_signed(input, store, &profile.limits, &mut operation)?;
    let length = snapshot.len();
    let mut reader = snapshot.reader(
        &[Region {
            offset: 0,
            len: length,
        }],
        scope,
    )?;
    let result = (|| {
        let mut doc = PdfDocument::open(reader.source(), &profile.limits, &mut operation)?;
        plan(&mut doc, pades.is_some())
    })();
    reader.finish()?;
    drop(reader);
    let mut plan = result?;
    if plan.signed {
        let validation = services.validation().ok_or(PdfError::Unsupported(
            "Add requires host validation services",
        ))?;
        let verdict = if let Some((_, ades)) = pades {
            crate::ades::verify_frozen(
                oncl_pki::evidence::AdesLevel::B,
                &mut snapshot,
                &profile.limits,
                ades,
                profile.allowed,
                &mut operation,
            )?
            .verdict
        } else {
            crate::verify::verify_snapshot(
                &mut snapshot,
                &profile.limits,
                validation,
                profile.allowed,
                &mut operation,
            )?
            .verdict
        };
        let offline_pades_ok = matches!(
            pades,
            Some((level, ades))
                if level < oncl_pki::evidence::AdesLevel::Lt
                    && ades.validation.policy
                        == oncl_pki::validation::ValidationPolicy::OfflineReport
        );
        if verdict == Verdict::Invalid || (!offline_pades_ok && verdict != Verdict::Valid) {
            return Err(PdfError::Unsupported(
                "all existing signatures and latest revision must validate before Add",
            ));
        }
    }
    // Admission includes temporary serialized catalog/form and hex expansion;
    // the document itself is copied only chunkwise, never into a heap DOM.
    let _chunk = scope.reserve_memory(IO_CHUNK_BYTES as u64)?;
    let mut buffer = vec![0; IO_CHUNK_BYTES];
    let mut position = 0;
    while position < length {
        scope.checkpoint()?;
        let n = snapshot.read_region(
            Region {
                offset: position,
                len: length - position,
            },
            &mut buffer,
        )?;
        if n == 0 {
            return Err(PdfError::Malformed("snapshot truncated"));
        }
        output.append(&buffer[..n])?;
        position += n as u64;
    }
    output.append(b"\n")?;
    let form_id = plan.next;
    let field_id = form_id + 1;
    let signature_id = form_id + 2;
    let xref_id = form_id + 3;
    let size = xref_id
        .checked_add(1)
        .ok_or(PdfError::Limit("object identifiers"))?;
    let field_name = plan.unique_field_name("Signature", signature_id)?;
    if let Value::Dict(d) = &mut plan.catalog {
        d.insert(b"AcroForm".to_vec(), Value::Ref(form_id, 0));
    }
    if let Value::Dict(d) = &mut plan.form
        && let Some(Value::Array(fields)) = d.get_mut(b"Fields".as_slice())
    {
        fields.push(Value::Ref(field_id, 0));
    }
    let mut offsets = BTreeMap::new();
    offsets.insert(
        plan.root,
        object(
            &mut output,
            plan.root.0,
            plan.root.1,
            &plan.catalog,
            profile.limits.max_object_bytes,
        )?,
    );
    offsets.insert(
        (form_id, 0),
        object(
            &mut output,
            form_id,
            0,
            &plan.form,
            profile.limits.max_object_bytes,
        )?,
    );
    let field = Value::Dict(BTreeMap::from([
        (b"FT".to_vec(), Value::Name(b"Sig".to_vec())),
        (b"T".to_vec(), Value::Bytes(field_name, 0..0)),
        (b"V".to_vec(), Value::Ref(signature_id, 0)),
    ]));
    offsets.insert(
        (field_id, 0),
        object(
            &mut output,
            field_id,
            0,
            &field,
            profile.limits.max_object_bytes,
        )?,
    );
    offsets.insert((signature_id, 0), output.len());
    if let Some((_, services)) = pades {
        let at = services.validation.now;
        output.append(format!("{signature_id} 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /M (D:{:04}{:02}{:02}{:02}{:02}{:02}Z)", at.year(), u8::from(at.month()), at.day(), at.hour(), at.minute(), at.second()).as_bytes())?;
    } else {
        output.append(format!("{signature_id} 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached").as_bytes())?;
    }
    if let Some(name) = &encoded_name {
        output.append(b" /Name ")?;
        output.append(name)?;
    }
    if let Some(reason) = &encoded_reason {
        output.append(b" /Reason ")?;
        output.append(reason)?;
    }
    output.reserve_contents(profile.reserved_cms_bytes)?;
    output.append(b" >>\nendobj\n")?;
    // Always use an 8-byte xref offset field: valid past ten decimal digits.
    let xref = output.len();
    offsets.insert((xref_id, 0), xref);
    let mut index = String::new();
    let mut rows = Vec::new();
    for ((id, generation), offset) in offsets {
        index.push_str(&format!("{id} 1 "));
        rows.extend_from_slice(&xref_entry(offset, generation));
    }
    output.append(format!("{xref_id} 0 obj\n<< /Type /XRef /Size {size} /Root {} {} R /Prev {} /W [1 8 2] /Index [{index}] /Length {} ",plan.root.0,plan.root.1,plan.previous,rows.len()).as_bytes())?;
    let mut extras = Vec::new();
    for (key, value) in plan.extras {
        name(&key, &mut extras);
        extras.push(b' ');
        encode(&value, &mut extras)?;
        extras.push(b' ');
    }
    if (output.len() - xref)
        .checked_add(extras.len() as u64)
        .and_then(|n| n.checked_add(rows.len() as u64))
        .and_then(|n| n.checked_add(64))
        .is_none_or(|n| n > profile.limits.max_object_bytes as u64)
    {
        return Err(PdfError::Limit("incremental xref object size"));
    }
    output.append(&extras)?;
    output.append(b">>\nstream\n")?;
    output.append(&rows)?;
    output.append(format!("\nendstream\nendobj\nstartxref\n{xref}\n%%EOF\n").as_bytes())?;
    let mut report = match pades {
        Some((level, ades)) if level >= oncl_pki::evidence::AdesLevel::T => {
            output.finish_pades(signer, services, ades, scope)?
        }
        _ => output.finish(signer, services, scope)?,
    };
    report.bytes_in = scope.progress().bytes_in - before.bytes_in;
    Ok(report)
}

/// Encodes a PDF text string (ISO 32000-1 §7.9.2.2): escaped ASCII literal string when
/// printable ASCII (plus tab/CR/LF), or UTF-16BE hex string with BOM `<FEFF...>` otherwise.
pub(crate) fn encode_pdf_text_string(text: &str) -> Vec<u8> {
    if text
        .bytes()
        .all(|b| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E))
    {
        let mut out = Vec::with_capacity(text.len() + 2);
        out.push(b'(');
        for b in text.bytes() {
            match b {
                b'\\' | b'(' | b')' => {
                    out.push(b'\\');
                    out.push(b);
                }
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                _ => out.push(b),
            }
        }
        out.push(b')');
        out
    } else {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = Vec::with_capacity(6 + text.len() * 4);
        out.extend_from_slice(b"<FEFF");
        for unit in text.encode_utf16() {
            for b in unit.to_be_bytes() {
                out.push(HEX[(b >> 4) as usize]);
                out.push(HEX[(b & 0x0F) as usize]);
            }
        }
        out.push(b'>');
        out
    }
}

pub(crate) fn xref_entry(offset: u64, generation: u16) -> [u8; 11] {
    let mut row = [0; 11];
    row[0] = 1;
    row[1..9].copy_from_slice(&offset.to_be_bytes());
    row[9..].copy_from_slice(&generation.to_be_bytes());
    row
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_text(encoded: &[u8]) -> String {
        let mut raw = Vec::new();
        let consumed = oncl_pki::io::decode_pdf_byte_string(encoded, &mut raw).unwrap();
        assert_eq!(consumed, encoded.len());
        if let Some(utf16) = raw.strip_prefix(&[0xFE, 0xFF]) {
            let (pairs, rem) = utf16.as_chunks::<2>();
            assert!(rem.is_empty());
            let units: Vec<u16> = pairs.iter().map(|&c| u16::from_be_bytes(c)).collect();
            String::from_utf16(&units).unwrap()
        } else {
            String::from_utf8(raw).unwrap()
        }
    }

    #[test]
    fn pdf_text_string_encodes_ascii_and_unicode() {
        let ascii = r"Contract (v1) \ approved";
        let encoded_ascii = encode_pdf_text_string(ascii);
        assert_eq!(encoded_ascii, br"(Contract \(v1\) \\ approved)");
        assert_eq!(decode_text(&encoded_ascii), ascii);

        let kazakh_cyrillic = "Құжатқа қол қою / Подписание документа — ӘҒҚҢӨҰҮҺІ";
        let encoded_unicode = encode_pdf_text_string(kazakh_cyrillic);
        assert!(encoded_unicode.starts_with(b"<FEFF"));
        assert!(encoded_unicode.ends_with(b">"));
        assert_eq!(decode_text(&encoded_unicode), kazakh_cyrillic);
    }

    #[test]
    fn pdf_text_string_handles_whitespace_controls_and_surrogate_pairs() {
        // Tab, CR and LF stay in the ASCII literal branch with standard escapes.
        let whitespace = "line1\tcol2\r\nline2";
        let encoded_ws = encode_pdf_text_string(whitespace);
        assert_eq!(encoded_ws, br"(line1\tcol2\r\nline2)");
        assert_eq!(decode_text(&encoded_ws), whitespace);

        // Control characters outside tab/CR/LF (NUL, SOH, DEL) must take the UTF-16BE hex path.
        for control in ["a\0b", "\x01start", "end\x7F"] {
            let encoded = encode_pdf_text_string(control);
            assert!(
                encoded.starts_with(b"<FEFF") && encoded.ends_with(b">"),
                "expected UTF-16BE hex for {control:?}, got {encoded:?}"
            );
            assert_eq!(decode_text(&encoded), control);
        }

        // Astral-plane emoji require UTF-16 surrogate pairs in UTF-16BE hex.
        let emoji = "Approved 🔏📄😀";
        let encoded_emoji = encode_pdf_text_string(emoji);
        assert!(encoded_emoji.starts_with(b"<FEFF"));
        assert!(encoded_emoji.ends_with(b">"));
        // 🔏 = U+1F50F -> D83D DD0F
        assert!(
            std::str::from_utf8(&encoded_emoji)
                .unwrap()
                .contains("D83DDD0F")
        );
        assert_eq!(decode_text(&encoded_emoji), emoji);
    }

    #[test]
    // Offsets beyond ten decimal digits (about 9.3 GiB) are beyond the 1 GiB document
    // guarantee; u64 offset arithmetic still has to be correct.
    fn xref_stream_offsets_beyond_ten_decimal_digits_are_u64() {
        // Arithmetic-only boundary; not a 1-GiB document/RSS claim (10_737_418_240 is just an offset above ten decimal digits).
        for offset in [(1u64 << 32) + 17, 10_737_418_240, u64::MAX] {
            let row = super::xref_entry(offset, 65534);
            assert_eq!(row[0], 1);
            assert_eq!(u64::from_be_bytes(row[1..9].try_into().unwrap()), offset);
            assert_eq!(u16::from_be_bytes(row[9..11].try_into().unwrap()), 65534);
        }
    }

    #[test]
    fn unique_field_name_skips_collisions_and_detects_exhaustion() {
        let plan = Plan {
            root: (1, 0),
            catalog: Value::Dict(BTreeMap::new()),
            form: Value::Dict(BTreeMap::new()),
            next: 10,
            previous: 0,
            extras: BTreeMap::new(),
            signed: false,
            existing_field_names: BTreeSet::from([
                b"Signature12".to_vec(),
                b"Signature13".to_vec(),
                b"Timestamp4294967295".to_vec(),
            ]),
        };

        assert_eq!(
            plan.unique_field_name("Signature", 11).unwrap(),
            b"Signature11"
        );
        assert_eq!(
            plan.unique_field_name("Signature", 12).unwrap(),
            b"Signature14"
        );
        assert_eq!(
            plan.unique_field_name("Timestamp", 12).unwrap(),
            b"Timestamp12"
        );
        assert!(matches!(
            plan.unique_field_name("Timestamp", u32::MAX),
            Err(PdfError::Unsupported("new signature field name collision"))
        ));
    }
}
