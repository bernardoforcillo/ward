//! Optional JSF (JSON Signature Format) Ed25519 signatures for CycloneDX documents.
//!
//! Signing follows JSF: the `signature` object (algorithm, public key) is inserted without its
//! `value`, the whole document is serialized canonically (RFC 8785 / JCS key ordering and
//! number/string formatting), and the Ed25519 signature over those bytes is stored as
//! base64url in `signature.value`. This satisfies the CISA 2026 "SBOM Author Signature" element.
//!
//! Verifying against the embedded public key proves integrity only. For authenticity, pass the
//! signer's trusted public key.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};

use crate::error::{Result, WardError};

const ALGORITHM: &str = "Ed25519";

/// Outcome of a successful signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// Base64url public key the signature was checked against.
    pub public_key: String,
    /// `true` when checked against a caller-supplied trusted key (authenticity),
    /// `false` when only checked against the key embedded in the document (integrity).
    pub trusted: bool,
}

fn config(msg: impl Into<String>) -> WardError {
    WardError::Config(msg.into())
}

/// RFC 8785 style canonical JSON: sorted keys (UTF-16 order), no whitespace.
fn canonicalize(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (i, (key, val)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                canonicalize(val, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonicalize(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

fn canonical_bytes(value: &Value) -> Vec<u8> {
    let mut out = String::new();
    canonicalize(value, &mut out);
    out.into_bytes()
}

/// A JSON value with no object that repeats a key, at any depth.
///
/// `serde_json::Value` keeps the last of several duplicates, other parsers the first or a mix, so
/// a signature check over such a document would vouch for text that readers see differently.
/// RFC 8785 rules duplicates out of the input.
struct UniqueKeys(Value);

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct UniqueVisitor;

        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = Value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_unit<E>(self) -> std::result::Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
                Ok(v.into())
            }

            fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
                Ok(v.into())
            }

            fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
                Ok(v.into())
            }

            fn visit_f64<E>(self, v: f64) -> std::result::Result<Value, E> {
                Ok(v.into())
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
                Ok(v.into())
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Value, A::Error> {
                let mut items = Vec::new();
                while let Some(UniqueKeys(item)) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Value::Array(items))
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut entries: A,
            ) -> std::result::Result<Value, A::Error> {
                let mut map = Map::new();
                while let Some(key) = entries.next_key::<String>()? {
                    let UniqueKeys(value) = entries.next_value()?;
                    if map.contains_key(&key) {
                        return Err(serde::de::Error::custom(format!(
                            "duplicate key {key:?}: the document is ambiguous"
                        )));
                    }
                    map.insert(key, value);
                }
                Ok(Value::Object(map))
            }
        }

        deserializer.deserialize_any(UniqueVisitor).map(Self)
    }
}

fn parse_document(payload: &str) -> Result<Map<String, Value>> {
    let UniqueKeys(document) = serde_json::from_str(payload)?;
    match document {
        Value::Object(map) if map.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") => {
            Ok(map)
        }
        _ => Err(config("payload is not a CycloneDX JSON document")),
    }
}

/// Sign a CycloneDX (or CycloneDX VEX) JSON payload with an Ed25519 PKCS#8 PEM private key.
///
/// Any existing `signature` is replaced. Returns the signed, pretty-printed JSON document.
pub fn sign_cyclonedx_payload(payload: &str, private_key_pem: &str) -> Result<String> {
    let key = SigningKey::from_pkcs8_pem(private_key_pem)
        .map_err(|e| config(format!("invalid Ed25519 PKCS#8 PEM private key: {e}")))?;
    let mut doc = parse_document(payload)?;
    doc.remove("signature");

    let public = URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes());
    doc.insert(
        "signature".to_string(),
        json!({
            "algorithm": ALGORITHM,
            "publicKey": { "kty": "OKP", "crv": "Ed25519", "x": public },
        }),
    );

    let signature = key.sign(&canonical_bytes(&Value::Object(doc.clone())));
    if let Some(Value::Object(sig)) = doc.get_mut("signature") {
        sig.insert(
            "value".to_string(),
            Value::String(URL_SAFE_NO_PAD.encode(signature.to_bytes())),
        );
    }
    Ok(serde_json::to_string_pretty(&Value::Object(doc))?)
}

fn embedded_key(sig: &Map<String, Value>) -> Result<VerifyingKey> {
    let x = sig
        .get("publicKey")
        .and_then(|k| k.get("x"))
        .and_then(Value::as_str)
        .ok_or_else(|| config("signature has no embedded Ed25519 publicKey; pass a trusted key"))?;
    let bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(x)
        .map_err(|e| config(format!("invalid embedded public key: {e}")))?
        .try_into()
        .map_err(|_| config("embedded public key is not 32 bytes"))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| config(format!("invalid embedded public key: {e}")))
}

/// Verify the JSF Ed25519 signature of a CycloneDX JSON payload.
///
/// With `trusted_public_key_pem` the signature is checked against that key (authenticity);
/// without it, against the key embedded in the document (integrity only).
pub fn verify_cyclonedx_payload(
    payload: &str,
    trusted_public_key_pem: Option<&str>,
) -> Result<Verification> {
    let mut doc = parse_document(payload)?;
    let Some(Value::Object(sig)) = doc.remove("signature") else {
        return Err(config("document has no `signature`"));
    };
    // The signature covers the document with every signature member except `value`.
    let mut unsigned = sig.clone();
    unsigned.remove("value");
    doc.insert("signature".to_string(), Value::Object(unsigned));
    check_signature(
        &canonical_bytes(&Value::Object(doc)),
        &sig,
        trusted_public_key_pem,
    )
}

/// File name suffix of a detached signature.
pub const DETACHED_SUFFIX: &str = ".sig";

/// Sign the exact bytes of a file whose format has no place for an embedded signature
/// (OpenVEX, CSAF, the bundle manifest). Returns the content of the `<file>.sig` companion.
pub fn sign_detached(content: &[u8], private_key_pem: &str) -> Result<String> {
    let key = SigningKey::from_pkcs8_pem(private_key_pem)
        .map_err(|e| config(format!("invalid Ed25519 PKCS#8 PEM private key: {e}")))?;
    let public = URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes());
    Ok(serde_json::to_string_pretty(&json!({
        "algorithm": ALGORITHM,
        "publicKey": { "kty": "OKP", "crv": "Ed25519", "x": public },
        "value": URL_SAFE_NO_PAD.encode(key.sign(content).to_bytes()),
    }))?)
}

/// Verify a detached signature produced by [`sign_detached`] over `content`.
pub fn verify_detached(
    content: &[u8],
    signature_file: &str,
    trusted_public_key_pem: Option<&str>,
) -> Result<Verification> {
    let UniqueKeys(Value::Object(sig)) = serde_json::from_str(signature_file)? else {
        return Err(config("signature file is not a JSON object"));
    };
    check_signature(content, &sig, trusted_public_key_pem)
}

/// Check the `value` of a signature object against `message`.
fn check_signature(
    message: &[u8],
    sig: &Map<String, Value>,
    trusted_public_key_pem: Option<&str>,
) -> Result<Verification> {
    if sig.get("algorithm").and_then(Value::as_str) != Some(ALGORITHM) {
        return Err(config("unsupported signature algorithm (only Ed25519)"));
    }
    let value = sig
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| config("signature has no `value`"))?;
    let raw: [u8; 64] = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|e| config(format!("invalid signature value: {e}")))?
        .try_into()
        .map_err(|_| config("signature value is not 64 bytes"))?;
    let (key, trusted) = match trusted_public_key_pem {
        Some(pem) => (
            VerifyingKey::from_public_key_pem(pem)
                .map_err(|e| config(format!("invalid Ed25519 public key PEM: {e}")))?,
            true,
        ),
        None => (embedded_key(sig)?, false),
    };
    key.verify(message, &Signature::from_bytes(&raw))
        .map_err(|_| {
            config("signature verification FAILED: document was modified or key mismatch")
        })?;
    Ok(Verification {
        public_key: URL_SAFE_NO_PAD.encode(key.to_bytes()),
        trusted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7u8; 32];

    fn pem(label: &str, prefix_hex: &str, key: &[u8]) -> String {
        use base64::engine::general_purpose::STANDARD;
        let mut der: Vec<u8> = (0..prefix_hex.len() / 2)
            .map(|i| u8::from_str_radix(&prefix_hex[2 * i..2 * i + 2], 16).expect("hex"))
            .collect();
        der.extend_from_slice(key);
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            STANDARD.encode(der)
        )
    }

    fn private_pem() -> String {
        pem("PRIVATE KEY", "302e020100300506032b657004220420", &SEED)
    }

    fn public_pem() -> String {
        let public = SigningKey::from_bytes(&SEED).verifying_key().to_bytes();
        pem("PUBLIC KEY", "302a300506032b6570032100", &public)
    }

    fn sample() -> String {
        json!({
            "version": 1, "bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [{"name": "é", "version": "1.0"}],
        })
        .to_string()
    }

    #[test]
    fn canonical_form_sorts_keys_and_drops_whitespace() {
        let v: Value = serde_json::from_str(r#"{ "b": [1, {"z":1,"a":2}], "a": "x" }"#).unwrap();
        let mut out = String::new();
        canonicalize(&v, &mut out);
        assert_eq!(out, r#"{"a":"x","b":[1,{"a":2,"z":1}]}"#);
    }

    #[test]
    fn sign_then_verify_round_trip() {
        let signed = sign_cyclonedx_payload(&sample(), &private_pem()).expect("sign");
        let doc: Value = serde_json::from_str(&signed).unwrap();
        assert_eq!(doc["signature"]["algorithm"], "Ed25519");
        let embedded = verify_cyclonedx_payload(&signed, None).expect("embedded");
        assert!(!embedded.trusted);
        let trusted = verify_cyclonedx_payload(&signed, Some(&public_pem())).expect("trusted");
        assert!(trusted.trusted);
        assert_eq!(embedded.public_key, trusted.public_key);
    }

    #[test]
    fn tampering_is_detected() {
        let signed = sign_cyclonedx_payload(&sample(), &private_pem()).expect("sign");
        let tampered = signed.replace("\"1.0\"", "\"9.9\"");
        assert!(verify_cyclonedx_payload(&tampered, None).is_err());
    }

    #[test]
    fn duplicate_keys_are_rejected_at_every_level() {
        let signed = sign_cyclonedx_payload(&sample(), &private_pem()).expect("sign");
        let top = signed.replacen('{', r#"{"components":[{"name":"evil"}],"#, 1);
        // Even an identical nested duplicate, which leaves the canonical form unchanged.
        let nested = signed.replacen(
            r#""algorithm": "Ed25519","#,
            r#""algorithm": "Ed25519","algorithm": "Ed25519","#,
            1,
        );
        for forged in [top, nested] {
            assert_ne!(forged, signed);
            let err = verify_cyclonedx_payload(&forged, Some(&public_pem())).unwrap_err();
            assert!(err.to_string().contains("duplicate key"), "{err}");
        }
    }

    #[test]
    fn wrong_trusted_key_is_rejected() {
        let signed = sign_cyclonedx_payload(&sample(), &private_pem()).expect("sign");
        let other = SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        let other_pem = pem("PUBLIC KEY", "302a300506032b6570032100", &other);
        assert!(verify_cyclonedx_payload(&signed, Some(&other_pem)).is_err());
    }

    #[test]
    fn resigning_replaces_previous_signature() {
        let once = sign_cyclonedx_payload(&sample(), &private_pem()).expect("sign");
        let twice = sign_cyclonedx_payload(&once, &private_pem()).expect("resign");
        assert!(verify_cyclonedx_payload(&twice, None).is_ok());
    }

    #[test]
    fn detached_signature_covers_the_exact_bytes() {
        let content = br#"{"statements":[]}"#;
        let sig = sign_detached(content, &private_pem()).expect("sign");
        let ok = verify_detached(content, &sig, Some(&public_pem())).expect("verify");
        assert!(ok.trusted);
        assert!(verify_detached(br#"{"statements":[] }"#, &sig, None).is_err());
    }

    #[test]
    fn non_cyclonedx_input_is_rejected() {
        assert!(sign_cyclonedx_payload("{\"a\":1}", &private_pem()).is_err());
        assert!(sign_cyclonedx_payload(&sample(), "not a pem").is_err());
    }
}
