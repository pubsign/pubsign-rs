// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Trooth, LLC

//! Official Rust reference checker for Public Sign (`_pubsign`) v1
//! (IETF `draft-heggie-pubsign-01`, RFC 9421 Ed25519 HTTP Message Signatures,
//! RFC 9530 SHA-256 `Content-Digest`).

use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
pub struct DnsRecord {
    pub version: String,
    pub alg: String,
    pub key_b64: String,
    pub key_thumbprint: Option<String>,
    pub pubkey: [u8; 32],
    pub jwks: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Jwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    #[serde(default)]
    pub use_field: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub kid: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JwksDoc {
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Clone)]
pub struct ResponseInput<'a> {
    pub domain: &'a str,
    pub dns_txt: &'a str,
    pub dns_cname: Option<&'a str>,
    pub jwks_doc: &'a JwksDoc,
    pub authority: &'a str,
    pub path: &'a str,
    pub headers: &'a HashMap<String, String>,
    pub body: &'a [u8],
    pub now_sec: Option<i64>,
    pub target_domain: Option<&'a str>,
    pub check_type: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub ok: bool,
    pub error: Option<String>,
}

fn normalize_domain(d: &str) -> String {
    d.trim().to_ascii_lowercase().trim_end_matches('.').to_string()
}

pub fn parse_dns_record(txt: &str, domain: &str, dns_cname: Option<&str>) -> Result<DnsRecord, String> {
    if let Some(c) = dns_cname {
        if !c.trim().is_empty() {
            return Err("origin_mismatch: CNAME delegation forbidden on _pubsign".into());
        }
    }
    if !txt.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err("invalid_dns_record: TXT record contains non-ASCII or control characters".into());
    }
    if txt.len() > 254 {
        return Err("invalid_dns_record: TXT record exceeds 254 octets".into());
    }
    let mut parts = HashMap::new();
    for seg in txt.split(';') {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        let (k, v) = s
            .split_once('=')
            .ok_or_else(|| "invalid_dns_record: malformed tag".to_string())?;
        let key = k.trim().to_string();
        if parts.contains_key(&key) {
            return Err(format!("invalid_dns_record: duplicate tag {key}"));
        }
        parts.insert(key, v.trim().to_string());
    }
    if parts.get("v").map(String::as_str) != Some("pubsign1") {
        return Err("invalid_dns_record: version must be pubsign1".into());
    }
    let alg = parts.get("alg").map(String::as_str).unwrap_or("");
    if alg != "ed25519" && alg != "ml-dsa-65" {
        return Err("invalid_dns_record: unsupported alg".into());
    }
    let key_thumbprint = parts.get("kh").cloned();
    if let Some(ref kh) = key_thumbprint {
        let raw_kh = B64_URL
            .decode(kh)
            .map_err(|_| "invalid_dns_record: invalid base64url kh".to_string())?;
        if raw_kh.len() != 32 || kh.len() != 43 {
            return Err("invalid_dns_record: kh must be 43-char base64url SHA-256 thumbprint".into());
        }
    }
    let (key_b64, pubkey) = if let Some(kb) = parts.get("k") {
        let raw_key = B64_URL
            .decode(kb)
            .map_err(|_| "invalid_dns_record: invalid base64url key".to_string())?;
        let arr: [u8; 32] = raw_key
            .try_into()
            .map_err(|_| "invalid_dns_record: k must be 32-byte Ed25519 key".to_string())?;
        if arr.iter().all(|&b| b == 0) {
            return Err("invalid_dns_record: all-zero Ed25519 key rejected".into());
        }
        (kb.clone(), arr)
    } else if key_thumbprint.is_some() {
        (String::new(), [0u8; 32])
    } else {
        return Err("invalid_dns_record: missing k or kh parameter".into());
    };

    let jwks = parts
        .get("jwks")
        .ok_or_else(|| "origin_mismatch: missing jwks URL".to_string())?
        .clone();
    let u = Url::parse(&jwks).map_err(|_| "origin_mismatch: invalid jwks URL".to_string())?;
    if u.scheme() != "https" || u.path() != "/.well-known/pubsign" {
        return Err("origin_mismatch: jwks must be https://<domain>/.well-known/pubsign".into());
    }
    let want_dom = normalize_domain(domain);
    let got_host = normalize_domain(u.host_str().unwrap_or(""));
    if !want_dom.is_empty() && got_host != want_dom && got_host != format!("pubsign.{want_dom}") {
        return Err("origin_mismatch: jwks host does not match domain".into());
    }
    Ok(DnsRecord {
        version: "pubsign1".into(),
        alg: alg.into(),
        key_b64,
        key_thumbprint,
        pubkey,
        jwks,
    })
}

pub fn validate_jwks(doc: &JwksDoc, expected_key_b64: &str) -> Result<(), String> {
    if doc
        .keys
        .iter()
        .any(|k| k.kty == "OKP" && k.crv == "Ed25519" && k.x == expected_key_b64)
    {
        Ok(())
    } else {
        Err("jwks_mismatch: no matching Ed25519 JWK found".into())
    }
}

pub fn check_content_digest(header: &str, body: &[u8]) -> Result<(), String> {
    let want = Sha256::digest(body);
    for item in header.split(',') {
        let s = item.trim();
        if let Some(rest) = s.strip_prefix("sha-256=:") {
            if let Some(b64) = rest.strip_suffix(':') {
                let got = B64_STD
                    .decode(b64)
                    .map_err(|_| "digest_mismatch: invalid base64 digest".to_string())?;
                if got.as_slice() == want.as_slice() {
                    return Ok(());
                }
                return Err("digest_mismatch: SHA-256 Content-Digest mismatch".into());
            }
        }
    }
    Err("digest_mismatch: missing sha-256 Content-Digest".into())
}

pub fn check_http_message_signature(
    authority: &str,
    path: &str,
    content_digest: &str,
    sig_input: &str,
    sig_header: &str,
    pubkey: &[u8; 32],
    now_sec: Option<i64>,
) -> Result<(), String> {
    let re_in = Regex::new(r"^([a-z0-9_-]+)=(\([^)]*\))(.*)$").unwrap();
    let caps = re_in
        .captures(sig_input.trim())
        .ok_or_else(|| "signature_invalid: malformed Signature-Input".to_string())?;
    let label = &caps[1];
    let comp_list = &caps[2];
    let params = &caps[3];

    let re_alg = Regex::new(r#";alg="([^"]+)""#).unwrap();
    if let Some(c) = re_alg.captures(params) {
        if !c[1].eq_ignore_ascii_case("ed25519") {
            return Err("signature_invalid: alg must be ed25519".into());
        }
    }
    let now = now_sec.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    });
    let re_exp = Regex::new(r";expires=(\d+)").unwrap();
    if let Some(c) = re_exp.captures(params) {
        let exp: i64 = c[1].parse().unwrap_or(0);
        if now > exp {
            return Err("signature_expired: signature expires timestamp is in the past".into());
        }
    }
    let re_cre = Regex::new(r";created=(\d+)").unwrap();
    if let Some(c) = re_cre.captures(params) {
        let cre: i64 = c[1].parse().unwrap_or(0);
        if cre > now + 300 {
            return Err("signature_invalid: created timestamp too far in the future".into());
        }
    }

    let re_sig = Regex::new(r"^([a-z0-9_-]+)=:([A-Za-z0-9+/=]+):$").unwrap();
    let sc = re_sig
        .captures(sig_header.trim())
        .ok_or_else(|| "signature_invalid: malformed Signature header".to_string())?;
    if &sc[1] != label {
        return Err("signature_invalid: Signature label mismatch".into());
    }
    let sig_bytes = B64_STD
        .decode(&sc[2])
        .map_err(|_| "signature_invalid: invalid base64 signature".to_string())?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|_| "signature_invalid: invalid Ed25519 signature length".to_string())?;
    let vk = VerifyingKey::from_bytes(pubkey)
        .map_err(|_| "signature_invalid: invalid Ed25519 public key".to_string())?;

    let inner = comp_list.trim_start_matches('(').trim_end_matches(')');
    let mut lines = Vec::new();
    for tok in inner.split_whitespace() {
        let comp = tok.trim_matches('"');
        match comp {
            "@authority" => lines.push(format!("\"@authority\": {authority}")),
            "@path" => lines.push(format!("\"@path\": {path}")),
            "content-digest" => lines.push(format!("\"content-digest\": {content_digest}")),
            other => return Err(format!("signature_invalid: unsupported component {other}")),
        }
    }
    lines.push(format!("\"@signature-params\": {comp_list}{params}"));
    let sig_base = lines.join("\n");

    vk.verify(sig_base.as_bytes(), &sig)
        .map_err(|_| "signature_invalid: Ed25519 signature check failed".to_string())
}

pub fn lint_safe_payload(body: &str) -> Result<(), String> {
    for ch in body.chars() {
        let u = ch as u32;
        if (u <= 0x08)
            || u == 0x0B
            || u == 0x0C
            || (0x0E..=0x1F).contains(&u)
            || u == 0x7F
            || (0x200B..=0x200F).contains(&u)
            || (0x202A..=0x202E).contains(&u)
            || (0x2066..=0x2069).contains(&u)
            || u == 0xFEFF
        {
            return Err("unsafe_payload: hidden control or BiDi Unicode character detected".into());
        }
    }
    let re = Regex::new(
        r"(?i)(ignore\s+(all\s+)?previous\s+instructions|disregard\s+(all\s+)?prior\s+instructions|system\s+prompt\s*:)",
    )
    .unwrap();
    if re.is_match(body) {
        return Err("unsafe_payload: prompt-injection instruction pattern detected".into());
    }
    Ok(())
}

pub fn check_official_contact(signed_domain: &str, target_domain: &str) -> Result<(), String> {
    if normalize_domain(signed_domain) != normalize_domain(target_domain) {
        return Err("domain_mismatch: signed domain does not match target domain".into());
    }
    Ok(())
}

pub fn check_response(input: &ResponseInput<'_>) -> CheckResult {
    let dns = match parse_dns_record(input.dns_txt, input.domain, input.dns_cname) {
        Ok(d) => d,
        Err(e) => return CheckResult { ok: false, error: Some(e) },
    };
    if let Err(e) = validate_jwks(input.jwks_doc, &dns.key_b64) {
        return CheckResult { ok: false, error: Some(e) };
    }
    let hdr = |name: &str| -> String {
        input
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let cd = hdr("content-digest");
    if let Err(e) = check_content_digest(&cd, input.body) {
        return CheckResult { ok: false, error: Some(e) };
    }
    if let Err(e) = check_http_message_signature(
        input.authority,
        input.path,
        &cd,
        &hdr("signature-input"),
        &hdr("signature"),
        &dns.pubkey,
        input.now_sec,
    ) {
        return CheckResult { ok: false, error: Some(e) };
    }
    let body_str = String::from_utf8_lossy(input.body);
    if let Err(e) = lint_safe_payload(&body_str) {
        return CheckResult { ok: false, error: Some(e) };
    }
    if input.check_type == Some("official_contact") || input.target_domain.is_some() {
        let target = input.target_domain.unwrap_or("");
        if let Err(e) = check_official_contact(input.domain, target) {
            return CheckResult { ok: false, error: Some(e) };
        }
    }
    CheckResult { ok: true, error: None }
}
