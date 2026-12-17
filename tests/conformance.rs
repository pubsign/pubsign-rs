// SPDX-License-Identifier: Apache-2.0
use pubsign::{check_response, JwksDoc, ResponseInput};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;

#[derive(Deserialize)]
struct VectorFile {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    id: String,
    check_type: Option<String>,
    description: String,
    expected_ok: bool,
    now: Option<i64>,
    target_domain: Option<String>,
    domain: String,
    dns_txt: String,
    dns_cname: Option<String>,
    jwks_doc: JwksDoc,
    authority: String,
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

#[test]
fn golden_conformance_vectors_10_of_10() {
    let raw = fs::read_to_string("conformance/vectors.json").expect("read conformance/vectors.json");
    let vf: VectorFile = serde_json::from_str(&raw).expect("parse vectors.json");
    assert_eq!(vf.vectors.len(), 10, "expected 10 golden conformance vectors");

    for v in &vf.vectors {
        let res = check_response(&ResponseInput {
            domain: &v.domain,
            dns_txt: &v.dns_txt,
            dns_cname: v.dns_cname.as_deref(),
            jwks_doc: &v.jwks_doc,
            authority: &v.authority,
            path: &v.path,
            headers: &v.headers,
            body: v.body.as_bytes(),
            now_sec: v.now,
            target_domain: v.target_domain.as_deref(),
            check_type: v.check_type.as_deref(),
        });
        assert_eq!(
            res.ok, v.expected_ok,
            "{} ({}): got ok={} (err={:?}), want ok={}",
            v.id, v.description, res.ok, res.error, v.expected_ok
        );
    }
}
