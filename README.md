# `pubsign-rs` (Official Rust SDK)

Pure-Rust reference checker for **Public Sign (`_pubsign`) v1** (IETF `draft-heggie-pubsign-01`, RFC 9421 Ed25519 HTTP Message Signatures, RFC 9530 SHA-256 Content-Digest).

- **Documentation:** [docs.pubsign.org](https://docs.pubsign.org/)
- **Live Checker & Conformance:** [pubsign.org](https://pubsign.org/)
- **Core Spec & Conformance Suite:** [pubsign/pubsign](https://github.com/pubsign/pubsign)
- **Conformance:** Passes all 10/10 Golden Conformance Vectors (`POS-01` to `POS-02`, `NEG-01` to `NEG-08`, including IDNA2008 Punycode homograph protection)
- **License:** [Apache-2.0](https://github.com/pubsign/pubsign-rs/blob/main/LICENSE)

## Install

```toml
[dependencies]
pubsign-rs = { git = "https://github.com/pubsign/pubsign-rs.git" }
```

## Quick Start

```rust
use pubsign::{check_response, JwksDoc, ResponseInput};
use std::collections::HashMap;

let res = check_response(&ResponseInput {
    domain: "example.com",
    dns_txt,
    dns_cname: None,
    jwks_doc: &jwks_doc,
    authority: "example.com",
    path: "/.well-known/pubsign",
    headers: &headers,
    body: body_bytes,
    now_sec: None,
    target_domain: None,
    check_type: Some("response"),
});
assert!(res.ok);
```

## Run Conformance Tests

```bash
cargo test --all-targets
```
