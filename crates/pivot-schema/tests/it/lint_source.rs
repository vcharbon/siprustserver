//! Lint of `case.source` on the base document of [`super::lint`]: a
//! captured case names its capture's content hash, the key of the per-flow
//! payload cache, as each file's SHA-256 in lowercase hex.

use serde_json::{json, Value};

use super::lint::{assert_clean, assert_fires};

const SHA256: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

/// The base document as a capture cut from one file whose content hashes
/// are `hashes`.
fn hashed(hashes: Value) -> impl FnOnce(&mut Value) {
    move |document: &mut Value| {
        document["case"]["origin"] = json!("capture");
        document["case"]["source"] = json!({
            "capture": "c.pcap.gz", "capture_sha256": hashes, "call_groups": [0], "anonymized": true
        });
    }
}

#[test]
fn a_captured_documents_content_hash_is_a_sha256_per_file() {
    assert_clean("capture/hash-shape", hashed(json!([SHA256, SHA256])));
    assert_clean("schema/parse", hashed(json!([SHA256])));
    assert_fires("capture/hash-shape", hashed(json!([SHA256.to_ascii_uppercase()])));
    assert_fires("capture/hash-shape", hashed(json!([&SHA256[1..]])));
}
