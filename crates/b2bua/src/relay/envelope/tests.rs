//! The envelope as the worker it names reads it, and as every other reader
//! refuses it.

use super::*;

const INFO: &[u8] = b"INFO sip:b2bua@192.0.2.10:5060;callRef=w0%7cc%7ct SIP/2.0\r\n\
    Via: SIP/2.0/UDP 192.0.2.20:5060;branch=z9hG4bK-relay\r\n\
    Content-Length: 0\r\n\r\n";

fn key() -> SigningKey {
    SigningKey::new(&[7u8; 32]).unwrap()
}

fn source() -> SocketAddr {
    "192.0.2.20:5060".parse().unwrap()
}

fn sealed(target: &str, source: SocketAddr) -> Bytes {
    Bytes::from(seal(&key(), target, source, INFO).unwrap())
}

#[test]
fn the_named_worker_takes_the_datagram_as_received_from_its_source() {
    let opened = open(Some(&key()), "w0", &sealed("w0", source()));
    assert_eq!(opened, Opened::Relayed { datagram: Bytes::from_static(INFO), source: source() });
    let v6: SocketAddr = "[2001:db8::20]:5070".parse().unwrap();
    let opened = open(Some(&key()), "w0", &sealed("w0", v6));
    assert_eq!(opened, Opened::Relayed { datagram: Bytes::from_static(INFO), source: v6 });
}

#[test]
fn a_datagram_with_no_envelope_is_plain() {
    assert_eq!(open(Some(&key()), "w0", &Bytes::from_static(INFO)), Opened::Plain);
}

#[test]
fn another_worker_refuses_it() {
    let opened = open(Some(&key()), "w1", &sealed("w0", source()));
    assert_eq!(opened, Opened::Refused(Refusal::NotForThisWorker));
}

#[test]
fn a_changed_source_or_datagram_or_another_key_does_not_verify() {
    let mut raw = sealed("w0", source()).to_vec();
    let port_at = MAGIC.len() + 1 + 2 + 1 + 4;
    raw[port_at + 1] ^= 1;
    let opened = open(Some(&key()), "w0", &Bytes::from(raw));
    assert_eq!(opened, Opened::Refused(Refusal::BadSignature), "the source changed");

    let mut raw = sealed("w0", source()).to_vec();
    let last = raw.len() - 1;
    raw[last] ^= 1;
    let opened = open(Some(&key()), "w0", &Bytes::from(raw));
    assert_eq!(opened, Opened::Refused(Refusal::BadSignature), "the datagram changed");

    let other = SigningKey::new(&[8u8; 32]).unwrap();
    let opened = open(Some(&other), "w0", &sealed("w0", source()));
    assert_eq!(opened, Opened::Refused(Refusal::BadSignature), "another key");
    let opened = open(None, "w0", &sealed("w0", source()));
    assert_eq!(opened, Opened::Refused(Refusal::BadSignature), "no key");
}

#[test]
fn a_truncated_envelope_is_malformed() {
    let raw = sealed("w0", source());
    for cut in [MAGIC.len(), MAGIC.len() + 2, MAGIC.len() + 5, MAGIC.len() + 12] {
        let opened = open(Some(&key()), "w0", &raw.slice(..cut));
        assert_eq!(opened, Opened::Refused(Refusal::Malformed), "cut at {cut}");
    }
    let mut unknown_family = raw.to_vec();
    unknown_family[MAGIC.len() + 1 + 2] = 5;
    let opened = open(Some(&key()), "w0", &Bytes::from(unknown_family));
    assert_eq!(opened, Opened::Refused(Refusal::Malformed));
}
