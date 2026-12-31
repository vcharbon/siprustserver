//! The test vectors of RFC 3711 appendix B, RFC 6188 §7 and RFC 7714 §16 and
//! §17, on bytes. Those of RFC 7714 state session keys, which no public
//! constructor takes.

use aes::{Aes128Enc, Aes256Enc};
use hmac::KeyInit;
use rtp_wire::Ssrc;
use zeroize::Zeroizing;

use crate::cm::apply_keystream;
use crate::gcm::Gcm;
use crate::kdf::{prf_salt, Master, SRTP};
use crate::located::{Clear, Located};
use crate::transform::Transform;
use crate::Refusal;

/// The bytes `text` states in hexadecimal, blanks passed over.
fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.chars().filter_map(|c| c.to_digit(16)).map(|d| d as u8).collect();
    digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect()
}

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().expect("the length stated")
}

/// Block `n` of the longest keystream segment of a packet.
fn block(stream: &[u8], n: usize) -> &[u8] {
    &stream[16 * n..16 * (n + 1)]
}

/// The segment both keystream vectors print: 1044512 octets from one offset.
fn keystream<C>(cipher: &C) -> Vec<u8>
where
    C: ctr::cipher::BlockCipherEncrypt
        + ctr::cipher::BlockSizeUser<BlockSize = aes_gcm::aead::consts::U16>,
{
    let salt = u128::from_be_bytes(bytes("0000f0f1f2f3f4f5f6f7f8f9fafbfcfd"));
    let first = Located { ssrc: Ssrc::new(0), index: 0, clear: Clear::Rtp(&[]) };
    let mut stream = vec![0; 1_044_512];
    apply_keystream(cipher, &first.counter_block(salt), &mut stream).expect("in one segment");
    stream
}

#[test]
fn rfc3711_b_2_aes_cm_keystream() {
    let key = bytes::<16>("2B7E151628AED2A6ABF7158809CF4F3C");
    let stream = keystream(&Aes128Enc::new(&key.into()));
    assert_eq!(block(&stream, 0), hex("E03EAD0935C95E80E166B16DD92B4EB4"));
    assert_eq!(block(&stream, 1), hex("D23513162B02D0F72A43A2FE4A5F97AB"));
    assert_eq!(block(&stream, 2), hex("41E95B3BB0A2E8DD477901E4FCA894C0"));
    assert_eq!(block(&stream, 0xfeff), hex("EC8CDF7398607CB0F2D21675EA9EA1E4"));
    assert_eq!(block(&stream, 0xff00), hex("362B7C3C6773516318A077D7FC5073AE"));
    assert_eq!(block(&stream, 0xff01), hex("6A2CC3787889374FBEB4C81B17BA6C44"));
}

#[test]
fn rfc6188_7_1_aes_256_cm_keystream() {
    let key = bytes::<32>("57f82fe3613fd170a85ec93c40b1f0922ec4cb0dc025b58272147cc438944a98");
    let stream = keystream(&Aes256Enc::new(&key.into()));
    assert_eq!(block(&stream, 0), hex("92bdd28a93c3f52511c677d08b5515a4"));
    assert_eq!(block(&stream, 1), hex("9da71b2378a854f67050756ded165bac"));
    assert_eq!(block(&stream, 2), hex("63c4868b7096d88421b563b8c94c9a31"));
    assert_eq!(block(&stream, 0xfeff), hex("cea518c90fd91ced9cbb18c078a54711"));
    assert_eq!(block(&stream, 0xff00), hex("3dbc4814f4da5f00a08772b63c6a046d"));
    assert_eq!(block(&stream, 0xff01), hex("6eb246913062a16891433e97dd01a57f"));
}

#[test]
fn rfc3711_b_3_key_derivation() {
    let key = bytes::<16>("E1F97A0D3E018BE0D64FA32C06DE4139");
    let salt = prf_salt(&hex("0EC675AD498AFEEBB6960B3AABE6"));
    let master = Master { cipher: Aes128Enc::new(&key.into()), salt };
    let cipher_key = master.derive::<16>(SRTP.encryption);
    assert_eq!(cipher_key.as_slice(), hex("C61E7A93744F39EE10734AFE3FF7A087"));
    let cipher_salt = master.derive_salt::<14>(SRTP.salt);
    let printed = u128::from_be_bytes(bytes("000030CBBC08863D8C85D49DB34A9AE1"));
    assert_eq!(*cipher_salt, printed);
    let auth_key = master.derive::<94>(SRTP.authentication);
    let printed = "CEBE321F6FF7716B6FD4AB49AF256A15 6D38BAA48F0A0ACF3C34E2359E6CDBCE \
                   E049646C43D9327AD175578EF7227098 6371C10C9A369AC2F94A8C5FBCDDDC25 \
                   6D6E919A48B610EF17C2041E47403576 6B68642C59BBFC2F34DB60DBDFB2";
    assert_eq!(auth_key.as_slice(), hex(printed));
}

#[test]
fn rfc6188_7_2_aes_256_key_derivation() {
    let key = bytes::<32>("f0f04914b513f2763a1b1fa130f10e2998f6f6e43e4309d1e622a0e332b9f1b6");
    let salt = prf_salt(&hex("3b04803de51ee7c96423ab5b78d2"));
    let master = Master { cipher: Aes256Enc::new(&key.into()), salt };
    let cipher_key = master.derive::<32>(SRTP.encryption);
    let printed = "5ba1064e30ec51613cad926c5a28ef73 1ec7fb397f70a960653caf06554cd8c4";
    assert_eq!(cipher_key.as_slice(), hex(printed));
    let cipher_salt = master.derive_salt::<14>(SRTP.salt);
    assert_eq!(*cipher_salt, u128::from_be_bytes(bytes("0000fa31791685ca444a9e07c6c64e93")));
    let auth_key = master.derive::<20>(SRTP.authentication);
    assert_eq!(auth_key.as_slice(), hex("fd9c32d39ed5fbb5a9dc96b30818454d1313dc05"));
}

/// The session keys of RFC 7714 §16 and §17.
fn gcm(key_len: u8) -> Transform {
    let key: Vec<u8> = (0..key_len).collect();
    let salt = Zeroizing::new(u128::from_be_bytes(bytes("00000000517569642070726f2071756f")));
    match <[u8; 16]>::try_from(key.as_slice()) {
        Ok(key) => Transform::Gcm128(Box::new(Gcm::new(&key.into(), salt))),
        Err(_) => {
            let key = <[u8; 32]>::try_from(key).expect("32 bytes");
            Transform::Gcm256(Box::new(Gcm::new(&key.into(), salt)))
        }
    }
}

/// Seals `body` beside `clear` into the cipher and tag printed, then opens
/// them back to it.
fn seals_and_opens(key_len: u8, at: &Located<'_>, body: &[u8], printed: &str) {
    let printed = hex(printed);
    let (cipher, tag) = printed.split_at(body.len());
    let mut sealed = body.to_vec();
    let mut made = [0; 16];
    let transform = gcm(key_len);
    transform.seal(at, &mut sealed, &mut made).expect("sealed");
    assert_eq!((sealed.as_slice(), made.as_slice()), (cipher, tag));
    transform.open(at, &mut sealed, tag).expect("the tag verifies");
    assert_eq!(sealed, body);
    made[15] ^= 1;
    assert_eq!(transform.open(at, &mut sealed, &made), Err(Refusal::AuthenticationFailed));
    assert_eq!(sealed, body);
}

const RTP_HEADER: &str = "8040f17b 8041f8d3 5501a0b2";
const RTP_PAYLOAD: &str = "47616c6c 69612065 7374206f 6d6e6973 20646976 69736120 696e2070 \
                           61727465 73207472 6573";

fn rtp(clear: &[u8]) -> Located<'_> {
    Located { ssrc: Ssrc::new(0x5501_a0b2), index: 0xf17b, clear: Clear::Rtp(clear) }
}

#[test]
fn rfc7714_16_iv() {
    let salt = u128::from_be_bytes(bytes("00000000517569642070726f2071756f"));
    assert_eq!(rtp(&[]).nonce(salt).as_slice(), hex("51753c6580c2726f20718414"));
}

#[test]
fn rfc7714_16_1_and_16_2_srtp_encryption() {
    let (header, payload) = (hex(RTP_HEADER), hex(RTP_PAYLOAD));
    let aes_128 = "f24de3a3 fb34de6c acba861c 9d7e4bca be633bd5 0d294e6f 42a5f47a 51c7d19b \
                   36de3adf 8833899d 7f27beb1 6a9152cf 765ee439 0cce";
    seals_and_opens(16, &rtp(&header), &payload, aes_128);
    let aes_256 = "32b1de78 a822fe12 ef9f78fa 332e33aa b1801238 9a58e2f3 b50b2a02 76ffae0f \
                   1ba63799 b87b7aa3 db36dfff d6b0f9bb 7878d7a7 6c13";
    seals_and_opens(32, &rtp(&header), &payload, aes_256);
}

#[test]
fn rfc7714_16_1_and_16_2_srtp_authentication_tagging() {
    let whole = hex(&[RTP_HEADER, RTP_PAYLOAD].concat());
    seals_and_opens(16, &rtp(&whole), &[], "22493f82 d2bce397 e9d79e3b 19aa4216");
    seals_and_opens(32, &rtp(&whole), &[], "a866d591 0f887463 067ceefe c45215d4");
}

/// The RTCP packet of RFC 7714 §17, erratum 7858 applied.
const RTCP_CLEAR: &str = "81c8000d 4d617273";
const RTCP_BODY: &str = "4e545031 4e545032 52545020 0000042a 0000e930 4c756e61 deadbeef \
                         deadbeef deadbeef deadbeef deadbeef";
const RTCP_SSRC: Ssrc = Ssrc::new(0x4d61_7273);
const RTCP_INDEX: u64 = 0x5d4;

#[test]
fn rfc7714_17_1_and_17_2_srtcp_encryption() {
    let clear = bytes::<8>(RTCP_CLEAR);
    let clear = Clear::Rtcp(&clear, bytes("800005d4"));
    let at = Located { ssrc: RTCP_SSRC, index: RTCP_INDEX, clear };
    let aes_128 = "63e94885 dcdab67c a727d766 2f6b7e99 7ff5c0f7 6c06f32d c676a5f1 730d6fda \
                   4ce09b46 86303ded 0bb9275b c84aa458 96cf4d2f c5abf872 45d9eade";
    seals_and_opens(16, &at, &hex(RTCP_BODY), aes_128);
    let aes_256 = "d50ae4d1 f5ce5d30 4ba297e4 7d470c28 2c3ece5d bffe0a50 a2eaa5c1 110555be \
                   8415f658 c61de047 6f1b6fad 1d1eb30c 4446839f 57ff6f6c b26ac3be";
    seals_and_opens(32, &at, &hex(RTCP_BODY), aes_256);
}

/// The associated data of an SRTCP packet sent unencrypted is all of it, its
/// word last (RFC 7714 §9.3). A context refuses such a packet; its bytes
/// still hold the nonce and the tag.
#[test]
fn rfc7714_17_3_and_17_4_srtcp_tagging_only() {
    let whole = hex(&[RTCP_CLEAR, RTCP_BODY, "000005d4"].concat());
    let at = Located { ssrc: RTCP_SSRC, index: RTCP_INDEX, clear: Clear::Rtp(&whole) };
    seals_and_opens(16, &at, &[], "841dd968 3dd78ec9 2ae58790 125f62b3");
    seals_and_opens(32, &at, &[], "91db4afb feee5a97 8fab4393 ed2615fe");
}
