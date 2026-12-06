//! End-to-end encryption primitives: SPAKE2 PAKE key exchange, HKDF-SHA256 key derivation,
//! and XChaCha20-Poly1305 authenticated chunk encryption.

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use thiserror::Error;
use uuid::Uuid;

const SENDER_ID: &[u8] = b"securedrop-sender";
const RECEIVER_ID: &[u8] = b"securedrop-receiver";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("PAKE key exchange failed (mismatched PIN or corrupted message)")]
    KeyExchangeFailed,
    #[error("HKDF key derivation failed")]
    KeyDerivationFailed,
    #[error("chunk encryption failed")]
    EncryptionFailed,
    #[error("chunk decryption failed (tampered data or wrong key)")]
    DecryptionFailed,
}

pub type Result<T> = std::result::Result<T, CryptoError>;

/// Role in the SPAKE2 handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Sender,
    Receiver,
}

/// Directional 256-bit keys derived from the PAKE shared secret.
#[derive(Debug, Clone)]
pub struct SessionKeys {
    /// Key used by the sender to encrypt file chunks.
    pub file_key: [u8; 32],
}

/// Stateful SPAKE2 PAKE handshake using a human-entered PIN.
pub struct Spake2Handshake {
    state: Spake2<Ed25519Group>,
    outbound_msg: Vec<u8>,
}

impl Spake2Handshake {
    /// Start a SPAKE2 handshake with the shared `pin` and peer `role`.
    pub fn start(pin: &str, role: Role) -> Self {
        let password = Password::new(pin.as_bytes());
        let id_s = Identity::new(SENDER_ID);
        let id_r = Identity::new(RECEIVER_ID);

        let (state, outbound_msg) = match role {
            Role::Sender => Spake2::<Ed25519Group>::start_a(&password, &id_s, &id_r),
            Role::Receiver => Spake2::<Ed25519Group>::start_b(&password, &id_s, &id_r),
        };

        Self {
            state,
            outbound_msg,
        }
    }

    /// Bytes to send to the peer in [`securedrop_proto::Message::KeyExchange`].
    pub fn outbound_message(&self) -> &[u8] {
        &self.outbound_msg
    }

    /// Complete the handshake with the peer's [`securedrop_proto::Message::KeyExchange`] payload.
    pub fn finish(self, peer_message: &[u8]) -> Result<SessionKeys> {
        let shared_secret = self
            .state
            .finish(peer_message)
            .map_err(|_| CryptoError::KeyExchangeFailed)?;

        let hk = Hkdf::<Sha256>::new(Some(b"securedrop-v1"), &shared_secret);
        let mut file_key = [0u8; 32];
        hk.expand(b"file-chunk-encryption", &mut file_key)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;

        Ok(SessionKeys { file_key })
    }
}

fn build_aad(transfer_id: Uuid, chunk_index: u64) -> [u8; 24] {
    let mut aad = [0u8; 24];
    aad[..16].copy_from_slice(transfer_id.as_bytes());
    aad[16..].copy_from_slice(&chunk_index.to_be_bytes());
    aad
}

/// Encrypt a single file chunk with XChaCha20-Poly1305, binding `transfer_id` and `chunk_index` as AAD.
pub fn encrypt_chunk(
    key: &[u8; 32],
    transfer_id: Uuid,
    chunk_index: u64,
    plaintext: &[u8],
) -> Result<([u8; 24], Vec<u8>)> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce);

    let aad = build_aad(transfer_id, chunk_index);
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok((nonce, ciphertext))
}

/// Decrypt and authenticate a single file chunk.
pub fn decrypt_chunk(
    key: &[u8; 32],
    transfer_id: Uuid,
    chunk_index: u64,
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let aad = build_aad(transfer_id, chunk_index);

    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spake2_matching_pin_derives_identical_keys() {
        let sender = Spake2Handshake::start("482910", Role::Sender);
        let receiver = Spake2Handshake::start("482910", Role::Receiver);

        let s_msg = sender.outbound_message().to_vec();
        let r_msg = receiver.outbound_message().to_vec();

        let s_keys = sender.finish(&r_msg).unwrap();
        let r_keys = receiver.finish(&s_msg).unwrap();
        assert_eq!(s_keys.file_key, r_keys.file_key);
    }

    #[test]
    fn spake2_mismatched_pin_derives_different_keys() {
        let sender = Spake2Handshake::start("111111", Role::Sender);
        let receiver = Spake2Handshake::start("222222", Role::Receiver);

        let s_msg = sender.outbound_message().to_vec();
        let r_msg = receiver.outbound_message().to_vec();

        let s_keys = sender.finish(&r_msg).unwrap();
        let r_keys = receiver.finish(&s_msg).unwrap();
        assert_ne!(s_keys.file_key, r_keys.file_key);
    }

    #[test]
    fn chunk_encryption_roundtrip_and_aad_tamper_detection() {
        let key = [0x42u8; 32];
        let tid = Uuid::new_v4();
        let data = b"hello zero-knowledge world!";

        let (nonce, ct) = encrypt_chunk(&key, tid, 0, data).unwrap();
        let pt = decrypt_chunk(&key, tid, 0, &nonce, &ct).unwrap();
        assert_eq!(pt, data);

        // Wrong chunk_index (reordering attack) must fail authentication
        let err = decrypt_chunk(&key, tid, 1, &nonce, &ct).unwrap_err();
        assert!(matches!(err, CryptoError::DecryptionFailed));
    }
}
