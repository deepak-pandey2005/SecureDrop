//! Wire protocol definitions and length-prefixed framing for SecureDrop.
//!
//! Frame layout:
//! ```text
//! +-------------------+------------------+------------------------+
//! | len: u32 (BE)     | msg_type: u8     | payload: [u8; len - 1] |
//! +-------------------+------------------+------------------------+
//! ```

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Default file chunk size before encryption (256 KiB).
pub const DEFAULT_CHUNK_SIZE: usize = 256 * 1024;

/// Maximum allowed frame size (16 MiB) to guard against malformed length prefixes.
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Codec(#[from] bincode::Error),
    #[error("frame size {0} exceeds maximum {MAX_FRAME_SIZE}")]
    FrameTooLarge(usize),
    #[error("empty frame (missing message type byte)")]
    EmptyFrame,
    #[error("unknown message type tag: {0:#x}")]
    UnknownMessageType(u8),
}

pub type Result<T> = std::result::Result<T, ProtoError>;

/// Metadata describing a file offered in a transfer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileMeta {
    pub name: String,
    pub size: u64,
    pub chunk_size: u32,
    pub sha256: [u8; 32],
}

/// Top-level protocol messages exchanged over QUIC or TCP streams.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Message {
    /// Initial peer identification.
    Hello {
        device_id: Uuid,
        device_name: String,
        protocol_version: u16,
    },
    /// Key-exchange message (SPAKE2 outbound message or X25519 ephemeral public key).
    KeyExchange { payload: Vec<u8> },
    /// Sender offers a file transfer.
    TransferOffer {
        transfer_id: Uuid,
        file: FileMeta,
    },
    /// Receiver accepts the transfer, optionally resuming from `resume_chunk`.
    TransferAccept {
        transfer_id: Uuid,
        resume_chunk: u64,
    },
    /// Receiver declines the transfer.
    TransferReject {
        transfer_id: Uuid,
        reason: String,
    },
    /// One encrypted chunk of file data.
    EncryptedChunk {
        transfer_id: Uuid,
        chunk_index: u64,
        nonce: [u8; 24],
        ciphertext: Vec<u8>,
    },
    /// Acknowledgement for a verified chunk.
    ChunkAck {
        transfer_id: Uuid,
        chunk_index: u64,
    },
    /// Final confirmation after all chunks are written and SHA-256 verified.
    TransferComplete {
        transfer_id: Uuid,
        sha256: [u8; 32],
    },
    /// Graceful error notification.
    Error { message: String },
}

impl Message {
    fn type_tag(&self) -> u8 {
        match self {
            Message::Hello { .. } => 0x01,
            Message::KeyExchange { .. } => 0x02,
            Message::TransferOffer { .. } => 0x03,
            Message::TransferAccept { .. } => 0x04,
            Message::TransferReject { .. } => 0x05,
            Message::EncryptedChunk { .. } => 0x06,
            Message::ChunkAck { .. } => 0x07,
            Message::TransferComplete { .. } => 0x08,
            Message::Error { .. } => 0xFF,
        }
    }

    /// Encode a message into `[len: u32 BE][tag: u8][bincode payload]`.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let payload = bincode::serialize(self)?;
        let body_len = 1usize + payload.len();
        if body_len > MAX_FRAME_SIZE {
            return Err(ProtoError::FrameTooLarge(body_len));
        }

        let mut frame = Vec::with_capacity(4 + body_len);
        frame.extend_from_slice(&(body_len as u32).to_be_bytes());
        frame.push(self.type_tag());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    /// Decode a message from `[tag: u8][bincode payload]`.
    pub fn decode(body: &[u8]) -> Result<Self> {
        let (&tag, payload) = body.split_first().ok_or(ProtoError::EmptyFrame)?;
        let msg: Message = bincode::deserialize(payload)?;
        if msg.type_tag() != tag {
            return Err(ProtoError::UnknownMessageType(tag));
        }
        Ok(msg)
    }
}

/// Write a single framed [`Message`] to an async writer and flush.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, msg: &Message) -> Result<()> {
    let bytes = msg.encode()?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a single framed [`Message`] from an async reader.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Message> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let body_len = u32::from_be_bytes(len_buf) as usize;
    if body_len == 0 {
        return Err(ProtoError::EmptyFrame);
    }
    if body_len > MAX_FRAME_SIZE {
        return Err(ProtoError::FrameTooLarge(body_len));
    }

    let mut body = vec![0u8; body_len];
    reader.read_exact(&mut body).await?;
    Message::decode(&body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn roundtrip_all_message_variants() {
        let tid = Uuid::new_v4();
        let samples = vec![
            Message::Hello {
                device_id: Uuid::new_v4(),
                device_name: "laptop-arch".into(),
                protocol_version: PROTOCOL_VERSION,
            },
            Message::KeyExchange {
                payload: vec![1, 2, 3, 4, 5],
            },
            Message::TransferOffer {
                transfer_id: tid,
                file: FileMeta {
                    name: "secret.tar.zst".into(),
                    size: 1_048_576,
                    chunk_size: DEFAULT_CHUNK_SIZE as u32,
                    sha256: [0xAB; 32],
                },
            },
            Message::TransferAccept {
                transfer_id: tid,
                resume_chunk: 2,
            },
            Message::TransferReject {
                transfer_id: tid,
                reason: "declined".into(),
            },
            Message::EncryptedChunk {
                transfer_id: tid,
                chunk_index: 0,
                nonce: [0x11; 24],
                ciphertext: vec![0xDE, 0xAD, 0xBE, 0xEF],
            },
            Message::ChunkAck {
                transfer_id: tid,
                chunk_index: 0,
            },
            Message::TransferComplete {
                transfer_id: tid,
                sha256: [0xAB; 32],
            },
            Message::Error {
                message: "bad pin".into(),
            },
        ];

        let (mut tx, mut rx) = duplex(64 * 1024);
        for msg in &samples {
            write_frame(&mut tx, msg).await.unwrap();
        }
        drop(tx);

        for expected in &samples {
            let actual = read_frame(&mut rx).await.unwrap();
            assert_eq!(&actual, expected);
        }
    }

    #[tokio::test]
    async fn rejects_oversized_frame() {
        let (mut tx, mut rx) = duplex(64);
        let too_big = (MAX_FRAME_SIZE as u32 + 1).to_be_bytes();
        tx.write_all(&too_big).await.unwrap();
        let err = read_frame(&mut rx).await.unwrap_err();
        assert!(matches!(err, ProtoError::FrameTooLarge(_)));
    }
}
