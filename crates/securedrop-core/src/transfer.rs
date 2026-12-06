//! High-level encrypted file transfer state machines (send & receive) over QUIC or TCP.

use crate::crypto::{Role, Spake2Handshake, decrypt_chunk, encrypt_chunk};
use crate::transport::PeerConnection;
use anyhow::{Context, Result, bail};
use securedrop_proto::{
    DEFAULT_CHUNK_SIZE, FileMeta, Message, PROTOCOL_VERSION, read_frame, write_frame,
};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub file_name: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
}

async fn compute_file_sha256(path: &Path) -> Result<([u8; 32], u64)> {
    let mut file = File::open(path).await.context("failed to open file for hashing")?;
    let size = file.metadata().await?.len();
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; DEFAULT_CHUNK_SIZE];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((hasher.finalize().into(), size))
}

/// Send a file over an established [`PeerConnection`] using SPAKE2 `pin` authentication.
pub async fn send_file<F>(
    conn: PeerConnection,
    device_id: Uuid,
    device_name: &str,
    pin: &str,
    path: &Path,
    on_progress: F,
) -> Result<()>
where
    F: Fn(TransferProgress) + Send + Sync,
{
    match conn {
        PeerConnection::Quic {
            _conn,
            mut tx,
            mut rx,
        } => {
            send_file_io(&mut rx, &mut tx, device_id, device_name, pin, path, on_progress).await?;
            let _ = tx.finish();
            Ok(())
        }
        PeerConnection::Tcp { mut stream } => {
            let (mut rx, mut tx) = stream.split();
            send_file_io(&mut rx, &mut tx, device_id, device_name, pin, path, on_progress).await
        }
    }
}

async fn send_file_io<R, W, F>(
    rx: &mut R,
    tx: &mut W,
    device_id: Uuid,
    device_name: &str,
    pin: &str,
    path: &Path,
    on_progress: F,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: Fn(TransferProgress) + Send + Sync,
{
    // 1. Hello exchange
    write_frame(
        tx,
        &Message::Hello {
            device_id,
            device_name: device_name.to_string(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await?;

    match read_frame(rx).await? {
        Message::Hello {
            protocol_version, ..
        } if protocol_version == PROTOCOL_VERSION => {}
        Message::Hello {
            protocol_version, ..
        } => bail!("protocol version mismatch: peer={protocol_version}, local={PROTOCOL_VERSION}"),
        other => bail!("expected Hello, got {other:?}"),
    }

    // 2. SPAKE2 key exchange
    let handshake = Spake2Handshake::start(pin, Role::Sender);
    write_frame(
        tx,
        &Message::KeyExchange {
            payload: handshake.outbound_message().to_vec(),
        },
    )
    .await?;

    let peer_kex = match read_frame(rx).await? {
        Message::KeyExchange { payload } => payload,
        other => bail!("expected KeyExchange, got {other:?}"),
    };
    let keys = handshake.finish(&peer_kex)?;

    // 3. Offer file
    let (sha256, size) = compute_file_sha256(path).await?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("transfer.bin")
        .to_string();
    let transfer_id = Uuid::new_v4();

    write_frame(
        tx,
        &Message::TransferOffer {
            transfer_id,
            file: FileMeta {
                name: file_name.clone(),
                size,
                chunk_size: DEFAULT_CHUNK_SIZE as u32,
                sha256,
            },
        },
    )
    .await?;

    let resume_chunk = match read_frame(rx).await? {
        Message::TransferAccept {
            transfer_id: tid,
            resume_chunk,
        } if tid == transfer_id => resume_chunk,
        Message::TransferReject { reason, .. } => bail!("transfer rejected: {reason}"),
        other => bail!("expected TransferAccept, got {other:?}"),
    };

    // 4. Stream encrypted chunks
    let mut file = File::open(path).await?;
    let start_offset = resume_chunk * DEFAULT_CHUNK_SIZE as u64;
    file.seek(std::io::SeekFrom::Start(start_offset)).await?;

    let mut chunk_index = resume_chunk;
    let mut bytes_sent = start_offset;
    let mut buf = vec![0u8; DEFAULT_CHUNK_SIZE];

    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let (nonce, ciphertext) = encrypt_chunk(&keys.file_key, transfer_id, chunk_index, &buf[..n])?;
        write_frame(
            tx,
            &Message::EncryptedChunk {
                transfer_id,
                chunk_index,
                nonce,
                ciphertext,
            },
        )
        .await?;

        match read_frame(rx).await? {
            Message::ChunkAck {
                transfer_id: tid,
                chunk_index: idx,
            } if tid == transfer_id && idx == chunk_index => {}
            other => bail!("expected ChunkAck({chunk_index}), got {other:?}"),
        }

        chunk_index += 1;
        bytes_sent += n as u64;
        on_progress(TransferProgress {
            file_name: file_name.clone(),
            bytes_transferred: bytes_sent,
            total_bytes: size,
        });
    }

    // 5. Finalize and wait for receiver's SHA-256 verification confirmation
    write_frame(
        tx,
        &Message::TransferComplete {
            transfer_id,
            sha256,
        },
    )
    .await?;

    match read_frame(rx).await? {
        Message::TransferComplete {
            transfer_id: tid,
            sha256: recv_hash,
        } if tid == transfer_id && recv_hash == sha256 => {}
        other => bail!("expected final TransferComplete confirmation, got {other:?}"),
    }

    Ok(())
}

/// Receive a file over an established [`PeerConnection`] using SPAKE2 `pin` authentication.
/// Returns the path where the verified file was saved.
pub async fn receive_file<F>(
    conn: PeerConnection,
    device_id: Uuid,
    device_name: &str,
    pin: &str,
    output_dir: &Path,
    on_progress: F,
) -> Result<PathBuf>
where
    F: Fn(TransferProgress) + Send + Sync,
{
    match conn {
        PeerConnection::Quic {
            _conn,
            mut tx,
            mut rx,
        } => {
            let path = receive_file_io(
                &mut rx,
                &mut tx,
                device_id,
                device_name,
                pin,
                output_dir,
                on_progress,
            )
            .await?;
            let _ = tx.finish();
            let _ = _conn.closed().await;
            Ok(path)
        }
        PeerConnection::Tcp { mut stream } => {
            let (mut rx, mut tx) = stream.split();
            receive_file_io(
                &mut rx,
                &mut tx,
                device_id,
                device_name,
                pin,
                output_dir,
                on_progress,
            )
            .await
        }
    }
}

async fn receive_file_io<R, W, F>(
    rx: &mut R,
    tx: &mut W,
    device_id: Uuid,
    device_name: &str,
    pin: &str,
    output_dir: &Path,
    on_progress: F,
) -> Result<PathBuf>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: Fn(TransferProgress) + Send + Sync,
{
    // 1. Hello exchange
    match read_frame(rx).await? {
        Message::Hello {
            protocol_version, ..
        } if protocol_version == PROTOCOL_VERSION => {}
        Message::Hello {
            protocol_version, ..
        } => bail!("protocol version mismatch: peer={protocol_version}, local={PROTOCOL_VERSION}"),
        other => bail!("expected Hello, got {other:?}"),
    }

    write_frame(
        tx,
        &Message::Hello {
            device_id,
            device_name: device_name.to_string(),
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await?;

    // 2. SPAKE2 key exchange
    let handshake = Spake2Handshake::start(pin, Role::Receiver);
    let peer_kex = match read_frame(rx).await? {
        Message::KeyExchange { payload } => payload,
        other => bail!("expected KeyExchange, got {other:?}"),
    };
    write_frame(
        tx,
        &Message::KeyExchange {
            payload: handshake.outbound_message().to_vec(),
        },
    )
    .await?;
    let keys = handshake.finish(&peer_kex)?;

    // 3. Receive offer
    let (transfer_id, meta) = match read_frame(rx).await? {
        Message::TransferOffer { transfer_id, file } => (transfer_id, file),
        other => bail!("expected TransferOffer, got {other:?}"),
    };

    // Sanitize filename to prevent path traversal
    let safe_name = Path::new(&meta.name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("received.bin")
        .to_string();
    tokio::fs::create_dir_all(output_dir).await?;
    let dest_path = output_dir.join(&safe_name);

    write_frame(
        tx,
        &Message::TransferAccept {
            transfer_id,
            resume_chunk: 0,
        },
    )
    .await?;

    // 4. Receive and decrypt chunks
    let mut out_file = File::create(&dest_path).await?;
    let mut hasher = Sha256::new();
    let mut expected_chunk = 0u64;
    let mut bytes_received = 0u64;

    loop {
        match read_frame(rx).await? {
            Message::EncryptedChunk {
                transfer_id: tid,
                chunk_index,
                nonce,
                ciphertext,
            } if tid == transfer_id && chunk_index == expected_chunk => {
                let plaintext =
                    decrypt_chunk(&keys.file_key, transfer_id, chunk_index, &nonce, &ciphertext)
                        .context("chunk decryption failed (check PIN)")?;

                out_file.write_all(&plaintext).await?;
                hasher.update(&plaintext);
                bytes_received += plaintext.len() as u64;

                write_frame(
                    tx,
                    &Message::ChunkAck {
                        transfer_id,
                        chunk_index,
                    },
                )
                .await?;

                expected_chunk += 1;
                on_progress(TransferProgress {
                    file_name: safe_name.clone(),
                    bytes_transferred: bytes_received,
                    total_bytes: meta.size,
                });
            }
            Message::TransferComplete {
                transfer_id: tid,
                sha256,
            } if tid == transfer_id => {
                out_file.flush().await?;
                let actual_hash: [u8; 32] = hasher.finalize().into();
                if actual_hash != sha256 || actual_hash != meta.sha256 {
                    let _ = tokio::fs::remove_file(&dest_path).await;
                    bail!("SHA-256 verification failed; deleted corrupted file");
                }
                write_frame(
                    tx,
                    &Message::TransferComplete {
                        transfer_id,
                        sha256: actual_hash,
                    },
                )
                .await?;
                return Ok(dest_path);
            }
            other => bail!("unexpected message during transfer: {other:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::QuicEndpoint;
    use rand::RngCore;
    use tempfile::tempdir;

    #[tokio::test]
    async fn end_to_end_quic_file_transfer() {
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("payload.bin");
        let out_dir = dir.path().join("received");

        // 1 MiB random payload (spans 4 chunks of 256 KiB)
        let mut payload = vec![0u8; 1024 * 1024 + 123];
        rand::thread_rng().fill_bytes(&mut payload);
        tokio::fs::write(&src_path, &payload).await.unwrap();

        let receiver_ep = QuicEndpoint::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let receiver_addr = receiver_ep.local_addr().unwrap();
        let sender_ep = QuicEndpoint::bind("127.0.0.1:0".parse().unwrap()).unwrap();

        let out_dir_clone = out_dir.clone();
        let recv_task = tokio::spawn(async move {
            let conn = receiver_ep.accept().await.unwrap();
            receive_file(
                conn,
                Uuid::new_v4(),
                "receiver-test",
                "654321",
                &out_dir_clone,
                |_| {},
            )
            .await
            .unwrap()
        });

        let conn = sender_ep.connect(receiver_addr).await.unwrap();
        send_file(
            conn,
            Uuid::new_v4(),
            "sender-test",
            "654321",
            &src_path,
            |_| {},
        )
        .await
        .unwrap();

        let saved_path = recv_task.await.unwrap();
        let received_bytes = tokio::fs::read(&saved_path).await.unwrap();
        assert_eq!(received_bytes, payload);
    }

    #[tokio::test]
    async fn wrong_pin_rejects_transfer() {
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("secret.txt");
        let out_dir = dir.path().join("received");
        tokio::fs::write(&src_path, b"top secret data").await.unwrap();

        let receiver_ep = QuicEndpoint::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let receiver_addr = receiver_ep.local_addr().unwrap();
        let sender_ep = QuicEndpoint::bind("127.0.0.1:0".parse().unwrap()).unwrap();

        let recv_task = tokio::spawn(async move {
            let conn = receiver_ep.accept().await.unwrap();
            receive_file(conn, Uuid::new_v4(), "receiver", "111111", &out_dir, |_| {}).await
        });

        let conn = sender_ep.connect(receiver_addr).await.unwrap();
        let send_res = send_file(conn, Uuid::new_v4(), "sender", "999999", &src_path, |_| {}).await;
        let recv_res = recv_task.await.unwrap();

        assert!(recv_res.is_err());
        assert!(send_res.is_err());
    }
}
