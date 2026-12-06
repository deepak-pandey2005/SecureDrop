//! Interactive CLI testbed for SecureDrop Phase 1 (LAN discovery + E2EE QUIC/TCP file transfer).

use anyhow::Result;
use clap::{Parser, Subcommand};
use indicatif::{ProgressBar, ProgressStyle};
use rand::Rng;
use securedrop_core::{
    DiscoveryEvent, MdnsDiscovery, PeerConnection, QuicEndpoint, receive_file, send_file,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "securedrop", about = "E2EE P2P file sharing CLI (Phase 1)")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Discover nearby SecureDrop peers on the local network via mDNS.
    Discover {
        /// Seconds to listen for peers (0 = run until Ctrl+C).
        #[arg(long, default_value_t = 5)]
        timeout: u64,
    },
    /// Listen for an incoming encrypted file transfer.
    Receive {
        /// Port to bind (0 = OS-assigned ephemeral port).
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Directory where verified files will be saved.
        #[arg(long, default_value = "./downloads")]
        out: PathBuf,
        /// 6-digit pairing PIN (auto-generated if omitted).
        #[arg(long)]
        pin: Option<String>,
        /// Use TCP fallback instead of QUIC.
        #[arg(long)]
        tcp: bool,
    },
    /// Send a file to a peer over QUIC (or TCP fallback).
    Send {
        /// Path to the file to send.
        file: PathBuf,
        /// Peer socket address (e.g. 127.0.0.1:45678).
        #[arg(long)]
        peer: SocketAddr,
        /// Pairing PIN displayed by the receiver.
        #[arg(long)]
        pin: String,
        /// Use TCP fallback instead of QUIC.
        #[arg(long)]
        tcp: bool,
    },
}

fn local_device_name() -> String {
    hostname::get()
        .ok()
        .and_then(|s| s.into_string().ok())
        .unwrap_or_else(|| "securedrop-device".to_string())
}

fn make_progress_bar() -> Arc<ProgressBar> {
    let pb = ProgressBar::new(0);
    pb.set_style(
        ProgressStyle::with_template(
            "{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec})",
        )
        .unwrap()
        .progress_chars("#>-"),
    );
    Arc::new(pb)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let device_id = Uuid::new_v4();
    let device_name = local_device_name();

    match cli.command {
        Commands::Discover { timeout } => {
            let mdns = MdnsDiscovery::new()?;
            let mut rx = mdns.browse()?;
            println!("Scanning LAN for SecureDrop peers (_securedrop._udp.local.)...");

            let deadline = if timeout > 0 {
                Some(tokio::time::sleep(Duration::from_secs(timeout)))
            } else {
                None
            };
            tokio::pin!(deadline);

            loop {
                tokio::select! {
                    Some(ev) = rx.recv() => {
                        match ev {
                            DiscoveryEvent::PeerFound(peer) => {
                                println!(
                                    "  + {} (id: {}) @ {:?}:{}",
                                    peer.device_name, peer.device_id, peer.addresses, peer.port
                                );
                            }
                            DiscoveryEvent::PeerRemoved(name) => {
                                println!("  - Peer removed: {name}");
                            }
                        }
                    }
                    _ = async {
                        if let Some(d) = deadline.as_mut().as_pin_mut() {
                            d.await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        break;
                    }
                }
            }
            mdns.shutdown();
        }

        Commands::Receive {
            port,
            out,
            pin,
            tcp,
        } => {
            let pin = pin.unwrap_or_else(|| {
                let code: u32 = rand::thread_rng().gen_range(100_000..1_000_000);
                code.to_string()
            });

            let mdns = MdnsDiscovery::new()?;

            if tcp {
                let listener = TcpListener::bind(("0.0.0.0", port)).await?;
                let local_addr = listener.local_addr()?;
                let _ = mdns.advertise(device_id, &device_name, local_addr.port());
                println!("Listening (TCP) on {local_addr} | Pairing PIN: {pin}");

                let conn = PeerConnection::accept_tcp(&listener).await?;
                let pb = make_progress_bar();
                let pb_cb = pb.clone();
                let saved = receive_file(conn, device_id, &device_name, &pin, &out, move |p| {
                    pb_cb.set_length(p.total_bytes);
                    pb_cb.set_position(p.bytes_transferred);
                })
                .await?;
                pb.finish_and_clear();
                println!("Saved verified file to {}", saved.display());
            } else {
                let ep = QuicEndpoint::bind(SocketAddr::from(([0, 0, 0, 0], port)))?;
                let local_addr = ep.local_addr()?;
                let _ = mdns.advertise(device_id, &device_name, local_addr.port());
                println!("Listening (QUIC) on {local_addr} | Pairing PIN: {pin}");

                let conn = ep.accept().await?;
                let pb = make_progress_bar();
                let pb_cb = pb.clone();
                let saved = receive_file(conn, device_id, &device_name, &pin, &out, move |p| {
                    pb_cb.set_length(p.total_bytes);
                    pb_cb.set_position(p.bytes_transferred);
                })
                .await?;
                pb.finish_and_clear();
                println!("Saved verified file to {}", saved.display());
            }

            mdns.shutdown();
        }

        Commands::Send {
            file,
            peer,
            pin,
            tcp,
        } => {
            let conn = if tcp {
                PeerConnection::connect_tcp(peer).await?
            } else {
                let ep = QuicEndpoint::bind("0.0.0.0:0".parse()?)?;
                ep.connect(peer).await?
            };

            let pb = make_progress_bar();
            let pb_cb = pb.clone();
            send_file(conn, device_id, &device_name, &pin, &file, move |p| {
                pb_cb.set_length(p.total_bytes);
                pb_cb.set_position(p.bytes_transferred);
            })
            .await?;
            pb.finish_and_clear();
            println!("Transfer complete and verified!");
        }
    }

    Ok(())
}
