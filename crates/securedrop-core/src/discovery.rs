//! Local area network (LAN) peer discovery using mDNS (`_securedrop._udp.local.`).

use anyhow::{Context, Result};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use std::collections::HashMap;
use std::net::IpAddr;
use tokio::sync::mpsc;
use uuid::Uuid;

pub const SERVICE_TYPE: &str = "_securedrop._udp.local.";

#[derive(Debug, Clone)]
pub struct DiscoveredPeer {
    pub fullname: String,
    pub device_id: String,
    pub device_name: String,
    pub addresses: Vec<IpAddr>,
    pub port: u16,
}

#[derive(Debug, Clone)]
pub enum DiscoveryEvent {
    PeerFound(DiscoveredPeer),
    PeerRemoved(String),
}

pub struct MdnsDiscovery {
    daemon: ServiceDaemon,
}

impl MdnsDiscovery {
    pub fn new() -> Result<Self> {
        let daemon = ServiceDaemon::new().context("failed to start mDNS daemon")?;
        Ok(Self { daemon })
    }

    /// Advertise this device on the local network.
    pub fn advertise(&self, device_id: Uuid, device_name: &str, port: u16) -> Result<String> {
        let host_label = format!("securedrop-{}", &device_id.to_string()[..8]);
        let host_fqdn = format!("{host_label}.local.");

        let mut props = HashMap::new();
        props.insert("id".to_string(), device_id.to_string());
        props.insert("name".to_string(), device_name.to_string());

        let service_info = ServiceInfo::new(
            SERVICE_TYPE,
            &host_label,
            &host_fqdn,
            "",
            port,
            props,
        )
        .context("failed to build mDNS ServiceInfo")?
        .enable_addr_auto();

        let fullname = service_info.get_fullname().to_string();
        self.daemon
            .register(service_info)
            .context("failed to register mDNS service")?;

        Ok(fullname)
    }

    /// Browse for nearby SecureDrop peers on the LAN.
    pub fn browse(&self) -> Result<mpsc::Receiver<DiscoveryEvent>> {
        let receiver = self
            .daemon
            .browse(SERVICE_TYPE)
            .context("failed to browse mDNS service")?;

        let (tx, rx) = mpsc::channel(64);
        tokio::task::spawn_blocking(move || {
            while let Ok(event) = receiver.recv() {
                match event {
                    ServiceEvent::ServiceResolved(info) => {
                        let device_id = info
                            .get_property_val_str("id")
                            .unwrap_or("unknown")
                            .to_string();
                        let device_name = info
                            .get_property_val_str("name")
                            .unwrap_or("Unknown Device")
                            .to_string();
                        let addresses: Vec<IpAddr> = info.get_addresses().iter().copied().collect();
                        let peer = DiscoveredPeer {
                            fullname: info.get_fullname().to_string(),
                            device_id,
                            device_name,
                            addresses,
                            port: info.get_port(),
                        };
                        if tx.blocking_send(DiscoveryEvent::PeerFound(peer)).is_err() {
                            break;
                        }
                    }
                    ServiceEvent::ServiceRemoved(_, fullname) => {
                        if tx
                            .blocking_send(DiscoveryEvent::PeerRemoved(fullname))
                            .is_err()
                        {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        });

        Ok(rx)
    }

    pub fn shutdown(self) {
        let _ = self.daemon.shutdown();
    }
}
