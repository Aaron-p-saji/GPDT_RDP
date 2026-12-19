#![cfg_attr(windows, windows_subsystem = "windows")]
mod access;
mod grants;
use anyhow::{ensure, Result};
use ipnet::Ipv4Net;
use ironrdp_server::*;
use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;
#[cfg(windows)]
use std::sync::mpsc::Sender;
#[cfg(any(test, windows))]
use std::time::Duration;
#[cfg(any(test, windows))]
use tokio::{net::TcpListener, time::timeout};
use tokio_rustls::{
    rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig},
    TlsAcceptor,
};
#[cfg(windows)]
mod desktop;
#[cfg(windows)]
mod ui;
#[cfg(windows)]
fn main() {
    ui::run()
}
#[cfg(not(windows))]
fn main() {
    println!("GPDT RDP requires Windows. Run cargo test for portable checks.")
}
#[derive(Clone)]
struct Guest {
    name: String,
    password: String,
    net: Ipv4Net,
}
impl Guest {
    fn new(name: &str, password: &str, network: &str) -> Result<Self> {
        ensure!(
            (1..=20).contains(&name.len())
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "Use 1-20 letters, digits or underscores for the guest name."
        );
        ensure!(
            (14..=64).contains(&password.len()) && password.bytes().all(|b| b.is_ascii_graphic()),
            "Use 14-64 printable ASCII characters without spaces."
        );
        let net = network
            .parse::<Ipv4Net>()
            .or_else(|_| network.parse::<Ipv4Addr>().map(Ipv4Net::from))
            .map_err(|_| {
                anyhow::anyhow!("Enter a client IPv4 address or a CIDR such as 192.168.1.0/24.")
            })?;
        ensure!(
            net.addr().is_private() && net.prefix_len() >= 24 && net.addr() == net.network(),
            "Use a private LAN address or an aligned /24 to /32 subnet."
        );
        Ok(Self {
            name: name.to_owned(),
            password: password.to_owned(),
            net,
        })
    }
}
fn allowed(guests: &[Guest], ip: Ipv4Addr) -> Vec<Credentials> {
    guests
        .iter()
        .filter(|g| g.net.contains(&ip))
        .map(|g| Credentials {
            username: g.name.clone(),
            password: g.password.clone(),
            domain: None,
        })
        .collect()
}
struct Identity {
    tls: TlsAcceptor,
    key: Vec<u8>,
    fingerprint: String,
}
impl Identity {
    fn new(ip: Ipv4Addr) -> Result<Self> {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![ip.to_string()])?;
        let fingerprint = format!("{:X}", Sha256::digest(cert.der()));
        let tls = ServerConfig::builder_with_provider(
            tokio_rustls::rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )?;
        Ok(Self {
            tls: TlsAcceptor::from(std::sync::Arc::new(tls)),
            key: signing_key.public_key_raw().to_vec(),
            fingerprint,
        })
    }
    fn server(
        &self,
        addr: std::net::SocketAddr,
        users: Vec<Credentials>,
        display: impl RdpServerDisplay + 'static,
        input: impl RdpServerInputHandler + 'static,
    ) -> RdpServer {
        assert!(!users.is_empty());
        let mut server = RdpServer::builder()
            .with_addr(addr)
            .with_hybrid(self.tls.clone(), self.key.clone())
            .with_input_handler(input)
            .with_display_handler(display)
            .build();
        server.set_credential_list(users);
        server
    }
}
#[cfg(windows)]
async fn host(
    ip: Ipv4Addr,
    port: u16,
    guests: Vec<Guest>,
    control: bool,
    tx: Sender<String>,
) -> Result<()> {
    ensure!(
        ip.is_private() && port >= 1024 && !guests.is_empty(),
        "Choose a private LAN IP, port 1024-65535 and at least one guest."
    );
    let listener = TcpListener::bind((ip, port)).await?;
    let addr = listener.local_addr()?;
    let id = Identity::new(ip)?;
    tx.send(format!("#{}", id.fingerprint))?;
    tx.send(format!("Listening on {addr}"))?;
    loop {
        let (stream, peer) = listener.accept().await?;
        let std::net::IpAddr::V4(source) = peer.ip() else {
            continue;
        };
        let users = allowed(&guests, source);
        if users.is_empty() {
            drop(stream);
            continue;
        }
        tx.send(format!("Checking connection from {source}"))?;
        let screen = desktop::Screen::new(tx.clone(), source)?;
        let mut server = id.server(addr, users, screen, desktop::Input::new(control));
        match timeout(
            Duration::from_secs(45),
            server.run_connection_handshake(stream),
        )
        .await
        {
            Ok(Ok(session)) => {
                let _ = server.run_connection_session(session).await;
                tx.send(format!("Listening on {addr}   |   Session ended or failed"))?;
            }
            _ => {
                tx.send(format!(
                    "Listening on {addr}   |   Sign-in failed or timed out"
                ))?;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
#[cfg(test)]
mod tests;
