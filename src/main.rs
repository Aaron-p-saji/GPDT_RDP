#![cfg_attr(windows, windows_subsystem = "windows")]
mod access;
mod grants;
mod identity;
use anyhow::{ensure, Result};
use ipnet::Ipv4Net;
use ironrdp_server::*;
use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;
#[cfg(windows)]
use std::sync::mpsc::Sender;
use std::time::Duration;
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
use grants::{Gate, Phase, Reservation, Shared};
use std::time::Instant;
struct Identity {
    tls: TlsAcceptor,
    key: Vec<u8>,
    fingerprint: String,
    expires: std::time::SystemTime,
}
impl Identity {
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

// The same authorization path is used by the Windows host and synthetic peer test.
// Handlers are inert until a valid reservation is approved for this connection.
async fn serve_peer(
    stream: tokio::net::TcpStream,
    peer: Ipv4Addr,
    identity: &Identity,
    book: &Shared,
    gate: Gate,
    display: impl RdpServerDisplay + 'static,
    input: impl RdpServerInputHandler + 'static,
) -> Result<()> {
    let users = book.lock().unwrap().candidates(peer, Instant::now());
    ensure!(!users.is_empty(), "Source denied");
    let mut server = identity.server(stream.local_addr()?, users, display, input);
    let pending = timeout(
        Duration::from_secs(30),
        server.run_connection_handshake(stream),
    )
    .await??;
    let principal = access::Principal::from_nla(&pending)
        .ok_or_else(|| anyhow::anyhow!("Missing delegated identity"))?;
    let id = book
        .lock()
        .unwrap()
        .reserve(principal, peer, Instant::now())
        .ok_or_else(|| anyhow::anyhow!("Ticket rejected"))?;
    let _lifetime = Reservation(book.clone(), id);
    ensure!(gate.bind(book, id), "Connection already bound");
    loop {
        ensure!(
            std::time::SystemTime::now() < identity.expires,
            "Certificate expired"
        );
        let state = book.lock().unwrap().phase(id, Instant::now());
        match state {
            Phase::Pending(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            Phase::Active(..) => break,
            _ => anyhow::bail!("Approval denied or expired"),
        }
    }
    let closed = async {
        while gate.allows(false) && std::time::SystemTime::now() < identity.expires {
            tokio::time::sleep(Duration::from_millis(50)).await
        }
    };
    tokio::select! {biased;
    _=closed=>{},
    result=server.run_connection_session(pending)=>result?,
    }
    Ok(())
}

#[cfg(windows)]
async fn host(ip: Ipv4Addr, port: u16, book: Shared, tx: Sender<String>) -> Result<()> {
    ensure!(
        ip.is_private() && port >= 1024,
        "Choose a private IP and port 1024–65535."
    );
    let listener = TcpListener::bind((ip, port)).await?;
    let addr = listener.local_addr()?;
    let id = Identity::configured(ip)?;
    tx.send(format!("#{}", id.fingerprint))?;
    tx.send(format!("Listening on {addr}"))?;
    loop {
        let accepted = tokio::select! {
            a = listener.accept() => Some(a?),
            _ = tokio::time::sleep(Duration::from_secs(1)) => None,
        };
        ensure!(
            std::time::SystemTime::now() < id.expires,
            "Certificate expired"
        );
        let Some((stream, peer)) = accepted else {
            continue;
        };
        let std::net::IpAddr::V4(source) = peer.ip() else {
            continue;
        };
        let gate = Gate::default();
        let screen = desktop::Screen::new(gate.clone())?;
        let input = desktop::Input::new(gate.clone());
        let result = serve_peer(stream, source, &id, &book, gate, screen, input).await;
        let status = if result.is_err() {
            "Request declined or connection failed"
        } else {
            "Session ended"
        };
        tx.send(format!("{addr}    /    {status}"))?;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}
#[cfg(test)]
mod tests;
