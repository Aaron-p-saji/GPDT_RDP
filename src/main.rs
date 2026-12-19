#![cfg_attr(windows, windows_subsystem = "windows")]
mod access;
mod grants;
mod identity;
use anyhow::{ensure, Context, Result};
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

// Only these fixed messages reach the host panel. Never format client-supplied
// identities, credentials or nested protocol errors into the UI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LoginProblem {
    Peer,
    Spent,
    Timeout,
    Handshake,
    Identity,
    Ticket,
    Consent,
    Disconnected,
    Desktop,
}
impl std::fmt::Display for LoginProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Peer => "IP blocked. Check the client address on the ticket.",
            Self::Spent => "No unused ticket for this IP. Stop and issue a fresh one.",
            Self::Timeout => "Sign-in timed out. Check the ticket countdown.",
            Self::Handshake => r"TLS/NLA failed. Check trust, GPDT\name and ticket password.",
            Self::Identity => r"Use GPDT\name and a ticket password, not a Windows account.",
            Self::Ticket => "Ticket mismatch or expiry. Check the name and password.",
            Self::Disconnected => "Client left before approval. Issue a new ticket.",
            Self::Consent => "Denied or approval timed out. Issue a new ticket.",
            Self::Desktop => "Approved, but the desktop session failed or disconnected.",
        })
    }
}
impl std::error::Error for LoginProblem {}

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
    let users = {
        let mut b = book.lock().unwrap();
        let candidates = b.candidates(peer, Instant::now());
        if candidates.is_empty() {
            let known = b.rows.iter().any(|ticket| ticket.rule.net.contains(&peer));
            return Err(if known {
                LoginProblem::Spent
            } else {
                LoginProblem::Peer
            }
            .into());
        }
        candidates
    };
    let local = stream.local_addr()?;
    let std::net::IpAddr::V4(host_ip) = local.ip() else {
        anyhow::bail!("Expected IPv4")
    };
    let aliases = access::aliases(host_ip);
    let mut server = identity.server(local, access::with_aliases(users, &aliases), display, input);
    let pending = timeout(
        Duration::from_secs(30),
        server.run_connection_handshake(stream),
    )
    .await
    .context(LoginProblem::Timeout)?
    .context(LoginProblem::Handshake)?;
    let principal =
        access::Principal::from_nla(&pending, &aliases).context(LoginProblem::Identity)?;
    let id = book
        .lock()
        .unwrap()
        .reserve(principal, peer, Instant::now())
        .context(LoginProblem::Ticket)?;
    let _lifetime = Reservation(book.clone(), id);
    ensure!(gate.bind(book, id), "Connection already bound");
    // Run protocol activation immediately after NLA. The bound gate still
    // blocks all real frames and input until the operator approves this ticket.
    let session = server.run_connection_session(pending);
    tokio::pin!(session);
    let mut approved = false;
    loop {
        ensure!(
            std::time::SystemTime::now() < identity.expires,
            "Certificate expired"
        );
        let state = book.lock().unwrap().phase(id, Instant::now());
        match state {
            Phase::Pending(_) => {}
            Phase::Active(..) => approved = true,
            _ if approved => return Ok(()),
            _ => return Err(LoginProblem::Consent.into()),
        }
        tokio::select! {
            biased;
            result=&mut session=>{
                if !approved && !gate.allows(false) {
                    return Err(if gate.pending(){LoginProblem::Disconnected}else{LoginProblem::Consent}.into());
                }
                return result.context(LoginProblem::Desktop);
            }
            _=tokio::time::sleep(Duration::from_millis(50))=>{}
        }
    }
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
        let message = match result {
            Ok(()) => format!("Listening on {addr}   /   Session ended"),
            Err(e) => match e.downcast_ref::<LoginProblem>() {
                Some(LoginProblem::Peer) => {
                    format!("IP blocked ({source}). Check the client IP on the ticket.")
                }
                Some(reason) => reason.to_string(),
                None => "Connection interrupted. Check the host settings.".to_string(),
            },
        };
        tx.send(message)?;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}
#[cfg(test)]
mod tests;
