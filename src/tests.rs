use super::*;
use access::{Role, Rule};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
#[test]
fn restrict_sources() {
    for bad in [
        "0.0.0.0/0",
        "10.0.0.0/8",
        "10.0.1.5/24",
        "8.8.8.8",
        "::1",
        "127.0.0.1",
        "",
    ] {
        assert!(Rule::parse("test", bad, Role::View).is_err());
    }
    for name in ["", "DOMAIN\\alice", "a@b", "invalid name"] {
        assert!(Rule::parse(name, "10.0.0.1", Role::View).is_err())
    }
}
#[test]
fn ephemeral_identity() {
    let make = || Identity::new(Ipv4Addr::LOCALHOST).unwrap().fingerprint;
    assert_ne!(make(), make());
}
#[derive(Clone, Default)]
struct Dummy {
    calls: Arc<AtomicUsize>,
    gate: Gate,
}
impl RdpServerInputHandler for Dummy {
    fn mouse(&mut self, _: MouseEvent) {}
    fn keyboard(&mut self, _: KeyboardEvent) {}
}
#[async_trait::async_trait]
impl RdpServerDisplay for Dummy {
    async fn size(&mut self) -> DesktopSize {
        DesktopSize {
            width: 800,
            height: 600,
        }
    }
    async fn updates(
        &mut self,
        _: DisplayContext,
    ) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
        if !(self.gate.pending() || self.gate.allows(false)) {
            return Err(ServerError::reason("display", "Access ended"));
        }
        Ok(Box::new(self.clone()))
    }
}
#[async_trait::async_trait]
impl RdpServerDisplayUpdates for Dummy {
    async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>> {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if !self.gate.wait_for_display().await {
            return Ok(None);
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Some(DisplayUpdate::Bitmap(BitmapUpdate {
            x: 0,
            y: 0,
            width: 800.try_into().unwrap(),
            height: 600.try_into().unwrap(),
            stride: 3200.try_into().unwrap(),
            format: PixelFormat::BgrX32,
            data: [60u8, 180, 90, 255].repeat(800 * 600).into(),
        })))
    }
}
// Real loopback TCP and NLA. Only this test uses synthetic pixels and a loopback rule.
#[tokio::test]
#[ignore = "requires xfreerdp3 and an isolated X display"]
async fn loopback() -> Result<()> {
    use secrecy::ExposeSecret;
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    for case in [
        "local-prefix",
        "dot-prefix",
        "ip-prefix",
        "other-domain",
        "view",
        "control",
        "deny",
        "password",
        "nonla",
        "wrong-pin",
        "source",
        "timeout",
    ] {
        eprintln!("Testing {case}");
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let identity = Identity::new(Ipv4Addr::LOCALHOST)?;
        let book = Shared::default();
        let role = if case == "control" {
            Role::Control
        } else {
            Role::View
        };
        let (id, secret) = {
            let mut b = book.lock().unwrap();
            let local = |name: &str, role| Rule {
                name: name.into(),
                net: Ipv4Addr::LOCALHOST.into(),
                role,
            };
            b.issue(local("other", Role::Control), Instant::now())?;
            let s = b.issue(local("test", role), Instant::now())?;
            (b.rows[1].id, s)
        };
        let pin = if case == "wrong-pin" {
            "0".repeat(64)
        } else {
            identity.fingerprint.clone()
        };
        let pin = pin
            .as_bytes()
            .chunks(2)
            .map(|b| std::str::from_utf8(b).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        let mut child =
            tokio::process::Command::new(std::env::var("FREERDP").unwrap_or("xfreerdp3".into()))
                .arg(format!("/v:{}", listener.local_addr()?))
                .args([
                    "/u:test",
                    "/from-stdin:force",
                    "/size:800x600",
                    "/log-level:ERROR",
                    "-auto-reconnect",
                ])
                .args(match case {
                    "local-prefix" => Some("/d:GPDT"),
                    "dot-prefix" => Some("/d:."),
                    "ip-prefix" => Some("/d:127.0.0.1"),
                    "other-domain" => Some("/d:EXTERNAL"),
                    _ => None,
                })
                .arg(format!("/cert:fingerprint:sha256:{pin}"))
                .arg(if case == "nonla" {
                    "/sec:tls"
                } else {
                    "/sec:nla"
                })
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(if case == "password" {
                b"wrong"
            } else {
                secret.expose_secret().as_bytes()
            })
            .await?;
        stdin.write_all(b"\n").await?;
        drop(stdin);
        let (stream, _) = timeout(Duration::from_secs(5), listener.accept()).await??;
        let d = Dummy::default();
        let peer = if case == "source" {
            Ipv4Addr::new(127, 0, 0, 2)
        } else {
            Ipv4Addr::LOCALHOST
        };
        let run = serve_peer(
            stream,
            peer,
            &identity,
            &book,
            d.gate.clone(),
            d.clone(),
            d.clone(),
        );
        let operator = async {
            loop {
                let phase = book.lock().unwrap().phase(id, Instant::now());
                if matches!(phase, Phase::Pending(_)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            if case == "local-prefix" {
                // Longer than the previous client activation timeout.
                tokio::time::sleep(Duration::from_secs(11)).await;
            }
            if case == "timeout" {
                std::future::pending::<()>().await;
            }
            assert!(matches!(
                case,
                "local-prefix" | "dot-prefix" | "ip-prefix" | "view" | "control" | "deny"
            ));
            assert!(!d.gate.allows(false));
            assert!(!d.gate.allows(true));
            assert_eq!(d.calls.load(Ordering::SeqCst), 0);
            if case != "deny" {
                assert!(book.lock().unwrap().approve(id, role, Instant::now()));
                while d.calls.load(Ordering::SeqCst) < 3 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                assert_eq!(d.gate.allows(true), role == Role::Control);
            }
            book.lock().unwrap().revoke(id);
            assert!(!d.gate.allows(false));
            assert!(!d.gate.allows(true));
            std::future::pending::<()>().await;
        };
        let result = timeout(Duration::from_secs(36), async {
            tokio::select! {r=run=>r,_=operator=>unreachable!()}
        })
        .await?;
        if case == "wrong-pin" {
            let output = timeout(Duration::from_secs(3), child.wait_with_output()).await??;
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("certificate not trusted"));
        } else {
            let _ = child.kill().await;
        }
        let count = d.calls.load(Ordering::SeqCst);
        if matches!(
            case,
            "local-prefix" | "dot-prefix" | "ip-prefix" | "view" | "control"
        ) {
            result?;
            assert!(count >= 3);
        } else {
            assert_eq!(count, 0);
            let err = result.unwrap_err();
            let expected = match case {
                "deny" | "timeout" => LoginProblem::Consent,
                "source" => LoginProblem::Peer,
                "other-domain" => LoginProblem::Identity,
                "password" | "nonla" | "wrong-pin" => LoginProblem::Handshake,
                _ => unreachable!(),
            };
            assert_eq!(err.downcast_ref::<LoginProblem>(), Some(&expected));
            if case == "password" {
                assert!(format!("{err:?}").contains("LogonDenied"));
            }
            if case == "nonla" {
                assert!(format!("{err:?}").contains("security protocol mismatch"));
            }
        }
        let b = book.lock().unwrap();
        assert_eq!(b.rows[0].phase, Phase::Issued);
        if matches!(
            case,
            "local-prefix" | "dot-prefix" | "ip-prefix" | "view" | "control" | "deny" | "timeout"
        ) {
            assert_eq!(b.rows[1].phase, Phase::Closed);
        } else {
            assert_eq!(b.rows[1].phase, Phase::Issued);
        }
    }
    Ok(())
}

#[tokio::test]
async fn negotiated_tls_versions() -> Result<()> {
    use tokio_rustls::{
        rustls::{
            self, pki_types::ServerName, version, ClientConfig, ProtocolVersion, RootCertStore,
        },
        TlsConnector,
    };
    let ip = Ipv4Addr::LOCALHOST;
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![ip.to_string()])?;
    let server = Identity::from_chain(
        ip,
        vec![cert.der().clone()],
        signing_key.serialize_der(),
        std::time::SystemTime::now(),
    )?;
    for (versions, expected) in [
        (vec![&version::TLS12], ProtocolVersion::TLSv1_2),
        (
            vec![&version::TLS13, &version::TLS12],
            ProtocolVersion::TLSv1_3,
        ),
    ] {
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone())?;
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let client = TlsConnector::from(Arc::new(
            ClientConfig::builder_with_provider(provider.into())
                .with_protocol_versions(&versions)?
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        let (a, b) = tokio::io::duplex(16384);
        let (tls, peer) = tokio::try_join!(
            server.tls.accept(a),
            client.connect(ServerName::IpAddress(ip.into()), b)
        )?;
        assert_eq!(tls.get_ref().1.protocol_version(), Some(expected));
        assert_eq!(peer.get_ref().1.protocol_version(), Some(expected));
    }
    Ok(())
}

#[test]
fn stale_credentials_and_reactivation() -> Result<()> {
    let ip = Ipv4Addr::new(10, 0, 0, 5);
    let book = Shared::default();
    let mut b = book.lock().unwrap();
    let now = Instant::now();
    b.issue(Rule::parse("viewer", "10.0.0.0/24", Role::View)?, now)?;
    b.issue(Rule::parse("helper", "10.0.0.5", Role::Control)?, now)?;
    let creds = b.candidates(ip, now);
    let principal = |i: usize| {
        access::Principal::checked(&creds[i].username, None, &creds[i].password).unwrap()
    };
    let revoked = b.rows[1].id;
    b.revoke(revoked);
    assert!(b.reserve(principal(1), ip, now).is_none());
    let id = b.reserve(principal(0), ip, now).unwrap();
    let gate = Gate::default();
    assert!(gate.bind(&book, id));
    assert!(b.approve(id, Role::View, now));
    drop(b);
    // A reactivated display clones the same gate. A reconnect gets a fresh one.
    let reactivated = gate.clone();
    assert!(reactivated.allows(false));
    assert!(!reactivated.allows(true));
    book.lock().unwrap().revoke(id);
    assert!(!reactivated.allows(false));
    assert!(!Gate::default().allows(false));
    assert!(book
        .lock()
        .unwrap()
        .reserve(principal(0), ip, now)
        .is_none());
    Ok(())
}
