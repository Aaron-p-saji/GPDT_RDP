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
        assert!(self.gate.allows(false));
        Ok(Box::new(self.clone()))
    }
}
#[async_trait::async_trait]
impl RdpServerDisplayUpdates for Dummy {
    async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>> {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if !self.gate.allows(false) {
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
            if case == "timeout" {
                std::future::pending::<()>().await;
            }
            assert!(matches!(case, "view" | "control" | "deny"));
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
        let result = timeout(Duration::from_secs(12), async {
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
        if matches!(case, "view" | "control") {
            result?;
            assert!(count >= 3);
        } else {
            assert_eq!(count, 0);
            let err = format!("{:?}", result.unwrap_err());
            let pattern = match case {
                "deny" | "timeout" => "Approval denied",
                "nonla" => "security protocol mismatch",
                "password" => "LogonDenied",
                "source" => "Source denied",
                _ => "",
            };
            if case != "wrong-pin" {
                assert!(err.contains(pattern), "Wrong denial reason");
            }
        }
        let b = book.lock().unwrap();
        assert_eq!(b.rows[0].phase, Phase::Issued);
        if matches!(case, "view" | "control" | "deny" | "timeout") {
            assert_eq!(b.rows[1].phase, Phase::Closed);
        } else {
            assert_eq!(b.rows[1].phase, Phase::Issued);
        }
    }
    Ok(())
}
