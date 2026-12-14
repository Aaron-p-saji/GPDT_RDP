use super::*;
const PASS: &str = "DemoFixture-4279";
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
        assert!(Guest::new("test", PASS, bad).is_err());
    }
    assert!(Guest::new("", "password", "10.0.0.1").is_err());
    assert!(Guest::new("test", "short", "10.0.0.1").is_err());
}
#[test]
fn separate_guests() {
    let users = [
        Guest::new("alice", PASS, "192.168.2.30").unwrap(),
        Guest::new("bob", PASS, "192.168.2.0/24").unwrap(),
    ];
    let at = |a: &str| allowed(&users, a.parse().unwrap());
    assert_eq!(at("192.168.2.30").len(), 2);
    assert_eq!(at("192.168.2.31")[0].username, "bob");
    assert!(at("192.168.3.30").is_empty());
}
#[test]
fn ephemeral_identity() {
    let make = || Identity::new(Ipv4Addr::LOCALHOST).unwrap().fingerprint;
    assert_ne!(make(), make());
}
struct Dummy;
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
        Ok(Box::new(Dummy))
    }
}
#[async_trait::async_trait]
impl RdpServerDisplayUpdates for Dummy {
    async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>> {
        tokio::time::sleep(Duration::from_millis(100)).await;
        eprintln!("Sending test frame");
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
#[tokio::test]
#[ignore = "interactive loopback test with a separate RDP client"]
async fn loopback() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:33999").await?;
    let id = Identity::new(Ipv4Addr::LOCALHOST)?;
    let mut server = id.server(
        listener.local_addr()?,
        vec![Credentials {
            username: "test".into(),
            password: PASS.into(),
            domain: None,
        }],
        Dummy,
        Dummy,
    );
    let (stream, _) = timeout(Duration::from_secs(20), listener.accept()).await??;
    let result = server.run_connection_handshake(stream).await;
    if let Ok(reason) = std::env::var("GPDT_EXPECT_DENIAL") {
        ensure!(!reason.is_empty());
        match result {
            Ok(_) => anyhow::bail!("Unexpected authentication success"),
            Err(e) => {
                ensure!(
                    format!("{e:?}").contains(&reason),
                    "Unexpected denial: {e:?}"
                );
                return Ok(());
            }
        }
    }
    let pending = result?;
    server.run_connection_session(pending).await?;
    Ok(())
}
