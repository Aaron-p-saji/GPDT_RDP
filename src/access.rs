//! Authorization inputs. IP selection is only the first admission check.
use super::*;
use secrecy::{ExposeSecret, SecretString};
use subtle::ConstantTimeEq;

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    #[default]
    View,
    Control,
}

pub(crate) struct Rule {
    pub name: String,
    pub net: Ipv4Net,
    pub role: Role,
}
impl Rule {
    pub fn parse(name: &str, network: &str, role: Role) -> Result<Self> {
        ensure!(
            (1..=20).contains(&name.len())
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "Use 1–20 letters, digits or underscores. No domain prefix."
        );
        let net = network
            .parse::<Ipv4Net>()
            .or_else(|_| network.parse::<Ipv4Addr>().map(Ipv4Net::from))
            .map_err(|_| anyhow::anyhow!("Enter a client IP or CIDR such as 192.168.1.0/24."))?;
        ensure!(
            net.addr().is_private() && net.prefix_len() >= 24 && net.addr() == net.network(),
            "Use a private LAN address or an aligned /24 to /32 subnet."
        );
        Ok(Self {
            name: name.into(),
            net,
            role,
        })
    }
}

pub(crate) struct Principal<'a> {
    name: &'a str,
    password: &'a str,
}
impl<'a> Principal<'a> {
    // PendingSession exposes only CredSSP-delegated identities, never ClientInfo.
    pub fn from_nla(pending: &'a PendingSession) -> Option<Self> {
        let id = pending.captured_identity()?;
        Self::checked(
            id.username.account_name(),
            (id.username.inner() != id.username.account_name()).then_some("qualified"),
            id.password.expose_secret(),
        )
    }
    pub(super) fn checked(name: &'a str, domain: Option<&str>, password: &'a str) -> Option<Self> {
        if domain.is_some_and(|d| !d.is_empty()) || name.is_empty() || password.is_empty() {
            return None;
        }
        Some(Self { name, password })
    }
    pub fn select<'b, T>(
        &self,
        peer: Ipv4Addr,
        rows: impl Iterator<Item = (&'b Rule, &'b SecretString, T)>,
    ) -> Option<T> {
        let mut eligible = rows
            .filter(|(r, _, _)| r.net.contains(&peer) && r.name.eq_ignore_ascii_case(self.name));
        let (_, secret, out) = eligible.next()?;
        if eligible.next().is_some() {
            return None;
        }
        bool::from(
            self.password
                .as_bytes()
                .ct_eq(secret.expose_secret().as_bytes()),
        )
        .then_some(out)
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn same_ip_mixed_roles() {
        let rules = [
            Rule::parse("Viewer", "10.0.1.5", Role::default()).unwrap(),
            Rule::parse("Helper", "10.0.1.0/24", Role::Control).unwrap(),
        ];
        let keys = [SecretString::from("test1"), SecretString::from("test2")];
        let check = |name: &str, key: &str, ip: &str| {
            Principal::checked(name, None, key)?.select(
                ip.parse().unwrap(),
                rules.iter().zip(&keys).map(|(r, k)| (r, k, r.role)),
            )
        };
        assert_eq!(check("Viewer", "test1", "10.0.1.5"), Some(Role::View));
        assert_eq!(check("helper", "test2", "10.0.1.5"), Some(Role::Control));
        assert_eq!(check("Helper", "test1", "10.0.1.5"), None);
        assert_eq!(check("Viewer", "test1", "10.0.1.6"), None);
        assert_eq!(check("", "test1", "10.0.1.5"), None);
        assert!(Principal::checked("Helper", Some("DOMAIN"), "test2").is_none());
        let p = Principal::checked("Viewer", None, "test1").unwrap();
        assert_eq!(
            p.select(
                "10.0.1.5".parse().unwrap(),
                [(&rules[0], &keys[0], 1); 2].into_iter()
            ),
            None
        );
    }
}
