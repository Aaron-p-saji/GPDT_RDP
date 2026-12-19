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
    // PendingSession exposes CredSSP-delegated credentials, never ClientInfo.
    pub fn from_nla(pending: &'a PendingSession, aliases: &[String]) -> Option<Self> {
        let id = pending.captured_identity()?;
        let p = Self::local(id.username.inner(), aliases, id.password.expose_secret())?;
        // The SSPI parser and our local alias policy must agree on the account part.
        (p.name == id.username.account_name()).then_some(p)
    }
    fn local(raw: &'a str, aliases: &[String], password: &'a str) -> Option<Self> {
        let name = match raw.split_once('\\') {
            Some((prefix, name)) if aliases.iter().any(|a| a.eq_ignore_ascii_case(prefix)) => name,
            Some(_) => return None,
            None => raw,
        };
        if !(1..=20).contains(&name.len())
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || password.is_empty()
        {
            return None;
        }
        Some(Self { name, password })
    }
    #[cfg(test)]
    pub(super) fn checked(name: &'a str, domain: Option<&str>, password: &'a str) -> Option<Self> {
        if domain.is_some() {
            return None;
        }
        Self::local(name, &[], password)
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
// Windows clients may send a qualified name during Negotiate. Offer the
// same IP-filtered guest secret for each explicit local spelling at NLA, and
// use this identical allowlist again after delegation. Never strip arbitrary domains.
pub fn aliases(host: Ipv4Addr) -> Vec<String> {
    let mut names = vec!["GPDT".to_owned(), ".".to_owned(), host.to_string()];
    if let Ok(name) = std::env::var("COMPUTERNAME") {
        if (1..=15).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !names.iter().any(|a| a.eq_ignore_ascii_case(&name))
            && !["MicrosoftAccount", "AzureAD"]
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&name))
        {
            names.push(name);
        }
    }
    names
}
pub fn with_aliases(mut users: Vec<Credentials>, aliases: &[String]) -> Vec<Credentials> {
    let count = users.len();
    for domain in aliases {
        for i in 0..count {
            users.push(Credentials {
                username: users[i].username.clone(),
                password: users[i].password.clone(),
                domain: Some(domain.clone()),
            });
        }
    }
    users
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn local_aliases_only() {
        let names = aliases("192.168.1.42".parse().unwrap());
        for name in [
            r"GPDT\sam",
            r"gpdt\Sam",
            r".\sam",
            r"192.168.1.42\sam",
            "sam",
        ] {
            assert!(Principal::local(name, &names, "fixture")
                .unwrap()
                .name
                .eq_ignore_ascii_case("sam"));
        }
        for name in [
            r"DOMAIN.EXAMPLE\sam",
            r"GPDT\DOMAIN\sam",
            r"192.168.1.99\sam",
            r"\sam",
            "sam@example.com",
            r"MicrosoftAccount\sam",
            r"AzureAD\sam",
        ] {
            assert!(Principal::local(name, &names, "fixture").is_none());
        }
    }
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
