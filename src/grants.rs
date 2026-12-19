//! One in-memory book per run. A reservation consumes the secret even on denial.
use super::{
    access::{Principal, Role, Rule},
    *,
};
use secrecy::{ExposeSecret, SecretString};
use std::{
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
pub type Id = u128;
const ISSUE: Duration = Duration::from_secs(300);
// Protocol activation can finish while the operator reviews the request.
const APPROVE: Duration = Duration::from_secs(30);
const SESSION: Duration = Duration::from_secs(1800);
const IDLE: Duration = Duration::from_secs(300);
const VIEW: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Issued,
    Pending(Ipv4Addr),
    Active(Ipv4Addr, Role),
    Closed,
}
pub struct Ticket {
    pub id: Id,
    pub rule: Rule,
    pub phase: Phase,
    pub deadline: Instant,
    secret: Option<SecretString>,
    idle: Option<Instant>,
}
impl Ticket {
    fn close(&mut self) {
        self.phase = Phase::Closed;
        self.secret = None;
    }
    pub fn remaining(&self, now: Instant) -> u64 {
        self.idle
            .unwrap_or(self.deadline)
            .min(self.deadline)
            .saturating_duration_since(now)
            .as_secs()
    }
}

#[derive(Default)]
pub struct Book {
    pub rows: Vec<Ticket>,
}
pub type Shared = Arc<Mutex<Book>>;
impl Book {
    pub fn issue(&mut self, rule: Rule, now: Instant) -> Result<SecretString> {
        ensure!(self.rows.len() < 32, "At most 32 guests per run.");
        ensure!(
            !self
                .rows
                .iter()
                .any(|t| t.rule.name.eq_ignore_ascii_case(&rule.name)),
            "Use a unique name."
        );
        let mut buf = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *buf).map_err(|_| anyhow::anyhow!("Secure randomness unavailable"))?;
        let id = Id::from_be_bytes(buf[..16].try_into().unwrap());
        ensure!(
            !self.rows.iter().any(|t| t.id == id),
            "Retry ticket creation."
        );
        let mut password = String::with_capacity(32);
        use std::fmt::Write;
        for byte in &buf[16..] {
            write!(password, "{byte:02x}")?;
        }
        let secret = SecretString::from(password);
        self.rows.push(Ticket {
            id,
            rule,
            phase: Phase::Issued,
            deadline: now + ISSUE,
            secret: Some(secret.clone()),
            idle: None,
        });
        Ok(secret)
    }
    pub fn expire(&mut self, now: Instant) {
        for t in &mut self.rows {
            if now >= t.deadline || t.idle.is_some_and(|d| now >= d) {
                t.close()
            }
        }
    }
    pub fn revoke(&mut self, id: Id) {
        if let Some(t) = self.rows.iter_mut().find(|t| t.id == id) {
            t.close()
        }
    }
    pub fn candidates(&mut self, peer: Ipv4Addr, now: Instant) -> Vec<Credentials> {
        self.expire(now);
        self.rows
            .iter()
            .filter(|t| t.rule.net.contains(&peer))
            .filter_map(|t| {
                Some(Credentials {
                    username: t.rule.name.clone(),
                    password: t.secret.as_ref()?.expose_secret().to_owned(),
                    domain: None,
                })
            })
            .collect()
    }
    pub fn reserve(&mut self, p: Principal<'_>, peer: Ipv4Addr, now: Instant) -> Option<Id> {
        self.expire(now);
        if self
            .rows
            .iter()
            .any(|t| matches!(t.phase, Phase::Pending(_) | Phase::Active(..)))
        {
            return None;
        }
        let index = p.select(
            peer,
            self.rows
                .iter()
                .enumerate()
                .filter_map(|(i, t)| Some((&t.rule, t.secret.as_ref()?, i))),
        )?;
        let t = &mut self.rows[index];
        t.secret = None;
        t.phase = Phase::Pending(peer);
        t.deadline = t.deadline.min(now + APPROVE);
        Some(t.id)
    }
    pub fn approve(&mut self, id: Id, role: Role, now: Instant) -> bool {
        self.expire(now);
        let Some(t) = self.rows.iter_mut().find(|t| t.id == id) else {
            return false;
        };
        let Phase::Pending(ip) = t.phase else {
            return false;
        };
        if role == Role::Control && t.rule.role != Role::Control {
            return false;
        }
        t.phase = Phase::Active(ip, role);
        t.deadline = now + if role == Role::View { VIEW } else { SESSION };
        t.idle = (role == Role::Control).then_some(now + IDLE);
        true
    }
    pub fn phase(&mut self, id: Id, now: Instant) -> Phase {
        self.expire(now);
        self.rows
            .iter()
            .find(|t| t.id == id)
            .map_or(Phase::Closed, |t| t.phase)
    }
}
// Never reuse a gate for a new socket, including when the peer address is unchanged.
#[derive(Clone, Default)]
pub struct Gate(Arc<OnceLock<(Shared, Id)>>);
impl Gate {
    pub fn bind(&self, book: &Shared, id: Id) -> bool {
        self.0.set((book.clone(), id)).is_ok()
    }
    pub fn pending(&self) -> bool {
        let Some((book, id)) = self.0.get() else {
            return false;
        };
        let Ok(mut b) = book.lock() else { return false };
        matches!(b.phase(*id, Instant::now()), Phase::Pending(_))
    }
    // Keep the RDP channel responsive while neither capturing nor publishing a frame.
    pub async fn wait_for_display(&self) -> bool {
        while self.pending() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.allows(false)
    }
    pub fn allows(&self, input: bool) -> bool {
        let Some((book, id)) = self.0.get() else {
            return false;
        };
        let Ok(mut b) = book.lock() else { return false };
        let now = Instant::now();
        let Phase::Active(_, role) = b.phase(*id, now) else {
            return false;
        };
        if input {
            if role != Role::Control {
                return false;
            }
            if let Some(t) = b.rows.iter_mut().find(|t| t.id == *id) {
                t.idle = Some(now + IDLE)
            }
        }
        true
    }
}
pub struct Reservation(pub Shared, pub Id);
impl Drop for Reservation {
    fn drop(&mut self) {
        if let Ok(mut b) = self.0.lock() {
            b.revoke(self.1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ip() -> Ipv4Addr {
        Ipv4Addr::new(10, 1, 2, 3)
    }
    fn issue(book: &Shared, now: Instant, role: Role) -> (Id, SecretString) {
        let mut b = book.lock().unwrap();
        let s = b
            .issue(Rule::parse("test", "10.1.2.3", role).unwrap(), now)
            .unwrap();
        (b.rows[0].id, s)
    }
    fn claim(book: &Shared, s: &SecretString, now: Instant) -> Option<Id> {
        book.lock().unwrap().reserve(
            Principal::checked("test", None, s.expose_secret()).unwrap(),
            ip(),
            now,
        )
    }
    #[test]
    fn roles_and_revoke() {
        for role in [Role::View, Role::Control] {
            let book = Shared::default();
            let now = Instant::now();
            let (id, s) = issue(&book, now, role);
            let gate = Gate::default();
            assert!(!gate.allows(false));
            assert_eq!(claim(&book, &s, now), Some(id));
            assert!(gate.bind(&book, id));
            assert!(!gate.allows(false));
            assert!(!gate.allows(true));
            if role == Role::View {
                assert!(!book.lock().unwrap().approve(id, Role::Control, now))
            }
            assert!(book.lock().unwrap().approve(id, role, now));
            assert!(!book.lock().unwrap().approve(id, role, now));
            assert!(gate.allows(false));
            assert_eq!(gate.allows(true), role == Role::Control);
            book.lock().unwrap().revoke(id);
            assert!(!gate.allows(false));
            assert!(!gate.allows(true));
            assert_eq!(claim(&book, &s, now), None);
            assert!(!gate.bind(&book, id));
        }
    }
    #[test]
    fn expiry_boundaries() {
        let now = Instant::now();
        let stale = Shared::default();
        let (_, s) = issue(&stale, now, Role::Control);
        assert_eq!(stale.lock().unwrap().rows[0].remaining(now), 300);
        assert_eq!(claim(&stale, &s, now + ISSUE), None);
        let b = Shared::default();
        let (id, s) = issue(&b, now, Role::Control);
        claim(&b, &s, now).unwrap();
        assert!(!b.lock().unwrap().approve(id, Role::Control, now + APPROVE));
        for (role, limit) in [(Role::View, VIEW), (Role::Control, IDLE)] {
            let b = Shared::default();
            let (id, s) = issue(&b, now, Role::Control);
            claim(&b, &s, now).unwrap();
            let mut b = b.lock().unwrap();
            assert!(b.approve(id, role, now));
            assert_eq!(b.phase(id, now + limit), Phase::Closed);
        }
    }
    #[test]
    fn competing_claims_and_restart() {
        let b = Shared::default();
        let now = Instant::now();
        let (id, s) = issue(&b, now, Role::View);
        let calls: Vec<_> = (0..8)
            .map(|_| {
                let b = b.clone();
                let s = s.clone();
                std::thread::spawn(move || claim(&b, &s, now))
            })
            .collect();
        assert_eq!(
            calls.into_iter().filter_map(|h| h.join().unwrap()).count(),
            1
        );
        drop(Reservation(b.clone(), id));
        assert_eq!(claim(&b, &s, now), None);
        let fresh = Shared::default();
        let (next, _) = issue(&fresh, now, Role::View);
        assert_ne!(id, next);
        assert!(claim(&fresh, &s, now).is_none());
    }
}
