//! One-time token bootstrap and in-memory bearer sessions.

use base64::Engine;
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

const TOKEN_TTL: Duration = Duration::from_secs(300);

struct OneTime {
    value: String,
    expires: Instant,
}

#[derive(Default)]
pub struct Auth {
    one_time: Mutex<Option<OneTime>>,
    sessions: Mutex<HashSet<String>>,
}

/// 32 CSPRNG bytes, base64url without padding.
pub fn random_id() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("OS CSPRNG unavailable");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Constant-time equality (length leak only, which is fixed here).
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).unwrap_u8() == 1
}

impl Auth {
    pub fn new() -> Self {
        Auth::default()
    }

    /// Issue a fresh one-time token, valid for five minutes.
    pub fn issue_token(&self) -> String {
        let token = random_id();
        *self.one_time.lock().unwrap() = Some(OneTime {
            value: token.clone(),
            expires: Instant::now() + TOKEN_TTL,
        });
        token
    }

    /// Exchange the one-time token for a session id. The token is consumed on
    /// success; expired or wrong tokens fail.
    pub fn exchange(&self, token: &str) -> Option<String> {
        let mut guard = self.one_time.lock().unwrap();
        let valid = match guard.as_ref() {
            Some(ot) => ot.expires > Instant::now() && ct_eq(&ot.value, token),
            None => false,
        };
        if !valid {
            return None;
        }
        *guard = None;
        let sid = random_id();
        self.sessions.lock().unwrap().insert(sid.clone());
        Some(sid)
    }

    pub fn is_session(&self, sid: &str) -> bool {
        self.sessions.lock().unwrap().contains(sid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_single_use() {
        let auth = Auth::new();
        let token = auth.issue_token();
        let sid = auth.exchange(&token).expect("first exchange works");
        assert!(auth.is_session(&sid));
        assert!(auth.exchange(&token).is_none(), "token is consumed");
        assert!(!auth.is_session("nope"));
    }

    #[test]
    fn wrong_token_rejected() {
        let auth = Auth::new();
        let token = auth.issue_token();
        assert!(auth.exchange(&"x".repeat(token.len())).is_none());
        assert!(auth.exchange(&token[..token.len() - 1]).is_none());
        assert!(auth.exchange(&token).is_some());
    }
}
