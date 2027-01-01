// contract

use serde::{Deserialize, Serialize};

/// What to do with a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type")]
pub enum Action {
    /// Forward the request to the route upstream.
    Allow,
    /// Answer locally with a status code. The upstream is never contacted.
    Block { status: u16 },
    /// Answer locally with a status code and a named response body.
    Respond {
        status: u16,
        body: String,
        /// The media type of the body. Left out when the answer names
        /// none, so a policy from before the field hashes as it did.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content_type: Option<String>,
    },
    /// Forward the request to an isolated upstream instead of the route upstream.
    Divert {
        upstream: String,
        strip_credentials: bool,
    },
}

/// Whether a rule or limit is enforced or only recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    Enforce,
    Shadow,
}

/// A stable identifier that explains a decision, for example `RL_LOGIN_IP`.
///
/// A reason code is 1 to 64 characters of `A-Z`, `0-9`, and `_`, and starts
/// with a letter.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ReasonCode(String);

impl ReasonCode {
    pub fn new(code: impl Into<String>) -> Result<Self, String> {
        let code = code.into();
        let valid_len = (1..=64).contains(&code.len());
        let valid_start = code.starts_with(|c: char| c.is_ascii_uppercase());
        let valid_chars = code
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        if valid_len && valid_start && valid_chars {
            Ok(Self(code))
        } else {
            Err(format!("invalid reason code `{code}`"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ReasonCode {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ReasonCode> for String {
    fn from(value: ReasonCode) -> Self {
        value.0
    }
}

/// The outcome of evaluating one request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// The action to enforce. Shadow matches never change this field.
    pub action: Action,
    /// The route that matched, if any.
    pub route: Option<String>,
    /// Reasons from enforced matches, in evaluation order.
    pub reasons: Vec<ReasonCode>,
    /// Reasons from shadow matches, recorded but not enforced.
    pub shadow_reasons: Vec<ReasonCode>,
    /// Identifiers of rules and limits that matched, enforced or shadow.
    pub matched: Vec<String>,
    /// The CRS anomaly score, when the route ran the CRS program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<u32>,
}

impl Decision {
    /// A decision that forwards the request with nothing matched.
    pub fn allow(route: Option<String>) -> Self {
        Self {
            action: Action::Allow,
            route,
            reasons: Vec::new(),
            shadow_reasons: Vec::new(),
            matched: Vec::new(),
            score: None,
        }
    }

    /// True when the request must not reach the route upstream.
    pub fn stops_request(&self) -> bool {
        !matches!(self.action, Action::Allow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_code_accepts_valid_codes() {
        assert!(ReasonCode::new("RL_LOGIN_IP").is_ok());
        assert!(ReasonCode::new("A1").is_ok());
    }

    #[test]
    fn reason_code_rejects_invalid_codes() {
        for code in ["", "rl_login", "1ABC", "A-B", "A B", &"A".repeat(65)] {
            assert!(ReasonCode::new(code).is_err(), "{code}");
        }
    }

    #[test]
    fn reason_code_is_validated_on_deserialize() {
        assert!(serde_json::from_str::<ReasonCode>("\"OK_CODE\"").is_ok());
        assert!(serde_json::from_str::<ReasonCode>("\"bad code\"").is_err());
    }

    #[test]
    fn allow_does_not_stop_the_request() {
        assert!(!Decision::allow(None).stops_request());
    }
}
