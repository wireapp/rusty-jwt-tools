use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{
    error::{RustyJwtError, RustyJwtResult},
    jwt::new_jti,
    model::{client_id::ClientId, nonce::BackendNonce},
};

/// we want "nbf" & "iat" slightly in the past to prevent clock drifts or problems non-monotonic hosts
pub(crate) const NOW_LEEWAY_SECONDS: u64 = 3600;

/// A set of JWT claims: the registered claims from [RFC 7519 Section 4.1][1] plus application-defined `custom` ones
///
/// [1]: https://www.rfc-editor.org/rfc/rfc7519#section-4.1
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtClaims<T> {
    /// Time the claims were created at, in seconds since the UNIX epoch
    #[serde(
        rename = "iat",
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "unix_timestamp::deserialize"
    )]
    pub issued_at: Option<u64>,
    /// Time the claims expire at, in seconds since the UNIX epoch
    #[serde(
        rename = "exp",
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "unix_timestamp::deserialize"
    )]
    pub expires_at: Option<u64>,
    /// Time the claims will be invalid until, in seconds since the UNIX epoch
    #[serde(
        rename = "nbf",
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "unix_timestamp::deserialize"
    )]
    pub invalid_before: Option<u64>,
    /// Issuer
    #[serde(rename = "iss", default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Subject
    #[serde(rename = "sub", default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Audience
    #[serde(rename = "aud", default, skip_serializing_if = "Option::is_none")]
    pub audiences: Option<Audiences>,
    /// JWT identifier
    #[serde(rename = "jti", default, skip_serializing_if = "Option::is_none")]
    pub jwt_id: Option<String>,
    /// Nonce
    #[serde(rename = "nonce", default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Custom (application-defined) claims
    #[serde(flatten)]
    pub custom: T,
}

impl<T> JwtClaims<T> {
    /// Creates claims issued now and expiring in `valid_for`, all other registered claims being empty
    pub fn new(custom: T, valid_for: Duration) -> Self {
        let now = jsonwebtoken::get_current_timestamp();
        Self {
            issued_at: Some(now),
            expires_at: Some(now + valid_for.as_secs()),
            invalid_before: Some(now),
            issuer: None,
            subject: None,
            audiences: None,
            jwt_id: None,
            nonce: None,
            custom,
        }
    }

    /// Creates claims for a token of `client_id`, issued [NOW_LEEWAY_SECONDS] in the past and expiring in `expiry`
    pub(crate) fn new_for_client(
        custom: T,
        client_id: &ClientId,
        nonce: BackendNonce,
        audience: url::Url,
        expiry: Duration,
    ) -> Self {
        let now = jsonwebtoken::get_current_timestamp() - NOW_LEEWAY_SECONDS;
        Self {
            issued_at: Some(now),
            invalid_before: Some(now),
            jwt_id: Some(new_jti()),
            subject: Some(client_id.to_uri()),
            nonce: Some(nonce.to_string()),
            audiences: Some(Audiences::AsString(audience.to_string())),
            ..Self::new(custom, expiry)
        }
    }
}

/// The 'aud' claim, which [RFC 7519 Section 4.1.3][1] allows to be either a single string or an array of strings
///
/// [1]: https://www.rfc-editor.org/rfc/rfc7519#section-4.1.3
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audiences {
    /// A single audience
    AsString(String),
    /// Multiple audiences
    AsList(Vec<String>),
}

impl Audiences {
    /// Returns the single audience, failing when there is more or less than one
    pub fn into_string(self) -> RustyJwtResult<String> {
        match self {
            Self::AsString(audience) => Ok(audience),
            Self::AsList(audiences) => match <[String; 1]>::try_from(audiences) {
                Ok([audience]) => Ok(audience),
                Err(_) => Err(RustyJwtError::InvalidAudience),
            },
        }
    }
}

/// Deserializes a JWT [NumericDate], i.e. seconds since the UNIX epoch
///
/// [1]: https://www.rfc-editor.org/rfc/rfc7519#section-2
mod unix_timestamp {
    use serde::{Deserialize as _, Deserializer};

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
        // NumericDate may contain a fractional part
        let secs = Option::<f64>::deserialize(deserializer)?;
        Ok(secs.map(|secs| secs as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audiences(json: &str) -> Audiences {
        serde_json::from_str::<JwtClaims<serde_json::Value>>(json)
            .unwrap()
            .audiences
            .unwrap()
    }

    #[test]
    fn should_accept_single_audience() {
        let aud = audiences(r#"{"aud":"https://a"}"#);
        assert_eq!(aud.into_string().unwrap(), "https://a");
    }

    #[test]
    fn should_accept_list_with_one_audience() {
        let aud = audiences(r#"{"aud":["https://a"]}"#);
        assert_eq!(aud.into_string().unwrap(), "https://a");
    }

    #[test]
    fn should_fail_converting_many_audiences_to_string() {
        let aud = audiences(r#"{"aud":["https://a","https://b"]}"#);
        assert_eq!(aud, Audiences::AsList(vec!["https://a".into(), "https://b".into()]));
        assert!(matches!(aud.into_string(), Err(RustyJwtError::InvalidAudience)));
    }

    #[test]
    fn should_fail_converting_empty_audiences_to_string() {
        let aud = audiences(r#"{"aud":[]}"#);
        assert_eq!(aud, Audiences::AsList(vec![]));
        assert!(matches!(aud.into_string(), Err(RustyJwtError::InvalidAudience)));
    }
}
