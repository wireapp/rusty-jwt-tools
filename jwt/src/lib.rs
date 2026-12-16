//! # Rusty JWT Tools
//!
//! A collection of JWT utilities.
#![cfg_attr(not(test), deny(missing_docs))]

#[cfg(test)]
#[macro_use]
pub mod test_utils;

#[cfg(feature = "test-utils")]
pub mod jwt_key;

mod access;

pub mod dpop;
pub mod error;
pub mod jwk_thumbprint;
pub mod jwt;
pub mod model;

/// Our fork of `jsonwebtoken`, whose types such as `Header` and `Jwk` are part of this crate's API.
///
/// Use this re-export instead of depending on the fork directly, to make sure the types match.
pub use jsonwebtoken;

/// Prelude
pub mod prelude {
    pub use dpop::{Dpop, Htm, Htu};
    pub use error::{Claim, RustyJwtError, RustyJwtResult};
    #[cfg(feature = "test-utils")]
    pub use jwk_thumbprint::JwkThumbprint;
    #[cfg(feature = "test-utils")]
    pub use jwt_key::JwtKey;
    pub use model::{
        alg::{HashAlgorithm, JwsAlgorithm},
        client_id::ClientId,
        handle::{Handle, QualifiedHandle},
        nonce::{AcmeNonce, BackendNonce},
        pem::Pem,
        team::Team,
    };

    pub use super::RustyJwtTools;
    use super::*;
}

/// Provides helpers for creating a validating DPoP (Demonstrating Proof of Possession) JWT
///
/// Specified in [OAuth 2.0 Demonstrating Proof-of-Possession at the Application Layer (DPoP)][1]
///
/// [1]: https://www.ietf.org/archive/id/draft-ietf-oauth-dpop-11.html
#[derive(Debug)]
pub struct RustyJwtTools;
