//! Various utility types.
use std::sync::LazyLock;

pub(crate) mod alg;
pub(crate) mod client_id;
pub(crate) mod handle;
pub(crate) mod keypair;
pub(crate) mod nonce;
pub(crate) mod pem;
pub(crate) mod team;

pub use alg::{HashAlgorithm, JwsAlgorithm};
pub use client_id::ClientId;
pub use handle::{Handle, QualifiedHandle};
pub use nonce::{AcmeNonce, BackendNonce};
pub use pem::Pem;
pub use team::Team;

// Only way to have something resembling a url builder
static DEFAULT_URL: LazyLock<url::Url> = LazyLock::new(|| {
    const_format::concatcp!(client_id::ClientId::URI_SCHEME, "example.com")
        .parse()
        .unwrap()
});
