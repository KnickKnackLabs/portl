//! Ed25519 operator identity wrapper.

use ed25519_dalek::SigningKey;
use getrandom::{SysRng, rand_core::UnwrapErr};
use iroh_base::EndpointId;
use zeroize::ZeroizeOnDrop;

/// Operator identity.
#[derive(Clone, ZeroizeOnDrop)]
pub struct Identity {
    sk: SigningKey,
}

impl Default for Identity {
    fn default() -> Self {
        Self::new()
    }
}

impl Identity {
    /// Generate a fresh identity from the OS RNG.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sk: SigningKey::generate(&mut UnwrapErr(SysRng)),
        }
    }

    /// Wrap an existing signing key.
    #[must_use]
    pub fn from_signing_key(sk: SigningKey) -> Self {
        Self { sk }
    }

    /// Borrow the underlying signing key.
    #[must_use]
    pub fn signing_key(&self) -> &SigningKey {
        &self.sk
    }

    /// Return the raw verifying key bytes.
    #[must_use]
    pub fn verifying_key(&self) -> [u8; 32] {
        self.sk.verifying_key().to_bytes()
    }

    /// Convert the verifying key into an iroh endpoint id.
    #[must_use]
    pub fn endpoint_id(&self) -> EndpointId {
        // SAFETY(panic): `verifying_key()` returns the 32-byte ed25519
        // public key; `EndpointId::from_bytes` only rejects lengths other
        // than 32, so this conversion is infallible by construction.
        EndpointId::from_bytes(&self.verifying_key())
            .expect("ed25519 verifying key is a valid endpoint id")
    }
}
