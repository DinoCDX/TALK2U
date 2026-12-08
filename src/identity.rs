use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use x25519_dalek::{PublicKey as AgreementPublic, StaticSecret};
use zeroize::Zeroizing;

/// A device's long-term identity: an Ed25519 signing key for authenticity and
/// an X25519 key for key agreement. Both zeroize their secret material on drop.
///
/// Keep the two keys separate. Never reuse one key for both purposes.
pub struct Identity {
    signing: SigningKey,
    agreement: StaticSecret,
}

/// The public half of an identity. This is what a contact scans from a QR code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicIdentity {
    pub signing: VerifyingKey,
    pub agreement: AgreementPublic,
}

impl Identity {
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::generate(&mut OsRng),
            agreement: StaticSecret::random_from_rng(OsRng),
        }
    }

    /// Rebuild an identity from stored secret bytes (signing || agreement).
    pub fn from_secret_bytes(signing: [u8; 32], agreement: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&signing),
            agreement: StaticSecret::from(agreement),
        }
    }

    /// Serialize secrets as signing || agreement (64 bytes). Only pass these to
    /// platform secure storage (Android Keystore, iOS Keychain, OS keyring).
    pub fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&self.signing.to_bytes());
        out.extend_from_slice(&self.agreement.to_bytes());
        Zeroizing::new(out)
    }

    pub fn public(&self) -> PublicIdentity {
        PublicIdentity {
            signing: self.signing.verifying_key(),
            agreement: AgreementPublic::from(&self.agreement),
        }
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Signature {
        self.signing.sign(message)
    }

    pub(crate) fn agreement_secret(&self) -> &StaticSecret {
        &self.agreement
    }

    pub(crate) fn agreement_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.agreement.to_bytes())
    }
}

impl PublicIdentity {
    /// Wire/QR encoding: signing (32) || agreement (32).
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(self.signing.as_bytes());
        out[32..].copy_from_slice(self.agreement.as_bytes());
        out
    }

    /// Returns `None` for wrong length or invalid Ed25519 points.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 64 {
            return None;
        }
        let signing: [u8; 32] = bytes[..32].try_into().ok()?;
        let agreement: [u8; 32] = bytes[32..].try_into().ok()?;
        Some(Self {
            signing: VerifyingKey::from_bytes(&signing).ok()?,
            agreement: AgreementPublic::from(agreement),
        })
    }
}
