//! Admin-signed group retention policy.
//!
//! A group is pinned to one admin Ed25519 key when it is registered. A policy
//! is accepted only if it is signed by that key, has a version greater than the
//! last accepted one (blocks replay and rollback), and has a retention inside the
//! allowed bounds. Multi-admin groups would need a threshold signature. That's
//! planned for later.

use crate::error::Error;
use crate::identity::{Identity, PublicIdentity};
use crate::retention::RetentionPolicy;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::time::Duration;

const CONTEXT: &[u8] = b"p2p-core 2026 group policy v1";
pub const GROUP_POLICY_LEN: usize = 16 + 8 + 8 + 32 + 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupPolicy {
    pub group: [u8; 16],
    pub version: u64,
    pub retention_secs: u64,
}

#[derive(Clone, Debug)]
pub struct SignedGroupPolicy {
    pub policy: GroupPolicy,
    pub admin: VerifyingKey,
    pub signature: Signature,
}

fn signing_bytes(policy: &GroupPolicy, admin: &VerifyingKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(CONTEXT.len() + GROUP_POLICY_LEN);
    out.extend_from_slice(CONTEXT);
    out.extend_from_slice(&policy.group);
    out.extend_from_slice(&policy.version.to_le_bytes());
    out.extend_from_slice(&policy.retention_secs.to_le_bytes());
    out.extend_from_slice(admin.as_bytes());
    out
}

/// Creates and signs a policy. Fails if the retention or version is invalid.
pub fn sign_group_policy(
    admin: &Identity,
    group: [u8; 16],
    version: u64,
    retention: Duration,
) -> Result<SignedGroupPolicy, Error> {
    let retention_secs = RetentionPolicy::custom(retention)?.retention().as_secs();
    let admin_key = admin.public().signing;
    let policy = GroupPolicy { group, version, retention_secs };
    let signature = admin.sign(&signing_bytes(&policy, &admin_key));
    let signed = SignedGroupPolicy { policy, admin: admin_key, signature };
    signed.verify()?;
    Ok(signed)
}

impl SignedGroupPolicy {
    pub fn to_bytes(&self) -> [u8; GROUP_POLICY_LEN] {
        let mut out = [0u8; GROUP_POLICY_LEN];
        out[0..16].copy_from_slice(&self.policy.group);
        out[16..24].copy_from_slice(&self.policy.version.to_le_bytes());
        out[24..32].copy_from_slice(&self.policy.retention_secs.to_le_bytes());
        out[32..64].copy_from_slice(self.admin.as_bytes());
        out[64..128].copy_from_slice(&self.signature.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != GROUP_POLICY_LEN {
            return Err(Error::Malformed);
        }
        let group: [u8; 16] = bytes[0..16].try_into().map_err(|_| Error::Malformed)?;
        let version = u64::from_le_bytes(bytes[16..24].try_into().map_err(|_| Error::Malformed)?);
        let retention_secs = u64::from_le_bytes(bytes[24..32].try_into().map_err(|_| Error::Malformed)?);
        let admin_bytes: [u8; 32] = bytes[32..64].try_into().map_err(|_| Error::Malformed)?;
        let admin = VerifyingKey::from_bytes(&admin_bytes).map_err(|_| Error::Malformed)?;
        let sig_bytes: [u8; 64] = bytes[64..128].try_into().map_err(|_| Error::Malformed)?;
        Ok(Self {
            policy: GroupPolicy { group, version, retention_secs },
            admin,
            signature: Signature::from_bytes(&sig_bytes),
        })
    }

    /// Checks structure, bounds, and the signature. Does not check the pinned admin key.
    pub fn verify(&self) -> Result<(), Error> {
        if self.policy.version == 0 {
            return Err(Error::Malformed);
        }
        RetentionPolicy::custom(Duration::from_secs(self.policy.retention_secs))?;
        self.admin
            .verify(&signing_bytes(&self.policy, &self.admin), &self.signature)
            .map_err(|_| Error::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: [u8; 16] = [0x42; 16];
    const DAY: u64 = 86_400;

    #[test]
    fn signed_policy_verifies() {
        let admin = Identity::generate();
        let p = sign_group_policy(&admin, GROUP, 1, Duration::from_secs(90 * DAY)).unwrap();
        assert!(p.verify().is_ok());
        assert_eq!(p.policy.retention_secs, 90 * DAY);
    }

    #[test]
    fn bytes_roundtrip() {
        let admin = Identity::generate();
        let p = sign_group_policy(&admin, GROUP, 3, Duration::from_secs(200 * DAY)).unwrap();
        let back = SignedGroupPolicy::from_bytes(&p.to_bytes()).unwrap();
        assert_eq!(back.policy, p.policy);
        assert!(back.verify().is_ok());
    }

    #[test]
    fn any_tampered_byte_fails_verification() {
        let admin = Identity::generate();
        let bytes = sign_group_policy(&admin, GROUP, 1, Duration::from_secs(90 * DAY))
            .unwrap()
            .to_bytes();
        for i in 0..GROUP_POLICY_LEN {
            let mut bad = bytes;
            bad[i] ^= 0x01;
            let parsed = SignedGroupPolicy::from_bytes(&bad);
            let ok = parsed.map(|p| p.verify().is_ok()).unwrap_or(false);
            assert!(!ok, "byte {i} tamper accepted");
        }
    }

    #[test]
    fn out_of_bounds_retention_rejected() {
        let admin = Identity::generate();
        assert_eq!(
            sign_group_policy(&admin, GROUP, 1, Duration::from_secs(DAY - 1)).unwrap_err(),
            Error::PolicyOutOfRange
        );
    }

    #[test]
    fn version_zero_rejected() {
        let admin = Identity::generate();
        assert_eq!(
            sign_group_policy(&admin, GROUP, 0, Duration::from_secs(90 * DAY)).unwrap_err(),
            Error::Malformed
        );
    }

    #[test]
    fn wrong_length_rejected() {
        assert_eq!(SignedGroupPolicy::from_bytes(&[0; 10]).unwrap_err(), Error::Malformed);
    }
}

const ROSTER_CONTEXT: &[u8] = b"p2p-core 2026 roster v1";
pub const MAX_GROUP_MEMBERS: usize = 256;

/// A group's member list, signed by its admin. Versions must increase, which blocks
/// rollback to an old membership.
#[derive(Clone, Debug)]
pub struct SignedRoster {
    pub group: [u8; 16],
    pub version: u64,
    pub members: Vec<PublicIdentity>,
    pub admin: VerifyingKey,
    pub signature: Signature,
}

fn roster_signing_bytes(group: &[u8; 16], version: u64, members: &[PublicIdentity], admin: &VerifyingKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(ROSTER_CONTEXT.len() + 26 + 64 * members.len() + 32);
    out.extend_from_slice(ROSTER_CONTEXT);
    out.extend_from_slice(group);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    for m in members {
        out.extend_from_slice(&m.to_bytes());
    }
    out.extend_from_slice(admin.as_bytes());
    out
}

/// Creates and signs a roster. Rejects version 0, empty or oversized lists, and duplicates.
pub fn sign_roster(
    admin: &Identity,
    group: [u8; 16],
    version: u64,
    members: Vec<PublicIdentity>,
) -> Result<SignedRoster, Error> {
    let admin_key = admin.public().signing;
    let signature = admin.sign(&roster_signing_bytes(&group, version, &members, &admin_key));
    let signed = SignedRoster { group, version, members, admin: admin_key, signature };
    signed.verify()?;
    Ok(signed)
}

impl SignedRoster {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(26 + 64 * self.members.len() + 32 + 64);
        out.extend_from_slice(&self.group);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&(self.members.len() as u16).to_le_bytes());
        for m in &self.members {
            out.extend_from_slice(&m.to_bytes());
        }
        out.extend_from_slice(self.admin.as_bytes());
        out.extend_from_slice(&self.signature.to_bytes());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        if b.len() < 26 + 32 + 64 {
            return Err(Error::Malformed);
        }
        let group: [u8; 16] = b[..16].try_into().map_err(|_| Error::Malformed)?;
        let version = u64::from_le_bytes(b[16..24].try_into().map_err(|_| Error::Malformed)?);
        let count = u16::from_le_bytes([b[24], b[25]]) as usize;
        if count == 0 || count > MAX_GROUP_MEMBERS {
            return Err(Error::Malformed);
        }
        let members_end = 26 + 64 * count;
        if b.len() != members_end + 32 + 64 {
            return Err(Error::Malformed);
        }
        let mut members = Vec::with_capacity(count);
        for i in 0..count {
            let start = 26 + 64 * i;
            members.push(PublicIdentity::from_bytes(&b[start..start + 64]).ok_or(Error::Malformed)?);
        }
        let admin_bytes: [u8; 32] = b[members_end..members_end + 32].try_into().map_err(|_| Error::Malformed)?;
        let admin = VerifyingKey::from_bytes(&admin_bytes).map_err(|_| Error::Malformed)?;
        let sig: [u8; 64] = b[members_end + 32..].try_into().map_err(|_| Error::Malformed)?;
        Ok(Self { group, version, members, admin, signature: Signature::from_bytes(&sig) })
    }

    pub fn verify(&self) -> Result<(), Error> {
        if self.version == 0 || self.members.is_empty() || self.members.len() > MAX_GROUP_MEMBERS {
            return Err(Error::Malformed);
        }
        for (i, m) in self.members.iter().enumerate() {
            if self.members[..i].contains(m) {
                return Err(Error::Malformed);
            }
        }
        self.admin
            .verify(&roster_signing_bytes(&self.group, self.version, &self.members, &self.admin), &self.signature)
            .map_err(|_| Error::BadSignature)
    }
}

#[cfg(test)]
mod roster_tests {
    use super::*;

    const G: [u8; 16] = [0x33; 16];

    fn members(n: usize) -> Vec<PublicIdentity> {
        (0..n).map(|_| Identity::generate().public()).collect()
    }

    #[test]
    fn roster_roundtrip_and_verify() {
        let admin = Identity::generate();
        let signed = sign_roster(&admin, G, 1, members(3)).unwrap();
        let back = SignedRoster::from_bytes(&signed.to_bytes()).unwrap();
        assert_eq!(back.members, signed.members);
        assert!(back.verify().is_ok());
    }

    #[test]
    fn tampered_roster_fails() {
        let admin = Identity::generate();
        let bytes = sign_roster(&admin, G, 1, members(2)).unwrap().to_bytes();
        let mut bad = bytes.clone();
        bad[16] ^= 2; // version 1 becomes 3, which is valid, so only the signature can catch it
        let parsed = SignedRoster::from_bytes(&bad).unwrap();
        assert_eq!(parsed.verify(), Err(Error::BadSignature));
    }

    #[test]
    fn duplicate_or_empty_or_version_zero_rejected() {
        let admin = Identity::generate();
        let m = members(1);
        let dup = vec![m[0].clone(), m[0].clone()];
        assert_eq!(sign_roster(&admin, G, 1, dup).unwrap_err(), Error::Malformed);
        assert_eq!(sign_roster(&admin, G, 1, vec![]).unwrap_err(), Error::Malformed);
        assert_eq!(sign_roster(&admin, G, 0, m).unwrap_err(), Error::Malformed);
    }
}
