use thiserror::Error;

/// Errors are deliberately coarse. Distinguishing decryption failures in
/// detail gives an attacker an oracle, so callers should treat all open
/// failures the same way.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("unsupported envelope version")]
    UnsupportedVersion,
    #[error("malformed input")]
    Malformed,
    #[error("message too large")]
    TooLarge,
    #[error("non-contributory key exchange")]
    NonContributory,
    #[error("decryption failed")]
    Decrypt,
    #[error("signature verification failed")]
    BadSignature,
    #[error("retention period outside allowed bounds")]
    PolicyOutOfRange,
    #[error("unknown conversation")]
    UnknownConversation,
    #[error("message already stored")]
    DuplicateMessage,
    #[error("operation not authorized")]
    NotAuthorized,
    #[error("policy version is not newer than the current one")]
    StalePolicy,
    #[error("no direct address for this contact and no relay configured")]
    Unreachable,
    #[error("invite has expired")]
    InviteExpired,
    #[error("no secure session with this contact yet")]
    NoSession,
    #[error("storage failure")]
    Storage,
    #[error("transport failure")]
    Transport,
    #[error("peer is not an authorized contact")]
    Unauthorized,
}
