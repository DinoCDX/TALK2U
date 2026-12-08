//! Retention policies. Defaults: chats keep messages 30 days, groups 365 days.
//! Custom values must fall between 1 day and 10 years, with whole-second precision.

use crate::error::Error;
use std::time::Duration;

const DAY: u64 = 86_400;
pub const CHAT_DEFAULT_SECS: u64 = 30 * DAY;
pub const GROUP_DEFAULT_SECS: u64 = 365 * DAY;
pub const MIN_SECS: u64 = DAY;
pub const MAX_SECS: u64 = 10 * 365 * DAY;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConversationKind {
    Chat,
    Group,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    secs: u64,
}

impl RetentionPolicy {
    pub fn default_for(kind: ConversationKind) -> Self {
        let secs = match kind {
            ConversationKind::Chat => CHAT_DEFAULT_SECS,
            ConversationKind::Group => GROUP_DEFAULT_SECS,
        };
        Self { secs }
    }

    pub fn custom(retention: Duration) -> Result<Self, Error> {
        let secs = retention.as_secs();
        if retention.subsec_nanos() != 0 || !(MIN_SECS..=MAX_SECS).contains(&secs) {
            return Err(Error::PolicyOutOfRange);
        }
        Ok(Self { secs })
    }

    /// Only for values read back from storage that were validated when written.
    pub(crate) fn from_stored(secs: u64) -> Self {
        Self { secs }
    }

    pub fn retention(&self) -> Duration {
        Duration::from_secs(self.secs)
    }

    /// Unix-seconds expiry for a message stored at `stored_at`. Saturates rather than wrapping.
    pub fn expires_at(&self, stored_at: u64) -> u64 {
        stored_at.saturating_add(self.secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_spec() {
        assert_eq!(RetentionPolicy::default_for(ConversationKind::Chat).retention(), Duration::from_secs(30 * DAY));
        assert_eq!(RetentionPolicy::default_for(ConversationKind::Group).retention(), Duration::from_secs(365 * DAY));
    }

    #[test]
    fn custom_bounds_enforced() {
        assert!(RetentionPolicy::custom(Duration::from_secs(MIN_SECS - 1)).is_err());
        assert!(RetentionPolicy::custom(Duration::from_secs(MAX_SECS + 1)).is_err());
        assert!(RetentionPolicy::custom(Duration::from_millis(1_500)).is_err());
        assert!(RetentionPolicy::custom(Duration::from_secs(7 * DAY)).is_ok());
        assert!(RetentionPolicy::custom(Duration::from_secs(MIN_SECS)).is_ok());
        assert!(RetentionPolicy::custom(Duration::from_secs(MAX_SECS)).is_ok());
    }

    #[test]
    fn expiry_saturates() {
        let p = RetentionPolicy::default_for(ConversationKind::Chat);
        assert_eq!(p.expires_at(u64::MAX - 1), u64::MAX);
    }
}
