//! UTC timestamps serialized as RFC 3339 with millisecond precision.

use std::{fmt, str::FromStr, time::Duration};

use schemars::{JsonSchema, Schema, json_schema};
use serde::{Deserialize, Serialize};
use time::{
    OffsetDateTime, SignedDuration, UtcDateTime, format_description::well_known::Rfc3339,
    macros::format_description,
};

/// A UTC instant rendered as stable millisecond RFC 3339 text.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Timestamp(UtcDateTime);

impl Timestamp {
    /// The furthest instant this representation can carry.
    pub const MAX: Self = Self(UtcDateTime::MAX);

    /// Current UTC time.
    pub fn now() -> Self {
        Self(UtcDateTime::now())
    }

    /// Advance a deadline without overflowing on operator-supplied delays.
    pub fn saturating_add(self, delta: Duration) -> Self {
        SignedDuration::try_from(delta)
            .map_or(Self::MAX, |delta| Self(self.0.saturating_add(delta)))
    }

    /// Compute an expiry cutoff, clamping an excessive TTL to the earliest instant.
    pub fn saturating_sub(self, delta: Duration) -> Self {
        let delta = SignedDuration::try_from(delta).unwrap_or(SignedDuration::MAX);
        Self(self.0.saturating_sub(delta))
    }

    /// Unix epoch seconds for topic metadata.
    pub fn unix_seconds(self) -> i64 {
        self.0.unix_timestamp()
    }

    /// Build an instant from Unix epoch seconds, as used by `RPL_TOPICWHOTIME`.
    pub fn from_unix_seconds(seconds: i64) -> Option<Self> {
        UtcDateTime::from_unix_timestamp(seconds).ok().map(Self)
    }

    /// Stable millisecond RFC 3339 rendering, as used on the wire.
    pub fn to_rfc3339(self) -> String {
        self.0
            .format(format_description!(
                "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
            ))
            .expect("UTC provides every date and time component")
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_rfc3339())
    }
}

impl FromStr for Timestamp {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        OffsetDateTime::parse(value, &Rfc3339)
            .map_err(|_| "invalid RFC 3339 timestamp")?
            .checked_to_utc()
            .map(Self)
            .ok_or("timestamp outside the UTC range")
    }
}

impl Serialize for Timestamp {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_rfc3339())
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for Timestamp {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Timestamp".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "format": "date-time",
            "description": "UTC instant in RFC 3339 form with millisecond precision.",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wire_form_is_millisecond_rfc3339() {
        let timestamp: Timestamp = "2026-08-17T01:02:03.456Z".parse().expect("parse");
        assert_eq!(timestamp.to_rfc3339(), "2026-08-17T01:02:03.456Z");
        assert_eq!(
            serde_json::to_string(&timestamp).expect("serialize"),
            "\"2026-08-17T01:02:03.456Z\""
        );
    }

    #[test]
    fn submillisecond_precision_is_lost_only_on_the_wire() {
        let instant: Timestamp = "1970-01-01T00:59:59.999999999+01:00"
            .parse()
            .expect("parse");
        assert_eq!(instant.unix_seconds(), -1);
        assert_eq!(instant.to_rfc3339(), "1969-12-31T23:59:59.999Z");
        assert_eq!(
            instant
                .saturating_add(Duration::from_nanos(1))
                .unix_seconds(),
            0
        );
    }

    #[test]
    fn oversized_offer_ttls_clamp_instead_of_panicking() {
        let now = Timestamp::now();
        for ttl in [Duration::from_millis(u64::MAX), Duration::MAX] {
            assert_eq!(now.saturating_sub(ttl), Timestamp(UtcDateTime::MIN));
        }
    }

    #[test]
    fn timestamps_round_trip_through_serde() {
        let original = Timestamp::now();
        let json = serde_json::to_string(&original).expect("serialize");
        let parsed: Timestamp = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.to_rfc3339(), original.to_rfc3339());
    }

    #[test]
    fn ordering_is_chronological_not_lexical() {
        let earlier: Timestamp = "2026-08-17T09:00:00.000Z".parse().expect("parse");
        let later: Timestamp = "2026-08-17T10:00:00.000Z".parse().expect("parse");
        assert!(earlier < later);
        let same_as_earlier: Timestamp = "2026-08-17T11:00:00.000+02:00".parse().expect("parse");
        assert_eq!(same_as_earlier, earlier);
        assert!(same_as_earlier < later);
    }

    #[test]
    fn epoch_seconds_and_rfc3339_are_both_supported_but_distinct() {
        let from_epoch = Timestamp::from_unix_seconds(1_776_000_000).expect("epoch");
        assert_eq!(from_epoch.to_rfc3339(), "2026-04-12T13:20:00.000Z");
        assert!("1776000000".parse::<Timestamp>().is_err());
    }

    #[test]
    fn a_malformed_instant_is_refused() {
        assert!("not a time".parse::<Timestamp>().is_err());
        assert!("2026-08-17T01:02:03Z[UTC]".parse::<Timestamp>().is_err());
        assert!("9999-12-31T23:59:59-01:00".parse::<Timestamp>().is_err());
        assert!(serde_json::from_str::<Timestamp>("\"2026-13-45T99:99:99Z\"").is_err());
    }
}
