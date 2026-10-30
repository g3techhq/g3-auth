//! Record ids that cost the browser nothing.
//!
//! SurrealDB's `RecordId` key can be an array or object holding any SurrealDB
//! `Value`. Deserializing one therefore compiles in `Value`'s whole
//! deserializer, which builds regexes (`Value::Regex`) and parses geometry,
//! and its `PartialEq`, `Hash`, `Ord` and `Clone` bring in `Value`'s too. An
//! app whose row types hold ids pays for all of it in its wasm: about a
//! megabyte before compression, measured in media-mancer.
//!
//! [`client::RecordId`] reads and writes the same serde shape but only models
//! the keys apps create: strings, numbers and UUIDs. A key it does not model
//! fails to deserialize rather than being misread. The crate root exports it
//! as `g3_auth::RecordId` when the `server` feature is off, and SurrealDB's own
//! `RecordId` when it is on, so shared code names one type and row types keep
//! `derive(SurrealValue)`.
//!
//! The client types offer a subset of SurrealDB's API and nothing beyond it:
//! anything that compiles against them compiles against the server's types.

/// The browser and native-app copy of SurrealDB's record id types.
pub mod client {
    use serde::{Deserialize, Serialize};
    use surrealdb_types::{Error, Kind, SqlFormat, SurrealValue, ToSql, Uuid, Value};

    /// A table name, with the serde shape of `surrealdb_types::Table`.
    #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
    pub struct Table(String);

    impl Table {
        /// The table name.
        pub fn as_str(&self) -> &str {
            &self.0
        }
    }

    impl std::ops::Deref for Table {
        type Target = String;

        fn deref(&self) -> &String {
            &self.0
        }
    }

    impl std::fmt::Display for Table {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl From<&str> for Table {
        fn from(name: &str) -> Self {
            Self(name.to_owned())
        }
    }

    impl From<String> for Table {
        fn from(name: String) -> Self {
            Self(name)
        }
    }

    impl From<Table> for String {
        fn from(table: Table) -> Self {
            table.0
        }
    }

    impl ToSql for Table {
        fn fmt_sql(&self, f: &mut String, fmt: SqlFormat) {
            surrealdb_types::Table::from(self.0.as_str()).fmt_sql(f, fmt);
        }
    }

    /// The key kinds of `surrealdb_types::RecordIdKey` that apps create.
    ///
    /// Variant names match SurrealDB's, which is what keeps the serde shape
    /// the same. `non_exhaustive` so a `match` in app code keeps the catch-all
    /// arm it needs on the server, where the full enum applies.
    #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
    #[non_exhaustive]
    pub enum RecordIdKey {
        /// A numeric key.
        Number(i64),
        /// A string key; SurrealDB's generated ids are strings.
        String(String),
        /// A UUID key.
        Uuid(Uuid),
    }

    impl From<i64> for RecordIdKey {
        fn from(key: i64) -> Self {
            Self::Number(key)
        }
    }

    impl From<String> for RecordIdKey {
        fn from(key: String) -> Self {
            Self::String(key)
        }
    }

    impl From<&str> for RecordIdKey {
        fn from(key: &str) -> Self {
            Self::String(key.to_owned())
        }
    }

    impl From<Uuid> for RecordIdKey {
        fn from(key: Uuid) -> Self {
            Self::Uuid(key)
        }
    }

    impl From<RecordIdKey> for surrealdb_types::RecordIdKey {
        fn from(key: RecordIdKey) -> Self {
            match key {
                RecordIdKey::Number(n) => Self::Number(n),
                RecordIdKey::String(s) => Self::String(s),
                RecordIdKey::Uuid(u) => Self::Uuid(u),
            }
        }
    }

    impl TryFrom<surrealdb_types::RecordIdKey> for RecordIdKey {
        type Error = Error;

        fn try_from(key: surrealdb_types::RecordIdKey) -> Result<Self, Error> {
            match key {
                surrealdb_types::RecordIdKey::Number(n) => Ok(Self::Number(n)),
                surrealdb_types::RecordIdKey::String(s) => Ok(Self::String(s)),
                surrealdb_types::RecordIdKey::Uuid(u) => Ok(Self::Uuid(u)),
                other => Err(Error::internal(format!(
                    "record id key {} is not a string, number or UUID",
                    other.to_sql()
                ))),
            }
        }
    }

    impl ToSql for RecordIdKey {
        fn fmt_sql(&self, f: &mut String, fmt: SqlFormat) {
            surrealdb_types::RecordIdKey::from(self.clone()).fmt_sql(f, fmt);
        }
    }

    // The client never converts rows to database values, so these bodies drop
    // out of the wasm. They delegate to SurrealDB's types so they stay correct
    // wherever they do run.
    impl SurrealValue for RecordIdKey {
        fn kind_of() -> Kind {
            surrealdb_types::RecordIdKey::kind_of()
        }

        fn is_value(value: &Value) -> bool {
            surrealdb_types::RecordIdKey::is_value(value)
        }

        fn into_value(self) -> Value {
            surrealdb_types::RecordIdKey::from(self).into_value()
        }

        fn from_value(value: Value) -> Result<Self, Error> {
            surrealdb_types::RecordIdKey::from_value(value)?.try_into()
        }
    }

    /// A record id, with the serde shape of `surrealdb_types::RecordId`.
    #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
    pub struct RecordId {
        /// The table the record lives in.
        pub table: Table,
        /// The record's key within its table.
        pub key: RecordIdKey,
    }

    impl RecordId {
        /// Creates a record id from a table and a key.
        pub fn new(table: impl Into<Table>, key: impl Into<RecordIdKey>) -> Self {
            Self {
                table: table.into(),
                key: key.into(),
            }
        }
    }

    impl From<RecordId> for surrealdb_types::RecordId {
        fn from(id: RecordId) -> Self {
            Self::new(
                String::from(id.table),
                surrealdb_types::RecordIdKey::from(id.key),
            )
        }
    }

    impl TryFrom<surrealdb_types::RecordId> for RecordId {
        type Error = Error;

        fn try_from(id: surrealdb_types::RecordId) -> Result<Self, Error> {
            Ok(Self {
                table: Table(id.table.as_str().to_owned()),
                key: id.key.try_into()?,
            })
        }
    }

    impl ToSql for RecordId {
        fn fmt_sql(&self, f: &mut String, fmt: SqlFormat) {
            surrealdb_types::RecordId::from(self.clone()).fmt_sql(f, fmt);
        }
    }

    impl SurrealValue for RecordId {
        fn kind_of() -> Kind {
            surrealdb_types::RecordId::kind_of()
        }

        fn is_value(value: &Value) -> bool {
            surrealdb_types::RecordId::is_value(value)
        }

        fn into_value(self) -> Value {
            surrealdb_types::RecordId::from(self).into_value()
        }

        fn from_value(value: Value) -> Result<Self, Error> {
            surrealdb_types::RecordId::from_value(value)?.try_into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::client;
    use surrealdb_types::{
        Array, RecordId, RecordIdKey, RecordIdKeyRange, SurrealValue, ToSql, Uuid, Value,
    };

    fn cbor<T: serde::Serialize>(value: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        ciborium::into_writer(value, &mut bytes).unwrap();
        bytes
    }

    fn uuid() -> Uuid {
        Uuid::from(uuid::Uuid::from_u128(
            0x1234_5678_9abc_def0_1234_5678_9abc_def0,
        ))
    }

    fn supported_ids() -> Vec<RecordId> {
        vec![
            RecordId::new("user", "alice"),
            RecordId::new("media", "tmdb_movie_603"),
            RecordId::new("rating", "0a1b2c3d4e5f6g7h8i9j"),
            RecordId::new("count", 42i64),
            RecordId::new("count", -7i64),
            RecordId::new("session", uuid()),
            RecordId::new("odd table", "spaces, ⟨brackets⟩ and \"quotes\""),
        ]
    }

    /// Server functions answer in JSON: the client copy must read exactly
    /// what the server writes, and write exactly what the server reads.
    #[test]
    fn json_matches_surrealdb_both_ways() {
        for server in supported_ids() {
            let json = serde_json::to_string(&server).unwrap();
            let client: client::RecordId = serde_json::from_str(&json).unwrap();
            assert_eq!(serde_json::to_string(&client).unwrap(), json);
            let back: RecordId = serde_json::from_str(&json).unwrap();
            assert_eq!(back, server);
            assert_eq!(RecordId::from(client), server);
        }
    }

    /// Fullstack hydration data is CBOR.
    #[test]
    fn cbor_matches_surrealdb_both_ways() {
        for server in supported_ids() {
            let bytes = cbor(&server);
            let client: client::RecordId = ciborium::from_reader(bytes.as_slice()).unwrap();
            assert_eq!(cbor(&client), bytes);
            let back: RecordId = ciborium::from_reader(cbor(&client).as_slice()).unwrap();
            assert_eq!(back, server);
        }
    }

    #[test]
    fn sql_matches_surrealdb() {
        for server in supported_ids() {
            let client = client::RecordId::try_from(server.clone()).unwrap();
            assert_eq!(client.to_sql(), server.to_sql());
            assert_eq!(client.key.to_sql(), server.key.to_sql());
            assert_eq!(client.table.to_sql(), server.table.to_sql());
        }
    }

    #[test]
    fn surreal_value_round_trips() {
        for server in supported_ids() {
            let client = client::RecordId::try_from(server.clone()).unwrap();
            assert_eq!(client.clone().into_value(), server.clone().into_value());
            let from_value = client::RecordId::from_value(server.into_value()).unwrap();
            assert_eq!(from_value, client);
        }
    }

    /// A key the copy does not model must fail, never decode as something else.
    #[test]
    fn unsupported_keys_are_rejected() {
        let array = RecordId::new("x", Array::from(vec![Value::from_t(1i64)]));
        let json = serde_json::to_string(&array).unwrap();
        assert!(serde_json::from_str::<client::RecordId>(&json).is_err());
        assert!(ciborium::from_reader::<client::RecordId, _>(cbor(&array).as_slice()).is_err());
        assert!(client::RecordId::try_from(array.clone()).is_err());
        assert!(client::RecordId::from_value(array.into_value()).is_err());
    }

    /// Breaks the build when a `surrealdb-types` upgrade adds a key kind, so
    /// the copy is reviewed instead of silently drifting. Covered kinds must
    /// convert; the rest must be rejected.
    #[test]
    fn every_surrealdb_key_kind_is_accounted_for() {
        let keys = [
            RecordIdKey::Number(1),
            RecordIdKey::String("a".into()),
            RecordIdKey::Uuid(uuid()),
            RecordIdKey::Array(Array::new()),
            RecordIdKey::Object(Default::default()),
            RecordIdKey::Range(Box::new(RecordIdKeyRange {
                start: std::ops::Bound::Unbounded,
                end: std::ops::Bound::Unbounded,
            })),
        ];
        for key in keys {
            let supported = match &key {
                RecordIdKey::Number(_) | RecordIdKey::String(_) | RecordIdKey::Uuid(_) => true,
                RecordIdKey::Array(_) | RecordIdKey::Object(_) | RecordIdKey::Range(_) => false,
            };
            assert_eq!(client::RecordIdKey::try_from(key).is_ok(), supported);
        }
    }
}
