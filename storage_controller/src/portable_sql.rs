//! SQL types for columns whose physical type is decided by the database.
//!
//! `storage_controller` runs the same Diesel query code against two backends that
//! disagree about the physical type of a few columns:
//!
//! | column                                   | PostgreSQL  | GaussDB  |
//! |------------------------------------------|-------------|----------|
//! | `timelines.start_lsn`                    | `pg_lsn`    | `BIGINT` |
//! | `tenant_key_mapping.neon_tenant_id`      | `bytea` [^1]| `UUID`   |
//! | `key_access_audit.neon_tenant_id`        | `bytea` [^1]| `UUID`   |
//!
//! [^1]: `uuid` on databases created after the `2026-08-21-000001_lakebase_keys`
//!       definition change, `bytea` on databases upgraded from an older schema.
//!       Both physical types are accepted here; see below.
//!
//! Diesel declares the OID of every bind parameter, and the server rejects a
//! mismatch before the statement runs (`42804`, e.g. *column "start_lsn" is of
//! type pg_lsn but expression is of type bigint*). One declare-side OID per
//! column therefore cannot serve both backends.
//!
//! These types declare **no** OID at all (`oid = 0`, `array_oid = 0`). Diesel
//! then puts `0` in `Parse` — the protocol's "unspecified" marker — and the
//! server infers the parameter type from the target column, returning the
//! resolved OIDs in `ParameterDescription`. That works on both backends and
//! needs no runtime branch on `DbKind`:
//!
//! * `Serialize` side: `0` maps to no known `Type`, so no `WrongType` check can
//!   reject the value; the payload is written verbatim. It is byte-identical for
//!   both candidate types (`pg_lsn`/`BIGINT` are 8 bytes, `uuid`/`bytea` are the
//!   same 16 bytes), hence a single `ToSql` body serves both.
//! * `Deserialize` side: the row metadata carries the *actual* column OID, so it
//!   is never `0` and is never inspected here — these impls only look at the
//!   bytes. Do not call `PgValue::get_oid()` from them.
//!
//! Invariants for callers:
//!
//! * Never parse the textual form of an LSN. PostgreSQL renders `pg_lsn` as
//!   `0/1A2B3C4`, GaussDB renders `BIGINT` as a decimal number; always go through
//!   `Lsn`/`LsnWrapper`.
//! * These types implement no `PgHasArrayType`, so `Array<PortableLsn>` /
//!   `Array<PortableUuid>` do not compile. Add one only together with a test on
//!   both backends.
//!
//! The column types in `schema.rs` are pinned to these manually; `diesel
//! print-schema` does not know about them and would revert the change.

use std::io::prelude::*;

use diesel::deserialize::{self, FromSql, FromSqlRow};
use diesel::expression::AsExpression;
use diesel::pg::{Pg, PgValue};
use diesel::query_builder::QueryId;
use diesel::serialize::{self, IsNull, Output, ToSql};
use diesel::sql_types::SqlType;

use utils::lsn::Lsn;
use uuid::Uuid;

use crate::persistence::LsnWrapper;

/// `pg_lsn` on PostgreSQL, `BIGINT` on GaussDB.
#[derive(SqlType)]
#[diesel(postgres_type(oid = 0, array_oid = 0))]
pub struct PortableLsn;

impl QueryId for PortableLsn {
    type QueryId = PortableLsn;
    const HAS_STATIC_QUERY_ID: bool = true;
}

/// `uuid` or `bytea` on PostgreSQL, `UUID` on GaussDB.
#[derive(SqlType)]
#[diesel(postgres_type(oid = 0, array_oid = 0))]
pub struct PortableUuid;

impl QueryId for PortableUuid {
    type QueryId = PortableUuid;
    const HAS_STATIC_QUERY_ID: bool = true;
}

/// `pg_lsn`/`BIGINT` wire form: 8 bytes, big endian, unsigned.
///
/// Split out of the `FromSql` impl so it can be tested without a connection.
fn lsn_from_wire(bytes: &[u8]) -> deserialize::Result<Lsn> {
    let raw = <[u8; 8]>::try_from(bytes)
        .map_err(|_| format!("expected 8 bytes for an LSN, got {}", bytes.len()))?;
    let raw = i64::from_be_bytes(raw);
    let raw = u64::try_from(raw).map_err(|_| "Negative LSN in database")?;
    Ok(Lsn(raw))
}

fn lsn_to_wire(lsn: Lsn) -> std::result::Result<[u8; 8], Box<dyn std::error::Error + Send + Sync>> {
    let raw = i64::try_from(lsn.0).map_err(|_| "LSN exceeds i64 range")?;
    Ok(raw.to_be_bytes())
}

impl FromSql<PortableLsn, Pg> for LsnWrapper {
    fn from_sql(bytes: PgValue<'_>) -> deserialize::Result<Self> {
        Ok(LsnWrapper(lsn_from_wire(bytes.as_bytes())?))
    }
}

impl ToSql<PortableLsn, Pg> for LsnWrapper {
    fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, Pg>) -> serialize::Result {
        out.write_all(&lsn_to_wire(self.0)?)
            .map(|_| IsNull::No)
            .map_err(Into::into)
    }
}

/// The Rust type of `tenant_key_mapping.neon_tenant_id` and
/// `key_access_audit.neon_tenant_id`.
///
/// A newtype is unavoidable here: `impl AsExpression<PortableUuid> for uuid::Uuid`
/// is rejected by the coherence rules (both the trait and `Uuid` are foreign), so the
/// column type has to introduce a local type. Only the Diesel boundary sees it —
/// `From`/`Into` convert to and from `Uuid` at the few query sites, and the rest of
/// the service keeps using `Uuid`.
#[derive(AsExpression, FromSqlRow, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[diesel(sql_type = PortableUuid)]
pub struct NeonTenantId(pub Uuid);

impl From<Uuid> for NeonTenantId {
    fn from(value: Uuid) -> Self {
        Self(value)
    }
}

impl From<NeonTenantId> for Uuid {
    fn from(value: NeonTenantId) -> Self {
        value.0
    }
}

impl FromSql<PortableUuid, Pg> for NeonTenantId {
    fn from_sql(value: PgValue<'_>) -> deserialize::Result<Self> {
        // Binary form on both backends; `bytea` is the same 16 raw bytes.
        uuid::Uuid::from_slice(value.as_bytes())
            .map(Self)
            .map_err(Into::into)
    }
}

impl ToSql<PortableUuid, Pg> for NeonTenantId {
    fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, Pg>) -> serialize::Result {
        out.write_all(self.0.as_bytes())
            .map(|_| IsNull::No)
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsn_wire_is_big_endian_and_roundtrips() {
        for raw in [0u64, 1, 0x1A2B3C4, 0x16B_0000_0000, u64::MAX >> 1] {
            let bytes = lsn_to_wire(Lsn(raw)).unwrap();
            assert_eq!(bytes, raw.to_be_bytes());
            assert_eq!(lsn_from_wire(&bytes).unwrap().0, raw);
        }
    }

    #[test]
    fn lsn_accepts_negative_i64_bit_patterns_only_up_to_i64_max() {
        // A `pg_lsn` never exceeds i64 range: the top bit is reserved.
        assert!(lsn_to_wire(Lsn(i64::MAX as u64)).is_ok());
        let err = lsn_to_wire(Lsn(u64::MAX)).unwrap_err().to_string();
        assert!(err.contains("LSN exceeds i64 range"), "{err}");

        // Reading a "negative" bigint back is a data corruption signal.
        let err = lsn_from_wire(&(-1i64).to_be_bytes())
            .unwrap_err()
            .to_string();
        assert!(err.contains("Negative LSN"), "{err}");
    }

    #[test]
    fn lsn_rejects_wrong_width() {
        for len in [0usize, 4, 9, 16] {
            let bytes = vec![0u8; len];
            let err = lsn_from_wire(&bytes).unwrap_err().to_string();
            assert!(err.contains("expected 8 bytes"), "{err}");
        }
    }

    #[test]
    fn neon_tenant_id_converts_to_and_from_uuid() {
        let uuid = uuid::Uuid::from_bytes([0x5au8; 16]);
        // The query sites convert one way to bind and the other way to read back.
        let tenant_id = NeonTenantId::from(uuid);
        assert_eq!(tenant_id.0, uuid);
        let back: uuid::Uuid = tenant_id.into();
        assert_eq!(back, uuid);
    }

    #[test]
    fn uuid_wire_is_the_16_byte_binary_form() {
        let uuid = uuid::Uuid::from_bytes([0xabu8; 16]);
        // `ToSql` writes `as_bytes()`; feeding those bytes back must round-trip.
        let back = uuid::Uuid::from_slice(uuid.as_bytes()).unwrap();
        assert_eq!(back, uuid);

        // The hyphenated text form must NOT be accepted: `bytea`/`uuid` binary
        // wire format is 16 bytes, and a 36-byte value would mean we accidentally
        // serialized something else.
        let text = uuid.hyphenated().to_string();
        assert!(uuid::Uuid::from_slice(text.as_bytes()).is_err());
    }

    #[test]
    fn portable_types_have_static_query_ids() {
        // `Bound<ST, T>: QueryId` requires `ST: QueryId`; the `SqlType` derive
        // does not emit it, so these two hand-written impls must stay.
        assert!(<PortableLsn as QueryId>::HAS_STATIC_QUERY_ID);
        assert!(<PortableUuid as QueryId>::HAS_STATIC_QUERY_ID);
    }
}
