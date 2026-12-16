//! Server-declared predicates on a single relationship. These are separate
//! from request filters and role grants. Stores must intersect all three.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// A conjunction of model lookups. The wire form is a map, for example
/// `{"owner__active":true,"created__gte":{"relative_days":-7}}`.
/// An absent or empty map leaves the related rows unrestricted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "BTreeMap<String, Value>")]
pub struct RelationFilter(Vec<RelationPredicate>);

/// An adapter resolves paths against its model schema and binds the values
/// before fetching, counting or paginating rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelationPredicate {
    /// A scalar comparison, optionally across a foreign key path.
    Equal { path: String, value: Value },
    /// Inclusive timestamp lower bound relative to the time of the read.
    Since { field: String, relative_days: i32 },
}

fn predicate(lookup: String, value: Value) -> Result<RelationPredicate, String> {
    if !lookup.split("__").all(|part| {
        part.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }) {
        return Err(format!("Invalid relation filter path: {lookup}"));
    }
    if let Some(field) = lookup.strip_suffix("__gte") {
        let days = value.get("relative_days").and_then(Value::as_i64);
        if !field.contains("__")
            && value.as_object().is_some_and(|map| map.len() == 1)
            && let Some(relative_days) = days.and_then(|n| i32::try_from(n).ok())
        {
            return Ok(RelationPredicate::Since {
                field: field.to_owned(),
                relative_days,
            });
        }
    } else if value.is_boolean() || value.is_string() || value.is_number() {
        return Ok(RelationPredicate::Equal {
            path: lookup,
            value,
        });
    }
    Err(format!("Unsupported relation filter: {lookup}"))
}

impl TryFrom<BTreeMap<String, Value>> for RelationFilter {
    type Error = String;

    fn try_from(map: BTreeMap<String, Value>) -> Result<Self, Self::Error> {
        map.into_iter()
            .map(|(key, value)| predicate(key, value))
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

impl Serialize for RelationFilter {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for condition in &self.0 {
            match condition {
                RelationPredicate::Equal { path, value } => map.serialize_entry(path, value)?,
                RelationPredicate::Since {
                    field,
                    relative_days,
                } => {
                    map.serialize_entry(
                        &format!("{field}__gte"),
                        &serde_json::json!({"relative_days":relative_days}),
                    )?;
                }
            }
        }
        map.end()
    }
}

impl RelationFilter {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterate validated conditions in a stable order for prepared statements.
    #[must_use]
    pub fn predicates(&self) -> &[RelationPredicate] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn relation_filter_round_trip_and_predicates() {
        let spec =
            json!({"owner__active":true,"type":"public","created__gte":{"relative_days":-7}});
        let filter: RelationFilter = serde_json::from_value(spec.clone()).unwrap();
        assert_eq!(serde_json::to_value(&filter).unwrap(), spec);
        assert_eq!(
            filter.predicates(),
            vec![
                RelationPredicate::Since {
                    field: "created".into(),
                    relative_days: -7
                },
                RelationPredicate::Equal {
                    path: "owner__active".into(),
                    value: json!(true)
                },
                RelationPredicate::Equal {
                    path: "type".into(),
                    value: json!("public")
                },
            ]
        );
        assert!(RelationFilter::default().is_empty());
    }

    #[test]
    fn malformed_predicates_are_rejected() {
        for bad in [
            json!({"created__gte":42}),
            json!({"created__gte":{"relative_days":"-7"}}),
            json!({"created__gte":{"relative_days":1,"extra":true}}),
            json!({"active":{"sql":"TRUE"}}),
            json!({"x;":true}),
            json!({"owner____active":true}),
        ] {
            assert!(serde_json::from_value::<RelationFilter>(bad).is_err());
        }
    }
}
