use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::{ADDITIONAL_PRIMARY_RESOURCE_PREFIX, ApiDocument, PageMeta};

/// A serializer row carries its identity and expanded relations separately
/// from its JSON fields. Plain JSON fields are opaque to sideloading.
#[derive(Clone, Debug)]
pub struct RenderedRow {
    pub(crate) resource_type: String,
    pub(crate) id: Option<Value>,
    pub(crate) embed: bool,
    pub fields: Map<String, Value>,
    pub(crate) relations: Vec<(String, RenderedRelation)>,
}

#[derive(Clone, Debug)]
pub enum RenderedRelation {
    One(Option<RenderedRow>),
    Many(Vec<RenderedRow>),
}

impl RenderedRow {
    #[must_use]
    pub fn new(resource_type: impl Into<String>, id: Option<Value>) -> Self {
        Self {
            resource_type: resource_type.into(),
            id,
            embed: false,
            fields: Map::new(),
            relations: Vec::new(),
        }
    }

    #[must_use]
    pub fn embedded(mut self) -> Self {
        self.embed = true;
        self
    }

    pub fn insert_relation(&mut self, name: String, relation: RenderedRelation) {
        // Keep field order and relation presence available during link generation.
        let present = match &relation {
            RenderedRelation::One(row) => row.is_some(),
            RenderedRelation::Many(rows) => !rows.is_empty(),
        };
        self.fields.insert(name.clone(), Value::Bool(present));
        self.relations.push((name, relation));
    }
}

type BucketRows = Vec<(Value, Map<String, Value>)>;

/// Finish typed serializer rows and assemble Dynamic REST sideload buckets.
pub struct RowRenderer<'a> {
    primary_plural: &'a str,
    debug: bool,
    sideloading: bool,
    buckets: Vec<(String, BucketRows)>,
    seen: BTreeMap<String, BTreeSet<String>>,
}

impl<'a> RowRenderer<'a> {
    #[must_use]
    pub fn new(primary_plural: &'a str, debug: bool, sideloading: bool) -> Self {
        Self {
            primary_plural,
            debug,
            sideloading,
            buckets: Vec::new(),
            seen: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn one(mut self, name: impl Into<String>, row: RenderedRow) -> ApiDocument {
        let value = self.render(row, 0);
        self.finish(ApiDocument::one(name, value))
    }

    #[must_use]
    pub fn many(mut self, rows: Vec<RenderedRow>, page: Option<PageMeta>) -> ApiDocument {
        let values = rows.into_iter().map(|row| self.render(row, 0)).collect();
        let primary = match page {
            Some(page) => ApiDocument::many(self.primary_plural, values, page),
            None => ApiDocument::many_unpaged(self.primary_plural, values),
        };
        self.finish(primary)
    }

    fn finish(self, mut primary: ApiDocument) -> ApiDocument {
        let resources = std::mem::take(&mut primary.resources);
        // The wire document orders sideloads before the primary envelope.
        for (name, rows) in self.buckets {
            primary.sideload(
                name,
                rows.into_iter()
                    .map(|(_, row)| Value::Object(row))
                    .collect(),
            );
        }
        primary.resources.extend(resources);
        primary.rendered()
    }

    fn render(&mut self, row: RenderedRow, depth: usize) -> Value {
        let RenderedRow {
            mut fields,
            relations,
            resource_type,
            id,
            embed,
        } = row;
        for (name, relation) in relations {
            let value = match relation {
                RenderedRelation::One(row) => {
                    row.map_or(Value::Null, |row| self.render(row, depth + 1))
                }
                RenderedRelation::Many(rows) => Value::Array(
                    rows.into_iter()
                        .map(|row| self.render(row, depth + 1))
                        .collect(),
                ),
            };
            fields.insert(name, value);
        }
        let Some(id) = id else {
            return Value::Object(fields);
        };
        if self.debug {
            fields.insert("_meta".into(), json!({"id": &id, "type": &resource_type}));
        }
        if !self.sideloading || embed {
            return Value::Object(fields);
        }

        let first = self
            .seen
            .entry(resource_type.clone())
            .or_default()
            .insert(id.to_string());
        if depth == 0 {
            return Value::Object(fields);
        }
        let bucket_name = if resource_type == self.primary_plural {
            format!("{ADDITIONAL_PRIMARY_RESOURCE_PREFIX}{resource_type}")
        } else {
            resource_type
        };
        if first {
            self.bucket_mut(bucket_name).push((id.clone(), fields));
        } else if let Some((_, rows)) = self
            .buckets
            .iter_mut()
            .find(|(name, _)| name == &bucket_name)
            && let Some((_, existing)) = rows.iter_mut().find(|(existing, _)| existing == &id)
        {
            existing.extend(fields);
        }
        id
    }

    fn bucket_mut(&mut self, name: String) -> &mut BucketRows {
        let index = if let Some(index) = self.buckets.iter().position(|(bucket, _)| bucket == &name)
        {
            index
        } else {
            self.buckets.push((name, Vec::new()));
            self.buckets.len() - 1
        };
        &mut self.buckets[index].1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(resource_type: &str, id: i64, fields: Value) -> RenderedRow {
        let Value::Object(fields) = fields else {
            panic!("fixture fields must be an object");
        };
        let mut row = RenderedRow::new(resource_type, Some(json!(id)));
        row.fields = fields;
        row
    }

    #[test]
    fn renders_known_rows_and_preserves_ordinary_json_in_both_debug_modes() {
        let payload = json!([
            {"_meta": 3},
            {"_meta": {"id": 27, "type": "groups", "__dynamic_rust_identity": true, "extra": 1}},
            {"location": {"_meta": {"id": 99, "type": "locations"}}}
        ]);
        let mut user = row("users", 7, json!({"payload": &payload}));
        let mut location = row("locations", 1, json!({"name": "Kampala"})).embedded();
        location.insert_relation(
            "country".into(),
            RenderedRelation::One(Some(row("countries", 2, json!({"name": "Uganda"})))),
        );
        user.insert_relation("location".into(), RenderedRelation::One(Some(location)));
        user.insert_relation(
            "groups".into(),
            RenderedRelation::Many(vec![row("groups", 3, json!({"name": "Admin"}))]),
        );

        for debug in [false, true] {
            for sideloading in [false, true] {
                let document =
                    RowRenderer::new("users", debug, sideloading).one("user", user.clone());
                if sideloading {
                    assert_eq!(
                        document
                            .resources
                            .keys()
                            .map(String::as_str)
                            .collect::<Vec<_>>(),
                        ["countries", "groups", "user"]
                    );
                }
                let wire = serde_json::to_value(document).unwrap();
                assert_eq!(wire["user"]["payload"], payload);
                assert_eq!(wire["user"]["location"]["name"], "Kampala");
                let country = if sideloading {
                    assert_eq!(wire["user"]["location"]["country"], 2);
                    assert_eq!(wire["user"]["groups"], json!([3]));
                    assert_eq!(wire["groups"].as_array().unwrap().len(), 1);
                    &wire["countries"][0]
                } else {
                    assert_eq!(wire["user"]["groups"][0]["name"], "Admin");
                    &wire["user"]["location"]["country"]
                };
                assert_eq!(country["name"], "Uganda");
                for (row, id, resource_type) in [
                    (&wire["user"], 7, "users"),
                    (&wire["user"]["location"], 1, "locations"),
                    (country, 2, "countries"),
                    (
                        if sideloading {
                            &wire["groups"][0]
                        } else {
                            &wire["user"]["groups"][0]
                        },
                        3,
                        "groups",
                    ),
                ] {
                    if debug {
                        assert_eq!(row["_meta"], json!({"id": id, "type": resource_type}));
                    } else {
                        assert!(row.get("_meta").is_none());
                    }
                }
            }
        }
    }

    #[test]
    fn deduplicates_related_primary_rows_and_merges_fields_without_debug_metadata() {
        let mut first = row("users", 1, json!({}));
        first.insert_relation(
            "manager".into(),
            RenderedRelation::One(Some(row("users", 7, json!({"name": "Amina"})))),
        );
        let mut second = row("users", 2, json!({}));
        second.insert_relation(
            "manager".into(),
            RenderedRelation::One(Some(row("users", 7, json!({"email": "amina@example.com"})))),
        );
        let document = RowRenderer::new("users", false, true).many(vec![first, second], None);
        assert_eq!(
            serde_json::to_value(document).unwrap(),
            json!({
                "+users": [{"name": "Amina", "email": "amina@example.com"}],
                "users": [{"manager": 7}, {"manager": 7}]
            })
        );
    }
}
