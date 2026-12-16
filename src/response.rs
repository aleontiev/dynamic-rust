use serde::{Deserialize, Serialize, Serializer, ser::SerializeMap};
use serde_json::{Map, Value};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PageMeta {
    pub page: Value,
    pub per_page: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_results: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_pages: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub more_pages: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Value>,
}

impl PageMeta {
    #[must_use]
    pub fn new(page: u32, per_page: u32, total_results: u64) -> Self {
        let total_pages = total_results
            .div_ceil(u64::from(per_page))
            .max(1)
            .try_into()
            .unwrap_or(u32::MAX);
        Self {
            page: Value::from(page),
            per_page,
            total_results: Some(total_results),
            total_pages: Some(total_pages),
            more_pages: None,
            cursor: None,
        }
    }

    #[must_use]
    pub fn without_count(page: u32, per_page: u32, more_pages: bool) -> Self {
        Self {
            page: Value::from(page),
            per_page,
            total_results: None,
            total_pages: None,
            more_pages: Some(more_pages),
            cursor: None,
        }
    }

    #[must_use]
    pub fn cursor(
        page: String,
        per_page: u32,
        total_results: Option<u64>,
        more_pages: Option<bool>,
        cursor: Option<String>,
    ) -> Self {
        let total_pages = total_results.map(|total| {
            total
                .div_ceil(u64::from(per_page))
                .max(1)
                .try_into()
                .unwrap_or(u32::MAX)
        });
        Self {
            page: Value::String(page),
            per_page,
            total_results,
            total_pages,
            more_pages,
            cursor: Some(cursor.map_or(Value::Null, Value::String)),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct ApiDocument {
    pub resources: Map<String, Value>,
    pub meta: Option<Value>,
    // Runtime trust decision. Deserializing a document never enables this.
    #[serde(skip)]
    rendered: bool,
}

impl Serialize for ApiDocument {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if !self.rendered {
            let mut wire = self
                .resources
                .iter()
                .map(|(name, value)| (name.as_str(), crate::sanitize(value)))
                .collect::<std::collections::BTreeMap<_, _>>();
            if let Some(meta) = &self.meta {
                wire.insert("meta", crate::sanitize(meta));
            }
            return wire.serialize(serializer);
        }
        let mut meta = self.meta.as_ref();
        let extra = usize::from(meta.is_some() && !self.resources.contains_key("meta"));
        let mut wire = serializer.serialize_map(Some(self.resources.len() + extra))?;
        for (name, value) in &self.resources {
            let value = if name == "meta" {
                meta.take().unwrap_or(value)
            } else {
                value
            };
            wire.serialize_entry(name, value)?;
        }
        if let Some(meta) = meta {
            wire.serialize_entry("meta", meta)?;
        }
        wire.end()
    }
}

impl ApiDocument {
    /// Mark a document assembled from already-rendered values. JSON fields
    /// are opaque, so `_meta` keys are preserved. Never use on tagged rows.
    #[must_use]
    pub fn rendered(mut self) -> Self {
        self.rendered = true;
        self
    }

    #[must_use]
    pub fn one(name: impl Into<String>, value: Value) -> Self {
        Self {
            rendered: false,
            resources: Map::from_iter([(name.into(), value)]),
            meta: None,
        }
    }

    #[must_use]
    pub fn many(name: impl Into<String>, values: Vec<Value>, page: PageMeta) -> Self {
        let name = name.into();
        Self {
            rendered: false,
            resources: Map::from_iter([(name.clone(), Value::Array(values))]),
            meta: Some(serde_json::to_value(page).unwrap_or(Value::Null)),
        }
    }

    #[must_use]
    pub fn many_unpaged(name: impl Into<String>, values: Vec<Value>) -> Self {
        Self {
            rendered: false,
            resources: Map::from_iter([(name.into(), Value::Array(values))]),
            meta: None,
        }
    }

    pub fn sideload(&mut self, name: impl Into<String>, values: Vec<Value>) {
        self.resources.insert(name.into(), Value::Array(values));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_page_count() {
        assert_eq!(PageMeta::new(1, 50, 101).total_pages, Some(3));
        assert_eq!(PageMeta::new(1, 50, 0).total_pages, Some(1));
    }

    #[test]
    fn cursor_metadata_preserves_dynamic_rest_wire_types() {
        let meta = PageMeta::cursor(
            "2026-09-11 12:00:00+00:00".into(),
            50,
            None,
            Some(false),
            None,
        );
        assert_eq!(
            serde_json::to_value(meta).expect("serialize cursor metadata"),
            serde_json::json!({
                "page": "2026-09-11 12:00:00+00:00",
                "per_page": 50,
                "more_pages": false,
                "cursor": null
            })
        );
    }

    #[test]
    fn resource_identity_matches_dynamic_rest_wire_shape() {
        let document = ApiDocument::one(
            "user",
            serde_json::json!({"id": 1, "_meta": {"id": 1, "type": "users"}}),
        )
        .rendered();
        assert_eq!(
            serde_json::to_value(document).unwrap(),
            serde_json::json!({"user": {"id": 1, "_meta": {"id": 1, "type": "users"}}})
        );
    }

    #[test]
    fn internal_resource_identity_is_never_serialized() {
        let document = ApiDocument::one(
            "user",
            serde_json::json!({"id": 1, "_meta": {"id": 1, "type": "users"}}),
        );
        assert_eq!(
            serde_json::to_value(document).unwrap(),
            serde_json::json!({"user": {"id": 1}})
        );
    }
}
