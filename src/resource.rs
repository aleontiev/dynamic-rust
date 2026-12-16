use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

use crate::{ApiDocument, ApiError, QueryFeatures, Sort};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Boolean,
    Date,
    DateTime,
    Decimal,
    Duration,
    Email,
    File,
    Float,
    Integer,
    Json,
    Money,
    Relation,
    String,
    Time,
    Uuid,
}

/// Relationship link behavior declared by a Dynamic REST field.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum RelationLink {
    #[default]
    Default,
    Disabled,
    Static(String),
    /// The host adapter must resolve the serializer's callable link.
    Custom,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct Field {
    pub name: String,
    /// Human-readable field name for admin UIs. Falls back to a title-cased
    /// version of `name` when the application declares nothing.
    #[serde(default)]
    pub label: Option<String>,
    /// One-sentence explanation of what the field holds, surfaced as help text
    /// beside the input and in the OPTIONS document.
    #[serde(default)]
    pub description: Option<String>,
    pub source: String,
    /// Concrete legacy database column. `None` denotes a computed/reverse field.
    pub column: Option<String>,
    pub kind: FieldKind,
    pub required: bool,
    pub read_only: bool,
    pub write_only: bool,
    /// Excluded from writable fields, including on update.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
    pub deferred: bool,
    pub nullable: bool,
    pub many: bool,
    /// Writable on create but not on update.
    pub immutable: bool,
    /// Writable on update but not on create.
    pub only_update: bool,
    /// Serializer-declared `create` permission, absent for most fields.
    pub create: Option<bool>,
    /// Populated from the authenticated actor by `DynamicCreatorField`.
    #[serde(default)]
    pub creator: bool,
    /// Decimal scale declared by the serializer, when applicable.
    pub decimal_places: Option<u32>,
    pub related_table: Option<String>,
    pub related_pk_column: Option<String>,
    pub reverse_column: Option<String>,
    pub through_table: Option<String>,
    pub through_source_column: Option<String>,
    pub through_target_column: Option<String>,
    pub related_resource: Option<String>,
    /// Ordering declared by a relation field's queryset.
    #[serde(default)]
    pub relation_order: Vec<Sort>,
    /// Fixed predicates on this relation, enforced by the storage adapter.
    #[serde(default, skip_serializing_if = "crate::RelationFilter::is_empty")]
    pub relation_filter: crate::RelationFilter,
    #[serde(default)]
    pub link: RelationLink,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Action {
    pub name: String,
    pub methods: Vec<String>,
    pub detail: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct PermissionSet {
    pub list: bool,
    pub read: bool,
    pub create: bool,
    pub update: bool,
    pub delete: bool,
}

/// Portable representation of a Dynamic REST role's row-level queryset filter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PermissionFilter {
    All,
    None,
    Group {
        connector: String,
        negated: bool,
        children: Vec<Self>,
    },
    Condition {
        lookup: String,
        value: Value,
    },
}

/// How to interpret serializer fields and role grants for this resource.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceMode {
    /// Reject undeclared inputs and allow grants without a row filter.
    #[default]
    Strict,
    /// Follow extracted Django REST Framework serializers. Only explicit
    /// filters contribute rows, and OPTIONS reflects declared permissions.
    Django,
}

impl ResourceMode {
    #[allow(clippy::trivially_copy_pass_by_ref)] // Serde passes a reference to skip_serializing_if.
    fn is_strict(&self) -> bool {
        *self == Self::Strict
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Resource {
    #[serde(default, skip_serializing_if = "ResourceMode::is_strict")]
    pub mode: ResourceMode,
    pub namespace: String,
    pub name: String,
    pub plural_name: String,
    pub table: String,
    pub id_field: String,
    pub fields: Vec<Field>,
    pub actions: Vec<Action>,
    pub metadata_actions: Vec<Value>,
    pub allowed_methods: Vec<String>,
    pub permission_classes: Vec<String>,
    pub role_grants: BTreeMap<String, Vec<String>>,
    /// Row-level filters keyed by role and operation.
    #[serde(default)]
    pub role_filters: BTreeMap<String, BTreeMap<String, PermissionFilter>>,
    /// Request-specific row predicate resolved from the authenticated roles.
    #[serde(skip)]
    pub effective_row_filter: Option<PermissionFilter>,
    /// Authenticated user used to resolve symbolic actor values in that predicate.
    #[serde(skip)]
    pub row_actor_id: Option<String>,
    /// Serializer declaration order of roles. Dynamic REST merges field
    /// overrides so that the earliest declared matching role wins.
    pub role_order: Vec<String>,
    pub role_field_overrides: BTreeMap<String, Value>,
    pub list_fields: Option<Vec<String>>,
    /// Queryset/model ordering used when the request does not supply sort[].
    pub default_sort: Vec<Sort>,
    pub metadata: Option<Value>,
}

impl Field {
    /// Dynamic REST rewrites `read_only` per request method for immutable and
    /// only-update fields, overriding whatever the serializer declared.
    #[must_use]
    pub fn read_only_for(&self, method: &str) -> bool {
        if self.hidden {
            return true;
        }
        if self.only_update {
            // `DynamicModelSerializer.get_fields` tests `method in ("POST")`,
            // a substring match, so a missing method reads as POST.
            return "POST".contains(method);
        }
        if self.immutable {
            return matches!(method, "GET" | "PUT" | "PATCH");
        }
        self.read_only
    }
}

impl Resource {
    #[must_use]
    pub fn requires_authentication(&self) -> bool {
        self.permission_classes
            .iter()
            .any(|permission| permission.ends_with(".IsAuthenticated"))
    }
}

impl Resource {
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|field| field.name == name)
    }

    /// Validate using the selected serializer fields, including write-only
    /// inputs. Hosts with `ALL_FIELDS_ON_UPDATE` enabled should explicitly
    /// include all field names.
    ///
    /// # Errors
    /// Returns selection or field validation errors.
    pub fn validate_input_for_query(
        &self,
        value: Value,
        method: &str,
        query: &crate::QueryFeatures,
    ) -> Result<Map<String, Value>, ApiError> {
        let mut selection = self.clone();
        for field in &mut selection.fields {
            field.write_only = false;
        }
        let names = crate::selected_fields(&selection, Some(query), false)?
            .iter()
            .map(|field| field.name.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let mut writable = self.clone();
        writable
            .fields
            .retain(|field| names.contains(field.name.as_str()));
        writable.validate_input_for(value, method)
    }

    /// Validate and unwrap an incoming resource object.
    ///
    /// # Errors
    ///
    /// Returns validation errors according to the resource mode.
    pub fn validate_input(&self, value: Value) -> Result<Map<String, Value>, ApiError> {
        self.validate_input_for(value, "POST")
    }

    /// Validate input using request-specific immutable/only-update semantics.
    /// Optional non-null fields supplied as `null` are discarded to match the
    /// compatibility behavior for frontends that encode `undefined` as null.
    ///
    /// # Errors
    ///
    /// Strict resources reject unknown and read-only fields. Django resources
    /// ignore those inputs and collect integer errors in [`ApiError::FieldErrors`].
    /// Both reject non-object payloads and missing required fields.
    pub fn validate_input_for(
        &self,
        mut value: Value,
        method: &str,
    ) -> Result<Map<String, Value>, ApiError> {
        let object = value
            .as_object_mut()
            .ok_or_else(|| ApiError::Parse("Expected a JSON object.".into()))?;
        let django = self.mode == ResourceMode::Django;
        let mut errors = BTreeMap::new();
        let names: Vec<_> = object.keys().cloned().collect();
        for key in names {
            let Some(field) = self.field(&key) else {
                if !django {
                    return Err(ApiError::Parse(format!("Unknown field: {key}")));
                }
                object.remove(&key);
                continue;
            };
            if field.read_only_for(method) {
                if !django {
                    return Err(ApiError::Parse(format!("Field is read-only: {key}")));
                }
                object.remove(&key);
                continue;
            }
            if object.get(&key) == Some(&Value::Null) && !field.nullable {
                if field.required {
                    return Err(ApiError::Parse(format!("Field may not be null: {key}")));
                }
                object.remove(&key);
            }
            if django
                && matches!(field.kind, FieldKind::Integer)
                && let Some(value) = object.get(&key).filter(|value| !value.is_null())
            {
                let bounds = self
                    .metadata
                    .as_ref()
                    .map(|metadata| &metadata["fields"][&key]);
                match validate_integer(value, bounds) {
                    Ok(value) => {
                        object.insert(key, value);
                    }
                    Err(message) => {
                        errors.insert(key, vec![message]);
                    }
                }
            }
        }
        if !errors.is_empty() {
            return Err(ApiError::FieldErrors(errors));
        }
        if matches!(method, "POST" | "PUT") {
            if let Some(field) = self.fields.iter().find(|field| {
                field.required
                    && (!django || field.source != "*")
                    && !field.read_only_for(method)
                    && !object.contains_key(&field.name)
            }) {
                return Err(ApiError::Parse(format!(
                    "Field is required: {}",
                    field.name
                )));
            }
        }
        Ok(std::mem::take(object))
    }
}

fn validate_integer(value: &Value, bounds: Option<&Value>) -> Result<Value, String> {
    let invalid = || "A valid integer is required.".to_owned();
    let text = match value {
        Value::String(value) => value.trim().to_owned(),
        Value::Number(value) => value.to_string(),
        _ => return Err(invalid()),
    };
    if text.len() > 1000 {
        return Err("String value too large.".into());
    }
    // DRF accepts decimal notation only when the entire fraction is zero.
    let text = match text.split_once('.') {
        Some((integer, fraction)) if fraction.chars().all(|ch| ch == '0') => integer,
        Some(_) => return Err(invalid()),
        None => &text,
    };
    let number = text.parse::<i64>().map_err(|_| invalid())?;
    if let Some(bounds) = bounds {
        if let Some(maximum) = bounds["max_value"].as_i64()
            && number > maximum
        {
            return Err(format!(
                "Ensure this value is less than or equal to {maximum}."
            ));
        }
        if let Some(minimum) = bounds["min_value"].as_i64()
            && number < minimum
        {
            return Err(format!(
                "Ensure this value is greater than or equal to {minimum}."
            ));
        }
    }
    Ok(Value::from(number))
}

#[async_trait]
pub trait ResourceStore: Send + Sync + 'static {
    async fn list(
        &self,
        resource: &Resource,
        query: &QueryFeatures,
    ) -> Result<ApiDocument, ApiError>;

    async fn retrieve(
        &self,
        resource: &Resource,
        id: &str,
        query: Option<&QueryFeatures>,
    ) -> Result<ApiDocument, ApiError>;

    async fn create(
        &self,
        resource: &Resource,
        data: Map<String, Value>,
    ) -> Result<ApiDocument, ApiError>;

    async fn update(
        &self,
        resource: &Resource,
        id: &str,
        data: Map<String, Value>,
        partial: bool,
    ) -> Result<ApiDocument, ApiError>;

    async fn delete(&self, resource: &Resource, id: &str) -> Result<(), ApiError>;
}

#[cfg(test)]
mod numeric_validation_tests {
    use super::validate_integer;
    use serde_json::json;

    #[test]
    fn integer_bounds_and_coercion_match_drf() {
        let bounds = json!({"min_value": 0, "max_value": 10});
        for (input, expected) in [(json!(0), 0), (json!(10), 10), (json!(" +4.000 "), 4)] {
            assert_eq!(validate_integer(&input, Some(&bounds)), Ok(json!(expected)));
        }
        assert_eq!(
            validate_integer(&json!(-1), Some(&bounds)),
            Err("Ensure this value is greater than or equal to 0.".into())
        );
        assert_eq!(
            validate_integer(&json!(11), Some(&bounds)),
            Err("Ensure this value is less than or equal to 10.".into())
        );
        for invalid in [json!(true), json!("1.5"), json!("bad"), json!([])] {
            assert_eq!(
                validate_integer(&invalid, Some(&bounds)),
                Err("A valid integer is required.".into())
            );
        }
    }
}
