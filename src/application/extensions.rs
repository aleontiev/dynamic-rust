#![allow(clippy::items_after_statements, clippy::map_unwrap_or)]
//! Registered, transaction-backed application extensions. All writes, hooks,
//! actions and task effects share a transaction. No cloud credentials are needed.
use super::DOCUMENT;
pub use super::integrations::{Auth, Connection, Integration};
use crate::{
    AccessMap, AccessTargets, ApiError, Field, FieldKind, PermissionFilter, Principal,
    QueryFeatures, RelationLink, Resource,
};
use async_trait::async_trait;
pub use async_trait::async_trait as handler;
use serde_json::{Map, Value, json};
pub use sqlx;
use sqlx::{PgConnection, PgPool, Postgres, QueryBuilder};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct Actor {
    pub id: String,
    pub roles: BTreeSet<String>,
    /// Bypasses model grants, row filters and action roles. Granted only to the
    /// application's configured superusers (`APP_SUPERUSER_EMAILS`), never from
    /// user data.
    pub is_superuser: bool,
    /// The access maps of the roles this user holds, keyed by role name. They
    /// are merged with the grants the code declares when a resource is resolved.
    pub access: BTreeMap<String, AccessMap>,
    /// What the roles this user holds say about resources' fields, keyed by
    /// role name: which declared read-only fields they may change and which
    /// hidden ones they may see.
    pub fields: BTreeMap<String, crate::FieldAccess>,
}
impl Actor {
    /// The actor for a user record before its stored roles are resolved: the
    /// role entries that are not record ids are taken as role names, which is
    /// how applications assigned roles before roles became records.
    pub fn from_user(user: &Value) -> Self {
        let roles: BTreeSet<String> = stored_roles(user)
            .filter(|role| Uuid::parse_str(role).is_err())
            .map(str::to_owned)
            .collect();
        Self {
            id: user["id"].as_str().unwrap_or_default().into(),
            roles,
            is_superuser: false,
            access: BTreeMap::new(),
            fields: BTreeMap::new(),
        }
    }
    /// The record ids among a user's stored roles.
    #[must_use]
    pub fn role_ids(user: &Value) -> Vec<Uuid> {
        stored_roles(user)
            .filter_map(|role| Uuid::parse_str(role).ok())
            .collect()
    }
    /// Hold a stored role: its name joins the actor's roles, so grants the code
    /// declares for that name apply, and its access map is merged at runtime.
    pub fn hold(&mut self, name: &str, access: AccessMap) {
        self.roles.insert(name.into());
        self.access.insert(name.into(), access);
    }
    /// Record what a held role says about resources' fields.
    pub fn hold_fields(&mut self, name: &str, fields: crate::FieldAccess) {
        if !fields.is_empty() {
            self.fields.insert(name.into(), fields);
        }
    }
    /// Whether this person is a member of the app: a superuser, or someone
    /// holding at least one role. Only members carry the implicit
    /// `authenticated` role, so a person with no role reaches nothing.
    #[must_use]
    pub fn is_member(&self) -> bool {
        self.is_superuser || self.roles.iter().any(|role| role != "authenticated")
    }
    /// Give a member the implicit `authenticated` role; called once the stored
    /// roles are known.
    pub fn admit(&mut self) {
        if self.is_member() {
            self.roles.insert("authenticated".into());
        }
    }
    /// Whether this person may read a built-in resource. Superusers may; other
    /// members read the admin's own pages (dashboards and views) and whatever
    /// their roles grant; people without a role read nothing.
    #[must_use]
    pub fn core_readable(&self, kind: &str) -> bool {
        self.is_superuser
            || (self.is_member()
                && (matches!(kind, "dashboards" | "views") || self.granted(kind, "list")))
    }
    /// Whether a held role grants an operation on a resource unconditionally.
    /// Built-in resources have no row filters, so this is their whole answer.
    #[must_use]
    pub fn granted(&self, resource: &str, operation: &str) -> bool {
        self.is_superuser
            || self.access.values().any(|map| {
                map.get(resource)
                    .and_then(|rules| rules.get(operation))
                    .is_some_and(|rule| matches!(rule, PermissionFilter::All))
            })
    }
    /// The app itself, for scheduled tasks: every grant, no user id.
    #[must_use]
    pub fn system() -> Self {
        Self {
            id: String::new(),
            roles: BTreeSet::from(["authenticated".to_owned()]),
            is_superuser: true,
            access: BTreeMap::new(),
            fields: BTreeMap::new(),
        }
    }
    /// The actor for a user, marked as a superuser when that user's verified
    /// email is one of `superusers` (case-insensitive).
    #[must_use]
    pub fn for_user(user: &Value, superusers: &BTreeSet<String>) -> Self {
        let mut actor = Self::from_user(user);
        actor.is_superuser = user["email"]
            .as_str()
            .is_some_and(|email| superusers.contains(&email.trim().to_ascii_lowercase()));
        actor.admit();
        actor
    }
    #[must_use]
    pub fn principal(&self) -> Principal<'_> {
        Principal {
            id: &self.id,
            roles: &self.roles,
            is_superuser: self.is_superuser,
        }
    }
    /// Whether the code lets this person run an action: a superuser, or a
    /// holder of one of the role names the action was registered with.
    #[must_use]
    pub fn may_run(&self, action: &Action) -> bool {
        self.is_superuser || action.roles.contains("*") || !action.roles.is_disjoint(&self.roles)
    }
    /// Whether this person may run an action on some records: the code lets
    /// them, or a held role's access map grants it (on every record, or on
    /// those meeting a condition).
    #[must_use]
    pub fn may_run_action(&self, kind: &str, name: &str, action: &Action) -> bool {
        self.may_run(action)
            || self
                .access
                .values()
                .any(|map| map.get(kind).is_some_and(|rules| rules.contains_key(name)))
    }
    /// Whether this person may run an action on this record.
    #[must_use]
    pub fn may_run_on(&self, kind: &str, name: &str, action: &Action, record: &Value) -> bool {
        self.may_run(action)
            || self.access.values().any(|map| {
                map.get(kind)
                    .and_then(|rules| rules.get(name))
                    .is_some_and(|rule| crate::filter_matches(rule, record, &self.id))
            })
    }
}

/// A user's stored roles, from either the public record (`roles`) or the raw
/// document (`data.roles`).
fn stored_roles(user: &Value) -> impl Iterator<Item = &str> {
    let roles = &user["roles"];
    if roles.is_array() {
        roles
    } else {
        &user["data"]["roles"]
    }
    .as_array()
    .into_iter()
    .flatten()
    .filter_map(Value::as_str)
}

#[async_trait]
pub trait Hook: Send + Sync {
    async fn before(
        &self,
        _context: &mut Context<'_>,
        _operation: &str,
        _previous: Option<&Value>,
        _record: &mut Value,
    ) -> Result<(), ApiError> {
        Ok(())
    }
    async fn after(
        &self,
        _context: &mut Context<'_>,
        _operation: &str,
        _previous: Option<&Value>,
        _record: &Value,
    ) -> Result<(), ApiError> {
        Ok(())
    }
}
#[async_trait]
pub trait Handler: Send + Sync {
    async fn run(&self, context: &mut Context<'_>, input: Value) -> Result<Value, ApiError>;
}

#[derive(Clone)]
#[must_use]
pub struct Model {
    pub resource: Resource,
    pub hook: Option<Arc<dyn Hook>>,
    /// Unique field combinations; enforced inside the application write lock.
    pub unique: Vec<Vec<String>>,
}
impl Model {
    pub fn new(plural: &str, singular: &str) -> Self {
        let resource = Resource {
            mode: crate::ResourceMode::Strict,
            namespace: "admin".into(),
            name: singular.into(),
            plural_name: plural.into(),
            table: "app_records".into(),
            id_field: "id".into(),
            fields: vec![],
            actions: vec![],
            metadata_actions: vec![],
            allowed_methods: vec![
                "GET".into(),
                "POST".into(),
                "PUT".into(),
                "PATCH".into(),
                "DELETE".into(),
            ],
            permission_classes: vec!["IsAuthenticated".into()],
            role_grants: BTreeMap::from([("*".into(), vec![])]),
            role_filters: BTreeMap::new(),
            effective_row_filter: None,
            row_actor_id: None,
            role_order: vec!["*".into()],
            role_field_overrides: BTreeMap::new(),
            list_fields: Some(vec!["name".into(), "created".into()]),
            default_sort: vec![],
            metadata: None,
        };
        Self {
            resource,
            hook: None,
            unique: vec![],
        }
        .field("id", FieldKind::Uuid)
        .readonly("id")
        .field("created", FieldKind::DateTime)
        .readonly("created")
        .field("updated", FieldKind::DateTime)
        .readonly("updated")
    }
    pub fn field(mut self, name: &str, kind: FieldKind) -> Self {
        self.resource.fields.push(Field {
            name: name.into(),
            label: None,
            description: None,
            source: name.into(),
            column: Some(name.into()),
            kind,
            required: false,
            read_only: false,
            write_only: false,
            hidden: false,
            deferred: false,
            nullable: true,
            many: false,
            immutable: false,
            only_update: false,
            create: None,
            creator: false,
            decimal_places: None,
            related_table: None,
            related_pk_column: None,
            reverse_column: None,
            through_table: None,
            through_source_column: None,
            through_target_column: None,
            related_resource: None,
            relation_order: vec![],
            relation_filter: crate::RelationFilter::default(),
            link: RelationLink::Default,
        });
        self
    }
    pub fn required(mut self, name: &str) -> Self {
        if let Some(f) = self.resource.fields.iter_mut().find(|f| f.name == name) {
            f.required = true;
            f.nullable = false;
        }
        self
    }
    /// Human-readable name for a field, shown as the column heading and form
    /// label. Without one the admin title-cases the field name.
    pub fn label(mut self, name: &str, label: &str) -> Self {
        if let Some(f) = self.resource.fields.iter_mut().find(|f| f.name == name) {
            f.label = Some(label.into());
        }
        self
    }
    /// One-sentence explanation of what a field holds, shown as help text in
    /// the admin and returned in the resource's OPTIONS document.
    pub fn describe(mut self, name: &str, description: &str) -> Self {
        if let Some(f) = self.resource.fields.iter_mut().find(|f| f.name == name) {
            f.description = Some(description.into());
        }
        self
    }
    pub fn readonly(mut self, name: &str) -> Self {
        if let Some(f) = self.resource.fields.iter_mut().find(|f| f.name == name) {
            f.read_only = true;
        }
        self
    }
    /// A field people may set but not see (a salary, a private note): it is
    /// left out of what the API returns, unless a role's field rules reveal
    /// it (`"fields": {"salary": {"write_only": false}}`).
    pub fn write_only(mut self, name: &str) -> Self {
        if let Some(f) = self.resource.fields.iter_mut().find(|f| f.name == name) {
            f.write_only = true;
        }
        self
    }
    pub fn relation(mut self, name: &str, target: &str) -> Self {
        self = self.field(name, FieldKind::Relation);
        if let Some(field) = self.resource.fields.last_mut() {
            field.related_resource = Some(target.into());
        }
        self
    }
    /// A field holding a list of ids of `target` records (a loan's guarantors).
    /// Every id must name an existing, readable record; the admin shows the
    /// list as links and edits it with a search box.
    pub fn relations(mut self, name: &str, target: &str) -> Self {
        self = self.relation(name, target);
        if let Some(field) = self.resource.fields.last_mut() {
            field.many = true;
        }
        self
    }
    /// The Material Design icon (its `mdi-` name without the prefix, such as
    /// `account` or `cash`) the admin shows for this model in the navigation
    /// drawer, on its pages and on every field that references it. Without one
    /// the admin uses `table`.
    pub fn icon(self, icon: &str) -> Self {
        let mut metadata = self
            .resource
            .metadata
            .clone()
            .and_then(|value| value.as_object().cloned())
            .unwrap_or_default();
        metadata.insert("icon".into(), json!(icon));
        self.metadata(Value::Object(metadata))
    }
    pub fn grant(mut self, role: &str, operations: &[&str]) -> Self {
        self.resource.role_grants.insert(
            role.into(),
            operations.iter().map(|s| (*s).into()).collect(),
        );
        if !self.resource.role_order.iter().any(|r| r == role) {
            self.resource.role_order.push(role.into());
        }
        self
    }
    pub fn unique(mut self, fields: &[&str]) -> Self {
        self.unique
            .push(fields.iter().map(|s| (*s).into()).collect());
        self
    }
    /// Records of this model are kept in step with an outside service: a
    /// read-only, unique `external_id` holds each record's id there. Sync code
    /// sets it through [`Context::upsert_external`] or `ctx.elevated()`.
    pub fn external_id(self) -> Self {
        self.field("external_id", FieldKind::String)
            .readonly("external_id")
            .describe(
                "external_id",
                "This record's id in the outside service it is kept in step with.",
            )
            .unique(&["external_id"])
    }
    /// A field holding one file (a receipt, a contract, a photo): people
    /// upload it through `POST /api/admin/files/` and set the field to the
    /// upload, and reading the record gives its name, size, type and a `url`
    /// to fetch it. Files go to the app's bucket when it has one, else to
    /// `PostgreSQL`; see [`super::files`].
    pub fn file(self, name: &str) -> Self {
        self.field(name, FieldKind::File)
    }
    pub fn hook(mut self, hook: impl Hook + 'static) -> Self {
        self.hook = Some(Arc::new(hook));
        self
    }
    pub fn metadata(mut self, metadata: Value) -> Self {
        self.resource.metadata = Some(metadata);
        self
    }
    /// Extra admin metadata for one field, merged into how the admin describes
    /// it: `{"secret": true}` for a value typed but never shown again,
    /// `{"depends": {"kind": "oauth2"}}` to show it only when another field
    /// matches, `{"choices": [...]}`, `{"hide": true}`.
    pub fn field_metadata(mut self, name: &str, extra: Value) -> Self {
        let mut metadata = self
            .resource
            .metadata
            .clone()
            .and_then(|value| value.as_object().cloned())
            .unwrap_or_default();
        let fields = metadata
            .entry("field_metadata")
            .or_insert_with(|| json!({}));
        if let (Some(fields), Value::Object(extra)) = (fields.as_object_mut(), extra) {
            let entry = fields.entry(name).or_insert_with(|| json!({}));
            if let Some(entry) = entry.as_object_mut() {
                entry.extend(extra);
            }
        }
        self.resource.metadata = Some(Value::Object(metadata));
        self
    }
}

#[derive(Clone)]
pub struct Action {
    pub roles: BTreeSet<String>,
    pub handler: Arc<dyn Handler>,
    /// How the admin presents the action, set by [`Registry::describe_action`]:
    /// its label, icon, confirmation, parameters and the records it applies to.
    pub details: ActionDetails,
}
/// Presentation and preconditions of a record action.
#[derive(Clone, Debug, Default)]
pub struct ActionDetails {
    pub label: Option<String>,
    pub icon: Option<String>,
    pub description: Option<String>,
    pub confirm: Option<String>,
    /// Lookups the record must satisfy (`field`, `field__in`, `field__isnull`).
    /// The admin shows the action only on matching records and the runtime
    /// refuses it elsewhere.
    pub when: Map<String, Value>,
    /// Inputs the admin asks for before running the action, by name.
    pub parameters: Map<String, Value>,
    /// The action answers `{"redirect": url}` and the browser goes there (to
    /// sign in to an outside service, say).
    pub navigate: bool,
}
#[derive(Clone)]
pub struct Registry {
    pub models: BTreeMap<String, Model>,
    pub actions: BTreeMap<(String, String), Action>,
    pub tasks: BTreeMap<String, Arc<dyn Handler>>,
    pub migrations: BTreeMap<String, String>,
    /// Roles the app ships with, by name: their default access maps.
    pub roles: BTreeMap<String, Value>,
    /// Tasks run on their own every so often, by task name.
    pub schedules: BTreeMap<String, std::time::Duration>,
    /// Outside services the app connects to, by name; each is a `providers` record.
    pub integrations: BTreeMap<String, Integration>,
}
/// Resolve which fields a person may see and change from what their roles say
/// about them. Each role reaching the resource (a grant in code, or a stored
/// map naming it) sees a field as its field rules say, or as the app declares
/// it; the person gets the most a role allows, as with operations: a field is
/// visible when any of those roles may see it, and changeable when any may
/// change it.
fn apply_field_rules(declared: &Resource, resource: &mut Resource, actor: &Actor) {
    // Superusers (the app's owners, and the platform acting for them) see and
    // change every field the app lets anyone change, whatever roles say.
    if actor.is_superuser {
        for field in &mut resource.fields {
            field.write_only = false;
        }
        return;
    }
    if actor.fields.is_empty() {
        return;
    }
    let kind = declared.plural_name.as_str();
    let mut views: Vec<Option<&crate::FieldRules>> = vec![];
    // A role the code grants operations to sees the fields as declared.
    if actor
        .roles
        .iter()
        .map(String::as_str)
        .chain(["*"])
        .any(|role| {
            declared
                .role_grants
                .get(role)
                .is_some_and(|operations| !operations.is_empty())
        })
    {
        views.push(None);
    }
    for role in &actor.roles {
        let rules = actor.fields.get(role).and_then(|fields| fields.get(kind));
        let reaches = actor
            .access
            .get(role)
            .is_some_and(|access| access.contains_key(kind));
        if rules.is_some() || reaches {
            views.push(rules);
        }
    }
    if views.iter().all(Option::is_none) {
        return;
    }
    for field in &mut resource.fields {
        let flag = |name: &str, declared: bool| {
            views.iter().all(|view| {
                view.and_then(|rules| rules.get(&field.name))
                    .and_then(|flags| flags.get(name).copied())
                    .unwrap_or(declared)
            })
        };
        let (read_only, write_only) = (
            flag("read_only", field.read_only),
            flag("write_only", field.write_only),
        );
        field.read_only = read_only;
        field.write_only = write_only;
    }
}
/// Every registry starts with the built-in providers model and its actions.
impl Default for Registry {
    fn default() -> Self {
        let mut registry = Self {
            models: BTreeMap::new(),
            actions: BTreeMap::new(),
            tasks: BTreeMap::new(),
            migrations: BTreeMap::new(),
            roles: BTreeMap::new(),
            schedules: BTreeMap::new(),
            integrations: BTreeMap::new(),
        };
        super::integrations::register(&mut registry);
        registry.tasks.insert(
            super::files::DELETE_TASK.into(),
            Arc::new(super::files::DeleteFile),
        );
        registry
    }
}
impl Registry {
    /// Change a registered model, the built-in `providers` included: add a
    /// field, a label, a grant. Say, to connect each entity to a service on
    /// its own (see [`Integration::per`]):
    ///
    /// ```ignore
    /// registry.extend("providers", |providers| {
    ///     providers
    ///         .relation("entity", "entities")
    ///         .label("entity", "Entity")
    ///         .describe("entity", "The entity whose books this connection reaches.")
    /// })?;
    /// ```
    ///
    /// # Errors
    /// Rejects an unknown model, and changes that leave invalid or duplicate
    /// fields; the model is then left as it was.
    pub fn extend(
        &mut self,
        name: &str,
        change: impl FnOnce(Model) -> Model,
    ) -> Result<(), ApiError> {
        let model = self
            .models
            .remove(name)
            .ok_or_else(|| ApiError::Parse(format!("Unknown model: {name}")))?;
        let changed = change(model.clone());
        if changed.resource.plural_name != name {
            self.models.insert(name.into(), model);
            return Err(ApiError::Parse(format!(
                "Extending {name} cannot rename it"
            )));
        }
        let mut seen = BTreeSet::new();
        if changed
            .resource
            .fields
            .iter()
            .any(|field| !identifier(&field.name) || !seen.insert(field.name.clone()))
        {
            self.models.insert(name.into(), model);
            return Err(ApiError::Parse(format!(
                "Invalid or duplicate field on {name}"
            )));
        }
        self.models.insert(name.into(), changed);
        Ok(())
    }
    /// A model's resource with the actor's stored roles merged into its grants.
    #[must_use]
    pub fn resource_for(&self, kind: &str, actor: &Actor) -> Option<Resource> {
        let model = self.models.get(kind)?;
        let mut resource = model.resource.clone();
        for (role, access) in &actor.access {
            if let Some(rules) = access.get(kind) {
                // Action rules are checked when an action runs, not here.
                let operations: crate::AccessRules = rules
                    .iter()
                    .filter(|(operation, _)| crate::ACCESS_OPERATIONS.contains(&operation.as_str()))
                    .map(|(operation, rule)| (operation.clone(), rule.clone()))
                    .collect();
                crate::grant_access(&mut resource, role, &operations);
            }
        }
        apply_field_rules(&model.resource, &mut resource, actor);
        Some(resource)
    }
    /// The actions an access map may grant: every registered action, by model.
    #[must_use]
    pub fn action_targets(&self) -> crate::ActionTargets {
        let mut targets = crate::ActionTargets::new();
        for (kind, name) in self.actions.keys() {
            targets
                .entry(kind.clone())
                .or_default()
                .insert(name.clone());
        }
        targets
    }
    /// What an access map may name: every registered model with its fields.
    /// The application adds its built-in resources, which take only booleans.
    #[must_use]
    pub fn access_targets(&self) -> AccessTargets {
        self.models
            .iter()
            .map(|(name, model)| {
                (
                    name.clone(),
                    Some(
                        model
                            .resource
                            .fields
                            .iter()
                            .map(|f| f.name.clone())
                            .collect(),
                    ),
                )
            })
            .collect()
    }
    /// Register a model. Rejects reserved/duplicate names, invalid fields and invalid unique constraints.
    ///
    /// # Errors
    /// Rejects reserved/duplicate names, invalid fields and invalid unique constraints.
    pub fn model(&mut self, model: Model) -> Result<(), ApiError> {
        let name = &model.resource.plural_name;
        if !identifier(name)
            || super::KINDS.contains(&name.as_str())
            || name == "files"
            || self.models.contains_key(name)
        {
            return Err(ApiError::Parse(format!(
                "Invalid, reserved or duplicate model: {name}"
            )));
        }
        let mut seen = BTreeSet::new();
        for field in &model.resource.fields {
            if !identifier(&field.name) || !seen.insert(&field.name) {
                return Err(ApiError::Parse("Invalid or duplicate field".into()));
            }
        }
        for group in &model.unique {
            if group.is_empty()
                || group
                    .iter()
                    .any(|field| model.resource.field(field).is_none())
            {
                return Err(ApiError::Parse(
                    "Unique constraints must name registered fields".into(),
                ));
            }
        }
        self.models.insert(name.clone(), model);
        Ok(())
    }
    /// Register a record action. Rejects missing models and invalid/duplicate action names.
    ///
    /// # Errors
    /// Rejects missing models and invalid/duplicate action names.
    pub fn action(
        &mut self,
        model: &str,
        name: &str,
        roles: &[&str],
        handler: impl Handler + 'static,
    ) -> Result<(), ApiError> {
        let key = (model.into(), name.into());
        if !self.models.contains_key(model) || !identifier(name) || self.actions.contains_key(&key)
        {
            return Err(ApiError::Parse("Invalid or duplicate action".into()));
        }
        self.actions.insert(
            key,
            Action {
                roles: roles.iter().map(|s| (*s).into()).collect(),
                handler: Arc::new(handler),
                details: ActionDetails::default(),
            },
        );
        Ok(())
    }
    /// Describe how a registered action appears in the admin and which records
    /// it applies to:
    ///
    /// ```json
    /// {"label": "Reject", "icon": "close-circle-outline",
    ///  "description": "Send the order back to its requester.",
    ///  "confirm": "Reject this order?",
    ///  "when": {"state__in": ["submitted"]},
    ///  "parameters": {"reason": {"type": "string", "required": true,
    ///                            "label": "Reason", "description": "Shown to the requester."}}}
    /// ```
    ///
    /// `when` holds lookups on the record's own fields: `field` (equals),
    /// `field__in` (a list) and `field__isnull` (a boolean). The admin hides the
    /// action on other records and the runtime answers 409 there. Parameter
    /// types are field kinds (`string`, `integer`, `decimal`, `date`, ...), with
    /// optional `choices` (values, or `{"id", "label"}` objects); a required
    /// parameter must be present and non-empty when the action runs.
    ///
    /// # Errors
    /// Rejects unknown actions, unknown keys, lookups on unregistered fields and
    /// malformed parameters.
    pub fn describe_action(
        &mut self,
        model: &str,
        name: &str,
        details: Value,
    ) -> Result<(), ApiError> {
        let invalid = |message: &str| ApiError::Parse(format!("Action {model}.{name}: {message}"));
        let resource = self
            .models
            .get(model)
            .map(|m| m.resource.clone())
            .ok_or_else(|| invalid("unknown model"))?;
        let action = self
            .actions
            .get_mut(&(model.into(), name.into()))
            .ok_or_else(|| invalid("register the action before describing it"))?;
        let Value::Object(details) = details else {
            return Err(invalid("details must be an object"));
        };
        let mut parsed = ActionDetails::default();
        for (key, value) in details {
            let text = || {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| invalid(&format!("{key} must be text")))
            };
            match key.as_str() {
                "label" => parsed.label = Some(text()?),
                "icon" => parsed.icon = Some(text()?),
                "description" => parsed.description = Some(text()?),
                "confirm" => parsed.confirm = Some(text()?),
                "navigate" => {
                    parsed.navigate = value
                        .as_bool()
                        .ok_or_else(|| invalid("navigate must be true or false"))?;
                }
                "when" => {
                    let Value::Object(lookups) = value else {
                        return Err(invalid("when must be an object of lookups"));
                    };
                    for (lookup, expected) in &lookups {
                        let (field, operator) =
                            lookup.split_once("__").unwrap_or((lookup, "exact"));
                        if field != "id" && resource.field(field).is_none() {
                            return Err(invalid(&format!(
                                "when names an unregistered field: {field}"
                            )));
                        }
                        let valid = match operator {
                            "exact" => !expected.is_array() && !expected.is_object(),
                            "in" => expected.is_array(),
                            "isnull" => expected.is_boolean(),
                            _ => false,
                        };
                        if !valid {
                            return Err(invalid(&format!("unsupported when lookup: {lookup}")));
                        }
                    }
                    parsed.when = lookups;
                }
                "parameters" => {
                    let Value::Object(parameters) = value else {
                        return Err(invalid("parameters must be an object"));
                    };
                    for (parameter, spec) in parameters {
                        if !identifier(&parameter) {
                            return Err(invalid(&format!("invalid parameter name: {parameter}")));
                        }
                        parsed.parameters.insert(
                            parameter.clone(),
                            parameter_metadata(&parameter, &spec).map_err(|m| invalid(&m))?,
                        );
                    }
                }
                _ => return Err(invalid(&format!("unknown detail: {key}"))),
            }
        }
        action.details = parsed;
        Ok(())
    }
    /// Register a durable handler. Rejects invalid or duplicate task names.
    ///
    /// # Errors
    /// Rejects invalid or duplicate task names.
    pub fn task(&mut self, name: &str, handler: impl Handler + 'static) -> Result<(), ApiError> {
        if !identifier(name) || self.tasks.contains_key(name) {
            return Err(ApiError::Parse("Invalid or duplicate task".into()));
        }
        self.tasks.insert(name.into(), Arc::new(handler));
        Ok(())
    }
    /// Register an OAuth 2 service the app connects to. It appears as a
    /// `providers` record that administrators configure and connect; code
    /// reaches it through [`Context::integration`].
    ///
    /// # Errors
    /// Rejects invalid or duplicate names and non-HTTPS endpoints.
    pub fn integration(&mut self, integration: Integration) -> Result<(), ApiError> {
        integration.validate()?;
        if self.integrations.contains_key(&integration.name) {
            return Err(ApiError::Parse(format!(
                "Duplicate integration: {}",
                integration.name
            )));
        }
        self.integrations
            .insert(integration.name.clone(), integration);
        Ok(())
    }
    /// Ship a role with the app: a record in the Roles resource named `name`
    /// with this access map, created by `migrate` when no role of that name
    /// (case-insensitive) exists. The map is checked against the registered
    /// models, fields and actions when migrating, so a mistake fails the
    /// app's tests and start rather than granting nothing. Later releases
    /// update the map while the role still holds the defaults it was given;
    /// once an administrator changes it, their version stays.
    ///
    /// # Errors
    /// Rejects empty, reserved (`*`, `authenticated`) or duplicate names and
    /// maps that are not objects. Shipping `Admin` replaces the default Admin
    /// role's map.
    pub fn role(&mut self, name: &str, permissions: Value) -> Result<(), ApiError> {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed.chars().count() > 100
            || ["*", "authenticated"].contains(&trimmed.to_lowercase().as_str())
            || self
                .roles
                .keys()
                .any(|role| role.eq_ignore_ascii_case(trimmed))
        {
            return Err(ApiError::Parse(format!(
                "Invalid, reserved or duplicate role: {name}"
            )));
        }
        if !permissions.is_object() {
            return Err(ApiError::Parse(format!(
                "Role {name}: permissions must be an object keyed by resource"
            )));
        }
        self.roles.insert(trimmed.into(), permissions);
        Ok(())
    }
    /// Run a registered task on its own every `every` (one minute to one week),
    /// such as pulling changes from an outside service. Each period queues it
    /// once, with the idempotency key `schedule:<period number>` and empty
    /// `data`; it runs as the app itself (`ctx.actor.is_superuser`, empty id).
    ///
    /// # Errors
    /// Rejects unknown or already scheduled tasks and intervals outside that range.
    pub fn schedule(&mut self, task: &str, every: std::time::Duration) -> Result<(), ApiError> {
        if !self.tasks.contains_key(task)
            || self.schedules.contains_key(task)
            || every < std::time::Duration::from_secs(60)
            || every > std::time::Duration::from_secs(7 * 24 * 3600)
        {
            return Err(ApiError::Parse(format!(
                "Schedule a registered task once, every one minute to one week: {task}"
            )));
        }
        self.schedules.insert(task.into(), every);
        Ok(())
    }
    /// Register an ordered, append-only SQL migration. Rejects invalid or duplicate migration names.
    ///
    /// # Errors
    /// Rejects invalid or duplicate migration names.
    pub fn migration(&mut self, name: &str, sql: &str) -> Result<(), ApiError> {
        if !identifier(name) || self.migrations.contains_key(name) {
            return Err(ApiError::Parse("Invalid or duplicate migration".into()));
        }
        self.migrations.insert(name.into(), sql.into());
        Ok(())
    }
    /// Apply migrations atomically using the app database role. Fails on SQL errors or changed previously applied migrations.
    ///
    /// # Errors
    /// Fails on SQL errors or changed previously applied migrations.
    pub async fn migrate(&self, pool: &PgPool) -> Result<(), ApiError> {
        let mut tx = pool.begin().await.map_err(ApiError::internal)?;
        lock(&mut tx).await?;
        sqlx::raw_sql(include_str!("templates/app-schema.sql"))
            .execute(&mut *tx)
            .await
            .map_err(ApiError::internal)?;
        sqlx::raw_sql(include_str!("templates/extensions.sql"))
            .execute(&mut *tx)
            .await
            .map_err(ApiError::internal)?;
        super::integrations::sync_providers(&mut tx, self).await?;
        super::core::ensure_roles(&mut tx, self).await?;
        for (name, sql) in &self.migrations {
            let digest = super::hash(sql);
            let prior: Option<String> =
                sqlx::query_scalar("SELECT digest FROM app_migrations WHERE name=$1")
                    .bind(name)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(ApiError::internal)?;
            if let Some(prior) = prior {
                if prior != digest {
                    return Err(ApiError::Conflict(format!(
                        "Applied migration changed: {name}"
                    )));
                }
                continue;
            }
            sqlx::raw_sql(sql)
                .execute(&mut *tx)
                .await
                .map_err(ApiError::internal)?;
            sqlx::query("INSERT INTO app_migrations(name,digest) VALUES($1,$2)")
                .bind(name)
                .bind(digest)
                .execute(&mut *tx)
                .await
                .map_err(ApiError::internal)?;
        }
        tx.commit().await.map_err(ApiError::internal)
    }
}
pub(super) fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && value.as_bytes()[0].is_ascii_lowercase()
}
/// Serialize a transaction against other application writes. Returns database errors.
///
/// # Errors
/// Returns database errors.
pub async fn lock(conn: &mut PgConnection) -> Result<(), ApiError> {
    // Transactions involving several models (e.g. a receipt and inventory) are
    // serialized per app database. This also fences uniqueness and references.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended(current_database() || ':dynamic-app-writes',0))").execute(conn).await.map_err(ApiError::internal)?;
    Ok(())
}

pub struct Context<'a> {
    pub connection: &'a mut PgConnection,
    pub registry: &'a Registry,
    pub actor: Actor,
    depth: usize,
    /// Whether this transaction holds the application write lock.
    locked: bool,
    /// For work that must commit on its own, such as refreshing an
    /// integration's tokens.
    pool: Option<PgPool>,
    /// Writes with the application's own authority ([`Context::elevated`]).
    pub(super) elevated: bool,
}
impl<'a> Context<'a> {
    /// A context over a transaction that already holds the application write
    /// lock ([`lock`]).
    pub fn new(connection: &'a mut PgConnection, registry: &'a Registry, actor: Actor) -> Self {
        Self {
            connection,
            registry,
            actor,
            depth: 0,
            locked: true,
            pool: None,
            elevated: false,
        }
    }
    /// This transaction with the application's own authority, for workflow
    /// code that changes records the person may not edit directly — a role
    /// allowed to run *approve* on an order need not be allowed to *update*
    /// it, and an order's `state` can be read-only for everyone. Reads and
    /// writes through it skip the actor's grants, row filters and read-only
    /// fields, but still run hooks, validation, references and uniqueness.
    /// `actor.id` stays the person's, so records can still say who did it.
    ///
    /// ```ignore
    /// ctx.elevated().update("orders", id, json!({"state": "approved"})).await?;
    /// ```
    pub fn elevated(&mut self) -> Context<'_> {
        let mut actor = self.actor.clone();
        actor.is_superuser = true;
        Context {
            connection: &mut *self.connection,
            registry: self.registry,
            actor,
            depth: self.depth,
            // Taking the lock again within the transaction is harmless.
            locked: self.locked,
            pool: self.pool.clone(),
            elevated: true,
        }
    }
    /// A context whose transaction takes the write lock at its first write, so
    /// reads and outside calls before it do not hold up other writers.
    pub(super) fn deferred(
        connection: &'a mut PgConnection,
        registry: &'a Registry,
        actor: Actor,
        pool: PgPool,
    ) -> Self {
        Self {
            locked: false,
            pool: Some(pool),
            ..Self::new(connection, registry, actor)
        }
    }
    pub(super) fn with_pool(mut self, pool: PgPool) -> Self {
        self.pool = Some(pool);
        self
    }
    /// Take the application write lock now, if this transaction does not hold
    /// it yet. Writes through the context take it themselves; call this before
    /// a read whose result a later write depends on, or before raw SQL writes.
    ///
    /// # Errors
    /// Returns database errors.
    pub async fn lock(&mut self) -> Result<(), ApiError> {
        if !self.locked {
            lock(&mut *self.connection).await?;
            self.locked = true;
        }
        Ok(())
    }
    /// The connection to a registered integration, with a current access
    /// token (refreshed if it was about to expire). Use it for calls to the
    /// service: `context.integration("books").await?.get(url).send().await`.
    ///
    /// # Errors
    /// Answers 409 when the service is not connected, is turned off, or its
    /// tokens can no longer be refreshed (the provider record then shows why).
    pub async fn integration(&mut self, name: &str) -> Result<Connection, ApiError> {
        let pool = self.pool.clone();
        super::integrations::connect(self, pool.as_ref(), name, super::integrations::Serving::App)
            .await
    }
    /// The connection to an integration registered with
    /// [`Integration::per`] that serves `record`, the id its providers name in
    /// that field (an entity's own books, or a person's own account), with a
    /// current access token. A record has no connection until someone allowed
    /// to adds and connects one under Providers, or code adds one with
    /// [`Self::add_connection`].
    ///
    /// # Errors
    /// Answers 409 when the record has no connection, it is not connected, is
    /// turned off, or its tokens can no longer be refreshed; rejects an
    /// integration that serves the whole app.
    pub async fn integration_for(
        &mut self,
        name: &str,
        record: Uuid,
    ) -> Result<Connection, ApiError> {
        let pool = self.pool.clone();
        super::integrations::connect(
            self,
            pool.as_ref(),
            name,
            super::integrations::Serving::Record(record),
        )
        .await
    }
    /// The provider serving `record` for an integration registered with
    /// [`Integration::per`], adding one that waits to be connected when there
    /// is none (say from a hook when an entity is created, so its
    /// administrators only press Connect). Returns the provider's id.
    ///
    /// # Errors
    /// Rejects an unknown integration, one that serves the whole app, or a
    /// record that does not exist; returns database errors.
    pub async fn add_connection(&mut self, name: &str, record: Uuid) -> Result<Uuid, ApiError> {
        super::integrations::ensure(self, name, record).await
    }
    /// Store a file this code made (a PDF, an export) and return the value to
    /// set on a [`Model::file`] field with an elevated write:
    /// `ctx.elevated().update("orders", id, json!({"pdf": file}))`.
    ///
    /// # Errors
    /// The file store refused or could not be reached.
    pub async fn put_file(
        &mut self,
        name: &str,
        content_type: &str,
        bytes: Vec<u8>,
    ) -> Result<Value, ApiError> {
        super::files::put(self, name, content_type, bytes).await
    }
    /// Bring in one record from an outside service: update the `kind` record
    /// whose `external_id` is `external_id` with `input`, or create it, as the
    /// app (read-only fields included), so pulling the same record again never
    /// duplicates it. Returns the saved record.
    ///
    /// # Errors
    /// Rejects a model without `external_id` (see [`Model::external_id`]) or a
    /// blank id, and returns validation, conflict or database errors; the
    /// caller must roll back on error.
    pub async fn upsert_external(
        &mut self,
        kind: &str,
        external_id: &str,
        input: Value,
    ) -> Result<Value, ApiError> {
        let synced = self.registry.models.get(kind).is_some_and(|model| {
            model
                .resource
                .fields
                .iter()
                .any(|field| field.name == "external_id")
        });
        if !synced {
            return Err(ApiError::Parse(format!(
                "{kind} has no external_id field; declare the model with .external_id()."
            )));
        }
        let external_id = external_id.trim();
        if external_id.is_empty() {
            return Err(ApiError::Parse("An external id is required.".into()));
        }
        let Value::Object(mut input) = input else {
            return Err(ApiError::Parse(
                "Expected the record's fields as an object.".into(),
            ));
        };
        input.insert("external_id".into(), json!(external_id));
        // Find and write under the write lock, so two syncs cannot both create.
        self.lock().await?;
        let existing: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM app_records WHERE kind=$1 AND data->>'external_id'=$2 ORDER BY created,id LIMIT 1",
        )
        .bind(kind)
        .bind(external_id)
        .fetch_optional(&mut *self.connection)
        .await
        .map_err(ApiError::internal)?;
        let mut app = self.elevated();
        match existing {
            Some(id) => app.update(kind, id, Value::Object(input)).await,
            None => app.create(kind, Value::Object(input)).await,
        }
    }
    /// The shared outbound HTTP client (10 s connect and 25 s request
    /// timeouts) for services that need no integration.
    #[must_use]
    pub fn http(&self) -> &'static reqwest::Client {
        super::integrations::http()
    }
    fn effective(&self, kind: &str, operation: &str) -> Result<Resource, ApiError> {
        let resource = self
            .registry
            .resource_for(kind, &self.actor)
            .ok_or(ApiError::NotFound)?;
        if !crate::operation_granted(&resource, Some(self.actor.principal()), operation, true) {
            return Err(ApiError::Forbidden);
        }
        let method = match operation {
            "create" => "POST",
            "update" => "PATCH",
            "delete" => "DELETE",
            _ => "GET",
        };
        Ok(crate::resource_for_principal_operation(
            &resource,
            Some(self.actor.principal()),
            method,
            operation,
        ))
    }
    /// Read a visible record. Rejects missing records, missing permissions and database failures.
    ///
    /// # Errors
    /// Rejects missing records, missing permissions and database failures.
    pub async fn get(&mut self, kind: &str, id: Uuid) -> Result<Value, ApiError> {
        let resource = self.effective(kind, "read")?;
        let mut query = QueryBuilder::<Postgres>::new(format!(
            "SELECT {DOCUMENT} FROM app_records WHERE kind="
        ));
        query
            .push_bind(kind.to_owned())
            .push(" AND id=")
            .push_bind(id);
        row_filter(&mut query, &resource)?;
        let row: Value = query
            .build_query_scalar()
            .fetch_optional(&mut *self.connection)
            .await
            .map_err(ApiError::internal)?
            .ok_or(ApiError::NotFound)?;
        Ok(output(&resource, row))
    }
    /// Read a permission-filtered page. Rejects unsupported queries, missing permissions and database failures.
    ///
    /// # Errors
    /// Rejects unsupported queries, missing permissions and database failures.
    pub async fn list(
        &mut self,
        kind: &str,
        features: &QueryFeatures,
    ) -> Result<(Vec<Value>, u64), ApiError> {
        let resource = self.effective(kind, "list")?;
        let mut count =
            QueryBuilder::<Postgres>::new("SELECT count(*) FROM app_records WHERE kind=");
        count.push_bind(kind.to_owned());
        query_filters(&mut count, &resource, features)?;
        let total: i64 = count
            .build_query_scalar()
            .fetch_one(&mut *self.connection)
            .await
            .map_err(ApiError::internal)?;
        let mut query = QueryBuilder::<Postgres>::new(format!(
            "SELECT {DOCUMENT} FROM app_records WHERE kind="
        ));
        query.push_bind(kind.to_owned());
        query_filters(&mut query, &resource, features)?;
        query.push(" ORDER BY ");
        for sort in &features.sort {
            expression(&mut query, &resource, &sort.field)?;
            query.push(if sort.descending { " DESC," } else { " ASC," });
        }
        query
            .push("created,id LIMIT ")
            .push_bind(i64::from(features.per_page))
            .push(" OFFSET ")
            .push_bind(i64::from(features.page.saturating_sub(1)) * i64::from(features.per_page));
        let rows: Vec<Value> = query
            .build_query_scalar()
            .fetch_all(&mut *self.connection)
            .await
            .map_err(ApiError::internal)?;
        Ok((
            rows.into_iter().map(|row| output(&resource, row)).collect(),
            u64::try_from(total).map_err(ApiError::internal)?,
        ))
    }
    /// Create a validated record and run hooks. Returns validation, permission, conflict or database errors; the caller must roll back on error.
    ///
    /// # Errors
    /// Returns validation, permission, conflict or database errors; the caller must roll back on error.
    pub async fn create(&mut self, kind: &str, input: Value) -> Result<Value, ApiError> {
        self.write(kind, None, input, "create").await
    }
    /// Patch a visible record and run hooks. Returns validation, permission, conflict or database errors; the caller must roll back on error.
    ///
    /// # Errors
    /// Returns validation, permission, conflict or database errors; the caller must roll back on error.
    pub async fn update(&mut self, kind: &str, id: Uuid, input: Value) -> Result<Value, ApiError> {
        self.write(kind, Some(id), input, "update").await
    }
    /// Delete a visible, unreferenced record and run hooks. Returns validation, permission, conflict or database errors; the caller must roll back on error.
    ///
    /// # Errors
    /// Returns validation, permission, conflict or database errors; the caller must roll back on error.
    pub async fn delete(&mut self, kind: &str, id: Uuid) -> Result<Value, ApiError> {
        self.write(kind, Some(id), json!({}), "delete").await
    }
    fn write<'b>(
        &'b mut self,
        kind: &'b str,
        id: Option<Uuid>,
        input: Value,
        operation: &'b str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, ApiError>> + Send + 'b>>
    {
        Box::pin(async move {
            self.lock().await?;
            if self.depth >= 16 {
                return Err(ApiError::Parse("Recursive hook limit exceeded".into()));
            }
            let resource = self.effective(kind, operation)?;
            let model = self.registry.models.get(kind).unwrap().clone();
            let id = id.unwrap_or_else(Uuid::new_v4);
            let previous = if operation == "create" {
                None
            } else {
                let mut query = QueryBuilder::<Postgres>::new(format!(
                    "SELECT {DOCUMENT} FROM app_records WHERE kind="
                ));
                query
                    .push_bind(kind.to_owned())
                    .push(" AND id=")
                    .push_bind(id);
                row_filter(&mut query, &resource)?;
                Some(
                    query
                        .build_query_scalar::<Value>()
                        .fetch_optional(&mut *self.connection)
                        .await
                        .map_err(ApiError::internal)?
                        .ok_or(ApiError::NotFound)?,
                )
            };
            let mut record = previous.clone().unwrap_or_else(|| json!({"id":id}));
            if operation != "delete" {
                let method = if operation == "create" {
                    "POST"
                } else {
                    "PATCH"
                };
                let patch = if self.elevated {
                    // Workflow code may set fields people cannot.
                    let mut writable = resource.clone();
                    for field in &mut writable.fields {
                        field.read_only = false;
                        field.only_update = false;
                        field.immutable = false;
                    }
                    writable.validate_input_for(input, method)?
                } else {
                    resource.validate_input_for(input, method)?
                };
                record.as_object_mut().unwrap().extend(patch);
            }
            let savepoint = format!("dynamic_write_{}", self.depth);
            sqlx::query(&format!("SAVEPOINT {savepoint}"))
                .execute(&mut *self.connection)
                .await
                .map_err(ApiError::internal)?;
            self.depth += 1;
            let result=async {
                if let Some(hook)=&model.hook { hook.before(self,operation,previous.as_ref(),&mut record).await?; }
                if record["id"]!=json!(id) { return Err(ApiError::Parse("Hooks cannot change record identity".into())); }
                // Files: uploads become kept files; ones let go of are removed after commit.
                let released=super::files::resolve_all(self,&model.resource,operation,id,previous.as_ref(),&mut record).await?;
                if operation=="delete" {
                    for related in self.registry.models.values() {
                        for field in &related.resource.fields {
                            if field.related_resource.as_deref()==Some(kind) {
                                let sql=if field.many {"SELECT EXISTS(SELECT 1 FROM app_records WHERE kind=$1 AND data->$2 @> to_jsonb($3::text))"} else {"SELECT EXISTS(SELECT 1 FROM app_records WHERE kind=$1 AND data->>$2=$3)"};
                                let used:bool=sqlx::query_scalar(sql).bind(&related.resource.plural_name).bind(&field.name).bind(id.to_string()).fetch_one(&mut *self.connection).await.map_err(ApiError::internal)?;
                                if used { return Err(ApiError::Conflict("This record is still referenced".into())); }
                            }
                        }
                    }
                    sqlx::query("DELETE FROM app_records WHERE kind=$1 AND id=$2").bind(kind).bind(id).execute(&mut *self.connection).await.map_err(ApiError::internal)?;
                } else {
                    validate_record(self,&model,&record).await?;
                    // Check proposed ownership as well as existing ownership.
                    // Role filters cannot be bypassed by reassigning a row.
                    check_proposed_scope(&resource,&record)?;
                    let mut data=record.clone();
                    for reserved in ["id","created","updated"] { data.as_object_mut().unwrap().remove(reserved); }
                    record=sqlx::query_scalar(&format!("INSERT INTO app_records(id,kind,data) VALUES($1,$2,$3) ON CONFLICT(id) DO UPDATE SET data=EXCLUDED.data,updated=now() RETURNING {DOCUMENT}")).bind(id).bind(kind).bind(data).fetch_one(&mut *self.connection).await.map_err(ApiError::internal)?;
                }
                for file in &released { super::files::release(self,file).await?; }
                if let Some(hook)=&model.hook { hook.after(self,operation,previous.as_ref(),&record).await?; }
                Ok(output(&resource,record))
            }.await;
            self.depth -= 1;
            if result.is_err() {
                sqlx::query(&format!("ROLLBACK TO SAVEPOINT {savepoint}"))
                    .execute(&mut *self.connection)
                    .await
                    .map_err(ApiError::internal)?;
            }
            sqlx::query(&format!("RELEASE SAVEPOINT {savepoint}"))
                .execute(&mut *self.connection)
                .await
                .map_err(ApiError::internal)?;
            result
        })
    }
    /// Queue work atomically with the current write. Rejects unknown handlers, invalid keys, reused keys with different input, or database failures.
    ///
    /// # Errors
    /// Rejects unknown handlers, invalid keys, reused keys with different input, or database failures.
    pub async fn enqueue(&mut self, task: &str, key: &str, input: Value) -> Result<Uuid, ApiError> {
        if !self.registry.tasks.contains_key(task) || key.is_empty() || key.len() > 200 {
            return Err(ApiError::Parse(
                "Use a registered task and an idempotency key up to 200 characters".into(),
            ));
        }
        sqlx::query_scalar("INSERT INTO app_tasks(id,name,idempotency_key,input,actor) VALUES($1,$2,$3,$4,$5) ON CONFLICT(name,idempotency_key) DO UPDATE SET idempotency_key=EXCLUDED.idempotency_key WHERE app_tasks.input=EXCLUDED.input AND app_tasks.actor=EXCLUDED.actor RETURNING id")
            .bind(Uuid::new_v4()).bind(task).bind(key).bind(input).bind(json!({"id":self.actor.id})).fetch_optional(&mut *self.connection).await.map_err(ApiError::internal)?.ok_or_else(|| ApiError::Conflict("Idempotency key already belongs to different task input or actor".into()))
    }
}
/// A record as people see it: every readable field, `null` where it holds no
/// value, so clients can tell an empty field from one they have not loaded.
pub(super) fn output(resource: &Resource, mut value: Value) -> Value {
    let id = value["id"].as_str().unwrap_or_default().to_owned();
    let object = value.as_object_mut().unwrap();
    object.retain(|name, _| resource.field(name).is_some_and(|f| !f.write_only));
    for field in resource.fields.iter().filter(|f| f.kind == FieldKind::File) {
        if let Some(file) = object.get_mut(&field.name) {
            *file = super::files::public(&resource.plural_name, &id, &field.name, file);
        }
    }
    for field in &resource.fields {
        if !field.write_only && !field.deferred && !object.contains_key(&field.name) {
            object.insert(field.name.clone(), Value::Null);
        }
    }
    value
}
/// Every id a relation field holds must name an existing record the actor may
/// read: referencing a record grants no access to a hidden row.
async fn validate_references(
    context: &mut Context<'_>,
    field: &Field,
    target: &str,
    value: &Value,
) -> Result<(), ApiError> {
    let ids: Vec<Uuid> = match value {
        Value::Array(items) => items
            .iter()
            .filter_map(|item| item.as_str().and_then(|s| Uuid::parse_str(s).ok()))
            .collect(),
        _ => vec![Uuid::parse_str(value.as_str().unwrap_or_default()).map_err(ApiError::internal)?],
    };
    for id in ids {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app_records WHERE kind=$1 AND id=$2)")
                .bind(target)
                .bind(id)
                .fetch_one(&mut *context.connection)
                .await
                .map_err(ApiError::internal)?;
        if !exists {
            return Err(ApiError::Parse(format!(
                "Unknown related record: {}",
                field.name
            )));
        }
        if context.registry.models.contains_key(target) {
            context.get(target, id).await?;
        }
    }
    Ok(())
}
async fn validate_record(
    context: &mut Context<'_>,
    model: &Model,
    record: &Value,
) -> Result<(), ApiError> {
    let object = record
        .as_object()
        .ok_or_else(|| ApiError::Parse("Expected record object".into()))?;
    for name in object.keys() {
        if model.resource.field(name).is_none() {
            return Err(ApiError::Parse(format!("Unregistered field: {name}")));
        }
    }
    for field in &model.resource.fields {
        if ["id", "created", "updated"].contains(&field.name.as_str()) {
            continue;
        }
        let value = &record[&field.name];
        if value.is_null() {
            if field.required || (!field.nullable && object.contains_key(&field.name)) {
                return Err(ApiError::Parse(format!("Field required: {}", field.name)));
            }
            continue;
        }
        let valid = match field.kind {
            FieldKind::Boolean => value.is_boolean(),
            FieldKind::Integer => value.as_i64().is_some(),
            FieldKind::Float | FieldKind::Decimal | FieldKind::Money => {
                value.as_f64().is_some_and(f64::is_finite)
            }
            FieldKind::Relation if field.many => value.as_array().is_some_and(|items| {
                items
                    .iter()
                    .all(|item| item.as_str().is_some_and(|s| Uuid::parse_str(s).is_ok()))
            }),
            FieldKind::Uuid | FieldKind::Relation => {
                value.as_str().is_some_and(|s| Uuid::parse_str(s).is_ok())
            }
            FieldKind::Json => true,
            // A kept file, as the write resolved it.
            FieldKind::File => value.get("store").is_some_and(Value::is_string),
            _ => value.is_string(),
        };
        if !valid {
            return Err(ApiError::Parse(format!("Invalid value for {}", field.name)));
        }
        if let Some(target) = &field.related_resource {
            validate_references(context, field, target, value).await?;
        }
    }
    for unique in &model.unique {
        if unique.iter().any(|field| record[field].is_null()) {
            continue;
        }
        let mut query =
            QueryBuilder::<Postgres>::new("SELECT EXISTS(SELECT 1 FROM app_records WHERE kind=");
        query
            .push_bind(model.resource.plural_name.clone())
            .push(" AND id<>")
            .push_bind(Uuid::parse_str(record["id"].as_str().unwrap()).unwrap());
        for field in unique {
            query
                .push(" AND data->")
                .push_bind(field.clone())
                .push(" = ")
                .push_bind(record[field].clone());
        }
        query.push(")");
        if query
            .build_query_scalar::<bool>()
            .fetch_one(&mut *context.connection)
            .await
            .map_err(ApiError::internal)?
        {
            return Err(ApiError::Conflict(format!(
                "Duplicate {}",
                unique.join(", ")
            )));
        }
    }
    Ok(())
}
fn expression(
    query: &mut QueryBuilder<'_, Postgres>,
    resource: &Resource,
    name: &str,
) -> Result<(), ApiError> {
    let field = resource
        .field(name)
        .ok_or_else(|| ApiError::Parse("Unknown filter/sort field".into()))?;
    if ["id", "created", "updated"].contains(&name) {
        query.push(format!("{name}::text"));
    } else {
        query.push("(data->>").push_bind(name.to_owned()).push(")");
        if matches!(
            field.kind,
            FieldKind::Integer | FieldKind::Decimal | FieldKind::Float | FieldKind::Money
        ) {
            query.push("::numeric");
        }
    }
    Ok(())
}
fn query_filters(
    query: &mut QueryBuilder<'_, Postgres>,
    resource: &Resource,
    features: &QueryFeatures,
) -> Result<(), ApiError> {
    row_filter(query, resource)?;
    for filter in &features.filters {
        if filter.field_reference || !filter.relation.is_empty() || filter.values.is_empty() {
            return Err(ApiError::Parse("Unsupported filter".into()));
        }
        let field = resource
            .field(&filter.field)
            .ok_or_else(|| ApiError::Parse("Unknown filter field".into()))?;
        if field.write_only {
            return Err(ApiError::Forbidden);
        }
        query.push(if filter.exclude {
            " AND NOT ("
        } else {
            " AND ("
        });
        if filter.operator == crate::FilterOperator::IsNull {
            let expected = crate::FilterOperator::null_expected(&filter.values[0])
                .ok_or_else(|| ApiError::Parse("isnull expects true/false or 1/0".into()))?;
            expression(query, resource, &filter.field)?;
            query.push(if expected { " IS NULL" } else { " IS NOT NULL" });
            query.push(")");
            continue;
        }
        for (i, value) in filter.values.iter().enumerate() {
            if i > 0 {
                query.push(" OR ");
            }
            expression(query, resource, &filter.field)?;
            use crate::FilterOperator as F;
            query.push(match filter.operator {
                F::Eq | F::In => " = ",
                F::Gt => " > ",
                F::Gte => " >= ",
                F::Lt => " < ",
                F::Lte => " <= ",
                F::IContains => " ILIKE ",
                _ => return Err(ApiError::Parse("Unsupported filter operator".into())),
            });
            if matches!(
                field.kind,
                FieldKind::Integer | FieldKind::Decimal | FieldKind::Float | FieldKind::Money
            ) {
                let value = value
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite())
                    .ok_or_else(|| ApiError::Parse("Expected numeric filter".into()))?;
                query.push_bind(value);
            } else if filter.operator == F::IContains {
                query.push_bind(format!(
                    "%{}%",
                    value
                        .replace('\\', "\\\\")
                        .replace('%', "\\%")
                        .replace('_', "\\_")
                ));
            } else {
                query.push_bind(value.clone());
            }
        }
        query.push(")");
    }
    Ok(())
}
fn row_filter(query: &mut QueryBuilder<'_, Postgres>, resource: &Resource) -> Result<(), ApiError> {
    // Environment availability also applies to owners and elevated tasks.
    if resource.plural_name == "providers" {
        query.push(" AND NOT EXISTS (SELECT 1 FROM app_integration_availability a WHERE a.integration=app_records.data->>'integration' AND NOT a.available)");
    }
    if let Some(filter) = &resource.effective_row_filter {
        query.push(" AND (");
        predicate(query, resource, filter)?;
        query.push(")");
    }
    Ok(())
}
fn predicate(
    query: &mut QueryBuilder<'_, Postgres>,
    resource: &Resource,
    filter: &PermissionFilter,
) -> Result<(), ApiError> {
    match filter {
        PermissionFilter::All => {
            query.push("true");
        }
        PermissionFilter::None => {
            query.push("false");
        }
        PermissionFilter::Group {
            connector,
            negated,
            children,
        } => {
            if *negated {
                query.push("NOT ");
            }
            query.push("(");
            if children.is_empty() {
                query.push("false");
            }
            for (i, child) in children.iter().enumerate() {
                if i > 0 {
                    query.push(if connector.eq_ignore_ascii_case("or") {
                        " OR "
                    } else {
                        " AND "
                    });
                }
                predicate(query, resource, child)?;
            }
            query.push(")");
        }
        PermissionFilter::Condition { lookup, value } => {
            condition(query, resource, lookup, value)?;
        }
    }
    Ok(())
}
/// One row-permission comparison. Numeric fields compare as numbers (a value
/// that is not a number matches nothing), everything else as text; `in` is a
/// disjunction of comparisons and `icontains` a case-insensitive substring.
fn condition(
    query: &mut QueryBuilder<'_, Postgres>,
    resource: &Resource,
    lookup: &str,
    value: &Value,
) -> Result<(), ApiError> {
    let (name, operator) = crate::split_lookup(lookup);
    let field = resource
        .field(name)
        .ok_or_else(|| ApiError::Parse("Unknown row permission field".into()))?;
    let numeric = matches!(
        field.kind,
        FieldKind::Integer | FieldKind::Decimal | FieldKind::Float | FieldKind::Money
    ) && operator != "icontains";
    let column = |query: &mut QueryBuilder<'_, Postgres>| {
        if ["id", "created", "updated"].contains(&name) {
            query.push(format!("{name}::text"));
        } else {
            query.push("(data->>").push_bind(name.to_owned()).push(")");
            if numeric {
                query.push("::numeric");
            }
        }
    };
    if operator == "isnull" {
        column(query);
        query.push(if value.as_bool().unwrap_or(true) {
            " IS NULL"
        } else {
            " IS NOT NULL"
        });
        return Ok(());
    }
    let values: Vec<&Value> = if operator == "in" {
        value
            .as_array()
            .map(|items| items.iter().collect())
            .unwrap_or_default()
    } else {
        vec![value]
    };
    if values.is_empty() {
        query.push("false");
        return Ok(());
    }
    query.push("(");
    for (index, item) in values.iter().enumerate() {
        if index > 0 {
            query.push(" OR ");
        }
        let text = scope_value(item, resource);
        let comparison = match operator {
            "gt" => " > ",
            "gte" => " >= ",
            "lt" => " < ",
            "lte" => " <= ",
            "icontains" => " ILIKE ",
            _ => " = ",
        };
        if numeric {
            match text.trim().parse::<f64>().ok().filter(|v| v.is_finite()) {
                Some(number) => {
                    column(query);
                    query.push(comparison).push_bind(number);
                }
                None => {
                    query.push("false");
                }
            }
        } else if operator == "icontains" {
            column(query);
            query.push(comparison).push_bind(format!(
                "%{}%",
                text.replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            ));
        } else {
            column(query);
            query.push(comparison).push_bind(text);
        }
    }
    query.push(")");
    Ok(())
}
fn scope_value(value: &Value, resource: &Resource) -> String {
    if value == "$user.id" {
        resource.row_actor_id.clone().unwrap_or_default()
    } else {
        value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned)
    }
}
fn check_proposed_scope(resource: &Resource, record: &Value) -> Result<(), ApiError> {
    let actor = resource.row_actor_id.as_deref().unwrap_or_default();
    if resource
        .effective_row_filter
        .as_ref()
        .is_some_and(|f| !crate::filter_matches(f, record, actor))
    {
        Err(ApiError::Forbidden)
    } else {
        Ok(())
    }
}

pub fn metadata(model: &Model, actor: &Actor, registry: &Registry) -> Value {
    let resource = &registry
        .resource_for(&model.resource.plural_name, actor)
        .unwrap_or_else(|| model.resource.clone());
    let fields: Map<String,Value>=resource.fields.iter().map(|f| {
        // A relation is one the admin can follow only when the actor may list the
        // related resource; otherwise the field is just the id it holds.
        let visible=f.related_resource.as_deref().and_then(|related| registry.resource_for(related, actor)).is_some_and(|related| crate::operation_granted(&related, Some(actor.principal()), "list", true));
        let typ=match f.kind {FieldKind::DateTime=>json!("datetime"), FieldKind::Relation if visible=>json!(if f.many {"many"} else {"one"}), FieldKind::Relation=>json!("uuid"), _=>serde_json::to_value(&f.kind).unwrap_or(Value::Null)};
        let related=f.related_resource.clone().filter(|_| visible);
        (f.name.clone(),json!({"name":f.name,"label":f.label.clone().unwrap_or_else(||crate::python_title(&f.name.replace('_'," "))),"description":f.description,"type":typ,"read_only":f.read_only,"required":f.required,"nullable":f.nullable,"null":f.nullable,"many":f.many,"ui":true,"hidden":f.write_only,"deferred":f.deferred,"sortable":!f.write_only,"filterable":!f.write_only,"related":related,"related_resource":f.related_resource}))
    }).collect();
    let names: Vec<_> = resource
        .fields
        .iter()
        .filter(|f| !f.read_only && !f.write_only)
        .map(|f| f.name.clone())
        .collect();
    let mut value = json!({"type":"resource","name":resource.plural_name,"singular":resource.name,"singular_name":resource.name,"label":crate::python_title(&resource.plural_name.replace('_'," ")),"icon":"table","url":format!("/api/admin/{}/",resource.plural_name),"id_field":"id","name_field":"name","section":"App","fields":fields,"features":{"detail":true},"sections":[{"name":"details","label":"Details","fields":names}],"list_fields":resource.list_fields});
    if let Some(extra) = resource.metadata.as_ref().and_then(Value::as_object) {
        for (name, field) in extra
            .get("field_metadata")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if let (Some(target), Some(field)) =
                (value["fields"][name].as_object_mut(), field.as_object())
            {
                target.extend(field.clone());
            }
        }
        if let Some(object) = value.as_object_mut() {
            object.extend(
                extra
                    .iter()
                    .filter(|(key, _)| *key != "field_metadata")
                    .map(|(key, field)| (key.clone(), field.clone())),
            );
        }
    }
    let effective = crate::resource_metadata(resource, Some(actor.principal()));
    value["permissions"] = effective["permissions"].clone();
    value["actions"] = json!(
        registry
            .actions
            .iter()
            .filter(|((kind, name), action)| {
                kind == &resource.plural_name && actor.may_run_action(kind, name, action)
            })
            .map(|((kind, name), action)| action.details.metadata(kind, name))
            .collect::<Vec<_>>()
    );
    value
}
impl ActionDetails {
    /// The admin's description of the action: where to POST it (`:id` stands
    /// for the record), how to present it, and when it applies.
    #[must_use]
    pub fn metadata(&self, kind: &str, name: &str) -> Value {
        let label = self
            .label
            .clone()
            .unwrap_or_else(|| crate::python_title(&name.replace('_', " ")));
        let mut value = json!({"name":name,"label":label,"method":"post","methods":["POST"],"detail":true,"url":format!("/api/admin/{kind}/:id/actions/{name}/")});
        if self.navigate {
            value["navigate"] = json!(true);
        }
        for (key, detail) in [
            ("icon", &self.icon),
            ("description", &self.description),
            ("confirm", &self.confirm),
        ] {
            if let Some(detail) = detail {
                value[key] = json!(detail);
            }
        }
        if !self.when.is_empty() {
            // The admin evaluates `instance.<field>[.in|.isnull]` against the record.
            value["when"] = Value::Object(
                self.when
                    .iter()
                    .map(|(lookup, expected)| {
                        let path = match lookup.split_once("__") {
                            Some((field, operator)) => format!("instance.{field}.{operator}"),
                            None => format!("instance.{lookup}"),
                        };
                        (path, expected.clone())
                    })
                    .collect(),
            );
        }
        if !self.parameters.is_empty() {
            value["parameters"] = Value::Object(self.parameters.clone());
        }
        value
    }
    /// Whether a record meets the action's `when` lookups.
    #[must_use]
    pub fn applies_to(&self, record: &Value) -> bool {
        self.when.iter().all(|(lookup, expected)| {
            let (field, operator) = lookup.split_once("__").unwrap_or((lookup, "exact"));
            let actual = &record[field];
            match operator {
                "in" => expected
                    .as_array()
                    .is_some_and(|values| values.iter().any(|value| same(actual, value))),
                "isnull" => actual.is_null() == (expected == &Value::Bool(true)),
                _ => same(actual, expected),
            }
        })
    }
    /// Field errors for required parameters the request left out or empty.
    #[must_use]
    pub fn missing(&self, data: &Value) -> crate::FieldErrors {
        self.parameters
            .iter()
            .filter(|(_, spec)| spec["required"] == true)
            .filter(|(name, _)| match &data[name.as_str()] {
                Value::Null => true,
                Value::String(text) => text.trim().is_empty(),
                _ => false,
            })
            .map(|(name, _)| (name.clone(), vec!["This field is required.".to_owned()]))
            .collect()
    }
}
/// Scalars compare by value whatever their JSON type, so `"5"` matches `5`.
fn same(actual: &Value, expected: &Value) -> bool {
    let text = |value: &Value| match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(_) | Value::Bool(_) => Some(value.to_string()),
        _ => None,
    };
    actual == expected || (text(actual).is_some() && text(actual) == text(expected))
}
/// Admin field metadata for an action parameter.
fn parameter_metadata(name: &str, spec: &Value) -> Result<Value, String> {
    let Value::Object(spec) = spec else {
        return Err(format!("parameter {name} must be an object"));
    };
    if let Some(key) = spec.keys().find(|key| {
        !["type", "label", "description", "required", "choices"].contains(&key.as_str())
    }) {
        return Err(format!("parameter {name} has an unknown key: {key}"));
    }
    let typ = match spec.get("type") {
        None => "string",
        Some(Value::String(typ)) if typ == "datetime" => "date_time",
        Some(Value::String(typ)) => typ,
        Some(_) => return Err(format!("parameter {name} has a non-text type")),
    };
    let kind: FieldKind = serde_json::from_value(json!(typ))
        .ok()
        .filter(|kind| *kind != FieldKind::Relation && *kind != FieldKind::File)
        .ok_or_else(|| format!("parameter {name} has an unsupported type: {typ}"))?;
    let required = match spec.get("required") {
        None => false,
        Some(Value::Bool(required)) => *required,
        Some(_) => return Err(format!("parameter {name}: required must be true or false")),
    };
    let text = |key: &str| match spec.get(key) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("parameter {name}: {key} must be text")),
    };
    let label = text("label")?.unwrap_or_else(|| crate::python_title(&name.replace('_', " ")));
    let description = text("description")?;
    let typ = if kind == FieldKind::DateTime {
        json!("datetime")
    } else {
        serde_json::to_value(&kind).unwrap_or(Value::Null)
    };
    let mut field = json!({"name":name,"label":label,"description":description,"type":typ,"read_only":false,"required":required,"nullable":!required,"null":!required,"many":false,"ui":true,"hidden":false,"deferred":false,"sortable":false,"filterable":false});
    match spec.get("choices") {
        None => {}
        Some(Value::Array(items)) => {
            let choices = items
                .iter()
                .map(|item| match item {
                    Value::Object(choice) if choice.get("id").is_some_and(|id| !id.is_object() && !id.is_array()) => Ok(json!({"id":choice["id"],"label":choice.get("label").unwrap_or(&choice["id"])})),
                    Value::String(_) | Value::Number(_) | Value::Bool(_) => Ok(json!({"id":item,"label":item})),
                    _ => Err(format!("parameter {name} has a malformed choice")),
                })
                .collect::<Result<Vec<_>, _>>()?;
            field["choices"] = json!(choices);
        }
        Some(_) => return Err(format!("parameter {name}: choices must be a list")),
    }
    Ok(field)
}
