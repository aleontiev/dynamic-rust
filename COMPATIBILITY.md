# Dynamic REST compatibility

This crate implements the protocol surfaces below. Host applications remain
responsible for execution, persistence, authentication and nested expansion.
It does not claim complete compatibility with every Dynamic REST implementation.

| Surface | Status | Executable coverage |
| --- | --- | --- |
| Single and plural envelopes | Implemented | `payload`, `response` tests |
| Pagination metadata | Implemented | counted, cursor and `exclude_count` tests |
| Bracketed query parsing | Implemented | filters, sort, include/exclude, combine, cursor, truthiness tests |
| Top-level field selection | Implemented | deferred fields, list fields, wildcard exclusion tests |
| Nested selection | Parsed | expansion must be supplied by the host serializer/store |
| Scalar representation | Implemented | files, datetimes, decimals, money tests |
| Role and field permissions | Implemented | ordered overrides and effective-resource tests |
| Resource metadata | Implemented | metadata and Python title behavior tests |
| Router identity and canonical paths | Implemented | registration and duplicate identity tests |
| Bulk payload recognition | Implemented | bare and enveloped bulk tests |
| Sideload merge/deduplication | Implemented | identity, merge, and primary-type collision tests |
| Relationship links | Implemented | self/default/static/disabled/sideload/exclusion tests; callable links remain host-resolved |
| Embedded relation rendering | Implemented | typed rows, debug identity and opaque JSON tests |
| Query execution | Host adapter | the crate parses an engine-neutral query plan |
| Persistence | Host adapter | `ResourceStore`; no database driver dependency |
| Authentication and tenancy | Host application | intentionally outside this crate |

`cargo test --all-features` and strict Clippy are the local conformance gate.

### Relation querysets

A relation field can declare `"relation_filter": {"owner__active": true,
"created__gte": {"relative_days": -7}}`. The predicates are conjunctive.
Read `field.relation_filter.predicates()` in the storage adapter. Resolve
paths against the related model, bind scalar values and calculate the
inclusive date boundary at read time. Validate paths when loading a schema.
Intersect these predicates with permissions and request filters before
fetching IDs or rows, ordering, counts and pagination. Scope them to that
field so direct reads and other relationships retain their own semantics.

Omitted filters default to empty. Rust struct literals need
`relation_filter: RelationFilter::default()`. The protocol library supplies
the validated predicates. Each storage implementation supplies query execution.
