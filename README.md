# dynamic-rust

A reusable Rust implementation of the Dynamic REST wire protocol. It provides
resource metadata, permissions, query parsing, field selection, response
representations, relationship links, and sideloading primitives.

The core crate has no database driver or async web framework dependency. Hosts
provide resource schemas and implement `ResourceStore`; the optional `axum`
feature renders `ApiError` as an Axum response.

```toml
[dependencies]
dynamic-rust = { git = "https://github.com/aleontiev/dynamic-rust", features = ["axum"] }
```

Pin a full Git revision in production. This repository is the distribution source;
no crates.io release is implied.

Run `cargo test --all-features` and `cargo clippy --all-targets --all-features -- -D warnings`.
See [COMPATIBILITY.md](COMPATIBILITY.md) for implemented surfaces and limitations.

MIT license. Author: alonetiev@gmail.com.

## PostgreSQL application runtime

Enable the optional `application` feature for registered business models, CRUD,
transactional hooks/actions, durable tasks and shared app authentication. See
[the application guide](APPLICATION.md) and its executable integration tests.

## Adapting Django serializers

Use `ResourceMode::Django` on resources imported from Django REST Framework.
It ignores unknown and read-only inputs, coerces integer fields against
serializer bounds and reports field errors at the top level. When row filters
are configured, only explicit filters contribute rows. OPTIONS describes role
grants even for a superuser. The application runtime keeps the default
`ResourceMode::Strict` behavior. Both modes can coexist in one process.

For typed relations, build a `RenderedRow` and pass it to `RowRenderer`.
It merges related records by identity, preserves opaque JSON fields and
emits identity metadata only when debug output is enabled. Enable
`serde_json/preserve_order` in the host for insertion-ordered envelopes.
The tag-based `SideloadingProcessor` and default `ApiDocument` constructors
continue to remove internal identity tags. Use `PageMeta::cursor` for string
page tokens and an explicit null cursor on the last page.
