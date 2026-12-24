//! Domain type definitions for `host/filesystem/*` (EXTENSION-HOST-FILESYSTEM §2,
//! §3.2–§3.4, §11). Domain types are not bootstrap (§11) — they're written
//! into the tree at handler-install time, mirroring the Go reference
//! impl's `RegisterTypes`. Persistence makes them visible to remote
//! peers walking `system/type/local/files/*` for validation.

use entity_types::{FieldSpec, TypeDefBuilder, TypeDefinition};

fn t(name: &str) -> FieldSpec {
    FieldSpec::type_ref(name)
}
fn opt(name: &str) -> FieldSpec {
    FieldSpec::optional(name)
}
fn arr(element: FieldSpec) -> FieldSpec {
    FieldSpec::array(element)
}
fn opt_arr(element: FieldSpec) -> FieldSpec {
    FieldSpec::optional_array(element)
}

fn file() -> TypeDefinition {
    TypeDefBuilder::new("host/filesystem/file")
        .field("path", t("primitive/string"))
        .field("size", t("primitive/uint"))
        .field("modified_at", opt("primitive/uint"))
        .field("content", t("system/hash"))
        .field("media_type", opt("primitive/string"))
        .field("written", opt("primitive/bool"))
        .build()
}

/// `APP-CONVENTION-FILE-BUNDLE` §2's three entries, which this handler binds
/// since FILES Amendment 14 (A14-1). `executable` is written only when true;
/// a link's `target` is bytes as the source holds them; a directory is `{}`.
fn bundle_file() -> TypeDefinition {
    TypeDefBuilder::new("app/file-bundle/file")
        .field("content", t("system/hash"))
        .field("executable", opt("primitive/bool"))
        .build()
}

fn bundle_link() -> TypeDefinition {
    TypeDefBuilder::new("app/file-bundle/link")
        .field("target", t("primitive/bytes"))
        .build()
}

fn bundle_directory() -> TypeDefinition {
    TypeDefBuilder::new("app/file-bundle/directory").build()
}

/// FILES A14-2: the writer's declaration beside an entry in a person's folder.
fn declaration() -> TypeDefinition {
    TypeDefBuilder::new("app/files/declaration")
        .field("media_type", opt("primitive/string"))
        .field("modified_at", opt("primitive/uint"))
        .build()
}

/// APP-CONVENTION-FILES F-2's record (§11a L-1). ⛔ Retired by FILES Amendment
/// 14: no longer bound here, still read, so still described.
fn app_file() -> TypeDefinition {
    TypeDefBuilder::new("app/files/file")
        .field("content", t("system/hash"))
        .field("size", t("primitive/uint"))
        .field("media_type", opt("primitive/string"))
        .field("modified_at", opt("primitive/uint"))
        .build()
}

fn directory() -> TypeDefinition {
    TypeDefBuilder::new("host/filesystem/directory")
        .field("path", t("primitive/string"))
        .field("children", opt_arr(t("host/filesystem/directory/entry")))
        .field("total", opt("primitive/uint"))
        .field("cursor", opt("primitive/string"))
        .field("modified_at", opt("primitive/uint"))
        .build()
}

fn directory_entry() -> TypeDefinition {
    TypeDefBuilder::new("host/filesystem/directory/entry")
        .field("name", t("primitive/string"))
        .field("entity_path", t("system/tree/path"))
        .field("entry_type", t("primitive/string"))
        .field("size", opt("primitive/uint"))
        .field("modified_at", opt("primitive/uint"))
        .build()
}

fn deleted() -> TypeDefinition {
    TypeDefBuilder::new("host/filesystem/deleted")
        .field("path", t("primitive/string"))
        .field("existed", t("primitive/bool"))
        .build()
}

fn root_config() -> TypeDefinition {
    TypeDefBuilder::new("host/filesystem/root-config")
        .field("filesystem_root", t("primitive/string"))
        .field("read_only", opt("primitive/bool"))
        .field("exclude", opt_arr(t("primitive/string")))
        .field("include", opt_arr(t("primitive/string")))
        .field("publish_descriptors", opt("primitive/bool"))
        .build()
}

fn watcher_config() -> TypeDefinition {
    TypeDefBuilder::new("host/filesystem/watcher-config")
        .field("root_name", t("primitive/string"))
        .field("status", t("primitive/string"))
        .field("debounce_ms", opt("primitive/uint"))
        .field("error_message", opt("primitive/string"))
        .field("hold", opt("primitive/string"))
        .field("held_unbinds", opt("primitive/uint"))
        .field("confirm_hold", opt("primitive/string"))
        .field("max_unbind_fraction", opt("primitive/float"))
        .build()
}

fn write_request() -> TypeDefinition {
    TypeDefBuilder::new("host/filesystem/write-request")
        .field("bytes", opt("primitive/bytes"))
        .field("content", opt("system/hash"))
        .field("media_type", opt("primitive/string"))
        .field("create_dirs", opt("primitive/bool"))
        .build()
}

/// EXTENSION-CONTENT §4.2's `get-request` convention, as DOMAIN-LOCAL-FILES
/// v1.6 DRAFT 4 §3.2 item 1 adopts it.
fn get_request() -> TypeDefinition {
    TypeDefBuilder::new("host/filesystem/get-request")
        .field("blob_hash", t("system/hash"))
        .field("hashes", arr(t("system/hash")))
        .build()
}

fn watch_request() -> TypeDefinition {
    TypeDefBuilder::new("host/filesystem/watch-request")
        .field("action", opt("primitive/string"))
        .field("debounce_ms", opt("primitive/uint"))
        .build()
}

fn list_request() -> TypeDefinition {
    TypeDefBuilder::new("host/filesystem/list-request")
        .field("cursor", opt("primitive/string"))
        .field("limit", opt("primitive/uint"))
        .build()
}

/// The 9 domain type definitions (§11), the file-bundle entries and the
/// declaration this handler binds (FILES A14-1, A14-2), the retired
/// `app/files/file` it still reads, and v1.6's `get-request` input — all
/// registered at handler install.
pub fn all_domain_types() -> Vec<TypeDefinition> {
    vec![
        directory_entry(),
        file(),
        bundle_file(),
        bundle_link(),
        bundle_directory(),
        declaration(),
        app_file(),
        directory(),
        deleted(),
        root_config(),
        watcher_config(),
        write_request(),
        watch_request(),
        list_request(),
        get_request(),
    ]
}
