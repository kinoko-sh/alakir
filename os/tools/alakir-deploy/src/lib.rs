//! Library core for `alakir-deploy`:
//! 1. Strict `alakir.toml` parser -> canonical sorted `ManifestBody`
//! 2. Deduplicated `cargo build --release --target wasm32-unknown-unknown` runner
//! 3. Pre-AOT static Wasm validator (zero imports, 1 memory within budget, exact exports & types)
//! 4. In-process Pulley64 AOT compilation (`alakir_pulley_cfg::build_pulley_config()`)
//! 5. Ed25519 `ALKRAP01` bundle signing + self-verification
//! 6. Pure-Rust TLS 1.3 mTLS client for `:8443` `GET /admin/apps/<app>` & `POST /admin/deploy/<app>`

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use alakir_app_manifest::{
    APP_MANIFEST_FORMAT_V1, DbSpec, ManifestBody, ModuleMeta, ObjectCaps, ObjectKind,
    ObjectLimits, ObjectSpec, RouteSpec, StreamSpec, TargetOps, assemble_app_bundle,
    encode_manifest_body, parse_app_bundle, validate_manifest,
};
use alakir_os_abi::{
    CAP_CAS_READ, CAP_CAS_WRITE, CAP_DB_BRANCH, CAP_DB_RO, CAP_DB_RW, CAP_DO_CALL, CAP_DO_CAST,
    CAP_STREAM_CONSUME, CAP_STREAM_PRODUCE, MAX_APP_BUNDLE_BYTES, MAX_APP_TOTAL_CWASM_BYTES,
    PULLEY_ABI_HASH,
};
use alakir_pulley_cfg::build_pulley_config;
use alakir_tls_crypto::{
    crypto_provider, seed_rng, sha256_bytes, sign_app_manifest, verify_app_manifest,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use toml_edit::{DocumentMut, Item, TableLike, Value};
use wasmparser::{ExternalKind, Parser, Payload, SubType, ValType};
use wasmtime::Engine;

struct CompiledArtifact {
    cwasm_bytes: Vec<u8>,
    wasm_sha256: [u8; 32],
    cwasm_sha256: [u8; 32],
}

/// TLS 1.3 mTLS connection parameters for AlakirOS `:8443` admin plane.
#[derive(Clone, Copy)]
pub struct MtlsClient<'a> {
    pub endpoint: &'a str,
    pub sni_override: Option<&'a str>,
    pub ca_pem: &'a Path,
    pub cert_pem: &'a Path,
    pub key_pem: &'a Path,
}

/// Code source declared on a `[worker.*]`, `[do.*]`, or `[workflow.*]` object.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CodeSource {
    Crate {
        pkg: String,
        bin: Option<String>,
        features: Vec<String>,
        no_default_features: bool,
    },
    Wasm {
        rel_path: String,
    },
}

/// Parsed `alakir.toml` together with per-object build sources (in canonical sorted object order).
#[derive(Clone, Debug)]
pub struct ParsedConfig {
    pub manifest: ManifestBody,
    pub object_sources: Vec<CodeSource>,
}

/// Built & signed `ALKRAP01` artifact ready for writing to disk or pushing over `:8443` mTLS.
#[derive(Clone, Debug)]
pub struct BuiltBundle {
    pub app_name: String,
    pub version: u64,
    pub module_count: usize,
    pub object_count: usize,
    pub manifest_bytes: Vec<u8>,
    pub bundle_bytes: Vec<u8>,
}

fn require_str(tbl: &dyn TableLike, key: &str, ctx: &str) -> Result<String, String> {
    tbl.get(key)
        .and_then(Item::as_str)
        .map(String::from)
        .ok_or_else(|| format!("{ctx}: missing or non-string `{key}`"))
}

fn opt_str(tbl: &dyn TableLike, key: &str, ctx: &str) -> Result<Option<String>, String> {
    match tbl.get(key) {
        None => Ok(None),
        Some(item) => item
            .as_str()
            .map(|s| Some(String::from(s)))
            .ok_or_else(|| format!("{ctx}: `{key}` must be a string")),
    }
}

fn opt_u64(tbl: &dyn TableLike, key: &str, ctx: &str) -> Result<Option<u64>, String> {
    match tbl.get(key) {
        None => Ok(None),
        Some(item) => {
            let v = item
                .as_integer()
                .ok_or_else(|| format!("{ctx}: `{key}` must be an integer"))?;
            u64::try_from(v)
                .map(Some)
                .map_err(|_| format!("{ctx}: `{key}` must be >= 0"))
        }
    }
}

fn opt_bool(tbl: &dyn TableLike, key: &str, ctx: &str) -> Result<bool, String> {
    match tbl.get(key) {
        None => Ok(false),
        Some(item) => item
            .as_bool()
            .ok_or_else(|| format!("{ctx}: `{key}` must be a boolean")),
    }
}

fn opt_str_array(tbl: &dyn TableLike, key: &str, ctx: &str) -> Result<Vec<String>, String> {
    let Some(item) = tbl.get(key) else {
        return Ok(Vec::new());
    };
    let arr = item
        .as_array()
        .ok_or_else(|| format!("{ctx}: `{key}` must be an array of strings"))?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr.iter() {
        let s = v
            .as_str()
            .ok_or_else(|| format!("{ctx}: `{key}` entries must be strings"))?;
        out.push(String::from(s));
    }
    Ok(out)
}

fn sort_unique_strings(mut items: Vec<String>, ctx: &str) -> Result<Vec<String>, String> {
    let mut seen = BTreeSet::new();
    for s in &items {
        if !seen.insert(s.as_bytes().to_vec()) {
            return Err(format!("{ctx}: duplicate entry `{s}`"));
        }
    }
    items.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(items)
}

fn parse_target_ops_entries(
    entries: Vec<String>,
    ctx: &str,
    parse_op: impl Fn(&str) -> Result<u8, String>,
) -> Result<Vec<TargetOps>, String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for raw in entries {
        let Some((target, ops_str)) = raw.split_once(':') else {
            return Err(format!(
                "{ctx}: explicit ops required in `{raw}` (expected `<target>:<op[,op]>`, no bare shorthands)"
            ));
        };
        if target.is_empty() || ops_str.is_empty() {
            return Err(format!("{ctx}: malformed capability `{raw}`"));
        }
        if !seen.insert(target.as_bytes().to_vec()) {
            return Err(format!("{ctx}: duplicate capability target `{target}`"));
        }
        let mut mask = 0u8;
        for tok in ops_str.split(',') {
            let bit = parse_op(tok.trim())?;
            mask |= bit;
        }
        out.push(TargetOps {
            target: String::from(target),
            ops: mask,
        });
    }
    out.sort_by(|a, b| a.target.as_bytes().cmp(b.target.as_bytes()));
    Ok(out)
}

fn parse_limits(tbl: &dyn TableLike, ctx: &str) -> Result<ObjectLimits, String> {
    let mut lim = ObjectLimits::default();
    let Some(item) = tbl.get("limits") else {
        return Ok(lim);
    };
    let ltbl = item
        .as_table_like()
        .ok_or_else(|| format!("{ctx}: `limits` must be a table"))?;
    for (k, _) in ltbl.iter() {
        if !matches!(
            k,
            "max_fuel" | "max_memory_kib" | "max_turns" | "reply_timeout_ms"
        ) {
            return Err(format!("{ctx}: unknown limit key `{k}`"));
        }
    }
    if let Some(v) = opt_u64(ltbl, "max_fuel", ctx)? {
        lim.max_fuel = v;
    }
    if let Some(v) = opt_u64(ltbl, "max_memory_kib", ctx)? {
        lim.max_memory_kib =
            u32::try_from(v).map_err(|_| format!("{ctx}: max_memory_kib overflow"))?;
    }
    if let Some(v) = opt_u64(ltbl, "max_turns", ctx)? {
        lim.max_turns = u16::try_from(v).map_err(|_| format!("{ctx}: max_turns overflow"))?;
    }
    if let Some(v) = opt_u64(ltbl, "reply_timeout_ms", ctx)? {
        lim.reply_timeout_ms =
            u32::try_from(v).map_err(|_| format!("{ctx}: reply_timeout_ms overflow"))?;
    }
    Ok(lim)
}

fn parse_routes(tbl: &dyn TableLike, ctx: &str) -> Result<Vec<RouteSpec>, String> {
    let Some(item) = tbl.get("routes") else {
        return Ok(Vec::new());
    };
    let mut routes = Vec::new();
    let push_route = |rtbl: &dyn TableLike, out: &mut Vec<RouteSpec>| -> Result<(), String> {
        for (k, _) in rtbl.iter() {
            if !matches!(k, "host" | "path_prefix") {
                return Err(format!("{ctx}.routes: unknown key `{k}`"));
            }
        }
        let host = require_str(rtbl, "host", &format!("{ctx}.routes"))?;
        let path_prefix = opt_str(rtbl, "path_prefix", &format!("{ctx}.routes"))?
            .unwrap_or_else(|| String::from("/"));
        out.push(RouteSpec { host, path_prefix });
        Ok(())
    };
    if let Some(arr) = item.as_array() {
        for elem in arr.iter() {
            let Value::InlineTable(it) = elem else {
                return Err(format!("{ctx}: `routes` entries must be tables"));
            };
            push_route(it, &mut routes)?;
        }
    } else if let Some(aot) = item.as_array_of_tables() {
        for t in aot.iter() {
            push_route(t, &mut routes)?;
        }
    } else {
        return Err(format!("{ctx}: `routes` must be an array of tables"));
    }
    routes.sort_by(|a, b| {
        (a.host.as_bytes(), a.path_prefix.as_bytes())
            .cmp(&(b.host.as_bytes(), b.path_prefix.as_bytes()))
    });
    for w in routes.windows(2) {
        if w[0] == w[1] {
            return Err(format!(
                "{ctx}: duplicate route ({}, {})",
                w[0].host, w[0].path_prefix
            ));
        }
    }
    Ok(routes)
}

fn parse_caps(tbl: &dyn TableLike, ctx: &str) -> Result<ObjectCaps, String> {
    let mut caps = ObjectCaps::default();
    let Some(item) = tbl.get("caps") else {
        return Ok(caps);
    };
    let ctbl = item
        .as_table_like()
        .ok_or_else(|| format!("{ctx}: `caps` must be a table"))?;
    for (k, _) in ctbl.iter() {
        if !matches!(
            k,
            "dos" | "db" | "streams" | "cas" | "leases" | "secrets" | "egress"
        ) {
            return Err(format!("{ctx}.caps: unknown capability primitive `{k}`"));
        }
    }

    caps.dos = parse_target_ops_entries(
        opt_str_array(ctbl, "dos", &format!("{ctx}.caps"))?,
        &format!("{ctx}.caps.dos"),
        |op| match op {
            "call" => Ok(CAP_DO_CALL),
            "cast" => Ok(CAP_DO_CAST),
            other => Err(format!(
                "{ctx}.caps.dos: unknown op `{other}` (expected `call` or `cast`)"
            )),
        },
    )?;

    caps.dbs = parse_target_ops_entries(
        opt_str_array(ctbl, "db", &format!("{ctx}.caps"))?,
        &format!("{ctx}.caps.db"),
        |op| match op {
            "ro" => Ok(CAP_DB_RO),
            // Canonical bit rule: `rw` encodes as `RO | RW`.
            "rw" => Ok(CAP_DB_RO | CAP_DB_RW),
            "branch" => Ok(CAP_DB_BRANCH),
            other => Err(format!(
                "{ctx}.caps.db: unknown op `{other}` (expected `ro`, `rw`, or `branch`)"
            )),
        },
    )?;

    caps.streams = parse_target_ops_entries(
        opt_str_array(ctbl, "streams", &format!("{ctx}.caps"))?,
        &format!("{ctx}.caps.streams"),
        |op| match op {
            "produce" => Ok(CAP_STREAM_PRODUCE),
            "consume" => Ok(CAP_STREAM_CONSUME),
            other => Err(format!(
                "{ctx}.caps.streams: unknown op `{other}` (expected `produce` or `consume`)"
            )),
        },
    )?;

    let cas_entries = sort_unique_strings(
        opt_str_array(ctbl, "cas", &format!("{ctx}.caps"))?,
        &format!("{ctx}.caps.cas"),
    )?;
    for op in cas_entries {
        match op.as_str() {
            "read" => caps.cas_ops |= CAP_CAS_READ,
            "write" => caps.cas_ops |= CAP_CAS_WRITE,
            other => {
                return Err(format!(
                    "{ctx}.caps.cas: unknown op `{other}` (expected `read` or `write`)"
                ));
            }
        }
    }

    caps.leases = sort_unique_strings(
        opt_str_array(ctbl, "leases", &format!("{ctx}.caps"))?,
        &format!("{ctx}.caps.leases"),
    )?;
    caps.secrets = sort_unique_strings(
        opt_str_array(ctbl, "secrets", &format!("{ctx}.caps"))?,
        &format!("{ctx}.caps.secrets"),
    )?;
    caps.egress = sort_unique_strings(
        opt_str_array(ctbl, "egress", &format!("{ctx}.caps"))?,
        &format!("{ctx}.caps.egress"),
    )?;

    Ok(caps)
}

/// Parse an `alakir.toml` string into a canonical `ParsedConfig` (with placeholder module digests
/// until the build/AOT step populates `modules`, ready for pre-build validation via `check_config`).
pub fn parse_alakir_toml(
    toml_str: &str,
    version: u64,
    extra_features: &[String],
) -> Result<ParsedConfig, String> {
    let doc: DocumentMut = toml_str
        .parse()
        .map_err(|e| format!("failed to parse alakir.toml: {e}"))?;
    let root = doc.as_table();

    for (k, _) in root.iter() {
        if !matches!(
            k,
            "schema"
                | "app"
                | "secrets"
                | "assets"
                | "db"
                | "stream"
                | "worker"
                | "do"
                | "workflow"
                | "verify"
                | "fuzz"
        ) {
            return Err(format!(
                "alakir.toml: unknown top-level key `{k}` (legacy keys like services/jobs/sandbox/runtime are forbidden)"
            ));
        }
    }

    let schema = opt_u64(root, "schema", "alakir.toml")?
        .ok_or_else(|| String::from("alakir.toml: missing `schema = 1`"))?;
    if schema != 1 {
        return Err(format!("alakir.toml: unsupported schema={schema} (expected 1)"));
    }

    let app_name = require_str(root, "app", "alakir.toml")?;
    let secrets = sort_unique_strings(opt_str_array(root, "secrets", "alakir.toml")?, "secrets")?;

    if let Some(assets) = root.get("assets") {
        let non_empty = assets.as_array().is_some_and(|a| !a.is_empty())
            || assets.as_table_like().is_some_and(|t| !t.is_empty())
            || assets.as_str().is_some_and(|s| !s.is_empty());
        if non_empty {
            return Err(String::from(
                "NotImplemented: `assets` is reserved for a future CAS static-assets slice",
            ));
        }
    }

    let mut databases = Vec::new();
    if let Some(item) = root.get("db") {
        let dtbl = item
            .as_table_like()
            .ok_or_else(|| String::from("`[db.*]` must be a table"))?;
        for (name, val) in dtbl.iter() {
            let t = val
                .as_table_like()
                .ok_or_else(|| format!("[db.{name}] must be a table"))?;
            for (k, _) in t.iter() {
                if k != "idle_suspend_ms" {
                    return Err(format!("[db.{name}]: unknown key `{k}`"));
                }
            }
            let idle_suspend_ms =
                opt_u64(t, "idle_suspend_ms", &format!("[db.{name}]"))?.unwrap_or(60_000);
            databases.push(DbSpec {
                name: String::from(name),
                idle_suspend_ms,
            });
        }
        databases.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    }

    let mut streams = Vec::new();
    if let Some(item) = root.get("stream") {
        let stbl = item
            .as_table_like()
            .ok_or_else(|| String::from("`[stream.*]` must be a table"))?;
        for (name, val) in stbl.iter() {
            let t = val
                .as_table_like()
                .ok_or_else(|| format!("[stream.{name}] must be a table"))?;
            for (k, _) in t.iter() {
                if k != "retention_ms" {
                    return Err(format!("[stream.{name}]: unknown key `{k}`"));
                }
            }
            let retention_ms =
                opt_u64(t, "retention_ms", &format!("[stream.{name}]"))?.unwrap_or(604_800_000);
            streams.push(StreamSpec {
                name: String::from(name),
                retention_ms,
            });
        }
        streams.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    }

    // Collect all compute objects across [worker.*], [do.*], [workflow.*] with global name uniqueness.
    let mut raw_objects: Vec<(ObjectSpec, CodeSource)> = Vec::new();
    let mut seen_obj_names = BTreeSet::new();
    for (section, kind) in [
        ("worker", ObjectKind::Worker),
        ("do", ObjectKind::Do),
        ("workflow", ObjectKind::Workflow),
    ] {
        let Some(item) = root.get(section) else {
            continue;
        };
        let otbl = item
            .as_table_like()
            .ok_or_else(|| format!("`[{section}.*]` must be a table"))?;
        for (name, val) in otbl.iter() {
            let ctx = format!("[{section}.{name}]");
            if !seen_obj_names.insert(name.as_bytes().to_vec()) {
                return Err(format!(
                    "{ctx}: duplicate object name `{name}` across worker/do/workflow sections"
                ));
            }
            let t = val
                .as_table_like()
                .ok_or_else(|| format!("{ctx} must be a table"))?;
            for (k, _) in t.iter() {
                if !matches!(
                    k,
                    "crate"
                        | "bin"
                        | "features"
                        | "no_default_features"
                        | "wasm"
                        | "export"
                        | "idle_hibernate_ms"
                        | "limits"
                        | "routes"
                        | "crons"
                        | "caps"
                ) {
                    return Err(format!("{ctx}: unknown key `{k}`"));
                }
            }

            let crate_pkg = opt_str(t, "crate", &ctx)?;
            let wasm_path = opt_str(t, "wasm", &ctx)?;
            let source = match (crate_pkg, wasm_path) {
                (Some(pkg), None) => {
                    let bin = opt_str(t, "bin", &ctx)?;
                    let mut features = opt_str_array(t, "features", &ctx)?;
                    for ef in extra_features {
                        if !ef.is_empty() && !features.contains(ef) {
                            features.push(ef.clone());
                        }
                    }
                    features.sort();
                    let no_default_features = opt_bool(t, "no_default_features", &ctx)?;
                    CodeSource::Crate {
                        pkg,
                        bin,
                        features,
                        no_default_features,
                    }
                }
                (None, Some(rel_path)) => {
                    if t.get("bin").is_some()
                        || t.get("features").is_some()
                        || t.get("no_default_features").is_some()
                    {
                        return Err(format!(
                            "{ctx}: `bin`/`features`/`no_default_features` cannot be used with `wasm`"
                        ));
                    }
                    CodeSource::Wasm { rel_path }
                }
                (Some(_), Some(_)) => {
                    return Err(format!("{ctx}: `crate` and `wasm` are mutually exclusive"));
                }
                (None, None) => {
                    return Err(format!("{ctx}: must specify either `crate` or `wasm`"));
                }
            };

            let export = opt_str(t, "export", &ctx)?.unwrap_or_default();
            let idle_hibernate_ms = opt_u64(t, "idle_hibernate_ms", &ctx)?.unwrap_or(0);
            let limits = parse_limits(t, &ctx)?;
            let routes = parse_routes(t, &ctx)?;
            let crons = sort_unique_strings(opt_str_array(t, "crons", &ctx)?, &format!("{ctx}.crons"))?;
            if !crons.is_empty() {
                return Err(format!(
                    "NotImplemented: {ctx}.crons is reserved for a future user scheduler slice"
                ));
            }
            let caps = parse_caps(t, &ctx)?;

            raw_objects.push((
                ObjectSpec {
                    name: String::from(name),
                    kind,
                    module_idx: 0, // populated below after deduplicating sources
                    export,
                    idle_hibernate_ms,
                    limits,
                    routes,
                    crons,
                    caps,
                },
                source,
            ));
        }
    }

    if raw_objects.is_empty() {
        return Err(String::from(
            "alakir.toml: app must declare at least one [worker.*], [do.*], or [workflow.*] object",
        ));
    }

    raw_objects.sort_by(|a, b| a.0.name.as_bytes().cmp(b.0.name.as_bytes()));

    // Assign deduplicated placeholder module indices by unique CodeSource.
    let mut source_to_idx: BTreeMap<CodeSource, u16> = BTreeMap::new();
    let mut modules = Vec::new();
    let mut objects = Vec::with_capacity(raw_objects.len());
    let mut object_sources = Vec::with_capacity(raw_objects.len());
    for (mut obj, src) in raw_objects {
        let idx = if let Some(&existing) = source_to_idx.get(&src) {
            existing
        } else {
            let next = modules.len() as u16;
            source_to_idx.insert(src.clone(), next);
            let mut placeholder_hash = [0u8; 32];
            placeholder_hash[0] = (next as u8).wrapping_add(1);
            modules.push(ModuleMeta {
                cwasm_sha256: placeholder_hash,
                cwasm_len: 1,
                wasm_sha256: [0u8; 32],
            });
            next
        };
        obj.module_idx = idx;
        objects.push(obj);
        object_sources.push(src);
    }

    let manifest = ManifestBody {
        format_version: APP_MANIFEST_FORMAT_V1,
        flags: 0,
        app_name,
        version,
        pulley_abi_hash: PULLEY_ABI_HASH,
        modules,
        databases,
        streams,
        secrets,
        objects,
    };

    // Run exact AlakirOS fail-closed semantic validator immediately!
    validate_manifest(&manifest).map_err(|e| format!("manifest validation failed: {e}"))?;

    Ok(ParsedConfig {
        manifest,
        object_sources,
    })
}

/// Static pre-AOT Wasm validator (zero host imports, 1 memory within min object budget,
/// exact required exports and function signatures, zero unexpected function exports).
pub fn validate_wasm_module(
    wasm_bytes: &[u8],
    objects: &[&ObjectSpec],
) -> Result<(), String> {
    let mut imports = Vec::new();
    let mut func_types: Vec<(Vec<ValType>, Vec<ValType>)> = Vec::new();
    let mut func_type_indices: Vec<u32> = Vec::new();
    let mut memory_initial_pages: Vec<u64> = Vec::new();
    let mut exported_memories: BTreeSet<String> = BTreeSet::new();
    let mut exported_funcs: BTreeMap<String, u32> = BTreeMap::new();

    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let payload = payload.map_err(|e| format!("invalid wasm module: {e}"))?;
        match payload {
            Payload::ImportSection(reader) => {
                for imp in reader.into_imports() {
                    let imp = imp.map_err(|e| format!("invalid wasm import: {e}"))?;
                    imports.push(format!("{}::{}", imp.module, imp.name));
                }
            }
            Payload::TypeSection(reader) => {
                for rec_group in reader {
                    let rec_group = rec_group.map_err(|e| format!("invalid wasm type: {e}"))?;
                    for sub in rec_group.into_types() {
                        match sub {
                            SubType {
                                composite_type:
                                    wasmparser::CompositeType {
                                        inner: wasmparser::CompositeInnerType::Func(ft),
                                        ..
                                    },
                                ..
                            } => {
                                func_types
                                    .push((ft.params().to_vec(), ft.results().to_vec()));
                            }
                            _ => {
                                func_types.push((Vec::new(), Vec::new()));
                            }
                        }
                    }
                }
            }
            Payload::FunctionSection(reader) => {
                for ty_idx in reader {
                    let ty_idx = ty_idx.map_err(|e| format!("invalid wasm func: {e}"))?;
                    func_type_indices.push(ty_idx);
                }
            }
            Payload::MemorySection(reader) => {
                for mem in reader {
                    let mem = mem.map_err(|e| format!("invalid wasm memory: {e}"))?;
                    memory_initial_pages.push(mem.initial);
                }
            }
            Payload::ExportSection(reader) => {
                for exp in reader {
                    let exp = exp.map_err(|e| format!("invalid wasm export: {e}"))?;
                    match exp.kind {
                        ExternalKind::Memory => {
                            exported_memories.insert(String::from(exp.name));
                        }
                        ExternalKind::Func => {
                            exported_funcs.insert(String::from(exp.name), exp.index);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    if !imports.is_empty() {
        return Err(format!(
            "wasm module must have ZERO host imports; found forbidden imports: {}",
            imports.join(", ")
        ));
    }
    if memory_initial_pages.len() != 1 {
        return Err(format!(
            "wasm module must define exactly 1 linear memory (found {})",
            memory_initial_pages.len()
        ));
    }
    if !exported_memories.contains("memory") {
        return Err(String::from("wasm module must export linear memory `memory`"));
    }

    let min_budget_kib = objects
        .iter()
        .map(|o| o.limits.max_memory_kib)
        .min()
        .unwrap_or(0);
    let initial_kib = memory_initial_pages[0].saturating_mul(64);
    if initial_kib > min_budget_kib as u64 {
        return Err(format!(
            "wasm linear memory minimum is {initial_kib} KiB ({} pages), exceeding object max_memory_kib={min_budget_kib} KiB (hint: add `println!(\"cargo:rustc-link-arg=-zstack-size=16384\");` in build.rs)",
            memory_initial_pages[0]
        ));
    }

    let mut expected_funcs: BTreeMap<String, (&[ValType], &[ValType])> = BTreeMap::new();
    expected_funcs.insert(
        String::from("alakir_alloc"),
        (&[ValType::I32][..], &[ValType::I32][..]),
    );
    for obj in objects {
        let step_name = if obj.export.is_empty() {
            String::from("alakir_step")
        } else {
            format!("alakir_step_{}", obj.export)
        };
        let hc_name = if obj.export.is_empty() {
            String::from("alakir_healthcheck")
        } else {
            format!("alakir_healthcheck_{}", obj.export)
        };
        expected_funcs.insert(
            step_name,
            (&[ValType::I32, ValType::I32][..], &[ValType::I64][..]),
        );
        expected_funcs.insert(hc_name, (&[][..], &[ValType::I32][..]));
    }

    for (name, (exp_params, exp_results)) in &expected_funcs {
        let Some(&func_idx) = exported_funcs.get(name) else {
            return Err(format!("wasm module is missing required export `{name}`"));
        };
        let Some(&ty_idx) = func_type_indices.get(func_idx as usize) else {
            return Err(format!("wasm export `{name}` has out-of-range function index"));
        };
        let Some((params, results)) = func_types.get(ty_idx as usize) else {
            return Err(format!("wasm export `{name}` has out-of-range type index"));
        };
        if params.as_slice() != *exp_params || results.as_slice() != *exp_results {
            return Err(format!(
                "wasm export `{name}` has wrong signature: got ({params:?}) -> ({results:?}), expected ({exp_params:?}) -> ({exp_results:?})"
            ));
        }
    }

    for exported_name in exported_funcs.keys() {
        if !expected_funcs.contains_key(exported_name) {
            return Err(format!(
                "wasm module has unexpected extra function export `{exported_name}`"
            ));
        }
    }

    Ok(())
}

fn is_safe_cargo_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Build a single Rust crate to `wasm32-unknown-unknown` via `cargo build` and return `.wasm` bytes.
fn build_cargo_wasm(
    manifest_dir: &Path,
    pkg: &str,
    bin: Option<&str>,
    features: &[String],
    no_default_features: bool,
) -> Result<Vec<u8>, String> {
    if !is_safe_cargo_ident(pkg) {
        return Err(format!("invalid cargo crate name `{pkg}`"));
    }
    if let Some(b) = bin
        && !is_safe_cargo_ident(b)
    {
        return Err(format!("invalid cargo bin name `{b}`"));
    }
    for f in features {
        if f.is_empty()
            || f.starts_with('-')
            || !f
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/' | b':'))
        {
            return Err(format!("invalid cargo feature name `{f}`"));
        }
    }

    let mut cmd = Command::new("cargo");
    cmd.current_dir(manifest_dir)
        .arg("build")
        .arg("--release")
        .arg("--target")
        .arg("wasm32-unknown-unknown")
        .arg("--message-format=json-render-diagnostics")
        .arg(format!("--package={pkg}"));
    if std::env::var("ALAKIR_CARGO_OFFLINE").as_deref() == Ok("1") {
        cmd.arg("--offline");
    }
    if let Some(b) = bin {
        cmd.arg(format!("--bin={b}"));
    }
    if no_default_features {
        cmd.arg("--no-default-features");
    }
    if !features.is_empty() {
        cmd.arg(format!("--features={}", features.join(",")));
    }

    let output = cmd
        .output()
        .map_err(|e| format!("failed to invoke cargo for `{pkg}`: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "cargo build failed for crate `{pkg}` (exit {:?}):\n{stderr}",
            output.status.code()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut wasm_paths = Vec::new();
    for line in stdout.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if val.get("reason").and_then(|v| v.as_str()) != Some("compiler-artifact") {
            continue;
        }
        let target_name = val
            .get("target")
            .and_then(|t| t.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("");
        let expected_name = bin.unwrap_or(pkg);
        if target_name.replace('-', "_") != expected_name.replace('-', "_") {
            continue;
        }
        if let Some(filenames) = val.get("filenames").and_then(|f| f.as_array()) {
            for fname in filenames {
                if let Some(p) = fname.as_str()
                    && p.ends_with(".wasm")
                {
                    wasm_paths.push(PathBuf::from(p));
                }
            }
        }
    }

    if wasm_paths.len() != 1 {
        return Err(format!(
            "expected exactly 1 .wasm artifact from cargo build for `{pkg}`, found {}: {wasm_paths:?}",
            wasm_paths.len()
        ));
    }
    fs::read(&wasm_paths[0])
        .map_err(|e| format!("failed to read built wasm {}: {e}", wasm_paths[0].display()))
}

fn load_wasm_file(
    manifest_dir: &Path,
    rel_path: &str,
    allow_external_wasm: bool,
) -> Result<Vec<u8>, String> {
    let base = manifest_dir
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize manifest dir: {e}"))?;
    let joined = base.join(rel_path);
    let canon = joined
        .canonicalize()
        .map_err(|e| format!("failed to resolve wasm path `{rel_path}`: {e}"))?;
    if !allow_external_wasm && !canon.starts_with(&base) {
        return Err(format!(
            "wasm path `{rel_path}` escapes manifest directory `{}` (pass --allow-external-wasm to override)",
            base.display()
        ));
    }
    fs::read(&canon).map_err(|e| format!("failed to read wasm {}: {e}", canon.display()))
}

/// Precompile `.wasm` -> Pulley64 `.cwasm` using the shared `build_pulley_config()`.
pub fn precompile_pulley64(wasm_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let cfg = build_pulley_config().map_err(|e| format!("pulley64 config error: {e}"))?;
    let engine = Engine::new(&cfg).map_err(|e| format!("wasmtime engine error: {e}"))?;
    engine
        .precompile_module(wasm_bytes)
        .map_err(|e| format!("pulley64 AOT compilation failed: {e}"))
}

/// Full local `build` pipeline: parse `alakir.toml`, deduplicate & compile `.wasm`, statically
/// check imports/memory/exports, AOT compile to Pulley64 `.cwasm`, deduplicate by `cwasm_sha256`,
/// validate manifest, Ed25519 sign, assemble `ALKRAP01`, and self-verify.
pub fn build_app_bundle(
    manifest_path: &Path,
    seed: &[u8; 32],
    optional_pubkey_check: Option<&[u8; 32]>,
    version: u64,
    extra_features: &[String],
    allow_external_wasm: bool,
) -> Result<BuiltBundle, String> {
    let toml_str = fs::read_to_string(manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
    let manifest_dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut cfg = parse_alakir_toml(&toml_str, version, extra_features)?;

    // 1. Group objects by unique CodeSource, build each unique source ONCE.
    let mut unique_sources: Vec<CodeSource> = Vec::new();
    for src in &cfg.object_sources {
        if !unique_sources.contains(src) {
            unique_sources.push(src.clone());
        }
    }

    let mut source_artifacts: Vec<CompiledArtifact> = Vec::new();
    for src in &unique_sources {
        let wasm_bytes = match src {
            CodeSource::Crate {
                pkg,
                bin,
                features,
                no_default_features,
            } => build_cargo_wasm(
                manifest_dir,
                pkg,
                bin.as_deref(),
                features,
                *no_default_features,
            )?,
            CodeSource::Wasm { rel_path } => {
                load_wasm_file(manifest_dir, rel_path, allow_external_wasm)?
            }
        };

        let objs_using: Vec<&ObjectSpec> = cfg
            .manifest
            .objects
            .iter()
            .zip(cfg.object_sources.iter())
            .filter_map(|(o, s)| if s == src { Some(o) } else { None })
            .collect();
        validate_wasm_module(&wasm_bytes, &objs_using)?;

        let cwasm_bytes = precompile_pulley64(&wasm_bytes)?;
        let wasm_sha256 = sha256_bytes(&wasm_bytes);
        let cwasm_sha256 = sha256_bytes(&cwasm_bytes);
        source_artifacts.push(CompiledArtifact {
            cwasm_bytes,
            wasm_sha256,
            cwasm_sha256,
        });
    }

    // 2. Deduplicate compiled modules by `cwasm_sha256` (so two identical builds share 1 slot).
    let mut final_modules_meta: Vec<ModuleMeta> = Vec::new();
    let mut final_cwasm_blobs: Vec<Vec<u8>> = Vec::new();
    let mut digest_to_idx: BTreeMap<[u8; 32], u16> = BTreeMap::new();
    let mut total_cwasm = 0usize;

    for (obj, src) in cfg
        .manifest
        .objects
        .iter_mut()
        .zip(cfg.object_sources.iter())
    {
        let src_pos = unique_sources.iter().position(|s| s == src).unwrap();
        let art = &source_artifacts[src_pos];
        let cwasm_bytes = &art.cwasm_bytes;
        let wasm_sha256 = art.wasm_sha256;
        let cwasm_sha256 = art.cwasm_sha256;
        let mod_idx = if let Some(&existing) = digest_to_idx.get(&cwasm_sha256) {
            existing
        } else {
            let idx = final_modules_meta.len() as u16;
            total_cwasm = total_cwasm.saturating_add(cwasm_bytes.len());
            if total_cwasm > MAX_APP_TOTAL_CWASM_BYTES {
                return Err(format!(
                    "total .cwasm size {total_cwasm} B exceeds MAX_APP_TOTAL_CWASM_BYTES ({MAX_APP_TOTAL_CWASM_BYTES} B)"
                ));
            }
            let cwasm_len = u32::try_from(cwasm_bytes.len())
                .map_err(|_| String::from("cwasm_len u32 overflow"))?;
            digest_to_idx.insert(cwasm_sha256, idx);
            final_modules_meta.push(ModuleMeta {
                cwasm_sha256,
                cwasm_len,
                wasm_sha256,
            });
            final_cwasm_blobs.push(cwasm_bytes.clone());
            idx
        };
        obj.module_idx = mod_idx;
    }

    cfg.manifest.modules = final_modules_meta;
    validate_manifest(&cfg.manifest).map_err(|e| format!("final manifest invalid: {e}"))?;

    // 3. Encode canonical ManifestBody, Ed25519 sign, assemble ALKRAP01, and self-verify!
    let manifest_bytes =
        encode_manifest_body(&cfg.manifest).map_err(|e| format!("encode manifest error: {e}"))?;
    let sig = sign_app_manifest(seed, &manifest_bytes);
    let mod_slices: Vec<&[u8]> = final_cwasm_blobs.iter().map(Vec::as_slice).collect();
    let bundle_bytes = assemble_app_bundle(&manifest_bytes, &sig, &mod_slices)
        .map_err(|e| format!("assemble ALKRAP01 error: {e}"))?;
    if bundle_bytes.len() > MAX_APP_BUNDLE_BYTES {
        return Err(format!(
            "ALKRAP01 bundle {} B exceeds MAX_APP_BUNDLE_BYTES ({MAX_APP_BUNDLE_BYTES} B)",
            bundle_bytes.len()
        ));
    }

    let reparsed =
        parse_app_bundle(&bundle_bytes).map_err(|e| format!("self-verify parse failed: {e}"))?;
    validate_manifest(&reparsed.manifest)
        .map_err(|e| format!("self-verify validate failed: {e}"))?;
    if let Some(pubkey) = optional_pubkey_check
        && !verify_app_manifest(pubkey, reparsed.sig, reparsed.manifest_bytes)
    {
        return Err(String::from(
            "self-verify failed: deploy.key does not match sibling deploy.pub!",
        ));
    }
    for (i, blob) in reparsed.modules.iter().enumerate() {
        if sha256_bytes(blob) != reparsed.manifest.modules[i].cwasm_sha256 {
            return Err(format!("self-verify module {i} SHA-256 mismatch"));
        }
    }

    Ok(BuiltBundle {
        app_name: cfg.manifest.app_name,
        version,
        module_count: reparsed.modules.len(),
        object_count: reparsed.manifest.objects.len(),
        manifest_bytes,
        bundle_bytes,
    })
}

/// Load a 32-byte raw Ed25519 signing seed (`deploy.key`) and optional sibling `deploy.pub`.
pub fn load_deploy_key(key_path: &Path) -> Result<([u8; 32], Option<[u8; 32]>), String> {
    let raw = fs::read(key_path)
        .map_err(|e| format!("failed to read signing key {}: {e}", key_path.display()))?;
    let seed: [u8; 32] = raw.try_into().map_err(|_| {
        format!(
            "signing key {} must be exactly 32 raw Ed25519 seed bytes",
            key_path.display()
        )
    })?;
    let pub_opt = if let Some(dir) = key_path.parent() {
        let p = dir.join("deploy.pub");
        if p.exists() {
            let b = fs::read(&p)
                .map_err(|e| format!("failed to read sibling {}: {e}", p.display()))?;
            let arr: [u8; 32] = b.try_into().map_err(|_| {
                format!(
                    "sibling {} is corrupt (must be exactly 32 bytes)",
                    p.display()
                )
            })?;
            Some(arr)
        } else {
            None
        }
    } else {
        None
    };
    Ok((seed, pub_opt))
}

/// Seed `alakir-tls-crypto`'s CSPRNG from OS entropy (`/dev/urandom`) for host TLS 1.3 mTLS.
fn seed_host_rng() -> Result<(), String> {
    let mut f = fs::File::open("/dev/urandom")
        .map_err(|e| format!("failed to open /dev/urandom: {e}"))?;
    let mut entropy = [0u8; 64];
    f.read_exact(&mut entropy)
        .map_err(|e| format!("failed to read OS entropy: {e}"))?;
    seed_rng(entropy[..32].try_into().unwrap());
    seed_rng(entropy[32..].try_into().unwrap());
    Ok(())
}

/// Parse `https://host:port` into `(addr, host)`.
fn parse_https_endpoint(endpoint: &str) -> Result<(String, String), String> {
    let rest = endpoint
        .strip_prefix("https://")
        .ok_or_else(|| format!("endpoint `{endpoint}` must start with `https://`"))?;
    let host_port = rest.trim_end_matches('/');
    let (host, port) = host_port
        .rsplit_once(':')
        .ok_or_else(|| format!("endpoint `{endpoint}` must include `:port`"))?;
    let _: u16 = port
        .parse()
        .map_err(|_| format!("invalid port `{port}` in endpoint"))?;
    Ok((format!("{host}:{port}"), String::from(host)))
}

/// Execute one HTTP/1.1 request over TLS 1.3 mTLS against AlakirOS `:8443` `alakir-tlsd`.
pub fn https_mtls_request(
    client: &MtlsClient<'_>,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(u16, String), String> {
    seed_host_rng()?;
    let (addr, host) = parse_https_endpoint(client.endpoint)?;
    let sni = match client.sni_override {
        Some(s) => String::from(s),
        None => {
            if host == "127.0.0.1" || host == "localhost" {
                String::from("node-1.alakir.internal")
            } else {
                host
            }
        }
    };

    let ca_file = fs::File::open(client.ca_pem)
        .map_err(|e| format!("open CA {}: {e}", client.ca_pem.display()))?;
    let mut ca_reader = BufReader::new(ca_file);
    let mut roots = RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut ca_reader) {
        let cert = cert.map_err(|e| format!("parse CA PEM: {e}"))?;
        roots.add(cert).map_err(|e| format!("add CA cert: {e}"))?;
    }

    let cert_file = fs::File::open(client.cert_pem)
        .map_err(|e| format!("open client cert {}: {e}", client.cert_pem.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse client cert PEM: {e}"))?;

    let key_file = fs::File::open(client.key_pem)
        .map_err(|e| format!("open client key {}: {e}", client.key_pem.display()))?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("parse client key PEM: {e}"))?
        .ok_or_else(|| format!("no private key found in {}", client.key_pem.display()))?;

    let tls_cfg = ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS13 config error: {e}"))?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| format!("client auth cert error: {e}"))?;

    let server_name = ServerName::try_from(sni.clone())
        .map_err(|_| format!("invalid TLS SNI `{sni}`"))?;
    let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
        .map_err(|e| format!("TLS ClientConnection error: {e}"))?;

    let tcp = TcpStream::connect(&addr)
        .map_err(|e| format!("TCP connect to {addr} failed: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(45)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(45)));

    let mut tls = StreamOwned::new(conn, tcp);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n"
    );
    if !body.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/octet-stream\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");

    tls.write_all(req.as_bytes())
        .map_err(|e| format!("TLS write headers failed: {e}"))?;
    if !body.is_empty() {
        tls.write_all(body)
            .map_err(|e| format!("TLS write body failed: {e}"))?;
    }
    tls.flush().map_err(|e| format!("TLS flush failed: {e}"))?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break, // Authenticated TLS 1.3 close_notify EOF
            Ok(n) => {
                if raw.len() + n > 64 * 1024 {
                    return Err(String::from("HTTP response exceeded 64 KiB cap"));
                }
                raw.extend_from_slice(&buf[..n]);
            }
            // Never accept unauthenticated UnexpectedEof truncation (RFC 8446 §6.1).
            Err(e) => return Err(format!("TLS read response failed: {e}")),
        }
    }

    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(String::from("incomplete HTTP response (missing header terminator)"));
    };
    let head = std::str::from_utf8(&raw[..hdr_end])
        .map_err(|_| String::from("non-UTF8 HTTP response headers"))?;
    let resp_body = &raw[hdr_end + 4..];
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {status_line:?}"))?;
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("transfer-encoding") {
                return Err(String::from("unsupported Transfer-Encoding in response"));
            }
            if k.eq_ignore_ascii_case("content-length") {
                let parsed: usize = v
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid Content-Length `{v}`"))?;
                if content_len.replace(parsed).is_some() {
                    return Err(String::from("duplicate Content-Length header"));
                }
            }
        }
    }
    let Some(cl) = content_len else {
        return Err(String::from("missing Content-Length in admin HTTP response"));
    };
    if resp_body.len() != cl {
        return Err(format!(
            "truncated HTTP response body: got {} bytes, expected Content-Length={cl}",
            resp_body.len()
        ));
    }
    Ok((status, String::from_utf8_lossy(resp_body).into_owned()))
}

/// Query `GET /admin/apps/<app>` over `:8443` mTLS to resolve next version (`max(floor, w0, w1) + 1` or `1` on 404).
pub fn resolve_next_version(client: &MtlsClient<'_>, app_name: &str) -> Result<u64, String> {
    let path = format!("/admin/apps/{app_name}");
    let (status, body) = https_mtls_request(client, "GET", &path, b"")?;
    if status == 404 {
        return Ok(1);
    }
    if status != 200 {
        return Err(format!(
            "GET {path} failed with HTTP {status}: {}",
            body.trim()
        ));
    }
    let mut saw_floor = false;
    let mut max_ver = 0u64;
    for tok in body.split_whitespace() {
        for prefix in ["floor_version=", "w0_ver=", "w1_ver="] {
            if let Some(val) = tok.strip_prefix(prefix)
                && let Ok(v) = val.parse::<u64>()
            {
                if prefix == "floor_version=" {
                    saw_floor = true;
                }
                max_ver = max_ver.max(v);
            }
        }
    }
    if !saw_floor {
        return Err(format!(
            "GET {path} returned 200 without `floor_version=`: {body:?}"
        ));
    }
    let next = max_ver
        .checked_add(1)
        .filter(|&v| v <= u64::from(u32::MAX))
        .ok_or_else(|| format!("app `{app_name}` version {max_ver} reached u32::MAX ceiling"))?;
    Ok(next.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::Module;

    #[test]
    fn toml_parser_accepts_katarineko_example_and_rejects_bad_manifests() {
        let valid_toml = r#"
schema = 1
app = "katarineko"
secrets = ["STRIPE_KEY", "AUTH_SIGNING_KEY"]

[db.main]
idle_suspend_ms = 60_000

[stream.events]
retention_ms = 604_800_000

[worker.edge]
crate = "katarineko-edge"
limits = { max_fuel = 2_000_000, max_memory_kib = 256, max_turns = 8, reply_timeout_ms = 2_000 }
caps.dos = ["user:call", "story:cast"]
caps.db  = ["main:ro"]
caps.cas = ["read"]

[do.user]
crate  = "katarineko-actors"
export = "user"
idle_hibernate_ms = 30_000
limits = { max_memory_kib = 128 }
caps.db      = ["main:rw"]
caps.streams = ["events:produce"]
caps.dos     = ["billing:call"]

[do.billing]
crate  = "katarineko-actors"
export = "billing"
limits = { max_memory_kib = 64 }
caps.leases  = ["billing/*"]
caps.secrets = ["STRIPE_KEY"]
caps.egress  = ["api.stripe.com"]

[workflow.story]
crate  = "katarineko-actors"
export = "story"
limits = { max_memory_kib = 64 }
caps.dos = ["user:call"]
caps.cas = ["read", "write"]
"#;
        let parsed = parse_alakir_toml(valid_toml, 1, &[]).expect("katarineko example valid");
        assert_eq!(parsed.manifest.objects.len(), 4);
        assert_eq!(parsed.manifest.modules.len(), 2); // edge + shared katarineko-actors

        // Bare shorthand cap (missing explicit `:op`) MUST fail!
        let bare_cap = r#"
schema = 1
app = "bad"
[db.main]
[worker.edge]
crate = "x"
caps.db = ["main"]
"#;
        assert!(parse_alakir_toml(bare_cap, 1, &[]).is_err());

        // Leading `_` app name MUST fail!
        let sys_app = r#"
schema = 1
app = "_sys"
[worker.edge]
crate = "x"
"#;
        assert!(parse_alakir_toml(sys_app, 1, &[]).is_err());

        // Crons rejected with NotImplemented!
        let with_cron = r#"
schema = 1
app = "cronapp"
[do.job]
crate = "x"
crons = ["*/5 * * * *"]
"#;
        let err = parse_alakir_toml(with_cron, 1, &[]).unwrap_err();
        assert!(err.contains("NotImplemented"), "got: {err}");

        // Assets rejected with NotImplemented!
        let with_assets = r#"
schema = 1
app = "assetapp"
assets = ["public/"]
[worker.edge]
crate = "x"
"#;
        let err = parse_alakir_toml(with_assets, 1, &[]).unwrap_err();
        assert!(err.contains("NotImplemented"), "got: {err}");

        // Sum(max_memory_kib) > 512 MUST fail!
        let over_mem = r#"
schema = 1
app = "bigmem"
[worker.a]
crate = "x"
limits = { max_memory_kib = 320 }
[worker.b]
crate = "x"
limits = { max_memory_kib = 256 }
"#;
        assert!(parse_alakir_toml(over_mem, 1, &[]).is_err());
    }

    #[test]
    fn static_wasm_checks_reject_imports_oversized_mem_and_bad_exports() {
        let obj = ObjectSpec {
            name: String::from("edge"),
            kind: ObjectKind::Worker,
            module_idx: 0,
            export: String::new(),
            idle_hibernate_ms: 0,
            limits: ObjectLimits {
                max_fuel: 2_000_000,
                max_memory_kib: 128, // 2 pages
                max_turns: 8,
                reply_timeout_ms: 2_000,
            },
            routes: vec![],
            crons: vec![],
            caps: ObjectCaps::default(),
        };

        // 1. Minimal valid module with 1 page memory and exact exports (built by hand in Wasm binary).
        //    Also test a module with an import (wasi_snapshot_preview1::fd_write).
        //    Let's build small binary modules directly via Wasm section encoding.
        let mut with_import = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        // Type section (id=1): 1 func () -> ()
        with_import.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
        // Import section (id=2): 1 import "wasi" "fd_write" func 0
        with_import.extend_from_slice(&[
            2, 17, 1, 4, b'w', b'a', b's', b'i', 8, b'f', b'd', b'_', b'w', b'r', b'i', b't',
            b'e', 0, 0,
        ]);
        let err = validate_wasm_module(&with_import, &[&obj]).unwrap_err();
        assert!(err.contains("ZERO host imports") && err.contains("wasi::fd_write"), "got: {err}");

        // 2. Oversized linear memory (4 pages = 256 KiB > 128 KiB budget).
        let mut big_mem = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        // Memory section (id=5): 1 memory min=4
        big_mem.extend_from_slice(&[5, 3, 1, 0, 4]);
        // Export section (id=7): 1 export "memory" mem 0
        big_mem.extend_from_slice(&[7, 10, 1, 6, b'm', b'e', b'm', b'o', b'r', b'y', 2, 0]);
        let err = validate_wasm_module(&big_mem, &[&obj]).unwrap_err();
        assert!(err.contains("exceeding object max_memory_kib=128"), "got: {err}");

        // 3. Missing required exports (memory ok, missing alakir_alloc/step/healthcheck).
        let mut missing_exp = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        missing_exp.extend_from_slice(&[5, 3, 1, 0, 1]); // 1 page memory
        missing_exp.extend_from_slice(&[7, 10, 1, 6, b'm', b'e', b'm', b'o', b'r', b'y', 2, 0]);
        let err = validate_wasm_module(&missing_exp, &[&obj]).unwrap_err();
        assert!(err.contains("missing required export"), "got: {err}");

        // 4. Unexpected extra function export rejected (all 3 required exports + extra `sneaky`).
        let mut extra_exp = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        // Type section (id=1): 4 types: (i32)->i32, (i32,i32)->i64, ()->i32, ()->()
        let type_body: &[u8] = &[
            4,
            0x60, 1, 0x7F, 1, 0x7F,
            0x60, 2, 0x7F, 0x7F, 1, 0x7E,
            0x60, 0, 1, 0x7F,
            0x60, 0, 0,
        ];
        extra_exp.push(1);
        extra_exp.push(type_body.len() as u8);
        extra_exp.extend_from_slice(type_body);
        // Function section (id=3): 4 funcs with types 0, 1, 2, 3
        extra_exp.extend_from_slice(&[3, 5, 4, 0, 1, 2, 3]);
        // Memory section (id=5): 1 page
        extra_exp.extend_from_slice(&[5, 3, 1, 0, 1]);
        // Export section (id=7): memory + alakir_alloc + alakir_step + alakir_healthcheck + sneaky
        let mut exp_body = Vec::new();
        exp_body.push(5); // count
        for (name, kind, idx) in [
            ("memory", 2u8, 0u8),
            ("alakir_alloc", 0, 0),
            ("alakir_step", 0, 1),
            ("alakir_healthcheck", 0, 2),
            ("sneaky", 0, 3),
        ] {
            exp_body.push(name.len() as u8);
            exp_body.extend_from_slice(name.as_bytes());
            exp_body.push(kind);
            exp_body.push(idx);
        }
        extra_exp.push(7);
        extra_exp.push(exp_body.len() as u8);
        extra_exp.extend_from_slice(&exp_body);
        // Code section (id=10): 4 minimal valid bodies matching the 4 function types
        let code_body: &[u8] = &[
            4,
            4, 0, 0x41, 0, 0x0B, // (i32)->i32: i32.const 0; end
            4, 0, 0x42, 0, 0x0B, // (i32,i32)->i64: i64.const 0; end
            4, 0, 0x41, 1, 0x0B, // ()->i32: i32.const 1; end
            2, 0, 0x0B,          // ()->(): end
        ];
        extra_exp.push(10);
        extra_exp.push(code_body.len() as u8);
        extra_exp.extend_from_slice(code_body);
        let err = validate_wasm_module(&extra_exp, &[&obj]).unwrap_err();
        assert!(err.contains("unexpected extra function export `sneaky`"), "got: {err}");
    }

    #[test]
    fn builds_real_multi_app_deduplicates_cwasm_and_deserializes_with_pulley_cfg() {
        let manifest_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../actors/multi-app/alakir.toml");
        let seed = [0x55u8; 32];
        let built = build_app_bundle(&manifest_path, &seed, None, 1, &[], false)
            .expect("build multi-app ALKRAP01 bundle");
        assert_eq!(built.app_name, "multi");
        assert_eq!(built.version, 1);
        assert_eq!(built.object_count, 2, "expected edge + restricted");
        assert_eq!(built.module_count, 1, "expected 1 deduplicated .cwasm module!");

        // Verify the compiled `.cwasm` deserializes cleanly using the EXACT worker `build_pulley_config()`!
        let parsed = parse_app_bundle(&built.bundle_bytes).expect("parse built bundle");
        let engine = Engine::new(&build_pulley_config().unwrap()).unwrap();
        let module = unsafe { Module::deserialize(&engine, parsed.modules[0]) }
            .expect("pulley64 .cwasm must deserialize cleanly");
        assert!(module.get_export("alakir_step_edge").is_some());
        assert!(module.get_export("alakir_healthcheck_edge").is_some());
        assert!(module.get_export("alakir_step_restricted").is_some());
        assert!(module.get_export("alakir_healthcheck_restricted").is_some());
    }
}
