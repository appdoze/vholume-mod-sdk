use crate::asm::VmAsm;
use crate::builder::{diff_caches, port_catalog, splice_with_text, ModBuilder, ModRecipe};
use crate::cache::{disasm_bytes, encode_hex, verify_bytes, Cache};
use crate::pak::{decode_base64, encode_base64, PakArchive, PakBuilder, DEFAULT_MOUNT_POINT};
use crate::sav::{inspect_save_file, list_saves};
use crate::steam::{discover_install, discover_save_dir, resolve_pak_path};
use crate::vmod::{backup_saves, ModManager, VmodPackage};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

const DASHBOARD_HTML: &str = include_str!("dashboard.html");

pub struct ApiState {
    pub cache: Cache,
    pub cache_path: PathBuf,
    pub catalog_path: Option<PathBuf>,
}

/// Validate a browser `Origin` header to protect the localhost REST API from CSRF attacks
/// (inspired by TerrariaModder's `DebugTools` origin guard).
///
/// Only explicit loopback origins (`http://127.0.0.1[:port]`, `http://localhost[:port]`,
/// `http://[::1][:port]`, or their `https://` counterparts) are allowed.
pub fn is_allowed_origin(origin: &str) -> bool {
    let o = origin.trim();
    let rest = if let Some(r) = o.strip_prefix("http://") {
        r
    } else if let Some(r) = o.strip_prefix("https://") {
        r
    } else {
        return false;
    };

    // Disallow paths, queries, or userinfo in Origin
    if rest.contains('/') || rest.contains('?') || rest.contains('@') {
        return false;
    }

    if let Some(after_v6) = rest.strip_prefix("[::1]") {
        return after_v6.is_empty()
            || after_v6
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
    }

    let (host, port_opt) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    let host_ok = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1";
    let port_ok = port_opt
        .map(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or(true);
    host_ok && port_ok
}

fn build_local_manager(cache_path: &Path, force: bool) -> Result<ModManager, (u16, String)> {
    let inst = discover_install().ok_or_else(|| {
        (
            404,
            "Could not auto-detect VHOLUME Steam installation. Set VHOLUME_DIR to your VHOLUME folder."
                .to_string(),
        )
    })?;
    let backup = if cache_path.exists() && cache_path != inst.live_cache {
        cache_path.to_path_buf()
    } else {
        inst.vanilla_backup
    };
    let base_pak = if inst.base_pak.exists() {
        Some(inst.base_pak)
    } else {
        None
    };
    Ok(ModManager::new(inst.live_cache, backup, inst.state_dir)
        .with_paks(inst.paks_dir, base_pak)
        .with_game_running_check(!force))
}

/// Start a lightweight, zero-dependency, multi-threaded local HTTP/1.1 JSON REST API server
/// and embedded web dashboard for creating, inspecting, assembling, splicing, verifying, managing,
/// and porting VHOLUME mods from any language.
pub fn serve_http(
    bind_addr: &str,
    cache_path: PathBuf,
    catalog_path: Option<PathBuf>,
) -> Result<(), String> {
    let cache = Cache::open(&cache_path)?;
    let vr = cache.verify_report();
    println!("==========================================================================================");
    println!("  VHOLUME MOD CREATION REST API & WEB MANAGER  (http://{bind_addr})");
    println!(
        "  Cache   : {} ({} modules, {}/{} funcs, {} issues)",
        cache_path.display(),
        vr.modules,
        vr.complete,
        vr.functions,
        vr.issues.len()
    );
    if let Some(ref cp) = catalog_path {
        println!("  Catalog : {}", cp.display());
    }
    println!("  Security: Loopback CSRF Origin-header guard active");
    println!("  Web UI  : http://{bind_addr}/");
    println!("  Endpoints:");
    println!("    GET  /                  Embedded Mod Manager & .vmod.json Validator UI");
    println!("    GET  /api/health");
    println!("    GET  /api/info");
    println!("    GET  /api/doctor");
    println!("    GET  /api/mods");
    println!("    POST /api/mods/install  {{ VmodPackage }} or {{ package, force? }}");
    println!("    POST /api/mods/uninstall {{ id_or_name, force? }}");
    println!("    POST /api/mods/toggle   {{ id_or_name, enabled, force? }}");
    println!("    POST /api/mods/plan     {{ VmodPackage JSON }}");
    println!("    GET  /api/mods/config?id=<mod_id>");
    println!("    POST /api/mods/config   {{ id, key?, value?, keybind_id?, key_name?, force? }}");
    println!("    GET  /api/locale");
    println!("    POST /api/locale        {{ locale, force? }}");
    println!("    GET  /api/saves");
    println!("    GET  /api/saves/inspect?file=<name.sav>");
    println!("    GET  /api/profiles");
    println!("    POST /api/profiles/save   {{ name }}");
    println!("    POST /api/profiles/switch {{ name, force? }}");
    println!("    POST /api/profiles/delete {{ name }}");
    println!("    POST /api/reapply       {{ force? }}");
    println!("    POST /api/backup-saves  {{ max_keep? }}");
    println!("    GET  /api/symbols?kind=funcs|funcrefs|globals|staticnames|props|types&filter=&limit=100");
    println!("    GET  /api/xrefs?q=<query>&limit=100");
    println!("    GET  /api/find-const?value=<val>&kind=f64|i32&tolerance=1e-6&limit=100");
    println!("    GET  /api/disasm?func=Owner::Name&start=0&end=100");
    println!("    GET  /api/unused-fields?class=ANewParkourCharacter");
    println!("    POST /api/asm           {{ script, base_word? }}");
    println!("    POST /api/splice        {{ func, site_name, script, patch_at?, var_space?, stack_needed? }}");
    println!("    POST /api/build-mod     {{ name, uploads_off?, const_patches?, hooks?, after_install? }}");
    println!("    POST /api/verify        {{ cache_path }}");
    println!("    POST /api/verify-vmod   {{ VmodPackage JSON }}");
    println!("    GET  /api/pak/info?pak=");
    println!("    GET  /api/pak/list?filter=&limit=100&pak=");
    println!("    POST /api/pak/extract   {{ asset, out_path?, pak? }}");
    println!("    POST /api/pak/pack      {{ files: [{{ path, base64|text }}], out_path, mount_point? }}");
    println!("    POST /api/diff          {{ old_cache, new_cache }}");
    println!("    POST /api/port-catalog  {{ old_cache, new_cache, catalog_path, out_path? }}");
    println!("==========================================================================================");

    let state = Arc::new(ApiState {
        cache,
        cache_path,
        catalog_path,
    });
    let listener = TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
    for stream in listener.incoming().flatten() {
        let st = Arc::clone(&state);
        thread::spawn(move || {
            let _ = handle_conn(stream, &st);
        });
    }
    Ok(())
}

/// Handle a single HTTP/1.1 connection (exposed internally for integration testing).
pub fn handle_single_connection(stream: TcpStream, state: &ApiState) -> std::io::Result<()> {
    handle_conn(stream, state)
}

fn handle_conn(mut stream: TcpStream, state: &ApiState) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_json(
            &mut stream,
            400,
            None,
            &json!({ "ok": false, "error": "Malformed HTTP request" }),
        );
    }
    let method = parts[0];
    let full_path = parts[1];

    let mut content_len = 0usize;
    let mut origin: Option<String> = None;
    loop {
        let mut h = String::new();
        reader.read_line(&mut h)?;
        let t = h.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("origin") {
                origin = Some(v.trim().to_string());
            }
        }
    }

    // CSRF protection: reject any browser request originating from a non-loopback origin.
    if let Some(ref orig) = origin {
        if !is_allowed_origin(orig) {
            return write_json(
                &mut stream,
                403,
                None,
                &json!({
                    "ok": false,
                    "error": format!("Forbidden cross-origin request from Origin '{orig}'. Only localhost/127.0.0.1 origins are permitted.")
                }),
            );
        }
    }

    if method == "OPTIONS" {
        let cors = origin
            .as_deref()
            .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\n"))
            .unwrap_or_default();
        let resp = format!(
            "HTTP/1.1 204 No Content\r\n{cors}Access-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        return stream.write_all(resp.as_bytes());
    }

    let mut body = vec![0u8; content_len.min(16 * 1024 * 1024)];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    let (path, query_str) = full_path.split_once('?').unwrap_or((full_path, ""));
    let query = parse_query(query_str);

    if method == "GET" && (path == "/" || path == "/index.html") {
        return write_html(&mut stream, 200, DASHBOARD_HTML);
    }

    let result = dispatch(method, path, &query, &body, state);
    match result {
        Ok(val) => write_json(
            &mut stream,
            200,
            origin.as_deref(),
            &json!({ "ok": true, "data": val }),
        ),
        Err((code, msg)) => write_json(
            &mut stream,
            code,
            origin.as_deref(),
            &json!({ "ok": false, "error": msg }),
        ),
    }
}

fn dispatch(
    method: &str,
    path: &str,
    q: &HashMap<String, String>,
    body: &[u8],
    state: &ApiState,
) -> Result<Value, (u16, String)> {
    match (method, path) {
        ("GET", "/api/health") => Ok(json!({
            "service": "vholume-mod-api",
            "version": env!("CARGO_PKG_VERSION"),
            "cache": state.cache_path.display().to_string(),
            "functions": state.cache.funcs.len(),
            "verified": state.cache.verify_report().verified,
            "csrf_guard": true,
        })),
        ("GET", "/api/info") => {
            let vr = state.cache.verify_report();
            Ok(json!({
                "file": state.cache_path.display().to_string(),
                "verify": vr,
                "tables": {
                    "typeRefs": state.cache.type_refs.len(),
                    "typeIds": state.cache.type_ids.len(),
                    "funcRefs": state.cache.func_refs.len(),
                    "funcIds": state.cache.func_ids.len(),
                    "globalRefs": state.cache.global_refs.len(),
                    "staticNames": state.cache.static_names.len(),
                    "propRefs": state.cache.prop_refs.len(),
                }
            }))
        }
        ("GET", "/api/doctor") => {
            let mgr = build_local_manager(&state.cache_path, true)?;
            let inst = discover_install();
            let save_dir = discover_save_dir();
            let save_backups = inst.as_ref().map(|i| i.save_backups_dir.clone());
            let rep = mgr
                .doctor(save_dir.as_deref(), save_backups.as_deref())
                .map_err(|e| (500, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("GET", "/api/mods") => {
            let mgr = build_local_manager(&state.cache_path, true)?;
            let st = mgr.load_state().map_err(|e| (500, e))?;
            let mut items = Vec::new();
            for rec in st.installed.values() {
                let user_cfg = mgr.load_user_config(&rec.id).unwrap_or_default();
                let effective = rec
                    .package
                    .as_ref()
                    .and_then(|p| p.effective_config(Some(&user_cfg)).ok());
                items.push(json!({
                    "id": rec.id,
                    "name": rec.name,
                    "version": rec.version,
                    "author": rec.author,
                    "description": rec.description,
                    "uploads_off": rec.uploads_off,
                    "enabled": rec.enabled,
                    "load_order": rec.load_order,
                    "sites": rec.spec.sites.len(),
                    "installed_paks": rec.installed_paks,
                    "update_keys": rec.update_keys,
                    "config": rec.package.as_ref().map(|p| &p.config),
                    "keybinds": rec.package.as_ref().map(|p| &p.keybinds),
                    "i18n_locales": rec.package.as_ref().map(|p| p.i18n.keys().cloned().collect::<Vec<_>>()),
                    "effective_config": effective,
                }));
            }
            Ok(json!({
                "active_profile": st.active_profile,
                "locale": st.locale.unwrap_or_else(|| "en".to_string()),
                "installed_count": items.len(),
                "enabled_count": st.installed.values().filter(|r| r.enabled).count(),
                "merged_pak": st.merged_pak,
                "merged_assets": st.merged_assets,
                "installed": items,
            }))
        }
        ("POST", "/api/mods/toggle") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let id_or_name = v
                .get("id_or_name")
                .or_else(|| v.get("id"))
                .and_then(Value::as_str)
                .ok_or((400, "missing 'id_or_name'".into()))?;
            let enabled = v
                .get("enabled")
                .and_then(Value::as_bool)
                .ok_or((400, "missing boolean 'enabled'".into()))?;
            let force = v.get("force").and_then(Value::as_bool).unwrap_or(false);
            let mgr = build_local_manager(&state.cache_path, force)?;
            let rep = mgr
                .set_mod_enabled(id_or_name, enabled)
                .map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("POST", "/api/mods/plan") => {
            let pkg: VmodPackage = serde_json::from_slice(body)
                .map_err(|e| (400, format!("invalid VmodPackage: {e}")))?;
            let mgr = build_local_manager(&state.cache_path, true)?;
            let plan = mgr.plan_install(&pkg).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(plan).unwrap())
        }
        ("GET", "/api/locale") => {
            let mgr = build_local_manager(&state.cache_path, true)?;
            let loc = mgr.get_locale().map_err(|e| (500, e))?;
            Ok(json!({ "locale": loc }))
        }
        ("POST", "/api/locale") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let locale = v
                .get("locale")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'locale'".into()))?;
            let force = v.get("force").and_then(Value::as_bool).unwrap_or(false);
            let mgr = build_local_manager(&state.cache_path, force)?;
            let rep = mgr.set_locale(locale).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("GET", "/api/saves") => {
            let save_dir = discover_save_dir()
                .ok_or((404, "Could not auto-detect VHOLUME SaveGames directory".into()))?;
            let saves = list_saves(&save_dir).map_err(|e| (500, e))?;
            Ok(json!({
                "save_dir": save_dir,
                "count": saves.len(),
                "saves": saves,
            }))
        }
        ("GET", "/api/saves/inspect") => {
            let file = q.get("file").ok_or((400, "missing ?file=".into()))?;
            if file.contains("..") || file.contains('/') || file.contains('\\') {
                return Err((400, "invalid save filename".into()));
            }
            let save_dir = discover_save_dir()
                .ok_or((404, "Could not auto-detect VHOLUME SaveGames directory".into()))?;
            let path = save_dir.join(file);
            if !path.is_file() {
                return Err((404, format!("save file '{file}' not found")));
            }
            let rep = inspect_save_file(&path).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("POST", "/api/mods/install") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let (pkg_val, force) = if let Some(inner) = v.get("package") {
                (
                    inner.clone(),
                    v.get("force").and_then(Value::as_bool).unwrap_or(false),
                )
            } else {
                (v, false)
            };
            let pkg: VmodPackage = serde_json::from_value(pkg_val)
                .map_err(|e| (400, format!("invalid VmodPackage: {e}")))?;
            let mgr = build_local_manager(&state.cache_path, force)?;
            let rep = mgr.install(&pkg).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("POST", "/api/mods/uninstall") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let id_or_name = v
                .get("id_or_name")
                .or_else(|| v.get("id"))
                .and_then(Value::as_str)
                .ok_or((400, "missing 'id_or_name'".into()))?;
            let force = v.get("force").and_then(Value::as_bool).unwrap_or(false);
            let mgr = build_local_manager(&state.cache_path, force)?;
            let rep = mgr.uninstall(id_or_name).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("GET", "/api/mods/config") => {
            let id = q.get("id").ok_or((400, "missing ?id=".into()))?;
            let mgr = build_local_manager(&state.cache_path, true)?;
            let st = mgr.load_state().map_err(|e| (500, e))?;
            let rec = st
                .installed
                .get(id)
                .ok_or_else(|| (404, format!("installed mod '{id}' not found")))?;
            let overrides = mgr.load_user_config(id).map_err(|e| (400, e))?;
            let effective = rec
                .package
                .as_ref()
                .map(|p| p.effective_config(Some(&overrides)))
                .transpose()
                .map_err(|e| (400, e))?;
            Ok(json!({
                "id": id,
                "schema_config": rec.package.as_ref().map(|p| &p.config),
                "schema_keybinds": rec.package.as_ref().map(|p| &p.keybinds),
                "overrides": overrides,
                "effective": effective,
            }))
        }
        ("POST", "/api/mods/config") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let id = v
                .get("id")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'id'".into()))?;
            let force = v.get("force").and_then(Value::as_bool).unwrap_or(false);
            let mgr = build_local_manager(&state.cache_path, force)?;
            if let Some(key) = v.get("key").and_then(Value::as_str) {
                let val = v
                    .get("value")
                    .cloned()
                    .ok_or((400, "missing 'value'".into()))?;
                let rep = mgr
                    .set_mod_config_value(id, key, val)
                    .map_err(|e| (400, e))?;
                return Ok(serde_json::to_value(rep).unwrap());
            }
            if let Some(kb_id) = v.get("keybind_id").and_then(Value::as_str) {
                let key_name = v
                    .get("key_name")
                    .and_then(Value::as_str)
                    .ok_or((400, "missing 'key_name'".into()))?;
                let rep = mgr
                    .set_mod_keybind(id, kb_id, key_name)
                    .map_err(|e| (400, e))?;
                return Ok(serde_json::to_value(rep).unwrap());
            }
            Err((400, "provide either {key, value} or {keybind_id, key_name}".into()))
        }
        ("GET", "/api/profiles") => {
            let mgr = build_local_manager(&state.cache_path, true)?;
            let st = mgr.load_state().map_err(|e| (500, e))?;
            let profiles = mgr.list_profiles().map_err(|e| (500, e))?;
            Ok(json!({
                "active_profile": st.active_profile,
                "profiles": profiles,
            }))
        }
        ("POST", "/api/profiles/save") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let name = v
                .get("name")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'name'".into()))?;
            let mgr = build_local_manager(&state.cache_path, true)?;
            let rep = mgr.save_profile(name).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("POST", "/api/profiles/switch") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let name = v
                .get("name")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'name'".into()))?;
            let force = v.get("force").and_then(Value::as_bool).unwrap_or(false);
            let mgr = build_local_manager(&state.cache_path, force)?;
            let rep = mgr.switch_profile(name).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("POST", "/api/profiles/delete") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let name = v
                .get("name")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'name'".into()))?;
            let mgr = build_local_manager(&state.cache_path, true)?;
            mgr.delete_profile(name).map_err(|e| (400, e))?;
            Ok(json!({ "deleted": name }))
        }
        ("POST", "/api/reapply") => {
            let v: Value = if body.is_empty() {
                json!({})
            } else {
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?
            };
            let force = v.get("force").and_then(Value::as_bool).unwrap_or(false);
            let mgr = build_local_manager(&state.cache_path, force)?;
            let rep = mgr.reapply_all().map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("POST", "/api/backup-saves") => {
            let v: Value = if body.is_empty() {
                json!({})
            } else {
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?
            };
            let max_keep = v.get("max_keep").and_then(Value::as_u64).unwrap_or(10) as usize;
            let save_dir = discover_save_dir()
                .ok_or((404, "Could not auto-detect VHOLUME SaveGames directory".into()))?;
            let inst = discover_install()
                .ok_or((404, "Could not auto-detect VHOLUME install directory".into()))?;
            let rep = backup_saves(&save_dir, &inst.save_backups_dir, max_keep)
                .map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("GET", "/api/symbols") => {
            let kind = q.get("kind").map(String::as_str).unwrap_or("funcs");
            let filter = q.get("filter").map(|s| s.to_ascii_lowercase());
            let limit = q
                .get("limit")
                .and_then(|s| s.parse().ok())
                .unwrap_or(100usize);
            let m = |hay: &str| {
                filter
                    .as_ref()
                    .map(|f| hay.to_ascii_lowercase().contains(f))
                    .unwrap_or(true)
            };
            let mut items = Vec::new();
            match kind {
                "funcs" => {
                    for f in &state.cache.funcs {
                        let full = f.full_name();
                        if m(&full) || m(&f.module) {
                            items.push(json!({
                                "module": f.module, "name": full, "words": f.words,
                                "var_space": f.var_space, "stack_needed": f.stack_needed,
                                "id_hex": format!("0x{:08X}", f.id)
                            }));
                        }
                    }
                }
                "funcrefs" => {
                    for f in &state.cache.func_refs {
                        let owner = state
                            .cache
                            .syms
                            .tname_by_ptr
                            .get(&f.obj_ptr)
                            .map(String::as_str)
                            .unwrap_or("");
                        let sig = format!("{owner}::{}", f.name);
                        if m(&sig) {
                            items.push(json!({ "ptr_hex": format!("0x{:X}", f.ptr), "sig": sig, "ns": f.ns }));
                        }
                    }
                }
                "globals" => {
                    for g in &state.cache.global_refs {
                        if m(&g.name) {
                            items.push(json!({ "ptr_hex": format!("0x{:X}", g.ptr), "name": g.name }));
                        }
                    }
                }
                "staticnames" => {
                    for (i, s) in state.cache.static_names.iter().enumerate() {
                        if m(s) {
                            items.push(json!({ "index": i, "name": s }));
                        }
                    }
                }
                "props" => {
                    for p in &state.cache.prop_refs {
                        let tn = state
                            .cache
                            .syms
                            .tname_by_tid
                            .get(&p.tid)
                            .cloned()
                            .unwrap_or_default();
                        let full = format!("{tn}::{}", p.name);
                        if m(&full) {
                            items.push(json!({ "ptr_hex": format!("0x{:X}", p.ptr), "name": full, "tid_hex": format!("0x{:08X}", p.tid as u32) }));
                        }
                    }
                }
                "types" => {
                    for t in &state.cache.type_refs {
                        if m(&t.name) {
                            items.push(json!({ "ptr_hex": format!("0x{:X}", t.ptr), "name": t.name, "module": t.module }));
                        }
                    }
                }
                other => return Err((400, format!("Unknown kind '{other}'"))),
            }
            let total = items.len();
            items.truncate(limit);
            Ok(json!({ "kind": kind, "total_matched": total, "items": items }))
        }
        ("GET", "/api/xrefs") => {
            let query = q.get("q").ok_or((400, "missing ?q=".into()))?;
            let limit = q
                .get("limit")
                .and_then(|s| s.parse().ok())
                .unwrap_or(100usize);
            let hits = state.cache.find_xrefs(query, limit);
            Ok(json!({
                "query": query,
                "count": hits.len(),
                "hits": hits,
            }))
        }
        ("GET", "/api/find-const") => {
            let val_str = q.get("value").ok_or((400, "missing ?value=".into()))?;
            let kind = q.get("kind").map(String::as_str).unwrap_or("f64");
            let limit = q
                .get("limit")
                .and_then(|s| s.parse().ok())
                .unwrap_or(100usize);
            let hits = match kind {
                "i32" => {
                    let v: i32 = val_str
                        .parse()
                        .map_err(|_| (400, format!("invalid i32 value '{val_str}'")))?;
                    state.cache.find_const_i32(v, limit)
                }
                "f64" => {
                    let v: f64 = val_str
                        .parse()
                        .map_err(|_| (400, format!("invalid f64 value '{val_str}'")))?;
                    let tol: f64 = q
                        .get("tolerance")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(1e-6);
                    state.cache.find_const_f64(v, tol, limit)
                }
                other => return Err((400, format!("unknown kind '{other}' (use f64 or i32)"))),
            };
            Ok(json!({
                "kind": kind,
                "value": val_str,
                "count": hits.len(),
                "hits": hits,
            }))
        }
        ("GET", "/api/disasm") => {
            let func = q.get("func").ok_or((400, "missing ?func=".into()))?;
            let start = q
                .get("start")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0usize);
            let end = q.get("end").and_then(|s| s.parse().ok());
            let f = state.cache.find_function(func).map_err(|e| (404, e))?;
            let insns = state
                .cache
                .disassemble(func, start, end)
                .map_err(|e| (400, e))?;
            Ok(json!({
                "function": f.full_name(),
                "words": f.words,
                "var_space": f.var_space,
                "stack_needed": f.stack_needed,
                "instructions": insns,
            }))
        }
        ("GET", "/api/unused-fields") => {
            let class = q
                .get("class")
                .map(String::as_str)
                .unwrap_or("ANewParkourCharacter");
            let fields = state.cache.unused_fields(class).map_err(|e| (404, e))?;
            Ok(json!({ "class": class, "unused_fields": fields }))
        }
        ("POST", "/api/asm") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let script = v
                .get("script")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'script'".into()))?;
            let base = v.get("base_word").and_then(Value::as_u64).unwrap_or(0) as usize;
            let mut asm = VmAsm::new(&state.cache, base, 0);
            asm.emit_text(script).map_err(|e| (400, e))?;
            let (bytes, _, words) = asm.finish().map_err(|e| (400, e))?;
            let dis = disasm_bytes(&bytes, &state.cache.syms, 0, words);
            Ok(json!({ "words": words, "bytes": bytes.len(), "hex": encode_hex(&bytes), "disasm": dis }))
        }
        ("POST", "/api/splice") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let func = v
                .get("func")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'func'".into()))?;
            let site_name = v
                .get("site_name")
                .and_then(Value::as_str)
                .unwrap_or("CustomMod");
            let script = v
                .get("script")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'script'".into()))?;
            let patch_at = v.get("patch_at").and_then(Value::as_u64).map(|x| x as usize);
            let var_space = v.get("var_space").and_then(Value::as_i64).map(|x| x as i32);
            let stack_needed = v
                .get("stack_needed")
                .and_then(Value::as_i64)
                .map(|x| x as i32);
            let sites = splice_with_text(
                &state.cache,
                func,
                site_name,
                patch_at,
                script,
                var_space,
                stack_needed,
            )
            .map_err(|e| (400, e))?;
            let patched = crate::builder::apply_sites_in_memory(&state.cache.bytes, &sites)
                .map_err(|e| (400, e))?;
            let vr = verify_bytes(&patched).map_err(|e| (400, e))?;
            Ok(json!({ "sites": sites, "verification": vr }))
        }
        ("POST", "/api/build-mod") => {
            let recipe: ModRecipe = serde_json::from_slice(body)
                .map_err(|e| (400, format!("invalid ModRecipe: {e}")))?;
            let built = ModBuilder::from_recipe(recipe)
                .build(&state.cache)
                .map_err(|e| (400, e))?;
            let conflicts = match &state.catalog_path {
                Some(cp) if cp.exists() => built
                    .check_conflicts_against_catalog(&state.cache, cp)
                    .unwrap_or_default(),
                _ => Vec::new(),
            };
            Ok(json!({
                "mod": built.spec,
                "verification": built.verification,
                "catalog_conflicts": conflicts,
            }))
        }
        ("POST", "/api/verify-vmod") => {
            let pkg: VmodPackage = serde_json::from_slice(body)
                .map_err(|e| (400, format!("invalid VmodPackage: {e}")))?;
            let needs_base_pak = pkg
                .pak_patches
                .iter()
                .any(|p| p.assets.iter().any(|a| a.source_path.is_some()));
            let base_pak = if needs_base_pak {
                let bp = resolve_pak_path(None).map_err(|e| (400, e))?;
                Some(PakArchive::open(&bp).map_err(|e| (400, e))?)
            } else {
                None
            };
            let resolved = pkg
                .resolve_full(Some(&state.cache), base_pak.as_ref())
                .map_err(|e| (400, e))?;
            let conflicts = match (&state.catalog_path, &resolved.built_cache_mod) {
                (Some(cp), Some(built)) if cp.exists() => built
                    .check_conflicts_against_catalog(&state.cache, cp)
                    .unwrap_or_default(),
                _ => Vec::new(),
            };
            let paks: Vec<_> = resolved
                .built_paks
                .iter()
                .map(|(fname, bytes, cnt)| {
                    json!({ "filename": fname, "size_bytes": bytes.len(), "asset_count": cnt })
                })
                .collect();
            Ok(json!({
                "id": pkg.id,
                "name": pkg.name,
                "version": pkg.version,
                "author": pkg.author,
                "uploads_off": pkg.uploads_off,
                "load_order": pkg.load_order,
                "dependencies": pkg.dependencies,
                "incompatibilities": pkg.incompatibilities,
                "update_keys": pkg.update_keys,
                "config_count": pkg.config.len(),
                "keybind_count": pkg.keybinds.len(),
                "mod": resolved.built_cache_mod.as_ref().map(|b| &b.spec),
                "verification": resolved.built_cache_mod.as_ref().map(|b| &b.verification),
                "paks": paks,
                "catalog_conflicts": conflicts,
            }))
        }
        ("GET", "/api/pak/info") => {
            let pak_p =
                resolve_pak_path(q.get("pak").map(PathBuf::from)).map_err(|e| (400, e))?;
            let arc = PakArchive::open(&pak_p).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(arc.info()).unwrap())
        }
        ("GET", "/api/pak/list") => {
            let pak_p =
                resolve_pak_path(q.get("pak").map(PathBuf::from)).map_err(|e| (400, e))?;
            let filter = q.get("filter").map(String::as_str);
            let limit = q
                .get("limit")
                .and_then(|s| s.parse().ok())
                .unwrap_or(100usize);
            let arc = PakArchive::open(&pak_p).map_err(|e| (400, e))?;
            let matched = arc.list(filter, None);
            let total_matched = matched.len();
            let items: Vec<_> = matched.into_iter().take(limit).collect();
            Ok(json!({
                "pak": pak_p,
                "total_entries": arc.entries().len(),
                "total_matched": total_matched,
                "entries": items,
            }))
        }
        ("POST", "/api/pak/extract") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let asset = v
                .get("asset")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'asset'".into()))?;
            let pak_opt = v.get("pak").and_then(Value::as_str).map(PathBuf::from);
            let pak_p = resolve_pak_path(pak_opt).map_err(|e| (400, e))?;
            let arc = PakArchive::open(&pak_p).map_err(|e| (400, e))?;
            let bytes = arc.read_entry(asset).map_err(|e| (404, e))?;
            if let Some(out_p) = v.get("out_path").and_then(Value::as_str) {
                let p = Path::new(out_p);
                if let Some(parent) = p.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| (400, e.to_string()))?;
                    }
                }
                fs::write(p, &bytes).map_err(|e| (400, e.to_string()))?;
                Ok(json!({ "asset": asset, "out_path": out_p, "size_bytes": bytes.len() }))
            } else {
                Ok(json!({
                    "asset": asset,
                    "size_bytes": bytes.len(),
                    "base64": encode_base64(&bytes),
                }))
            }
        }
        ("POST", "/api/pak/pack") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let out_p = v
                .get("out_path")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'out_path'".into()))?;
            let mount = v
                .get("mount_point")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_MOUNT_POINT);
            let files = v
                .get("files")
                .and_then(Value::as_array)
                .ok_or((400, "missing 'files' array".into()))?;
            let mut builder = PakBuilder::new().mount_point(mount);
            for item in files {
                let p = item
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or((400, "each file entry requires 'path'".into()))?;
                let bytes = if let Some(b64) = item.get("base64").and_then(Value::as_str) {
                    decode_base64(b64).map_err(|e| (400, e))?
                } else if let Some(txt) = item.get("text").and_then(Value::as_str) {
                    txt.as_bytes().to_vec()
                } else {
                    return Err((400, format!("file '{p}' must include 'base64' or 'text'")));
                };
                builder.add_file(p, bytes);
            }
            let report = builder.write_to(out_p).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(report).unwrap())
        }
        ("POST", "/api/verify") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let p = v
                .get("cache_path")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'cache_path'".into()))?;
            let data = fs::read(p).map_err(|e| (404, format!("read {p}: {e}")))?;
            let vr = verify_bytes(&data).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(vr).unwrap())
        }
        ("POST", "/api/diff") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let old_p = v
                .get("old_cache")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'old_cache'".into()))?;
            let new_p = v
                .get("new_cache")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'new_cache'".into()))?;
            let old_c = Cache::open(old_p).map_err(|e| (400, e))?;
            let new_c = Cache::open(new_p).map_err(|e| (400, e))?;
            Ok(diff_caches(&old_c, &new_c))
        }
        ("POST", "/api/port-catalog") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let old_p = v
                .get("old_cache")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'old_cache'".into()))?;
            let new_p = v
                .get("new_cache")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'new_cache'".into()))?;
            let cat_p = v
                .get("catalog_path")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'catalog_path'".into()))?;
            let out_p = v.get("out_path").and_then(Value::as_str).map(Path::new);
            let old_c = Cache::open(old_p).map_err(|e| (400, e))?;
            let new_c = Cache::open(new_p).map_err(|e| (400, e))?;
            port_catalog(&old_c, &new_c, cat_p, out_p).map_err(|e| (400, e))
        }
        _ => Err((404, format!("Route not found: {method} {path}"))),
    }
}

fn write_html(stream: &mut TcpStream, status: u16, html: &str) -> std::io::Result<()> {
    let reason = if status == 200 { "OK" } else { "Error" };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        html.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(html.as_bytes())
}

fn write_json(
    stream: &mut TcpStream,
    status: u16,
    allowed_origin: Option<&str>,
    val: &Value,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let payload = serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".into());
    let cors = allowed_origin
        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\n"))
        .unwrap_or_default();
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n{cors}Content-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(payload.as_bytes())
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(url_decode(k), url_decode(v));
        }
    }
    map
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
