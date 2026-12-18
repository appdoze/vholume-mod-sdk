use crate::asm::VmAsm;
use crate::cache::{decode_hex, encode_hex, find_all, verify_bytes, Cache, VerifyReport, OPCODE_WORDS};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

/// Single binary patch site used by `.vmod.json` packages and mod catalogs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteSpec {
    pub name: String,
    pub original: String,
    pub patched: String,
    #[serde(default)]
    pub legacy: Vec<String>,
    #[serde(default)]
    pub shared: bool,
    #[serde(default = "default_one")]
    pub expected_count: usize,
}

fn default_one() -> usize {
    1
}

/// Complete compiled mod definition containing all binary patch sites.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModSpec {
    pub name: String,
    pub sites: Vec<SiteSpec>,
    #[serde(default)]
    pub after_install: Vec<String>,
    #[serde(default)]
    pub after_uninstall: Vec<String>,
}

/// Verified build artifact returned by `ModBuilder::build(&cache)`.
#[derive(Debug, Clone, Serialize)]
pub struct BuiltMod {
    pub spec: ModSpec,
    pub verification: VerifyReport,
}

impl BuiltMod {
    pub fn to_json_pretty(&self) -> Result<String, String> {
        serde_json::to_string_pretty(&self.spec).map_err(|e| e.to_string())
    }

    /// Check byte-level overlap against all mods in an existing JSON catalog file.
    pub fn check_conflicts_against_catalog(
        &self,
        vanilla_cache: &Cache,
        catalog_path: impl AsRef<Path>,
    ) -> Result<Vec<String>, String> {
        let raw = fs::read_to_string(catalog_path.as_ref())
            .map_err(|e| format!("read catalog: {e}"))?;
        let catalog: BTreeMap<String, ModSpec> =
            serde_json::from_str(&raw).map_err(|e| format!("parse catalog: {e}"))?;
        Ok(check_mod_overlaps_against_map(vanilla_cache, &self.spec, &catalog))
    }

    /// Insert or update this mod inside a JSON catalog file.
    pub fn save_to_catalog(&self, catalog_path: impl AsRef<Path>) -> Result<(), String> {
        let path = catalog_path.as_ref();
        let mut catalog: BTreeMap<String, ModSpec> = if path.exists() {
            let raw = fs::read_to_string(path).map_err(|e| format!("read catalog: {e}"))?;
            serde_json::from_str(&raw).map_err(|e| format!("parse catalog: {e}"))?
        } else {
            BTreeMap::new()
        };
        catalog.insert(self.spec.name.clone(), self.spec.clone());
        let out = serde_json::to_string_pretty(&catalog).map_err(|e| e.to_string())? + "\n";
        fs::write(path, out).map_err(|e| format!("write catalog: {e}"))
    }

    /// Atomically apply all sites of this mod onto a target `PrecompiledScript.Cache` file
    /// after full 2,935-function VM verification.
    pub fn apply_to_cache_file(&self, cache_path: impl AsRef<Path>) -> Result<VerifyReport, String> {
        let path = cache_path.as_ref();
        let bytes = fs::read(path).map_err(|e| format!("read cache: {e}"))?;
        let patched = apply_sites_in_memory(&bytes, &self.spec.sites)?;
        let report = verify_bytes(&patched)?;
        if !report.verified {
            return Err(format!(
                "VM verification failed ({}/{} complete, {} issues): {:?}",
                report.complete,
                report.functions,
                report.issues.len(),
                &report.issues[..report.issues.len().min(5)]
            ));
        }
        let tmp = path.with_extension("Cache.tmp");
        fs::write(&tmp, &patched).map_err(|e| format!("write tmp: {e}"))?;
        fs::rename(&tmp, path).map_err(|e| format!("atomic rename: {e}"))?;
        Ok(report)
    }
}

/// Declarative JSON recipe for creating mods via HTTP REST API or CLI (`vholume-mod-api build recipe.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModRecipe {
    pub name: String,
    #[serde(default = "default_true")]
    pub uploads_off: bool,
    #[serde(default)]
    pub const_patches: Vec<ConstPatchRecipe>,
    #[serde(default)]
    pub hooks: Vec<HookRecipe>,
    #[serde(default)]
    pub raw_sites: Vec<SiteSpec>,
    #[serde(default)]
    pub after_install: Vec<String>,
    #[serde(default)]
    pub after_uninstall: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConstPatchRecipe {
    F64 {
        func: String,
        site_name: String,
        old_value: f64,
        new_value: f64,
        #[serde(default)]
        occurrence: usize,
    },
    I32 {
        func: String,
        site_name: String,
        old_value: i32,
        new_value: i32,
        #[serde(default)]
        occurrence: usize,
    },
    Bool {
        func: String,
        site_name: String,
        old_value: bool,
        new_value: bool,
        #[serde(default)]
        occurrence: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookRecipe {
    pub func: String,
    pub site_name: String,
    pub script: String,
    #[serde(default)]
    pub patch_at: Option<usize>,
    #[serde(default)]
    pub var_space: Option<i32>,
    #[serde(default)]
    pub stack_needed: Option<i32>,
}

type HookClosure = Box<dyn FnOnce(&mut VmAsm<'_>) -> Result<(), String>>;

enum PendingOp {
    ConstF64 { func: String, site: String, old_v: f64, new_v: f64, occ: usize },
    ConstI32 { func: String, site: String, old_v: i32, new_v: i32, occ: usize },
    ConstBool { func: String, site: String, old_v: bool, new_v: bool, occ: usize },
    HookClosure { func: String, site: String, patch_at: Option<usize>, build: HookClosure },
    HookText { func: String, site: String, patch_at: Option<usize>, script: String, var_space: Option<i32>, stack_needed: Option<i32> },
    RawSite(SiteSpec),
}

/// Fluent, type-safe builder for constructing verified VHOLUME mods.
pub struct ModBuilder {
    name: String,
    uploads_off: bool,
    ops: Vec<PendingOp>,
    after_install: Vec<String>,
    after_uninstall: Vec<String>,
}

impl ModBuilder {
    /// Start building a new mod. Fair-play leaderboard/speedrun guards (`uploads_off`) are
    /// enabled by default; call `.cosmetic_only_allow_uploads()` only for pure visual/UI mods.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            uploads_off: true,
            ops: Vec::new(),
            after_install: Vec::new(),
            after_uninstall: Vec::new(),
        }
    }

    /// Explicitly ensure ref-counted shared `LeaderboardUpload` + `SpeedrunSubmit` sandbox guards
    /// are attached (already enabled by default).
    pub fn uploads_off(mut self) -> Self {
        self.uploads_off = true;
        self
    }

    /// Opt out of `UploadsOff` guards (use only for strictly cosmetic/UI mods that do not alter gameplay).
    pub fn cosmetic_only_allow_uploads(mut self) -> Self {
        self.uploads_off = false;
        self
    }

    pub fn after_install(mut self, lines: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.after_install = lines.into_iter().map(Into::into).collect();
        self
    }

    pub fn after_uninstall(mut self, lines: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.after_uninstall = lines.into_iter().map(Into::into).collect();
        self
    }

    /// Patch the `occurrence`-th `SetV8`/`PshC8` `f64` constant matching `old_value` inside `func`.
    pub fn patch_const_f64(
        mut self,
        func: impl Into<String>,
        site_name: impl Into<String>,
        old_value: f64,
        new_value: f64,
        occurrence: usize,
    ) -> Self {
        self.ops.push(PendingOp::ConstF64 {
            func: func.into(),
            site: site_name.into(),
            old_v: old_value,
            new_v: new_value,
            occ: occurrence,
        });
        self
    }

    /// Patch the `occurrence`-th `SetV4`/`PshC4` `i32` constant matching `old_value` inside `func`.
    pub fn patch_const_i32(
        mut self,
        func: impl Into<String>,
        site_name: impl Into<String>,
        old_value: i32,
        new_value: i32,
        occurrence: usize,
    ) -> Self {
        self.ops.push(PendingOp::ConstI32 {
            func: func.into(),
            site: site_name.into(),
            old_v: old_value,
            new_v: new_value,
            occ: occurrence,
        });
        self
    }

    /// Patch the `occurrence`-th `SetV1` `bool` constant matching `old_value` inside `func`.
    pub fn patch_const_bool(
        mut self,
        func: impl Into<String>,
        site_name: impl Into<String>,
        old_value: bool,
        new_value: bool,
        occurrence: usize,
    ) -> Self {
        self.ops.push(PendingOp::ConstBool {
            func: func.into(),
            site: site_name.into(),
            old_v: old_value,
            new_v: new_value,
            occ: occurrence,
        });
        self
    }

    /// Splice a safe downward-stack VM trampoline replacing the final `RET` of `func`.
    pub fn hook_tail<F>(
        mut self,
        func: impl Into<String>,
        site_name: impl Into<String>,
        f: F,
    ) -> Self
    where
        F: FnOnce(&mut VmAsm<'_>) -> Result<(), String> + 'static,
    {
        self.ops.push(PendingOp::HookClosure {
            func: func.into(),
            site: site_name.into(),
            patch_at: None,
            build: Box::new(f),
        });
        self
    }

    /// Splice a safe downward-stack VM trampoline redirecting instruction at `word_pc` with `JMP -> tail`.
    pub fn hook_at_word<F>(
        mut self,
        func: impl Into<String>,
        site_name: impl Into<String>,
        word_pc: usize,
        f: F,
    ) -> Self
    where
        F: FnOnce(&mut VmAsm<'_>) -> Result<(), String> + 'static,
    {
        self.ops.push(PendingOp::HookClosure {
            func: func.into(),
            site: site_name.into(),
            patch_at: Some(word_pc),
            build: Box::new(f),
        });
        self
    }

    /// Splice a symbolic AngelScript VM text script into `func`.
    pub fn hook_text(
        mut self,
        func: impl Into<String>,
        site_name: impl Into<String>,
        patch_at: Option<usize>,
        script: impl Into<String>,
        var_space: Option<i32>,
        stack_needed: Option<i32>,
    ) -> Self {
        self.ops.push(PendingOp::HookText {
            func: func.into(),
            site: site_name.into(),
            patch_at,
            script: script.into(),
            var_space,
            stack_needed,
        });
        self
    }

    pub fn raw_site(mut self, site: SiteSpec) -> Self {
        self.ops.push(PendingOp::RawSite(site));
        self
    }

    /// Construct a `ModBuilder` from a declarative JSON `ModRecipe`.
    pub fn from_recipe(recipe: ModRecipe) -> Self {
        let mut b = Self::new(recipe.name)
            .after_install(recipe.after_install)
            .after_uninstall(recipe.after_uninstall);
        if recipe.uploads_off {
            b = b.uploads_off();
        }
        for cp in recipe.const_patches {
            b = match cp {
                ConstPatchRecipe::F64 { func, site_name, old_value, new_value, occurrence } => {
                    b.patch_const_f64(func, site_name, old_value, new_value, occurrence)
                }
                ConstPatchRecipe::I32 { func, site_name, old_value, new_value, occurrence } => {
                    b.patch_const_i32(func, site_name, old_value, new_value, occurrence)
                }
                ConstPatchRecipe::Bool { func, site_name, old_value, new_value, occurrence } => {
                    b.patch_const_bool(func, site_name, old_value, new_value, occurrence)
                }
            };
        }
        for hk in recipe.hooks {
            b = b.hook_text(hk.func, hk.site_name, hk.patch_at, hk.script, hk.var_space, hk.stack_needed);
        }
        for rs in recipe.raw_sites {
            b = b.raw_site(rs);
        }
        b
    }

    /// Compile all sites, verify uniqueness, apply to an in-memory cache copy, and run full 2,935-function VM verification.
    pub fn build(self, cache: &Cache) -> Result<BuiltMod, String> {
        let mut sites = Vec::new();
        for op in self.ops {
            match op {
                PendingOp::ConstF64 { func, site, old_v, new_v, occ } => {
                    sites.push(build_const_f64_site(cache, &func, &site, old_v, new_v, occ)?);
                }
                PendingOp::ConstI32 { func, site, old_v, new_v, occ } => {
                    sites.push(build_const_i32_site(cache, &func, &site, old_v, new_v, occ)?);
                }
                PendingOp::ConstBool { func, site, old_v, new_v, occ } => {
                    sites.push(build_const_bool_site(cache, &func, &site, old_v, new_v, occ)?);
                }
                PendingOp::HookClosure { func, site, patch_at, build } => {
                    let s = splice_with_closure(cache, &func, &site, patch_at, build)?;
                    sites.extend(s);
                }
                PendingOp::HookText { func, site, patch_at, script, var_space, stack_needed } => {
                    let s = splice_with_text(cache, &func, &site, patch_at, &script, var_space, stack_needed)?;
                    sites.extend(s);
                }
                PendingOp::RawSite(s) => sites.push(s),
            }
        }
        if self.uploads_off {
            sites.extend(build_uploads_off_sites(cache)?);
        }

        // Apply every generated site in-memory and run full VM verification!
        let patched = apply_sites_in_memory(&cache.bytes, &sites)?;
        let report = verify_bytes(&patched)?;
        if !report.verified {
            return Err(format!(
                "Mod '{}' FAILED VM verification ({}/{} complete, {} issues): {:?}",
                self.name,
                report.complete,
                report.functions,
                report.issues.len(),
                &report.issues[..report.issues.len().min(5)]
            ));
        }

        let spec = ModSpec {
            name: self.name,
            sites,
            after_install: self.after_install,
            after_uninstall: self.after_uninstall,
        };
        Ok(BuiltMod { spec, verification: report })
    }
}

/// Build a unique context-anchored constant patch site around instruction at `target_pc` inside `func`.
fn anchor_const_patch(
    cache: &Cache,
    f: &crate::cache::ScriptFunc,
    target_pc: usize,
    target_w: usize,
    rel_byte_in_insn: usize,
    new_bytes: &[u8],
    site_name: &str,
) -> Result<SiteSpec, String> {
    // Expand context symmetrically (up to +-16 words) until pattern matches uniquely (1 hit) in the cache!
    let code = cache.func_code(f);
    for radius in [2usize, 4, 6, 8, 12, 16] {
        let s_w = target_pc.saturating_sub(radius);
        let e_w = (target_pc + target_w + radius).min(f.words);
        let orig = code[s_w * 4..e_w * 4].to_vec();
        if find_all(&cache.bytes, &orig).len() == 1 {
            let mut pat = orig.clone();
            let off = (target_pc - s_w) * 4 + rel_byte_in_insn;
            pat[off..off + new_bytes.len()].copy_from_slice(new_bytes);
            return Ok(SiteSpec {
                name: site_name.to_string(),
                original: encode_hex(&orig),
                patched: encode_hex(&pat),
                legacy: Vec::new(),
                shared: false,
                expected_count: 1,
            });
        }
    }
    Err(format!("Could not build unique context anchor for site '{site_name}'"))
}

fn build_const_f64_site(
    cache: &Cache,
    func_query: &str,
    site_name: &str,
    old_val: f64,
    new_val: f64,
    occurrence: usize,
) -> Result<SiteSpec, String> {
    let f = cache.find_function(func_query)?;
    let code = cache.func_code(f);
    let mut pc = 0usize;
    let mut seen = 0usize;
    while pc < f.words {
        let op = code[pc * 4];
        let w = OPCODE_WORDS[op as usize] as usize;
        if w == 0 || pc + w > f.words { break; }
        if (op == 0x4E || op == 0x2F) && w == 3 {
            let v = f64::from_le_bytes(code[pc * 4 + 4..pc * 4 + 12].try_into().unwrap());
            if (v - old_val).abs() <= 1e-9 || v.to_bits() == old_val.to_bits() {
                if seen == occurrence {
                    return anchor_const_patch(
                        cache, f, pc, w, 4, &new_val.to_le_bytes(), site_name,
                    );
                }
                seen += 1;
            }
        }
        pc += w;
    }
    Err(format!("f64 constant {old_val} (occurrence {occurrence}) not found in {}", f.full_name()))
}

fn build_const_i32_site(
    cache: &Cache,
    func_query: &str,
    site_name: &str,
    old_val: i32,
    new_val: i32,
    occurrence: usize,
) -> Result<SiteSpec, String> {
    let f = cache.find_function(func_query)?;
    let code = cache.func_code(f);
    let mut pc = 0usize;
    let mut seen = 0usize;
    while pc < f.words {
        let op = code[pc * 4];
        let w = OPCODE_WORDS[op as usize] as usize;
        if w == 0 || pc + w > f.words { break; }
        if (op == 0x4D || op == 0x02) && w == 2 {
            let v = i32::from_le_bytes(code[pc * 4 + 4..pc * 4 + 8].try_into().unwrap());
            if v == old_val {
                if seen == occurrence {
                    return anchor_const_patch(
                        cache, f, pc, w, 4, &new_val.to_le_bytes(), site_name,
                    );
                }
                seen += 1;
            }
        }
        pc += w;
    }
    Err(format!("i32 constant {old_val} (occurrence {occurrence}) not found in {}", f.full_name()))
}

fn build_const_bool_site(
    cache: &Cache,
    func_query: &str,
    site_name: &str,
    old_val: bool,
    new_val: bool,
    occurrence: usize,
) -> Result<SiteSpec, String> {
    let f = cache.find_function(func_query)?;
    let code = cache.func_code(f);
    let mut pc = 0usize;
    let mut seen = 0usize;
    let want = i32::from(old_val);
    let repl = i32::from(new_val);
    while pc < f.words {
        let op = code[pc * 4];
        let w = OPCODE_WORDS[op as usize] as usize;
        if w == 0 || pc + w > f.words { break; }
        if op == 0x8E && w == 2 {
            let v = i32::from_le_bytes(code[pc * 4 + 4..pc * 4 + 8].try_into().unwrap());
            if v == want {
                if seen == occurrence {
                    return anchor_const_patch(
                        cache, f, pc, w, 4, &repl.to_le_bytes(), site_name,
                    );
                }
                seen += 1;
            }
        }
        pc += w;
    }
    Err(format!("bool constant {old_val} (occurrence {occurrence}) not found in {}", f.full_name()))
}

/// Dynamically synthesize the ref-counted `LeaderboardUpload` & `SpeedrunSubmit` fair-play guards
/// straight from any VHOLUME cache version.
pub fn build_uploads_off_sites(cache: &Cache) -> Result<Vec<SiteSpec>, String> {
    let mut out = Vec::new();

    // 1. LeaderboardUpload inside ::CanSubmitToLeaderboardOnCurrentMap (last 20 words = 80 bytes)
    let lb_fn = cache.find_function("::CanSubmitToLeaderboardOnCurrentMap")?;
    if lb_fn.words < 20 {
        return Err("CanSubmitToLeaderboardOnCurrentMap unexpectedly short".into());
    }
    let lb_code = cache.func_code(lb_fn);
    let lb_orig = lb_code[(lb_fn.words - 20) * 4..lb_fn.words * 4].to_vec();
    let mut lb_pat = lb_orig.clone();
    // Byte +44..+60 (16 bytes): replace ADDSiV+RDR1 with SetV1 38,0 + CpyVtoR4 38 + CpyVtoR4 38
    let repl = decode_hex("8e002600000000005200260052002600")?;
    lb_pat[44..60].copy_from_slice(&repl);
    if find_all(&cache.bytes, &lb_orig).len() != 1 {
        return Err("LeaderboardUpload anchor did not match uniquely".into());
    }
    out.push(SiteSpec {
        name: "LeaderboardUpload".into(),
        original: encode_hex(&lb_orig),
        patched: encode_hex(&lb_pat),
        legacy: Vec::new(),
        shared: true,
        expected_count: 1,
    });

    // 2. SpeedrunSubmit inside UNewVholumeGameInstance::SubmitFullRunTime (CALLSYS IsUntrusted/Flag + JLowZ +18 -> +0)
    let sr_fn = cache.find_function("UNewVholumeGameInstance::SubmitFullRunTime")?;
    let sr_code = cache.func_code(sr_fn);
    let mut found_sr = None;
    let mut pc = 0usize;
    while pc < sr_fn.words {
        let op = sr_code[pc * 4];
        let w = OPCODE_WORDS[op as usize] as usize;
        if w == 0 || pc + w > sr_fn.words { break; }
        // Pattern: PshVPtr 0 (pc) | CALLSYS (pc+1, 3w) | JLowZ +24 (pc+4, 2w) | PshC4 2 (pc+6, 2w) | PGA (pc+8, 3w) => 11 words = 44 bytes
        if op == 0x30
            && pc + 11 <= sr_fn.words
            && sr_code[(pc + 1) * 4] == 0x3D
            && sr_code[(pc + 4) * 4] == 0xBB
            && i32::from_le_bytes(sr_code[(pc + 5) * 4..(pc + 6) * 4].try_into().unwrap()) == 0x18
            && sr_code[(pc + 6) * 4] == 0x02
            && sr_code[(pc + 8) * 4] == 0x62
        {
            let orig = sr_code[pc * 4..(pc + 11) * 4].to_vec();
            let mut pat = orig.clone();
            pat[20..24].copy_from_slice(&0i32.to_le_bytes());
            if find_all(&cache.bytes, &orig).len() == 1 {
                found_sr = Some((orig, pat));
                break;
            }
        }
        pc += w;
    }
    let (sr_orig, sr_pat) = found_sr.ok_or("SpeedrunSubmit pattern not found in SubmitFullRunTime")?;
    out.push(SiteSpec {
        name: "SpeedrunSubmit".into(),
        original: encode_hex(&sr_orig),
        patched: encode_hex(&sr_pat),
        legacy: Vec::new(),
        shared: true,
        expected_count: 1,
    });

    Ok(out)
}

fn splice_with_closure(
    cache: &Cache,
    func_query: &str,
    site_prefix: &str,
    patch_at: Option<usize>,
    build: HookClosure,
) -> Result<Vec<SiteSpec>, String> {
    let f = cache.find_function(func_query)?;
    let base_word = match patch_at {
        Some(_) => f.words,
        None => f.words.checked_sub(1).ok_or("empty function")?,
    };
    let mut asm = VmAsm::new(cache, base_word, f.var_space);
    build(&mut asm)?;
    let req_sn = asm.required_stack_needed(f.stack_needed);
    let (injected, req_vs, _) = asm.finish()?;
    build_splice_sites(cache, f, site_prefix, patch_at, &injected, Some(req_vs), Some(req_sn))
}

pub fn splice_with_text(
    cache: &Cache,
    func_query: &str,
    site_prefix: &str,
    patch_at: Option<usize>,
    script: &str,
    var_space: Option<i32>,
    stack_needed: Option<i32>,
) -> Result<Vec<SiteSpec>, String> {
    let f = cache.find_function(func_query)?;
    let base_word = match patch_at {
        Some(_) => f.words,
        None => f.words.checked_sub(1).ok_or("empty function")?,
    };
    let mut asm = VmAsm::new(cache, base_word, f.var_space);
    asm.emit_text(script)?;
    let (injected, _, _) = asm.finish()?;
    build_splice_sites(cache, f, site_prefix, patch_at, &injected, var_space, stack_needed)
}

fn build_splice_sites(
    cache: &Cache,
    f: &crate::cache::ScriptFunc,
    site_prefix: &str,
    patch_at: Option<usize>,
    injected: &[u8],
    var_space: Option<i32>,
    stack_needed: Option<i32>,
) -> Result<Vec<SiteSpec>, String> {
    let code = cache.func_code(f);
    let tail_start_w = match patch_at {
        Some(hook_w) => {
            if hook_w >= f.words {
                return Err(format!("patch_at word {hook_w} >= function words {}", f.words));
            }
            f.words
        }
        None => {
            let ret_w = f.words.checked_sub(1).ok_or("empty function")?;
            if code[ret_w * 4] != 0x0A {
                return Err(format!(
                    "{} does not end with RET at word {ret_w}; use patch_at",
                    f.full_name()
                ));
            }
            ret_w
        }
    };

    let body_anchor_w = tail_start_w.saturating_sub(2);
    let body_start = f.code_pos + body_anchor_w * 4;
    let body_end = f.fid_pos + 4;
    let body_orig = cache.bytes[body_start..body_end].to_vec();

    let prefix_len = (f.code_pos + tail_start_w * 4) - body_start;
    let meta_start = f.code_pos + f.words * 4;
    let mut meta_tail = cache.bytes[meta_start..body_end].to_vec();
    if let Some(vs) = var_space {
        let rel_vs = f.vs_pos - meta_start;
        meta_tail[rel_vs..rel_vs + 4].copy_from_slice(&vs.to_le_bytes());
    }
    if let Some(sn) = stack_needed {
        let rel_sn = f.sn_pos - meta_start;
        meta_tail[rel_sn..rel_sn + 4].copy_from_slice(&sn.to_le_bytes());
    }
    let mut body_pat = Vec::with_capacity(prefix_len + injected.len() + meta_tail.len());
    body_pat.extend_from_slice(&body_orig[..prefix_len]);
    body_pat.extend_from_slice(injected);
    body_pat.extend_from_slice(&meta_tail);

    let max_head_end = body_start;
    let mut head_len = 20usize.min(max_head_end.saturating_sub(f.count_pos));
    while head_len < max_head_end.saturating_sub(f.count_pos)
        && find_all(&cache.bytes, &cache.bytes[f.count_pos..f.count_pos + head_len]).len() > 1
    {
        head_len = (head_len + 8).min(max_head_end.saturating_sub(f.count_pos));
    }
    let head_orig = cache.bytes[f.count_pos..f.count_pos + head_len].to_vec();

    let mut sites = Vec::new();

    if let Some(hook_w) = patch_at {
        let inj_words = injected.len() / 4;
        let new_total_words = f.words + inj_words;

        let mut cur = hook_w;
        while cur < f.words && cur - hook_w < 2 {
            let w = OPCODE_WORDS[code[cur * 4] as usize] as usize;
            if w == 0 {
                return Err(format!("invalid opcode at hook word {cur}"));
            }
            cur += w;
        }
        let span_words = cur - hook_w;
        let ctx_start = hook_w.saturating_sub(2);
        let mut aligned_start = 0usize;
        let mut p = 0usize;
        while p < f.words {
            if p <= ctx_start {
                aligned_start = p;
            }
            let w = OPCODE_WORDS[code[p * 4] as usize] as usize;
            if p >= ctx_start {
                break;
            }
            p += w;
        }

        let rel_jmp = (f.words as isize - (hook_w + 2) as isize) as i32;
        let mut jmp_bytes = vec![0x0B, 0x00, 0x00, 0x00];
        jmp_bytes.extend_from_slice(&rel_jmp.to_le_bytes());
        for _ in 2..span_words {
            jmp_bytes.extend_from_slice(&[0x3F, 0x00, 0x00, 0x00]);
        }

        // If hook anchor overlaps the function's count header, merge Head + Hook into one clean site
        if f.code_pos + aligned_start * 4 < f.count_pos + head_len {
            let mut ctx_end = (cur + 2).max(4).min(body_anchor_w);
            let mut hh_orig = cache.bytes[f.count_pos..f.code_pos + ctx_end * 4].to_vec();
            while ctx_end < body_anchor_w && find_all(&cache.bytes, &hh_orig).len() > 1 {
                ctx_end = (ctx_end + 4).min(body_anchor_w);
                hh_orig = cache.bytes[f.count_pos..f.code_pos + ctx_end * 4].to_vec();
            }
            if find_all(&cache.bytes, &hh_orig).len() != 1 {
                return Err(format!("{site_prefix}HeadHook did not match uniquely in cache"));
            }
            let mut hh_pat = hh_orig.clone();
            hh_pat[0..4].copy_from_slice(&(new_total_words as i32).to_le_bytes());
            let rel_byte = 4 + hook_w * 4;
            hh_pat[rel_byte..rel_byte + span_words * 4].copy_from_slice(&jmp_bytes);
            sites.push(SiteSpec {
                name: format!("{site_prefix}HeadHook"),
                original: encode_hex(&hh_orig),
                patched: encode_hex(&hh_pat),
                legacy: Vec::new(),
                shared: false,
                expected_count: 1,
            });
        } else {
            let mut hp = head_orig.clone();
            hp[0..4].copy_from_slice(&(new_total_words as i32).to_le_bytes());
            if hp != head_orig {
                if find_all(&cache.bytes, &head_orig).len() != 1 {
                    return Err(format!("{site_prefix}Head did not match uniquely in cache"));
                }
                sites.push(SiteSpec {
                    name: format!("{site_prefix}Head"),
                    original: encode_hex(&head_orig),
                    patched: encode_hex(&hp),
                    legacy: Vec::new(),
                    shared: false,
                    expected_count: 1,
                });
            }

            let mut ctx_end = (cur + 2).min(body_anchor_w);
            let mut h_orig = code[aligned_start * 4..ctx_end * 4].to_vec();
            while ctx_end < body_anchor_w && find_all(&cache.bytes, &h_orig).len() > 1 {
                ctx_end = (ctx_end + 4).min(body_anchor_w);
                h_orig = code[aligned_start * 4..ctx_end * 4].to_vec();
            }
            if find_all(&cache.bytes, &h_orig).len() != 1 {
                return Err(format!("{site_prefix}Hook did not match uniquely in cache"));
            }
            let mut h_pat = h_orig.clone();
            let rel_byte = (hook_w - aligned_start) * 4;
            h_pat[rel_byte..rel_byte + span_words * 4].copy_from_slice(&jmp_bytes);
            sites.push(SiteSpec {
                name: format!("{site_prefix}Hook"),
                original: encode_hex(&h_orig),
                patched: encode_hex(&h_pat),
                legacy: Vec::new(),
                shared: false,
                expected_count: 1,
            });
        }
    } else {
        let new_total_words = tail_start_w + injected.len() / 4;
        let mut hp = head_orig.clone();
        hp[0..4].copy_from_slice(&(new_total_words as i32).to_le_bytes());
        if hp != head_orig {
            if find_all(&cache.bytes, &head_orig).len() != 1 {
                return Err(format!("{site_prefix}Head did not match uniquely in cache"));
            }
            sites.push(SiteSpec {
                name: format!("{site_prefix}Head"),
                original: encode_hex(&head_orig),
                patched: encode_hex(&hp),
                legacy: Vec::new(),
                shared: false,
                expected_count: 1,
            });
        }
    }

    if sites.is_empty() && body_pat == body_orig {
        return Err(format!("{site_prefix} splice produces no bytecode change"));
    }
    if find_all(&cache.bytes, &body_orig).len() != 1 {
        return Err(format!("{site_prefix}Body did not match uniquely in cache"));
    }
    sites.push(SiteSpec {
        name: format!("{site_prefix}Body"),
        original: encode_hex(&body_orig),
        patched: encode_hex(&body_pat),
        legacy: Vec::new(),
        shared: false,
        expected_count: 1,
    });
    Ok(sites)
}

fn locate_site_matches(bytes: &[u8], orig: &[u8], pat: &[u8]) -> (Vec<usize>, Vec<usize>) {
    let raw_orig = find_all(bytes, orig);
    let raw_pat = find_all(bytes, pat);
    if pat.len() > orig.len() {
        let filtered_orig = raw_orig
            .into_iter()
            .filter(|&o| !raw_pat.iter().any(|&p| o >= p && o + orig.len() <= p + pat.len()))
            .collect();
        (filtered_orig, raw_pat)
    } else if orig.len() > pat.len() {
        let filtered_pat = raw_pat
            .into_iter()
            .filter(|&p| !raw_orig.iter().any(|&o| p >= o && p + pat.len() <= o + orig.len()))
            .collect();
        (raw_orig, filtered_pat)
    } else {
        (raw_orig, raw_pat)
    }
}

pub fn apply_sites_in_memory(bytes: &[u8], sites: &[SiteSpec]) -> Result<Vec<u8>, String> {
    let mut edits: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    for s in sites {
        let orig = decode_hex(&s.original)?;
        let pat = decode_hex(&s.patched)?;
        let (orig_hits, pat_hits) = locate_site_matches(bytes, &orig, &pat);
        if orig_hits.len() + pat_hits.len() != s.expected_count {
            return Err(format!(
                "Site '{}': expected {} match(es), found {} orig / {} patched",
                s.name, s.expected_count, orig_hits.len(), pat_hits.len()
            ));
        }
        for off in orig_hits {
            edits.push((off, orig.len(), pat.clone()));
        }
    }
    edits.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut out = bytes.to_vec();
    for (off, old_len, new_b) in edits {
        if new_b.len() == old_len {
            out[off..off + old_len].copy_from_slice(&new_b);
        } else {
            let mut next = Vec::with_capacity(out.len() - old_len + new_b.len());
            next.extend_from_slice(&out[..off]);
            next.extend_from_slice(&new_b);
            next.extend_from_slice(&out[off + old_len..]);
            out = next;
        }
    }
    Ok(out)
}

/// Reverse a slice of `SiteSpec` patches in memory (restoring `original` bytes from `patched` or `legacy`).
pub fn revert_sites_in_memory(bytes: &[u8], sites: &[SiteSpec]) -> Result<Vec<u8>, String> {
    let mut edits: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    for s in sites {
        let orig = decode_hex(&s.original)?;
        let pat = decode_hex(&s.patched)?;
        let (orig_hits, pat_hits) = locate_site_matches(bytes, &orig, &pat);
        let mut leg_hits: Vec<(usize, usize)> = Vec::new();
        for leg_hex in &s.legacy {
            if let Ok(leg_b) = decode_hex(leg_hex) {
                for off in find_all(bytes, &leg_b) {
                    leg_hits.push((off, leg_b.len()));
                }
            }
        }
        if orig_hits.len() + pat_hits.len() + leg_hits.len() != s.expected_count {
            return Err(format!(
                "Revert site '{}': expected {} match(es), found {} orig / {} patched / {} legacy",
                s.name, s.expected_count, orig_hits.len(), pat_hits.len(), leg_hits.len()
            ));
        }
        for off in pat_hits {
            edits.push((off, pat.len(), orig.clone()));
        }
        for (off, len) in leg_hits {
            edits.push((off, len, orig.clone()));
        }
    }
    edits.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut out = bytes.to_vec();
    for (off, old_len, new_b) in edits {
        if new_b.len() == old_len {
            out[off..off + old_len].copy_from_slice(&new_b);
        } else {
            let mut next = Vec::with_capacity(out.len() - old_len + new_b.len());
            next.extend_from_slice(&out[..off]);
            next.extend_from_slice(&new_b);
            next.extend_from_slice(&out[off + old_len..]);
            out = next;
        }
    }
    Ok(out)
}

pub fn check_mod_overlaps_against_map(
    vanilla: &Cache,
    spec: &ModSpec,
    catalog: &BTreeMap<String, ModSpec>,
) -> Vec<String> {
    let mut my_spans = Vec::new();
    for s in &spec.sites {
        if let Ok(orig) = decode_hex(&s.original) {
            for off in find_all(&vanilla.bytes, &orig) {
                my_spans.push((off, off + orig.len(), s.name.as_str(), s.shared));
            }
        }
    }
    let mut conflicts = Vec::new();
    for (other_name, other) in catalog {
        if other_name == &spec.name {
            continue;
        }
        for os in &other.sites {
            if let Ok(o_orig) = decode_hex(&os.original) {
                for o_off in find_all(&vanilla.bytes, &o_orig) {
                    let o_end = o_off + o_orig.len();
                    for &(m_off, m_end, m_site, m_shared) in &my_spans {
                        if m_off < o_end && o_off < m_end && !(m_shared && os.shared) {
                            conflicts.push(format!(
                                "{}.{m_site} [0x{m_off:X}..0x{m_end:X}] <-> {other_name}.{} [0x{o_off:X}..0x{o_end:X}]",
                                spec.name, os.name
                            ));
                        }
                    }
                }
            }
        }
    }
    conflicts
}

fn build_func_index(cache: &Cache) -> HashMap<(String, String), &crate::cache::ScriptFunc> {
    let mut map = HashMap::new();
    for f in &cache.funcs {
        map.insert((f.module.clone(), f.full_name()), f);
    }
    map
}

fn build_tid_and_fid_maps(old: &Cache, new: &Cache) -> (HashMap<u32, u32>, HashMap<u32, u32>) {
    let mut new_tid_by_name: HashMap<&str, u32> = HashMap::new();
    for (&tid, name) in &new.syms.tname_by_tid {
        new_tid_by_name.insert(name.as_str(), tid as u32);
    }
    let mut tid_map = HashMap::new();
    for (&otid, name) in &old.syms.tname_by_tid {
        if let Some(&ntid) = new_tid_by_name.get(name.as_str()) {
            if otid as u32 != ntid {
                tid_map.insert(otid as u32, ntid);
            }
        }
    }

    // Map AngelScript CALL/CALLBND 32-bit func_ids via func_ids table (ptr -> FuncRef signature)
    let ptr_map = old.build_bijection(new);
    let mut new_fid_by_ptr: HashMap<u64, u32> = HashMap::new();
    for &(fid, fptr) in &new.func_ids {
        new_fid_by_ptr.insert(fptr, fid as u32);
    }
    let mut fid_map = HashMap::new();
    for &(ofid, ofptr) in &old.func_ids {
        if let Some(&nfptr) = ptr_map.get(&ofptr) {
            if let Some(&nfid) = new_fid_by_ptr.get(&nfptr) {
                if ofid as u32 != nfid {
                    fid_map.insert(ofid as u32, nfid);
                }
            }
        }
    }
    (tid_map, fid_map)
}

pub fn diff_caches(old: &Cache, new: &Cache) -> Value {
    let ptr_map = old.build_bijection(new);
    let (tid_map, _) = build_tid_and_fid_maps(old, new);
    let old_idx = build_func_index(old);
    let new_idx = build_func_index(new);

    let mut added_funcs = Vec::new();
    let mut removed_funcs = Vec::new();
    for f in &new.funcs {
        if !old_idx.contains_key(&(f.module.clone(), f.full_name())) {
            added_funcs.push(format!("{} ({}w)", f.full_name(), f.words));
        }
    }
    for f in &old.funcs {
        if !new_idx.contains_key(&(f.module.clone(), f.full_name())) {
            removed_funcs.push(f.full_name());
        }
    }

    let mut changed_funcs = Vec::new();
    let mut shifted_props: BTreeMap<i32, HashSet<i32>> = BTreeMap::new();
    for fo in &old.funcs {
        let Some(fn_) = new_idx.get(&(fo.module.clone(), fo.full_name())) else {
            continue;
        };
        if fo.words != fn_.words {
            changed_funcs.push(json!({
                "function": fo.full_name(),
                "old_words": fo.words,
                "new_words": fn_.words,
                "delta_words": fn_.words as isize - fo.words as isize,
            }));
            continue;
        }
        let bo = old.func_code(fo);
        let bn = new.func_code(fn_);
        if bo == bn { continue; }
        let mut pc = 0usize;
        while pc < fo.words {
            let op = bo[pc * 4];
            let w = OPCODE_WORDS[op as usize] as usize;
            if w == 0 || pc + w > fo.words { break; }
            if (op == 0x4F || op == 0xB2) && bo[pc * 4..(pc + w) * 4] != bn[pc * 4..(pc + w) * 4] {
                let o1 = u16::from_le_bytes([bo[pc * 4 + 2], bo[pc * 4 + 3]]) as i32;
                let o2 = u16::from_le_bytes([bn[pc * 4 + 2], bn[pc * 4 + 3]]) as i32;
                let tid = i32::from_le_bytes(bn[pc * 4 + 4..pc * 4 + 8].try_into().unwrap());
                if o1 != o2 {
                    shifted_props.entry(tid).or_default().insert(o2 - o1);
                }
            }
            pc += w;
        }
    }
    let shifted: Vec<Value> = shifted_props
        .into_iter()
        .map(|(tid, deltas)| {
            let mut dv: Vec<i32> = deltas.into_iter().collect();
            dv.sort();
            json!({
                "tid_hex": format!("0x{:08X}", tid as u32),
                "class": new.syms.tname_by_tid.get(&tid).cloned().unwrap_or_default(),
                "byte_deltas": dv,
            })
        })
        .collect();
    json!({
        "old_size": old.bytes.len(),
        "new_size": new.bytes.len(),
        "old_functions": old.funcs.len(),
        "new_functions": new.funcs.len(),
        "mapped_pointers": ptr_map.len(),
        "shifted_type_ids": tid_map.len(),
        "added_functions": added_funcs,
        "removed_functions": removed_funcs,
        "changed_word_functions": changed_funcs,
        "shifted_property_classes": shifted,
    })
}

fn translate_u64s(buf: &[u8], ptr_map: &HashMap<u64, u64>, align: usize) -> Vec<u8> {
    let mut out = buf.to_vec();
    let mut i = 0usize;
    while i + 8 <= out.len() {
        let v = u64::from_le_bytes(out[i..i + 8].try_into().unwrap());
        if let Some(&nv) = ptr_map.get(&v) {
            out[i..i + 8].copy_from_slice(&nv.to_le_bytes());
            i += 8;
        } else {
            i += align;
        }
    }
    out
}

/// Translate 64-bit pointers AND 32-bit AngelScript class type IDs (`0x0400xxxx`/`0x0800xxxx`,
/// plus `OP_4C` cast IDs with bit 30 set) & `CALL`/`CALLBND` function IDs (including when a
/// site starts directly on the 4-byte `fid` operand right after `0x09`/`0x8B` in the cache).
fn translate_code_refs_with_prev(
    buf: &[u8],
    ptr_map: &HashMap<u64, u64>,
    tid_map: &HashMap<u32, u32>,
    fid_map: &HashMap<u32, u32>,
    align: usize,
    prev_op: Option<u8>,
) -> Vec<u8> {
    let mut out = buf.to_vec();
    let mut i = 0usize;
    while i + 4 <= out.len() {
        if i + 8 <= out.len() {
            let v64 = u64::from_le_bytes(out[i..i + 8].try_into().unwrap());
            if let Some(&nv64) = ptr_map.get(&v64) {
                out[i..i + 8].copy_from_slice(&nv64.to_le_bytes());
                i += 8;
                continue;
            }
        }
        let v32 = u32::from_le_bytes(out[i..i + 4].try_into().unwrap());
        let hi16 = v32 & 0xFFFF_0000;
        if hi16 == 0x0800_0000 || hi16 == 0x0400_0000 {
            if let Some(&ntid) = tid_map.get(&v32) {
                out[i..i + 4].copy_from_slice(&ntid.to_le_bytes());
                i += 4;
                continue;
            }
        }
        if hi16 == 0x4800_0000 || hi16 == 0x4400_0000 {
            let preceded_by_cast = if i >= 4 {
                out[i - 4] == 0x4C
            } else {
                i == 0 && prev_op == Some(0x4C)
            };
            if preceded_by_cast {
                if let Some(&ntid) = tid_map.get(&(v32 & !0x4000_0000)) {
                    out[i..i + 4].copy_from_slice(&(ntid | 0x4000_0000).to_le_bytes());
                    i += 4;
                    continue;
                }
            }
        }
        let preceded_by_call = if i >= 4 {
            out[i - 4] == 0x09 || out[i - 4] == 0x8B
        } else {
            i == 0 && matches!(prev_op, Some(0x09 | 0x8B))
        };
        if preceded_by_call {
            if let Some(&nfid) = fid_map.get(&v32) {
                out[i..i + 4].copy_from_slice(&nfid.to_le_bytes());
                i += 4;
                continue;
            }
        }
        i += align;
    }
    out
}

fn translate_code_refs(
    buf: &[u8],
    ptr_map: &HashMap<u64, u64>,
    tid_map: &HashMap<u32, u32>,
    fid_map: &HashMap<u32, u32>,
    align: usize,
) -> Vec<u8> {
    translate_code_refs_with_prev(buf, ptr_map, tid_map, fid_map, align, None)
}

struct PortContext<'a> {
    old: &'a Cache,
    new: &'a Cache,
    ptr_map: HashMap<u64, u64>,
    tid_map: HashMap<u32, u32>,
    fid_map: HashMap<u32, u32>,
    new_func_idx: HashMap<(String, String), &'a crate::cache::ScriptFunc>,
    class_prop_deltas: HashMap<u32, HashSet<i32>>,
}

fn compute_class_prop_deltas(
    old: &Cache,
    new: &Cache,
    new_func_idx: &HashMap<(String, String), &crate::cache::ScriptFunc>,
) -> HashMap<u32, HashSet<i32>> {
    let mut deltas: HashMap<u32, HashSet<i32>> = HashMap::new();
    for fo in &old.funcs {
        let Some(&fn_) = new_func_idx.get(&(fo.module.clone(), fo.full_name())) else {
            continue;
        };
        if fo.words != fn_.words {
            continue;
        }
        let bo = old.func_code(fo);
        let bn = new.func_code(fn_);
        if bo == bn {
            continue;
        }
        let mut pc = 0usize;
        while pc < fo.words {
            let op = bo[pc * 4];
            let w = OPCODE_WORDS[op as usize] as usize;
            if w == 0 || pc + w > fo.words {
                break;
            }
            if (op == 0x4F || op == 0xB2) && bo[pc * 4..(pc + w) * 4] != bn[pc * 4..(pc + w) * 4] {
                let o1 = u16::from_le_bytes([bo[pc * 4 + 2], bo[pc * 4 + 3]]) as i32;
                let o2 = u16::from_le_bytes([bn[pc * 4 + 2], bn[pc * 4 + 3]]) as i32;
                let tid = u32::from_le_bytes(bn[pc * 4 + 4..pc * 4 + 8].try_into().unwrap());
                if o1 != o2 {
                    deltas.entry(tid).or_default().insert(o2 - o1);
                }
            }
            pc += w;
        }
    }
    deltas
}

struct PortedSite {
    new_start: usize,
    original: Vec<u8>,
    patched: Vec<u8>,
    kept: bool,
}

fn decode_func_insns(bytes: &[u8], code_pos: usize, words: usize) -> Vec<(usize, u8, usize)> {
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < words {
        let Some(&op) = bytes.get(code_pos + pc * 4) else {
            break;
        };
        let w = OPCODE_WORDS[op as usize] as usize;
        if w == 0 || pc + w > words {
            break;
        }
        out.push((pc, op, w));
        pc += w;
    }
    out
}

/// Locate an interior bytecode site inside a resized function (`fo.words != fn_.words`)
/// by scanning every valid instruction boundary in `fn_` for an exact opcode-sequence match
/// scored by translated constants, call targets, type IDs, and preserved relative property gaps.
fn locate_site_in_resized_func(
    ctx: &PortContext<'_>,
    fo: &crate::cache::ScriptFunc,
    fn_: &crate::cache::ScriptFunc,
    old_pos: usize,
    orig: &[u8],
) -> Option<usize> {
    let old_pc = (old_pos - fo.code_pos) / 4;
    let orig_words = orig.len() / 4;
    let old_insns = decode_func_insns(&ctx.old.bytes, fo.code_pos, fo.words);
    let start_idx = old_insns.iter().position(|&(pc, _, _)| pc == old_pc)?;
    let mut site_insns = Vec::new();
    let mut acc_words = 0usize;
    for &(pc, op, w) in &old_insns[start_idx..] {
        site_insns.push((pc - old_pc, op, w));
        acc_words += w;
        if acc_words >= orig_words {
            break;
        }
    }
    if acc_words != orig_words || site_insns.is_empty() {
        return None;
    }

    let new_insns = decode_func_insns(&ctx.new.bytes, fn_.code_pos, fn_.words);
    if new_insns.len() < site_insns.len() {
        return None;
    }

    let t_orig = translate_code_refs(orig, &ctx.ptr_map, &ctx.tid_map, &ctx.fid_map, 4);
    let delta_words = fn_.words as isize - fo.words as isize;
    let shifted_pc = (old_pc as isize + delta_words).max(0) as usize;
    let lo_pc = old_pc.min(shifted_pc);
    let hi_pc = old_pc.max(shifted_pc);

    let mut best: Option<(i64, usize)> = None;
    for i in 0..=new_insns.len() - site_insns.len() {
        let win = &new_insns[i..i + site_insns.len()];
        if !win
            .iter()
            .zip(&site_insns)
            .all(|(&(_, nop, nw), &(_, oop, ow))| nop == oop && nw == ow)
        {
            continue;
        }
        let cand_pc = win[0].0;
        let cand_off = fn_.code_pos + cand_pc * 4;
        if cand_off + orig.len() > ctx.new.bytes.len() {
            continue;
        }

        let mut score: i64 = 0;
        let mut prev_prop_delta: Option<i32> = None;

        for (&(rel_w, op, w), &(npc, _, _)) in site_insns.iter().zip(win.iter()) {
            let ob = &t_orig[rel_w * 4..(rel_w + w) * 4];
            let nb = &ctx.new.bytes[fn_.code_pos + npc * 4..fn_.code_pos + (npc + w) * 4];
            if ob == nb {
                score += 100;
                if ((op == 0xB2 || op == 0x4F) && w == 2)
                    || ((op == 0xB8 || op == 0xB9) && w == 3)
                {
                    if prev_prop_delta == Some(0) {
                        score += 150;
                    }
                    prev_prop_delta = Some(0);
                }
                continue;
            }
            match op {
                0xB2 | 0x4F if w == 2 => {
                    if ob[4..8] == nb[4..8] {
                        score += 50;
                    } else {
                        score -= 60;
                    }
                    let o_off = u16::from_le_bytes([ob[2], ob[3]]) as i32;
                    let n_off = u16::from_le_bytes([nb[2], nb[3]]) as i32;
                    let n_tid = u32::from_le_bytes(nb[4..8].try_into().unwrap());
                    let d = n_off - o_off;
                    if ctx
                        .class_prop_deltas
                        .get(&n_tid)
                        .is_some_and(|ds| ds.contains(&d))
                    {
                        score += 200;
                    } else if d == 0 {
                        score += 40;
                    } else if d > 0 && d <= 0x400 {
                        score += 10;
                    } else if (-0x100..0).contains(&d) {
                        score += 5;
                    } else {
                        score -= 30;
                    }
                    if let Some(pd) = prev_prop_delta {
                        if d == pd {
                            score += 150;
                        } else {
                            score -= 40;
                        }
                    }
                    prev_prop_delta = Some(d);
                }
                0xB8 | 0xB9 if w == 3 => {
                    if ob[8..12] == nb[8..12] {
                        score += 50;
                    } else {
                        score -= 60;
                    }
                    let o_off = i32::from_le_bytes(ob[4..8].try_into().unwrap());
                    let n_off = i32::from_le_bytes(nb[4..8].try_into().unwrap());
                    let n_tid = u32::from_le_bytes(nb[8..12].try_into().unwrap());
                    let d = n_off - o_off;
                    if ctx
                        .class_prop_deltas
                        .get(&n_tid)
                        .is_some_and(|ds| ds.contains(&d))
                    {
                        score += 200;
                    } else if d == 0 {
                        score += 40;
                    } else if d > 0 && d <= 0x400 {
                        score += 10;
                    }
                    if let Some(pd) = prev_prop_delta {
                        if d == pd {
                            score += 150;
                        } else {
                            score -= 40;
                        }
                    }
                    prev_prop_delta = Some(d);
                    if ob[2..4] == nb[2..4] {
                        score += 15;
                    }
                }
                0x4D | 0x8E | 0x4E | 0x02 | 0x2F | 0x36 if w >= 2 => {
                    if ob[4..] == nb[4..] {
                        score += 120;
                    } else {
                        score -= 60;
                    }
                    if ob[2..4] == nb[2..4] {
                        score += 15;
                    }
                }
                0x3D | 0x62 | 0x09 | 0x8B if w >= 2 => {
                    if ob[4..] == nb[4..] {
                        score += 150;
                    } else {
                        score -= 80;
                    }
                }
                _ => {
                    score += ob.iter().zip(nb).filter(|(a, b)| a == b).count() as i64 * 10;
                }
            }
        }

        // Soft proximity penalty outside [lo_pc, hi_pc] so ties pick the nearest matching block.
        let dist = if cand_pc < lo_pc {
            lo_pc - cand_pc
        } else {
            cand_pc.saturating_sub(hi_pc)
        };
        score -= dist as i64;

        if best.is_none_or(|(bs, _)| score > bs) {
            best = Some((score, cand_off));
        }
    }

    best.map(|(_, off)| off)
}

fn port_one_site(
    ctx: &PortContext<'_>,
    label: &str,
    orig: &[u8],
    pat: &[u8],
    exp: usize,
    hint_old_start: Option<usize>,
) -> Result<PortedSite, String> {
    // Fast path for map-based catalogs (no pinned offset): verbatim match in new cache.
    if hint_old_start.is_none() && orig.len() == pat.len() {
        let nh = find_all(&ctx.new.bytes, orig);
        if nh.len() == exp {
            let n_pat = translate_code_refs(pat, &ctx.ptr_map, &ctx.tid_map, &ctx.fid_map, 4);
            return Ok(PortedSite {
                new_start: nh[0],
                original: orig.to_vec(),
                patched: n_pat,
                kept: true,
            });
        }
    }

    // Locate the site in the old cache (pinned offset when available, otherwise unique/exp search).
    let old_pos = if let Some(start) = hint_old_start {
        if ctx.old.bytes.get(start..start + orig.len()) == Some(orig) {
            start
        } else {
            let oh = find_all(&ctx.old.bytes, orig);
            if oh.len() == 1 {
                oh[0]
            } else {
                return Err(format!(
                    "{label}: original bytes do not match old cache at offset {start} (fallback hits={})",
                    oh.len()
                ));
            }
        }
    } else {
        let oh = find_all(&ctx.old.bytes, orig);
        if oh.len() != exp {
            return Err(format!("{label}: old_hits={} != exp={exp}", oh.len()));
        }
        oh[0]
    };

    // Table header sites: FuncRefTable / FuncIdTable
    if old_pos == ctx.old.func_refs_pos || old_pos == ctx.old.func_ids_pos {
        let n_base = if old_pos == ctx.old.func_refs_pos {
            ctx.new.func_refs_pos
        } else {
            ctx.new.func_ids_pos
        };
        if n_base + orig.len() > ctx.new.bytes.len() {
            return Err(format!("{label}: FuncTable out of bounds"));
        }
        let n_orig = ctx.new.bytes[n_base..n_base + orig.len()].to_vec();
        let old_cnt = u32::from_le_bytes(orig[0..4].try_into().unwrap());
        let old_pat_cnt = u32::from_le_bytes(pat[0..4].try_into().unwrap());
        let new_cnt = u32::from_le_bytes(n_orig[0..4].try_into().unwrap());
        let delta_cnt = old_pat_cnt.saturating_sub(old_cnt);
        let tail_len = orig.len().saturating_sub(4);
        let inserted_raw = &pat[4..pat.len().saturating_sub(tail_len)];
        let inserted = if old_pos == ctx.old.func_refs_pos {
            translate_u64s(inserted_raw, &ctx.ptr_map, 1)
        } else {
            inserted_raw.to_vec()
        };
        let mut n_pat = (new_cnt + delta_cnt).to_le_bytes().to_vec();
        n_pat.extend_from_slice(&inserted);
        n_pat.extend_from_slice(&n_orig[4..]);
        if hint_old_start.is_none() && find_all(&ctx.new.bytes, &n_orig).len() != exp {
            return Err(format!("{label}: FuncTable mismatch"));
        }
        let kept = n_base == old_pos && n_orig == orig && n_pat == pat;
        return Ok(PortedSite {
            new_start: n_base,
            original: n_orig,
            patched: n_pat,
            kept,
        });
    }

    // Table header site: PropRefTable
    if old_pos == ctx.old.prop_refs_pos {
        let n_base = ctx.new.prop_refs_pos;
        if n_base + orig.len() > ctx.new.bytes.len() {
            return Err(format!("{label}: PropRefTable out of bounds"));
        }
        let n_orig = ctx.new.bytes[n_base..n_base + orig.len()].to_vec();
        let old_cnt = u32::from_le_bytes(orig[0..4].try_into().unwrap());
        let old_pat_cnt = u32::from_le_bytes(pat[0..4].try_into().unwrap());
        let new_cnt = u32::from_le_bytes(n_orig[0..4].try_into().unwrap());
        let delta_cnt = old_pat_cnt.saturating_sub(old_cnt);
        let tail_len = orig.len().saturating_sub(4);
        let inserted_raw = &pat[4..pat.len().saturating_sub(tail_len)];
        let inserted =
            translate_code_refs(inserted_raw, &ctx.ptr_map, &ctx.tid_map, &ctx.fid_map, 1);
        let mut n_pat = (new_cnt + delta_cnt).to_le_bytes().to_vec();
        n_pat.extend_from_slice(&inserted);
        n_pat.extend_from_slice(&n_orig[4..]);
        if hint_old_start.is_none() && find_all(&ctx.new.bytes, &n_orig).len() != exp {
            return Err(format!("{label}: PropRefTable mismatch"));
        }
        let kept = n_base == old_pos && n_orig == orig && n_pat == pat;
        return Ok(PortedSite {
            new_start: n_base,
            original: n_orig,
            patched: n_pat,
            kept,
        });
    }

    // GlobalRefs region
    if old_pos >= ctx.old.global_refs_pos && old_pos < ctx.old.static_names_pos {
        let n_orig = translate_u64s(orig, &ctx.ptr_map, 1);
        let n_pat = translate_u64s(pat, &ctx.ptr_map, 1);
        if hint_old_start.is_some() {
            let region = &ctx.new.bytes[ctx.new.global_refs_pos..ctx.new.static_names_pos];
            let hits = find_all(region, &n_orig);
            if hits.is_empty() {
                return Err(format!("{label}: GlobalRef mismatch in new cache"));
            }
            let expected_rel = old_pos - ctx.old.global_refs_pos;
            let best_rel = *hits
                .iter()
                .min_by_key(|&&h| h.abs_diff(expected_rel))
                .unwrap();
            let n_pos = ctx.new.global_refs_pos + best_rel;
            let kept = n_pos == old_pos && n_orig == orig && n_pat == pat;
            return Ok(PortedSite {
                new_start: n_pos,
                original: n_orig,
                patched: n_pat,
                kept,
            });
        } else {
            let nh = find_all(&ctx.new.bytes, &n_orig);
            if nh.len() == exp {
                return Ok(PortedSite {
                    new_start: nh[0],
                    original: n_orig,
                    patched: n_pat,
                    kept: false,
                });
            }
            return Err(format!("{label}: GlobalRef mismatch"));
        }
    }

    // Function bytecode / record site
    let Some(fo) = ctx
        .old
        .funcs
        .iter()
        .find(|f| f.rec_start <= old_pos && old_pos < f.rec_end)
    else {
        return Err(format!("{label}: outside function records"));
    };
    let Some(&fn_) = ctx.new_func_idx.get(&(fo.module.clone(), fo.full_name())) else {
        return Err(format!(
            "{label}: function {} missing in new cache",
            fo.full_name()
        ));
    };
    let rel = old_pos as isize - fo.code_pos as isize;
    let n_pos = if fo.words == fn_.words || old_pos < fo.code_pos {
        (fn_.code_pos as isize + rel) as usize
    } else if old_pos + orig.len() == fo.fid_pos + 4 {
        fn_.fid_pos + 4 - orig.len()
    } else if old_pos >= fo.code_pos
        && old_pos + orig.len() <= fo.code_pos + fo.words * 4
        && (old_pos - fo.code_pos).is_multiple_of(4)
        && orig.len().is_multiple_of(4)
    {
        match locate_site_in_resized_func(ctx, fo, fn_, old_pos, orig) {
            Some(off) => off,
            None => {
                return Err(format!(
                    "{label}: no opcode-matching site found in resized function {}",
                    fn_.full_name()
                ));
            }
        }
    } else {
        let delta_bytes = (fn_.words as isize - fo.words as isize) * 4;
        let c1 = (fn_.code_pos as isize + rel + delta_bytes) as usize;
        let c0 = (fn_.code_pos as isize + rel) as usize;
        let score = |off: usize| -> usize {
            ctx.new
                .bytes
                .get(off..off + orig.len())
                .map(|b| b.iter().zip(orig).filter(|(x, y)| x == y).count())
                .unwrap_or(0)
        };
        if score(c1) >= score(c0) {
            c1
        } else {
            c0
        }
    };
    if n_pos + orig.len() > ctx.new.bytes.len() {
        return Err(format!("{label}: out of bounds"));
    }
    let n_orig = ctx.new.bytes[n_pos..n_pos + orig.len()].to_vec();
    let prev_op = if old_pos >= fo.code_pos + 4 {
        ctx.old.bytes.get(old_pos - 4).copied()
    } else {
        None
    };
    let n_pat = if pat.len() > orig.len() {
        let mut np =
            translate_code_refs_with_prev(pat, &ctx.ptr_map, &ctx.tid_map, &ctx.fid_map, 4, prev_op);
        let fid_rel = fo.fid_pos as isize - old_pos as isize;
        if fid_rel == (orig.len() as isize - 4) && np.len() >= 4 {
            let tail = np.len() - 4;
            np[tail..].copy_from_slice(&fn_.id.to_le_bytes());
        }
        np
    } else {
        let patch_mask: Vec<usize> = (0..orig.len()).filter(|&i| orig[i] != pat[i]).collect();
        let reloc_mask: HashSet<usize> =
            (0..orig.len()).filter(|&i| orig[i] != n_orig[i]).collect();
        if !patch_mask.iter().any(|i| reloc_mask.contains(i)) {
            let pat_translated = translate_code_refs_with_prev(
                pat,
                &ctx.ptr_map,
                &ctx.tid_map,
                &ctx.fid_map,
                4,
                prev_op,
            );
            let mut np = n_orig.clone();
            for i in patch_mask {
                np[i] = pat_translated[i];
            }
            np
        } else {
            translate_code_refs_with_prev(pat, &ctx.ptr_map, &ctx.tid_map, &ctx.fid_map, 4, prev_op)
        }
    };
    if hint_old_start.is_none() && find_all(&ctx.new.bytes, &n_orig).len() != exp {
        return Err(format!("{label}: ported original hits != {exp}"));
    }
    let kept = n_pos == old_pos && n_orig == orig && n_pat == pat;
    Ok(PortedSite {
        new_start: n_pos,
        original: n_orig,
        patched: n_pat,
        kept,
    })
}

/// Automatically port a JSON mod catalog from an older game cache to a newer game cache.
///
/// Supports both:
/// - **Map schema (`mod_map_v1`)**: `{ "<ModName>": { "name": "...", "sites": [...] } }`
/// - **Offset-pinned schema (`offset_pinned_v2`)**: `{ "mods": [...], "sites": [{ "owner", "key", "start", "original", "patched" }], ... }`
pub fn port_catalog(
    old: &Cache,
    new: &Cache,
    catalog_path: impl AsRef<Path>,
    out_path: Option<&Path>,
) -> Result<Value, String> {
    let (tid_map, fid_map) = build_tid_and_fid_maps(old, new);
    let new_func_idx = build_func_index(new);
    let class_prop_deltas = compute_class_prop_deltas(old, new, &new_func_idx);
    let ctx = PortContext {
        old,
        new,
        ptr_map: old.build_bijection(new),
        tid_map,
        fid_map,
        new_func_idx,
        class_prop_deltas,
    };
    let raw = fs::read_to_string(catalog_path.as_ref()).map_err(|e| format!("read catalog: {e}"))?;
    let trimmed = raw.trim_start_matches('\u{feff}');
    let mut doc: Value = serde_json::from_str(trimmed).map_err(|e| format!("parse catalog: {e}"))?;

    // Detect offset-pinned catalog.json schema (`mods` array + `sites` array)
    let is_offset_pinned = doc.get("mods").is_some_and(|v| v.is_array())
        && doc.get("sites").is_some_and(|v| v.is_array());

    if is_offset_pinned {
        let mods_count = doc["mods"].as_array().map(|a| a.len()).unwrap_or(0);
        let sites_arr = doc
            .get_mut("sites")
            .and_then(|v| v.as_array_mut())
            .ok_or("catalog 'sites' must be an array")?;

        let mut ported = 0usize;
        let mut kept = 0usize;
        let mut failed: Vec<String> = Vec::new();
        let mut ranges: Vec<(usize, usize, String)> = Vec::with_capacity(sites_arr.len());

        for (idx, site_val) in sites_arr.iter_mut().enumerate() {
            let owner = site_val
                .get("owner")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let key = site_val
                .get("key")
                .and_then(|v| v.as_str())
                .unwrap_or("site")
                .to_string();
            let Some(old_start) = site_val.get("start").and_then(|v| v.as_u64()) else {
                failed.push(format!("{owner}.{key}[{idx}]: missing numeric 'start'"));
                continue;
            };
            let Some(orig_hex) = site_val.get("original").and_then(|v| v.as_str()) else {
                failed.push(format!("{owner}.{key}[{idx}]: missing 'original'"));
                continue;
            };
            let Some(pat_hex) = site_val.get("patched").and_then(|v| v.as_str()) else {
                failed.push(format!("{owner}.{key}[{idx}]: missing 'patched'"));
                continue;
            };
            let orig = match decode_hex(orig_hex) {
                Ok(b) => b,
                Err(e) => {
                    failed.push(format!("{owner}.{key}@{old_start}: invalid original hex: {e}"));
                    continue;
                }
            };
            let pat = match decode_hex(pat_hex) {
                Ok(b) => b,
                Err(e) => {
                    failed.push(format!("{owner}.{key}@{old_start}: invalid patched hex: {e}"));
                    continue;
                }
            };
            let label = format!("{owner}.{key}@{old_start}");
            match port_one_site(&ctx, &label, &orig, &pat, 1, Some(old_start as usize)) {
                Ok(ps) => {
                    ranges.push((ps.new_start, ps.new_start + ps.original.len(), label));
                    if let Some(obj) = site_val.as_object_mut() {
                        obj.insert("start".into(), json!(ps.new_start));
                        obj.insert("original".into(), json!(encode_hex(&ps.original)));
                        obj.insert("patched".into(), json!(encode_hex(&ps.patched)));
                    }
                    if ps.kept {
                        kept += 1;
                    } else {
                        ported += 1;
                    }
                }
                Err(e) => failed.push(e),
            }
        }

        // Keep offset-pinned sites sorted by ascending `start` and enforce zero overlaps
        sites_arr.sort_by_key(|v| v.get("start").and_then(|s| s.as_u64()).unwrap_or(u64::MAX));
        ranges.sort_by_key(|r| r.0);
        for w in ranges.windows(2) {
            if w[0].1 > w[1].0 {
                failed.push(format!(
                    "byte overlap after port: {} [{}..{}) overlaps {} [{}..{})",
                    w[0].2, w[0].0, w[0].1, w[1].2, w[1].0, w[1].1
                ));
            }
        }

        if let Some(op) = out_path {
            if failed.is_empty() {
                let out = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())? + "\n";
                fs::write(op, out).map_err(|e| format!("write {}: {e}", op.display()))?;
            }
        }

        return Ok(json!({
            "schema": "offset_pinned_v2",
            "mods": mods_count,
            "sites_kept": kept,
            "sites_ported": ported,
            "sites_failed": failed.len(),
            "failures": failed,
            "wrote_output": failed.is_empty() && out_path.is_some(),
        }));
    }

    // Standard ModSpec map schema (`mod_map_v1`)
    let mut catalog: BTreeMap<String, ModSpec> =
        serde_json::from_value(doc).map_err(|e| format!("parse catalog: {e}"))?;

    let mut ported = 0usize;
    let mut kept = 0usize;
    let mut failed: Vec<String> = Vec::new();

    for (mname, mspec) in &mut catalog {
        for s in &mut mspec.sites {
            let orig = decode_hex(&s.original)?;
            let pat = decode_hex(&s.patched)?;
            let exp = s.expected_count;
            s.legacy.clear();

            let label = format!("{mname}.{}", s.name);
            match port_one_site(&ctx, &label, &orig, &pat, exp, None) {
                Ok(ps) => {
                    s.original = encode_hex(&ps.original);
                    s.patched = encode_hex(&ps.patched);
                    if ps.kept {
                        kept += 1;
                    } else {
                        ported += 1;
                    }
                }
                Err(e) => failed.push(e),
            }
        }
    }

    if let Some(op) = out_path {
        if failed.is_empty() {
            let out = serde_json::to_string_pretty(&catalog).map_err(|e| e.to_string())? + "\n";
            fs::write(op, out).map_err(|e| format!("write {}: {e}", op.display()))?;
        }
    }

    Ok(json!({
        "schema": "mod_map_v1",
        "mods": catalog.len(),
        "sites_kept": kept,
        "sites_ported": ported,
        "sites_failed": failed.len(),
        "failures": failed,
        "wrote_output": failed.is_empty() && out_path.is_some(),
    }))
}
