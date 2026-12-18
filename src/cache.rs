use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

/// Exact 256-entry Unreal AngelScript VM opcode sizes in 4-byte words.
pub const OPCODE_WORDS: [u8; 256] = [
    1, 3, 2, 1, 1, 1, 1, 3, 3, 2, 1, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 3, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 3, 2, 1,
    4, 3, 1, 1, 2, 1, 1, 2, 2, 1, 1, 3, 2, 2, 3, 2, 2, 2, 1, 1, 3, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1,
    3, 1, 3, 2, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 3, 3, 3, 3, 3, 3, 4, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 3, 1, 3, 2, 1, 2, 2, 2, 2, 3, 3, 1, 2, 2, 2, 3, 2,
    3, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 0,
];

#[inline]
pub fn is_branch(op: u8) -> bool {
    matches!(op, 11..=17 | 187 | 188)
}

pub fn opcode_name(op: u8) -> &'static str {
    match op {
        0x00 => "PopPtr",
        0x01 => "PshGPtr",
        0x02 => "PshC4",
        0x03 => "PshV4",
        0x04 => "PSF",
        0x05 => "SwapPtr",
        0x06 => "NOT",
        0x07 => "PshG4",
        0x08 => "LdGRdR4",
        0x09 => "CALL",
        0x0A => "RET",
        0x0B => "JMP",
        0x0C => "JZ",
        0x0D => "JNZ",
        0x0E => "JS",
        0x0F => "JNS",
        0x10 => "JP",
        0x11 => "JNP",
        0x12 => "TZ",
        0x13 => "TNZ",
        0x14 => "TS",
        0x15 => "TNS",
        0x16 => "TP",
        0x17 => "TNP",
        0x2F => "PshC8",
        0x30 => "PshVPtr",
        0x31 => "RDSPtr",
        0x32 => "CMPd",
        0x36 => "CMPIi",
        0x3A => "PshRPtr0",
        0x3B => "Store4",
        0x3D => "CALLSYS",
        0x3F => "SUSPEND",
        0x40 => "ALLOC",
        0x43 => "FREE",
        0x4A => "PshRPtr",
        0x4D => "SetV4",
        0x4E => "SetV8",
        0x4F => "ADDSi",
        0x50 => "CpyVtoV4",
        0x51 => "CpyVtoV8",
        0x52 => "CpyVtoR4",
        0x55 => "CpyRtoV4",
        0x56 => "CpyRtoV8",
        0x58 => "WRTV1",
        0x5A => "WRTV4",
        0x5B => "WRTV8",
        0x5C => "RDR1",
        0x5D => "RDR2",
        0x5E => "RDR4",
        0x5F => "RDR8",
        0x62 => "PGA",
        0x69 => "iTOb",
        0x72 => "CpyGtoV4",
        0x7D => "ADDd",
        0x7E => "SUBd",
        0x7F => "MULd",
        0x80 => "DIVd",
        0x8B => "CALLBND",
        0x8E => "SetV1",
        0xB2 => "LOADOBJ",
        0xB3 => "PshV8",
        0xB8 => "LOADOBJ32",
        0xB9 => "ADDSiV",
        0xBB => "JLowZ",
        0xBC => "JLowNZ",
        0xD1 => "CmpV1",
        0xD3 => "IsNullPtr",
        _ => "",
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let b = clean.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16).ok_or("invalid hex char")? as u8;
        let lo = (b[i + 1] as char).to_digit(16).ok_or("invalid hex char")? as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

pub fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let first = needle[0];
    let n = needle.len();
    let mut i = 0;
    while i + n <= haystack.len() {
        if haystack[i] == first && &haystack[i..i + n] == needle {
            hits.push(i);
        }
        i += 1;
    }
    hits
}

#[derive(Debug, Clone)]
pub struct Dtype {
    pub flags: [bool; 6],
    pub ptr: u64,
    pub tid: i32,
}

#[derive(Debug, Clone)]
pub struct TypeRef {
    pub ptr: u64,
    pub name: String,
    pub module: String,
    pub ns: String,
}

#[derive(Debug, Clone)]
pub struct FuncRef {
    pub ptr: u64,
    pub name: String,
    pub module: String,
    pub ns: String,
    pub c1: bool,
    pub c2: bool,
    pub c3: bool,
    pub obj_ptr: u64,
    pub params: Vec<Dtype>,
    pub ret: Dtype,
}

#[derive(Debug, Clone)]
pub struct GlobalRef {
    pub ptr: u64,
    pub name: String,
    pub module: String,
    pub ns: String,
    pub flag: bool,
}

#[derive(Debug, Clone)]
pub struct PropRef {
    pub ptr: u64,
    pub name: String,
    pub tid: i32,
}

#[derive(Debug, Clone)]
pub struct ScriptFunc {
    pub module: String,
    pub owner: String,
    pub name: String,
    pub rec_start: usize,
    pub count_pos: usize,
    pub code_pos: usize,
    pub words: usize,
    pub bc_refs_count: usize,
    pub vs_pos: usize,
    pub var_space: i32,
    pub obj_types_count: usize,
    pub sn_pos: usize,
    pub stack_needed: i32,
    pub fid_pos: usize,
    pub id: u32,
    pub rec_end: usize,
}

impl ScriptFunc {
    pub fn full_name(&self) -> String {
        format!("{}::{}", self.owner, self.name)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub size_bytes: usize,
    pub modules: usize,
    pub classes: usize,
    pub functions: usize,
    pub complete: usize,
    pub instructions: usize,
    pub verified: bool,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DisasmInsn {
    pub pc: usize,
    pub op: String,
    pub s16: i16,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub operand: String,
    pub hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnusedField {
    pub offset_hex: String,
    pub offset: u16,
    pub tid_hex: String,
    pub size_bytes: usize,
    pub write_op: String,
    pub ctor_init_value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct XrefHit {
    pub func: String,
    pub module: String,
    pub pc: usize,
    pub op: String,
    pub kind: String,
    pub target: String,
    pub hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConstHit {
    pub func: String,
    pub module: String,
    pub pc: usize,
    pub op: String,
    pub s16: i16,
    pub value: String,
    pub occurrence_in_func: usize,
    pub hex: String,
}

#[derive(Debug, Clone)]
pub struct SymTable {
    pub tname_by_ptr: HashMap<u64, String>,
    pub tname_by_tid: HashMap<i32, String>,
    pub tid_by_tname: HashMap<String, i32>,
    pub fname_by_ptr: HashMap<u64, String>,
    pub fname_by_id: HashMap<i32, String>,
    pub gname_by_ptr: HashMap<u64, String>,
    pub func_ptrs_by_name: HashMap<String, Vec<u64>>,
    pub func_ids_by_name: HashMap<String, Vec<i32>>,
    pub global_ptrs_by_name: HashMap<String, Vec<u64>>,
    pub static_name_idx: HashMap<String, i32>,
}

impl SymTable {
    pub fn resolve_func_ptr(&self, symbol: &str) -> Result<u64, String> {
        if let Some(h) = symbol.strip_prefix("0x").or_else(|| symbol.strip_prefix("0X")) {
            return u64::from_str_radix(h, 16).map_err(|e| format!("bad hex ptr '{symbol}': {e}"));
        }
        match self.func_ptrs_by_name.get(symbol) {
            Some(list) if list.len() == 1 => Ok(list[0]),
            Some(list) => Err(format!(
                "ambiguous CALLSYS symbol '{symbol}' ({} overloads; specify signature or hex ptr)",
                list.len()
            )),
            None => Err(format!("unknown CALLSYS symbol '{symbol}'")),
        }
    }

    pub fn resolve_func_id(&self, symbol: &str) -> Result<i32, String> {
        if let Some(h) = symbol.strip_prefix("0x").or_else(|| symbol.strip_prefix("0X")) {
            return u32::from_str_radix(h, 16)
                .map(|v| v as i32)
                .map_err(|e| format!("bad hex funcId '{symbol}': {e}"));
        }
        match self.func_ids_by_name.get(symbol) {
            Some(list) if list.len() == 1 => Ok(list[0]),
            Some(list) => Err(format!("ambiguous funcId symbol '{symbol}' ({} hits)", list.len())),
            None => Err(format!("unknown funcId symbol '{symbol}'")),
        }
    }

    pub fn resolve_global_ptr(&self, name: &str) -> Result<u64, String> {
        if let Some(h) = name.strip_prefix("0x").or_else(|| name.strip_prefix("0X")) {
            return u64::from_str_radix(h, 16).map_err(|e| format!("bad hex global '{name}': {e}"));
        }
        let unq = name.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(name);
        self.global_ptrs_by_name
            .get(unq)
            .and_then(|v| v.first().copied())
            .ok_or_else(|| format!("globalRef '{unq}' not found"))
    }

    pub fn resolve_static_name(&self, name: &str) -> Result<i32, String> {
        let clean = name.strip_prefix('@').unwrap_or(name);
        self.static_name_idx
            .get(clean)
            .copied()
            .ok_or_else(|| format!("staticName '{clean}' not found"))
    }

    pub fn resolve_type_id(&self, class_or_hex: &str) -> Result<i32, String> {
        if let Some(h) = class_or_hex.strip_prefix("0x").or_else(|| class_or_hex.strip_prefix("0X")) {
            return u32::from_str_radix(h, 16)
                .map(|v| v as i32)
                .map_err(|e| format!("bad hex tid '{class_or_hex}': {e}"));
        }
        self.tid_by_tname
            .get(class_or_hex)
            .copied()
            .or_else(|| {
                self.tid_by_tname
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(class_or_hex))
                    .map(|(_, &v)| v)
            })
            .ok_or_else(|| format!("unknown type '{class_or_hex}'"))
    }
}

/// Parsed in-memory representation of a VHOLUME `PrecompiledScript.Cache`.
#[derive(Debug, Clone)]
pub struct Cache {
    pub bytes: Vec<u8>,
    pub modules: usize,
    pub classes: usize,
    pub funcs: Vec<ScriptFunc>,
    pub type_refs_pos: usize,
    pub type_refs: Vec<TypeRef>,
    pub type_ids_pos: usize,
    pub type_ids: Vec<(i32, u64)>,
    pub func_refs_pos: usize,
    pub func_refs: Vec<FuncRef>,
    pub func_ids_pos: usize,
    pub func_ids: Vec<(i32, u64)>,
    pub global_refs_pos: usize,
    pub global_refs: Vec<GlobalRef>,
    pub static_names_pos: usize,
    pub static_names: Vec<String>,
    pub prop_refs_pos: usize,
    pub prop_refs: Vec<PropRef>,
    pub complete: usize,
    pub instructions: usize,
    pub issues: Vec<String>,
    pub syms: SymTable,
}

impl Cache {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let bytes = fs::read(path.as_ref()).map_err(|e| format!("read {}: {e}", path.as_ref().display()))?;
        Self::from_bytes(bytes)
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, String> {
        let parsed = Reader::new(&bytes).parse_all()?;
        Ok(parsed.into_owned(bytes))
    }

    pub fn verify_report(&self) -> VerifyReport {
        VerifyReport {
            size_bytes: self.bytes.len(),
            modules: self.modules,
            classes: self.classes,
            functions: self.funcs.len(),
            complete: self.complete,
            instructions: self.instructions,
            verified: self.issues.is_empty() && self.complete == self.funcs.len(),
            issues: self.issues.clone(),
        }
    }

    pub fn find_function(&self, query: &str) -> Result<&ScriptFunc, String> {
        let ql = query.to_ascii_lowercase();
        for f in &self.funcs {
            if f.full_name().to_ascii_lowercase() == ql {
                return Ok(f);
            }
        }
        let exact: Vec<&ScriptFunc> = self
            .funcs
            .iter()
            .filter(|f| f.name.to_ascii_lowercase() == ql)
            .collect();
        if exact.len() == 1 {
            return Ok(exact[0]);
        }
        let sub: Vec<&ScriptFunc> = self
            .funcs
            .iter()
            .filter(|f| f.full_name().to_ascii_lowercase().contains(&ql))
            .collect();
        if sub.len() == 1 {
            return Ok(sub[0]);
        }
        if sub.is_empty() {
            return Err(format!("No AngelScript function matching '{query}'"));
        }
        let sample: Vec<String> = sub
            .iter()
            .take(8)
            .map(|f| format!("{} ({}w)", f.full_name(), f.words))
            .collect();
        Err(format!("Ambiguous function '{query}' ({} matches): {}", sub.len(), sample.join(", ")))
    }

    pub fn func_code(&self, f: &ScriptFunc) -> &[u8] {
        &self.bytes[f.code_pos..f.code_pos + f.words * 4]
    }

    pub fn disassemble(&self, func_query: &str, start_w: usize, end_w: Option<usize>) -> Result<Vec<DisasmInsn>, String> {
        let f = self.find_function(func_query)?;
        let code = self.func_code(f);
        Ok(disasm_bytes(code, &self.syms, start_w, end_w.unwrap_or(f.words)))
    }

    pub fn unused_fields(&self, class_name: &str) -> Result<Vec<UnusedField>, String> {
        let tid = self.syms.resolve_type_id(class_name)?;
        let canonical = self.syms.tname_by_tid.get(&tid).cloned().unwrap_or_default();
        let mut accesses: BTreeMap<u16, Vec<(String, u8, String)>> = BTreeMap::new();

        for f in &self.funcs {
            let code = self.func_code(f);
            let mut pc = 0usize;
            let mut prev_init = String::new();
            while pc < f.words {
                let op = code[pc * 4];
                let w = OPCODE_WORDS[op as usize] as usize;
                if w == 0 || pc + w > f.words {
                    break;
                }
                let raw = &code[pc * 4..(pc + w) * 4];
                if op == 0x8E || op == 0x4D {
                    let v = i32::from_le_bytes(raw[4..8].try_into().unwrap());
                    prev_init = format!("{v}");
                } else if op == 0x4E {
                    let v = f64::from_le_bytes(raw[4..12].try_into().unwrap());
                    prev_init = format!("{v}");
                }
                if op == 0x4F || op == 0xB2 {
                    let off = u16::from_le_bytes([raw[2], raw[3]]);
                    let t = i32::from_le_bytes(raw[4..8].try_into().unwrap());
                    if t == tid {
                        let next_op = if pc + w < f.words { code[(pc + w) * 4] } else { 0 };
                        accesses.entry(off).or_default().push((f.full_name(), next_op, prev_init.clone()));
                    }
                }
                pc += w;
            }
        }

        let ctor_suffix = format!("::{canonical}");
        let mut out = Vec::new();
        for (off, list) in accesses {
            if list.iter().all(|(fnm, _, _)| fnm.ends_with(&ctor_suffix)) {
                let next_op = list[0].1;
                let size_bytes = match next_op {
                    0x58 => 1,
                    0x5A => 4,
                    0x5B => 8,
                    _ => 0,
                };
                out.push(UnusedField {
                    offset_hex: format!("0x{off:04X}"),
                    offset: off,
                    tid_hex: format!("0x{:08X}", tid as u32),
                    size_bytes,
                    write_op: opcode_name(next_op).to_string(),
                    ctor_init_value: list[0].2.clone(),
                });
            }
        }
        Ok(out)
    }

    pub fn build_bijection(&self, new: &Cache) -> HashMap<u64, u64> {
        let mut ptr_map = HashMap::new();
        let mut old_tidx = HashMap::new();
        for (i, t) in self.type_refs.iter().enumerate() {
            old_tidx.insert(t.ptr, i);
            if let Some(nt) = new.type_refs.get(i) {
                if nt.name == t.name && nt.module == t.module {
                    ptr_map.insert(t.ptr, nt.ptr);
                }
            }
        }
        let mut new_tidx = HashMap::new();
        let mut new_t_by_key = HashMap::new();
        for (i, t) in new.type_refs.iter().enumerate() {
            new_tidx.insert(t.ptr, i);
            new_t_by_key.insert((t.name.as_str(), t.module.as_str(), t.ns.as_str()), (i, t.ptr));
        }
        for t in &self.type_refs {
            if let std::collections::hash_map::Entry::Vacant(e) = ptr_map.entry(t.ptr) {
                if let Some(&(ni, np)) = new_t_by_key.get(&(t.name.as_str(), t.module.as_str(), t.ns.as_str())) {
                    e.insert(np);
                    old_tidx.insert(t.ptr, ni);
                }
            }
        }
        if self.global_refs.len() == new.global_refs.len()
            && self
                .global_refs
                .iter()
                .zip(&new.global_refs)
                .all(|(a, b)| a.name == b.name && a.module == b.module)
        {
            for (a, b) in self.global_refs.iter().zip(&new.global_refs) {
                ptr_map.insert(a.ptr, b.ptr);
            }
        } else {
            let mut ng: HashMap<(&str, &str, &str), Vec<u64>> = HashMap::new();
            for g in &new.global_refs {
                ng.entry((&g.name, &g.module, &g.ns)).or_default().push(g.ptr);
            }
            let mut seen_g: HashMap<(&str, &str, &str), usize> = HashMap::new();
            for g in &self.global_refs {
                let key = (g.name.as_str(), g.module.as_str(), g.ns.as_str());
                let occ = *seen_g.entry(key).and_modify(|c| *c += 1).or_insert(0);
                if let Some(v) = ng.get(&key) {
                    if let Some(&np) = v.get(occ).or_else(|| v.first()) {
                        ptr_map.insert(g.ptr, np);
                    }
                }
            }
        }
        let mut np_map: HashMap<(&str, &str), Vec<u64>> = HashMap::new();
        for p in &new.prop_refs {
            let tn = new.syms.tname_by_tid.get(&p.tid).map(String::as_str).unwrap_or("");
            np_map.entry((&p.name, tn)).or_default().push(p.ptr);
        }
        for p in &self.prop_refs {
            let tn = self.syms.tname_by_tid.get(&p.tid).map(String::as_str).unwrap_or("");
            if let Some(v) = np_map.get(&(&p.name, tn)) {
                if v.len() == 1 {
                    ptr_map.insert(p.ptr, v[0]);
                }
            }
        }
        let norm_dt = |dt: &Dtype, tidx: &HashMap<u64, usize>| -> ([bool; 6], i64) {
            if dt.ptr != 0 {
                (dt.flags, *tidx.get(&dt.ptr).unwrap_or(&usize::MAX) as i64)
            } else {
                (dt.flags, -(dt.tid as i64) - 10)
            }
        };
        let fkey = |f: &FuncRef, tidx: &HashMap<u64, usize>| {
            (
                f.name.clone(),
                f.module.clone(),
                f.ns.clone(),
                f.c1,
                f.c2,
                f.c3,
                if f.obj_ptr != 0 { *tidx.get(&f.obj_ptr).unwrap_or(&usize::MAX) } else { 0 },
                f.params.iter().map(|p| norm_dt(p, tidx)).collect::<Vec<_>>(),
                norm_dt(&f.ret, tidx),
            )
        };
        let mut nf_map = HashMap::new();
        for f in &new.func_refs {
            nf_map.insert(fkey(f, &new_tidx), f.ptr);
        }
        for f in &self.func_refs {
            if let Some(&np) = nf_map.get(&fkey(f, &old_tidx)) {
                ptr_map.insert(f.ptr, np);
            }
        }
        ptr_map
    }

    /// Find cross-references (calls, globals/strings, `@StaticName`s, and `ADDsi`/`LoadObj`
    /// class property accesses) across all AngelScript functions matching `query` (case-insensitive).
    pub fn find_xrefs(&self, query: &str, limit: usize) -> Vec<XrefHit> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for f in &self.funcs {
            let code = self.func_code(f);
            let words = code.len() / 4;
            let mut pc = 0usize;
            while pc < words {
                let op = code[pc * 4];
                let w = OPCODE_WORDS[op as usize] as usize;
                if w == 0 || pc + w > words {
                    break;
                }
                let raw = &code[pc * 4..(pc + w) * 4];
                let mut hit: Option<(&'static str, String)> = None;
                if w == 2 {
                    let arg = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
                    if op == 0x09 || op == 0x8B {
                        if let Some(name) = self.syms.fname_by_id.get(&arg) {
                            if name.to_ascii_lowercase().contains(&q) {
                                hit = Some(("call", name.clone()));
                            }
                        }
                    } else if op == 0x4F || op == 0xB2 {
                        let off = u16::from_le_bytes([raw[2], raw[3]]);
                        let tn = self
                            .syms
                            .tname_by_tid
                            .get(&arg)
                            .map(String::as_str)
                            .unwrap_or("?");
                        let desc = format!("{tn}+0x{off:04X}");
                        if desc.to_ascii_lowercase().contains(&q) {
                            hit = Some(("field", desc));
                        }
                    } else if op == 0x02 && q.starts_with('@') && arg >= 0 {
                        if let Some(sn) = self.static_names.get(arg as usize) {
                            let tagged = format!("@{sn}");
                            if tagged.to_ascii_lowercase().contains(&q) {
                                hit = Some(("static_name", tagged));
                            }
                        }
                    }
                } else if w == 3 {
                    let u64v = u64::from_le_bytes(raw[4..12].try_into().unwrap());
                    if op == 0x3D {
                        if let Some(name) = self.syms.fname_by_ptr.get(&u64v) {
                            if name.to_ascii_lowercase().contains(&q) {
                                hit = Some(("callsys", name.clone()));
                            }
                        }
                    } else if op == 0x01 || op == 0x62 {
                        if let Some(g) = self
                            .syms
                            .gname_by_ptr
                            .get(&u64v)
                            .or_else(|| self.syms.tname_by_ptr.get(&u64v))
                        {
                            if g.to_ascii_lowercase().contains(&q) {
                                hit = Some(("global", g.clone()));
                            }
                        }
                    }
                }

                if let Some((kind, target)) = hit {
                    let op_name = opcode_name(op);
                    out.push(XrefHit {
                        func: f.full_name(),
                        module: f.module.clone(),
                        pc,
                        op: if op_name.is_empty() {
                            format!("OP_{op:02X}")
                        } else {
                            op_name.to_string()
                        },
                        kind: kind.to_string(),
                        target,
                        hex: encode_hex(raw),
                    });
                    if limit > 0 && out.len() >= limit {
                        return out;
                    }
                }
                pc += w;
            }
        }
        out
    }

    /// Search all `SetV8`/`PshC8` `f64` constants across all AngelScript functions within `tolerance`.
    /// Returns the exact `occurrence_in_func` index ready to plug into `ConstPatchRecipe::F64`.
    pub fn find_const_f64(&self, target: f64, tolerance: f64, limit: usize) -> Vec<ConstHit> {
        let mut out = Vec::new();
        for f in &self.funcs {
            let code = self.func_code(f);
            let words = code.len() / 4;
            let mut pc = 0usize;
            let mut occ = 0usize;
            while pc < words {
                let op = code[pc * 4];
                let w = OPCODE_WORDS[op as usize] as usize;
                if w == 0 || pc + w > words {
                    break;
                }
                if (op == 0x2F || op == 0x4E) && w == 3 {
                    let raw = &code[pc * 4..(pc + w) * 4];
                    let v = f64::from_bits(u64::from_le_bytes(raw[4..12].try_into().unwrap()));
                    if v.is_finite() && (v - target).abs() <= tolerance {
                        let s16 = i16::from_le_bytes([raw[2], raw[3]]);
                        out.push(ConstHit {
                            func: f.full_name(),
                            module: f.module.clone(),
                            pc,
                            op: opcode_name(op).to_string(),
                            s16,
                            value: format!("{v}"),
                            occurrence_in_func: occ,
                            hex: encode_hex(raw),
                        });
                        occ += 1;
                        if limit > 0 && out.len() >= limit {
                            return out;
                        }
                    }
                }
                pc += w;
            }
        }
        out
    }

    /// Search all `SetV4`/`PshC4` `i32` constants across all AngelScript functions matching `target`.
    /// Returns the exact `occurrence_in_func` index ready to plug into `ConstPatchRecipe::I32`.
    pub fn find_const_i32(&self, target: i32, limit: usize) -> Vec<ConstHit> {
        let mut out = Vec::new();
        for f in &self.funcs {
            let code = self.func_code(f);
            let words = code.len() / 4;
            let mut pc = 0usize;
            let mut occ = 0usize;
            while pc < words {
                let op = code[pc * 4];
                let w = OPCODE_WORDS[op as usize] as usize;
                if w == 0 || pc + w > words {
                    break;
                }
                if (op == 0x02 || op == 0x4D) && w == 2 {
                    let raw = &code[pc * 4..(pc + w) * 4];
                    let v = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
                    if v == target {
                        let s16 = i16::from_le_bytes([raw[2], raw[3]]);
                        out.push(ConstHit {
                            func: f.full_name(),
                            module: f.module.clone(),
                            pc,
                            op: opcode_name(op).to_string(),
                            s16,
                            value: v.to_string(),
                            occurrence_in_func: occ,
                            hex: encode_hex(raw),
                        });
                        occ += 1;
                        if limit > 0 && out.len() >= limit {
                            return out;
                        }
                    }
                }
                pc += w;
            }
        }
        out
    }
}

pub fn verify_bytes(bytes: &[u8]) -> Result<VerifyReport, String> {
    let p = Reader::new(bytes).parse_all()?;
    Ok(VerifyReport {
        size_bytes: bytes.len(),
        modules: p.modules,
        classes: p.classes,
        functions: p.funcs.len(),
        complete: p.complete,
        instructions: p.instructions,
        verified: p.issues.is_empty() && p.complete == p.funcs.len(),
        issues: p.issues,
    })
}

pub fn disasm_bytes(code: &[u8], sym: &SymTable, start_w: usize, end_w: usize) -> Vec<DisasmInsn> {
    let words = code.len() / 4;
    let hi = end_w.min(words);
    let mut pc = 0usize;
    let mut out = Vec::new();
    while pc < words {
        let op = code[pc * 4];
        let w = OPCODE_WORDS[op as usize] as usize;
        if w == 0 || pc + w > words {
            break;
        }
        if pc >= start_w && pc < hi {
            let raw = &code[pc * 4..(pc + w) * 4];
            let s16 = i16::from_le_bytes([raw[2], raw[3]]);
            let u16v = u16::from_le_bytes([raw[2], raw[3]]);
            let name = opcode_name(op);
            let op_str = if name.is_empty() { format!("OP_{op:02X}") } else { name.to_string() };
            let operand = if w == 2 {
                let arg = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
                if op == 0x09 || op == 0x8B {
                    sym.fname_by_id
                        .get(&arg)
                        .cloned()
                        .unwrap_or_else(|| format!("0x{:X}", arg as u32))
                } else if op == 0x4F || op == 0xB2 {
                    let tn = sym.tname_by_tid.get(&arg).map(|s| s.as_str()).unwrap_or("?");
                    format!("off=0x{u16v:X} tid=0x{:08X} ({tn})", arg as u32)
                } else if is_branch(op) {
                    format!("-> L{}", (pc + w) as isize + arg as isize)
                } else {
                    format!("{arg} (0x{:X})", arg as u32)
                }
            } else if w == 3 {
                let u64v = u64::from_le_bytes(raw[4..12].try_into().unwrap());
                if op == 0x3D {
                    format!(
                        "{} (0x{u64v:X})",
                        sym.fname_by_ptr.get(&u64v).map(|s| s.as_str()).unwrap_or("?")
                    )
                } else if op == 0x01 || op == 0x62 {
                    let label = sym
                        .gname_by_ptr
                        .get(&u64v)
                        .or_else(|| sym.tname_by_ptr.get(&u64v))
                        .map(|s| format!("{s:?}"))
                        .unwrap_or_else(|| "?".into());
                    format!("{label} (0x{u64v:X})")
                } else if op == 0x2F || op == 0x4E {
                    format!("f64={}", f64::from_bits(u64v))
                } else {
                    format!("0x{u64v:X}")
                }
            } else {
                String::new()
            };
            out.push(DisasmInsn {
                pc,
                op: op_str,
                s16,
                operand,
                hex: encode_hex(raw),
            });
        }
        pc += w;
    }
    out
}

struct ParsedRaw {
    modules: usize,
    classes: usize,
    funcs: Vec<ScriptFunc>,
    type_refs_pos: usize,
    type_refs: Vec<TypeRef>,
    type_ids_pos: usize,
    type_ids: Vec<(i32, u64)>,
    func_refs_pos: usize,
    func_refs: Vec<FuncRef>,
    func_ids_pos: usize,
    func_ids: Vec<(i32, u64)>,
    global_refs_pos: usize,
    global_refs: Vec<GlobalRef>,
    static_names_pos: usize,
    static_names: Vec<String>,
    prop_refs_pos: usize,
    prop_refs: Vec<PropRef>,
    complete: usize,
    instructions: usize,
    issues: Vec<String>,
}

impl ParsedRaw {
    fn into_owned(self, bytes: Vec<u8>) -> Cache {
        let mut tname_by_ptr = HashMap::new();
        for t in &self.type_refs {
            tname_by_ptr.insert(t.ptr, t.name.clone());
        }
        let mut tname_by_tid = HashMap::new();
        let mut tid_by_tname = HashMap::new();
        for &(tid, ptr) in &self.type_ids {
            if let Some(n) = tname_by_ptr.get(&ptr) {
                tname_by_tid.insert(tid, n.clone());
                tid_by_tname.entry(n.clone()).or_insert(tid);
            }
        }
        let mut fname_by_ptr = HashMap::new();
        let mut func_ptrs_by_name: HashMap<String, Vec<u64>> = HashMap::new();
        for f in &self.func_refs {
            let owner = tname_by_ptr.get(&f.obj_ptr).map(|s| s.as_str()).unwrap_or("");
            let full = format!("{owner}::{}", f.name);
            fname_by_ptr.insert(f.ptr, full.clone());
            func_ptrs_by_name.entry(full.clone()).or_default().push(f.ptr);
            if owner.is_empty() && !f.ns.is_empty() {
                func_ptrs_by_name
                    .entry(format!("{}::{}", f.ns, f.name))
                    .or_default()
                    .push(f.ptr);
            }
            let sig = format!(
                "{owner}::{}({})",
                f.name,
                f.params
                    .iter()
                    .map(|p| tname_by_ptr.get(&p.ptr).cloned().unwrap_or_else(|| format!("p{}", p.tid)))
                    .collect::<Vec<_>>()
                    .join(",")
            );
            func_ptrs_by_name.entry(sig).or_default().push(f.ptr);
        }
        let mut fname_by_id = HashMap::new();
        let mut func_ids_by_name: HashMap<String, Vec<i32>> = HashMap::new();
        for &(fid, ptr) in &self.func_ids {
            if let Some(n) = fname_by_ptr.get(&ptr) {
                fname_by_id.insert(fid, n.clone());
                func_ids_by_name.entry(n.clone()).or_default().push(fid);
            }
        }
        let mut gname_by_ptr = HashMap::new();
        let mut global_ptrs_by_name: HashMap<String, Vec<u64>> = HashMap::new();
        for g in &self.global_refs {
            gname_by_ptr.insert(g.ptr, g.name.clone());
            global_ptrs_by_name.entry(g.name.clone()).or_default().push(g.ptr);
        }
        let mut static_name_idx = HashMap::new();
        for (i, s) in self.static_names.iter().enumerate() {
            static_name_idx.entry(s.clone()).or_insert(i as i32);
        }
        let syms = SymTable {
            tname_by_ptr,
            tname_by_tid,
            tid_by_tname,
            fname_by_ptr,
            fname_by_id,
            gname_by_ptr,
            func_ptrs_by_name,
            func_ids_by_name,
            global_ptrs_by_name,
            static_name_idx,
        };
        Cache {
            bytes,
            modules: self.modules,
            classes: self.classes,
            funcs: self.funcs,
            type_refs_pos: self.type_refs_pos,
            type_refs: self.type_refs,
            type_ids_pos: self.type_ids_pos,
            type_ids: self.type_ids,
            func_refs_pos: self.func_refs_pos,
            func_refs: self.func_refs,
            func_ids_pos: self.func_ids_pos,
            func_ids: self.func_ids,
            global_refs_pos: self.global_refs_pos,
            global_refs: self.global_refs,
            static_names_pos: self.static_names_pos,
            static_names: self.static_names,
            prop_refs_pos: self.prop_refs_pos,
            prop_refs: self.prop_refs,
            complete: self.complete,
            instructions: self.instructions,
            issues: self.issues,
            syms,
        }
    }
}

struct Reader<'a> {
    data: &'a [u8],
    p: usize,
    modules: usize,
    classes: usize,
    funcs: Vec<ScriptFunc>,
    complete: usize,
    instructions: usize,
    issues: Vec<String>,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            p: 0,
            modules: 0,
            classes: 0,
            funcs: Vec::new(),
            complete: 0,
            instructions: 0,
            issues: Vec::new(),
        }
    }

    fn read(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.p + n > self.data.len() {
            return Err(format!("EOF at 0x{:X} (need {n} bytes)", self.p));
        }
        let s = &self.data[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }

    fn i32(&mut self) -> Result<i32, String> {
        let b = self.read(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u32(&mut self) -> Result<u32, String> {
        let b = self.read(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, String> {
        let b = self.read(8)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    fn boolean(&mut self) -> Result<bool, String> {
        let pos = self.p;
        match self.u32()? {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(format!("nonboolean {v} at 0x{pos:X}")),
        }
    }

    fn string(&mut self, ordinary: bool) -> Result<String, String> {
        let pos = self.p;
        let n = self.i32()?;
        if n.abs() > 1_000_000 {
            return Err(format!("invalid string len {n} at 0x{pos:X}"));
        }
        if n == 0 {
            return Ok(String::new());
        }
        let count = if ordinary {
            n.unsigned_abs() as usize
        } else {
            n.unsigned_abs() as usize + 1
        };
        let b = self.read(count * if n < 0 { 2 } else { 1 })?;
        if n < 0 {
            if &b[b.len() - 2..] != b"\0\0" {
                return Err(format!("unterminated utf16 at 0x{pos:X}"));
            }
            let u16s: Vec<u16> = b[..b.len() - 2]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            Ok(String::from_utf16_lossy(&u16s))
        } else {
            if b[b.len() - 1] != 0 {
                return Err(format!("unterminated utf8 at 0x{pos:X}"));
            }
            Ok(String::from_utf8_lossy(&b[..b.len() - 1]).into_owned())
        }
    }

    fn read_array<T, F: FnMut(&mut Self) -> Result<T, String>>(&mut self, mut f: F) -> Result<(usize, Vec<T>), String> {
        let pos = self.p;
        let n = self.i32()?;
        if !(0..=1_000_000).contains(&n) {
            return Err(format!("invalid array count {n} at 0x{pos:X}"));
        }
        let mut out = Vec::with_capacity(n as usize);
        for _ in 0..n {
            out.push(f(self)?);
        }
        Ok((pos, out))
    }

    fn skip_array<F: FnMut(&mut Self) -> Result<(), String>>(&mut self, mut f: F) -> Result<(usize, usize), String> {
        let pos = self.p;
        let n = self.i32()?;
        if !(0..=1_000_000).contains(&n) {
            return Err(format!("invalid array count {n} at 0x{pos:X}"));
        }
        for _ in 0..n {
            f(self)?;
        }
        Ok((pos, n as usize))
    }

    fn read_dtype(&mut self) -> Result<Dtype, String> {
        let mut flags = [false; 6];
        for fl in &mut flags {
            *fl = self.boolean()?;
        }
        let ptr = self.u64()?;
        let tid = self.i32()?;
        Ok(Dtype { flags, ptr, tid })
    }

    fn skip_signature(&mut self) -> Result<(), String> {
        self.string(false)?;
        self.string(false)?;
        self.skip_array(|r| { r.read_dtype()?; Ok(()) })?;
        self.skip_array(|r| { r.i32()?; Ok(()) })?;
        self.skip_array(|r| { r.string(false)?; Ok(()) })?;
        self.read_dtype()?;
        Ok(())
    }

    fn parse_function(&mut self, module: &str, owner: &str) -> Result<(), String> {
        let rec_start = self.p;
        let fname = self.string(false)?;
        self.string(false)?;
        self.read_dtype()?;
        self.skip_array(|r| { r.read_dtype()?; Ok(()) })?;
        self.skip_array(|r| { r.string(false)?; Ok(()) })?;
        self.skip_array(|r| { r.i32()?; Ok(()) })?;
        self.skip_array(|r| { r.string(false)?; Ok(()) })?;
        self.i32()?;
        let count_pos = self.p;
        let count = self.i32()?;
        if !(0..=1_000_000).contains(&count) {
            return Err(format!("invalid bytecode size {count} in {fname} at 0x{count_pos:X}"));
        }
        let code_pos = self.p;
        let count_u = count as usize;
        let code = self.read(count_u * 4)?;

        let mut pc = 0usize;
        let mut boundaries: HashSet<usize> = HashSet::with_capacity(count_u / 2 + 1);
        let mut branches: Vec<(usize, isize)> = Vec::new();
        let mut ok = true;
        while pc < count_u {
            boundaries.insert(pc);
            let op = code[pc * 4];
            let w = OPCODE_WORDS[op as usize] as usize;
            if w == 0 || pc + w > count_u {
                self.issues.push(format!("{owner}::{fname}: invalid/truncated opcode 0x{op:02X} at word {pc}"));
                ok = false;
                break;
            }
            if is_branch(op) {
                let rel = i32::from_le_bytes([code[pc * 4 + 4], code[pc * 4 + 5], code[pc * 4 + 6], code[pc * 4 + 7]]);
                branches.push((pc, (pc + w) as isize + rel as isize));
            }
            self.instructions += 1;
            pc += w;
        }
        boundaries.insert(count_u);
        for (src, tgt) in branches {
            if tgt < 0 || !boundaries.contains(&(tgt as usize)) {
                self.issues.push(format!("{owner}::{fname}: branch from L{src} to non-boundary L{tgt}"));
                ok = false;
            }
        }
        if ok && pc == count_u {
            self.complete += 1;
        }

        let (_, bc_refs_count) = self.skip_array(|r| { r.i32()?; Ok(()) })?;
        let vs_pos = self.p;
        let var_space = self.i32()?;
        let (_, obj_types_count) = self.skip_array(|r| { r.u64()?; Ok(()) })?;
        self.skip_array(|r| { r.i32()?; Ok(()) })?;
        self.i32()?;
        for _ in 0..3 {
            self.skip_array(|r| { r.i32()?; Ok(()) })?;
        }
        let sn_pos = self.p;
        let stack_needed = self.i32()?;
        let fid_pos = self.p;
        let id = self.u32()?;
        self.i32()?;
        self.skip_array(|r| { r.i32()?; Ok(()) })?;
        if self.boolean()? {
            self.string(false)?;
            self.skip_array(|r| { r.string(false)?; Ok(()) })?;
            self.skip_array(|r| { r.string(false)?; Ok(()) })?;
            for _ in 0..18 {
                self.boolean()?;
            }
        }
        let rec_end = self.p;
        self.funcs.push(ScriptFunc {
            module: module.to_string(),
            owner: owner.to_string(),
            name: fname,
            rec_start,
            count_pos,
            code_pos,
            words: count_u,
            bc_refs_count,
            vs_pos,
            var_space,
            obj_types_count,
            sn_pos,
            stack_needed,
            fid_pos,
            id,
            rec_end,
        });
        Ok(())
    }

    fn skip_property(&mut self) -> Result<(), String> {
        self.string(false)?;
        self.read_dtype()?;
        self.boolean()?;
        self.boolean()?;
        if self.boolean()? {
            self.skip_array(|r| { r.string(false)?; Ok(()) })?;
            self.skip_array(|r| { r.string(false)?; Ok(()) })?;
            let mut rep = false;
            for idx in 0..13 {
                let b = self.boolean()?;
                if idx == 9 { rep = b; }
            }
            if rep {
                self.i32()?;
                self.boolean()?;
            }
            for _ in 0..3 {
                self.boolean()?;
            }
        }
        Ok(())
    }

    fn parse_class(&mut self, module: &str) -> Result<(), String> {
        let cname = self.string(false)?;
        self.string(false)?;
        self.u32()?;
        self.skip_array(|r| r.skip_property())?;
        self.skip_array(|r| r.parse_function(module, &cname))?;
        self.skip_array(|r| { r.i32()?; Ok(()) })?;
        self.u64()?;
        self.u64()?;
        self.skip_array(|r| r.parse_function(module, &cname))?;
        self.skip_array(|r| { r.u64()?; Ok(()) })?;
        self.skip_array(|r| { r.u64()?; Ok(()) })?;
        self.skip_array(|r| r.parse_function(module, &cname))?;
        self.skip_array(|r| { r.i32()?; Ok(()) })?;
        if self.boolean()? {
            self.string(false)?;
            self.string(false)?;
            for _ in 0..7 { self.boolean()?; }
            self.string(false)?;
            self.string(false)?;
            self.boolean()?;
            self.skip_array(|r| { r.string(false)?; Ok(()) })?;
            self.skip_array(|r| { r.string(false)?; Ok(()) })?;
            self.string(false)?;
        }
        self.classes += 1;
        Ok(())
    }

    fn parse_global(&mut self, module: &str) -> Result<(), String> {
        let gname = self.string(false)?;
        self.string(false)?;
        self.read_dtype()?;
        if !self.boolean()? {
            if self.boolean()? {
                self.u64()?;
            } else {
                self.boolean()?;
                self.parse_function(module, &format!("$global:{gname}"))?;
            }
        }
        Ok(())
    }

    fn parse_module(&mut self) -> Result<(), String> {
        let mname = self.string(false)?;
        self.skip_array(|r| r.parse_function(&mname, ""))?;
        self.skip_array(|r| r.parse_class(&mname))?;
        self.skip_array(|r| {
            r.string(false)?;
            r.string(false)?;
            r.skip_array(|r| { r.string(false)?; Ok(()) })?;
            r.skip_array(|r| { r.i32()?; Ok(()) })?;
            Ok(())
        })?;
        self.skip_array(|r| r.parse_global(&mname))?;
        self.skip_array(|r| { r.string(false)?; r.skip_signature() })?;
        self.u64()?;
        self.skip_array(|r| { r.string(false)?; Ok(()) })?;
        self.string(false)?;
        self.skip_array(|r| { r.string(false)?; Ok(()) })?;
        self.skip_array(|r| { r.string(false)?; Ok(()) })?;
        self.string(false)?;
        self.skip_array(|r| { r.string(false)?; Ok(()) })?;
        self.modules += 1;
        Ok(())
    }

    fn parse_all(mut self) -> Result<ParsedRaw, String> {
        self.read(16)?;
        self.i32()?;
        self.skip_array(|r| { r.string(true)?; r.parse_module() })?;
        let (type_refs_pos, type_refs) = self.read_array(|r| {
            let ptr = r.u64()?;
            let name = r.string(false)?;
            let module = r.string(false)?;
            let ns = r.string(false)?;
            r.skip_array(|r| { r.read_dtype()?; Ok(()) })?;
            Ok(TypeRef { ptr, name, module, ns })
        })?;
        let (type_ids_pos, type_ids) = self.read_array(|r| Ok((r.i32()?, r.u64()?)))?;
        let (func_refs_pos, func_refs) = self.read_array(|r| {
            let ptr = r.u64()?;
            let name = r.string(false)?;
            let module = r.string(false)?;
            let ns = r.string(false)?;
            let c1 = r.boolean()?;
            let c2 = r.boolean()?;
            let c3 = r.boolean()?;
            let obj_ptr = r.u64()?;
            let (_, params) = r.read_array(|r| r.read_dtype())?;
            let ret = r.read_dtype()?;
            Ok(FuncRef { ptr, name, module, ns, c1, c2, c3, obj_ptr, params, ret })
        })?;
        let (func_ids_pos, func_ids) = self.read_array(|r| Ok((r.i32()?, r.u64()?)))?;
        let (global_refs_pos, global_refs) = self.read_array(|r| {
            Ok(GlobalRef {
                ptr: r.u64()?,
                name: r.string(false)?,
                module: r.string(false)?,
                ns: r.string(false)?,
                flag: r.boolean()?,
            })
        })?;
        let (static_names_pos, static_names) = self.read_array(|r| r.string(false))?;
        let (prop_refs_pos, prop_refs) = self.read_array(|r| {
            Ok(PropRef { ptr: r.u64()?, name: r.string(false)?, tid: r.i32()? })
        })?;
        if self.p != self.data.len() {
            return Err(format!("{} trailing bytes after archive", self.data.len() - self.p));
        }

        // Cross-check all CALL/CALLBND function IDs and CALLSYS function pointers against the
        // archive's own symbol tables so stale/invalid references fail verification immediately
        // instead of crashing UE's Foreground Worker at startup.
        let valid_fids: HashSet<i32> = func_ids.iter().map(|&(fid, _)| fid).collect();
        let valid_fptrs: HashSet<u64> = func_refs.iter().map(|f| f.ptr).collect();
        for f in &self.funcs {
            let code = &self.data[f.code_pos..f.code_pos + f.words * 4];
            let mut pc = 0usize;
            while pc < f.words {
                let op = code[pc * 4];
                let w = OPCODE_WORDS[op as usize] as usize;
                if w == 0 || pc + w > f.words {
                    break;
                }
                if (op == 0x09 || op == 0x8B) && w == 2 {
                    let fid = i32::from_le_bytes(code[pc * 4 + 4..pc * 4 + 8].try_into().unwrap());
                    if !valid_fids.contains(&fid) {
                        self.issues.push(format!(
                            "{} pc={pc}: unresolved CALL/CALLBND fid 0x{:X}",
                            f.full_name(),
                            fid as u32
                        ));
                    }
                } else if op == 0x3D && w == 3 {
                    let fptr = u64::from_le_bytes(code[pc * 4 + 4..pc * 4 + 12].try_into().unwrap());
                    if !valid_fptrs.contains(&fptr) {
                        self.issues.push(format!(
                            "{} pc={pc}: unresolved CALLSYS ptr 0x{fptr:X}",
                            f.full_name()
                        ));
                    }
                }
                pc += w;
            }
        }

        Ok(ParsedRaw {
            modules: self.modules,
            classes: self.classes,
            funcs: self.funcs,
            type_refs_pos,
            type_refs,
            type_ids_pos,
            type_ids,
            func_refs_pos,
            func_refs,
            func_ids_pos,
            func_ids,
            global_refs_pos,
            global_refs,
            static_names_pos,
            static_names,
            prop_refs_pos,
            prop_refs,
            complete: self.complete,
            instructions: self.instructions,
            issues: self.issues,
        })
    }
}
