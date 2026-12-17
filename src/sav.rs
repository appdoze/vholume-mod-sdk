//! Pure-Rust, zero-unsafe Unreal Engine 5.4 GVAS (`.sav`) Save-Game Inspector for VHOLUME.
//!
//! Decodes UE5 GVAS v2/v3 headers (`FCustomVersion`, `FEngineVersion`, `SaveGameClassName`)
//! and UE 5.4 `FPropertyTypeName` tagged properties (scalars, strings, arrays, structs, and
//! `MapProperty` entries such as VHOLUME's `BestTimes` `Timespan` leaderboard records).

use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const GVAS_MAGIC: &[u8; 4] = b"GVAS";

#[derive(Debug, Clone, Serialize)]
pub struct GvasHeader {
    pub save_game_version: i32,
    pub package_version_ue4: i32,
    pub package_version_ue5: Option<i32>,
    pub engine_version: String,
    pub engine_branch: String,
    pub custom_version_count: usize,
    pub save_game_class: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GvasProperty {
    pub name: String,
    pub prop_type: String,
    pub size_bytes: usize,
    pub value: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct GvasSaveReport {
    pub file: String,
    pub size_bytes: usize,
    pub header: GvasHeader,
    pub properties: Vec<GvasProperty>,
    /// Quick summary map of top-level scalar/map values by property name.
    pub summary: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SaveFileSummary {
    pub filename: String,
    pub size_bytes: usize,
    pub is_gvas: bool,
    pub engine_version: Option<String>,
    pub save_game_class: Option<String>,
    pub property_count: usize,
    pub last_level_unlocked: Option<i64>,
    pub last_current_level: Option<String>,
    pub best_times_count: Option<usize>,
}

#[derive(Debug, Clone)]
struct PropTypeName {
    name: String,
    params: Vec<PropTypeName>,
}

impl PropTypeName {
    fn format_compact(&self) -> String {
        if self.params.is_empty() {
            self.name.clone()
        } else {
            let inner: Vec<String> = self.params.iter().map(Self::format_compact).collect();
            format!("{}<{}>", self.name, inner.join(", "))
        }
    }
}

struct Cur<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.pos + n > self.buf.len() {
            return Err(format!(
                "GVAS unexpected EOF reading {n} byte(s) at offset 0x{:X}",
                self.pos
            ));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, String> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn i32(&mut self) -> Result<i32, String> {
        let s = self.take(4)?;
        Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u32(&mut self) -> Result<u32, String> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn i64(&mut self) -> Result<i64, String> {
        let s = self.take(8)?;
        Ok(i64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn u64(&mut self) -> Result<u64, String> {
        let s = self.take(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn f32(&mut self) -> Result<f32, String> {
        Ok(f32::from_bits(self.u32()?))
    }

    fn f64(&mut self) -> Result<f64, String> {
        Ok(f64::from_bits(self.u64()?))
    }

    fn fstring(&mut self) -> Result<String, String> {
        let raw_len = self.i32()?;
        if raw_len == 0 {
            return Ok(String::new());
        }
        if raw_len > 0 {
            let n = raw_len as usize;
            if n > 1024 * 1024 {
                return Err(format!("GVAS FString length {n} exceeds limit at 0x{:X}", self.pos));
            }
            let bytes = self.take(n)?;
            let trimmed = bytes.strip_suffix(&[0]).unwrap_or(bytes);
            Ok(String::from_utf8_lossy(trimmed).into_owned())
        } else {
            let units = (-raw_len) as usize;
            if units > 512 * 1024 {
                return Err(format!(
                    "GVAS UTF-16 FString length {units} exceeds limit at 0x{:X}",
                    self.pos
                ));
            }
            let bytes = self.take(units * 2)?;
            let mut u16s = Vec::with_capacity(units);
            for chunk in bytes.as_chunks::<2>().0 {
                u16s.push(u16::from_le_bytes(*chunk));
            }
            if u16s.last() == Some(&0) {
                u16s.pop();
            }
            Ok(String::from_utf16_lossy(&u16s))
        }
    }

    fn read_prop_type_name(&mut self, depth: usize) -> Result<PropTypeName, String> {
        if depth > 16 {
            return Err("GVAS FPropertyTypeName nesting depth exceeded".into());
        }
        let name = self.fstring()?;
        let num_params = self.i32()?;
        if !(0..=64).contains(&num_params) {
            return Err(format!(
                "GVAS invalid FPropertyTypeName param count {num_params} for '{name}'"
            ));
        }
        let mut params = Vec::with_capacity(num_params as usize);
        for _ in 0..num_params {
            params.push(self.read_prop_type_name(depth + 1)?);
        }
        Ok(PropTypeName { name, params })
    }
}

/// Inspect a `.sav` file on disk as Unreal Engine 5.4 GVAS.
pub fn inspect_save_file(path: impl AsRef<Path>) -> Result<GvasSaveReport, String> {
    let p = path.as_ref();
    let bytes = fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?;
    let name = p
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string());
    parse_gvas_bytes(&name, &bytes)
}

/// Parse raw GVAS bytes into a structured `GvasSaveReport`.
pub fn parse_gvas_bytes(file_label: &str, bytes: &[u8]) -> Result<GvasSaveReport, String> {
    if bytes.len() < 32 || &bytes[0..4] != GVAS_MAGIC {
        return Err(format!("'{file_label}' is not a valid GVAS save file"));
    }
    let mut c = Cur::new(bytes);
    let _magic = c.take(4)?;
    let save_game_version = c.i32()?;
    let package_version_ue4 = c.i32()?;
    let package_version_ue5 = if save_game_version >= 3 {
        Some(c.i32()?)
    } else {
        None
    };

    let major = c.u16()?;
    let minor = c.u16()?;
    let patch = c.u16()?;
    let build = c.u32()?;
    let engine_branch = c.fstring()?;
    let engine_version = if build > 0 {
        format!("{major}.{minor}.{patch}-{build}")
    } else {
        format!("{major}.{minor}.{patch}")
    };

    let _custom_version_format = c.i32()?;
    let custom_count = c.i32()?;
    if !(0..=100_000).contains(&custom_count) {
        return Err(format!("invalid GVAS custom version count: {custom_count}"));
    }
    c.take((custom_count as usize) * 20)?; // 16-byte GUID + i32 version per entry

    let save_game_class = c.fstring()?;

    // UE 5.4+ (package_version_ue5 >= 1012) writes a leading boolean flag byte (0) before tagged properties.
    let uses_ue54_type_names = package_version_ue5.unwrap_or(0) >= 1012;
    if uses_ue54_type_names && c.remaining() > 0 && bytes[c.pos] == 0 {
        let _ = c.u8()?;
    }

    let header = GvasHeader {
        save_game_version,
        package_version_ue4,
        package_version_ue5,
        engine_version,
        engine_branch,
        custom_version_count: custom_count as usize,
        save_game_class,
    };

    let mut properties = Vec::new();
    let mut summary = BTreeMap::new();

    while c.remaining() >= 4 {
        let prop_name = match c.fstring() {
            Ok(s) => s,
            Err(_) => break,
        };
        if prop_name == "None" || prop_name.is_empty() {
            break;
        }

        let prop = if uses_ue54_type_names {
            read_ue54_property(&mut c, prop_name)?
        } else {
            read_legacy_property(&mut c, prop_name)?
        };

        summary.insert(prop.name.clone(), prop.value.clone());
        properties.push(prop);
    }

    Ok(GvasSaveReport {
        file: file_label.to_string(),
        size_bytes: bytes.len(),
        header,
        properties,
        summary,
    })
}

fn read_ue54_property(c: &mut Cur<'_>, name: String) -> Result<GvasProperty, String> {
    let type_name = c.read_prop_type_name(0)?;
    let size = c.i32()?;
    if size < 0 || (size as usize) > c.remaining() + 64 {
        return Err(format!(
            "GVAS property '{name}' has invalid size {size} at 0x{:X}",
            c.pos
        ));
    }
    let flags = c.u8()?;
    // EPropertyTagFlags:
    // 0x01 = HasArrayIndex (i32)
    // 0x02 = HasPropertyGuid (16 bytes)
    // 0x04 = HasPropertyExtensions (u8 + extension data)
    // 0x08 = HasBinaryOrNativeSerialize
    // 0x10 = BoolTrue
    if (flags & 0x01) != 0 {
        let _array_idx = c.i32()?;
    }
    if (flags & 0x02) != 0 {
        let _guid = c.take(16)?;
    }
    if (flags & 0x04) != 0 {
        let ext = c.u8()?;
        // OverridableInformation (0x02) adds 1 byte operation + optional guid; skip conservatively if unknown
        if (ext & 0x02) != 0 && c.remaining() > 0 {
            let _ = c.u8()?;
        }
    }

    let payload = c.take(size as usize)?;
    let value = decode_property_value(&type_name, flags, payload);

    Ok(GvasProperty {
        name,
        prop_type: type_name.format_compact(),
        size_bytes: size as usize,
        value,
    })
}

fn read_legacy_property(c: &mut Cur<'_>, name: String) -> Result<GvasProperty, String> {
    let raw_type = c.fstring()?;
    let size = c.i32()?;
    let _array_index = c.i32()?;
    let mut flags = 0u8;
    let mut params = Vec::new();
    match raw_type.as_str() {
        "BoolProperty" => {
            let b = c.u8()?;
            if b != 0 {
                flags |= 0x10;
            }
            let has_guid = c.u8()?;
            if has_guid != 0 {
                let _ = c.take(16)?;
            }
        }
        "StructProperty" => {
            let sname = c.fstring()?;
            let _sguid = c.take(16)?;
            let has_guid = c.u8()?;
            if has_guid != 0 {
                let _ = c.take(16)?;
            }
            params.push(PropTypeName {
                name: sname,
                params: Vec::new(),
            });
        }
        "ArrayProperty" | "SetProperty" => {
            let inner = c.fstring()?;
            let has_guid = c.u8()?;
            if has_guid != 0 {
                let _ = c.take(16)?;
            }
            params.push(PropTypeName {
                name: inner,
                params: Vec::new(),
            });
        }
        "MapProperty" => {
            let kt = c.fstring()?;
            let vt = c.fstring()?;
            let has_guid = c.u8()?;
            if has_guid != 0 {
                let _ = c.take(16)?;
            }
            params.push(PropTypeName {
                name: kt,
                params: Vec::new(),
            });
            params.push(PropTypeName {
                name: vt,
                params: Vec::new(),
            });
        }
        "ByteProperty" | "EnumProperty" => {
            let ename = c.fstring()?;
            let has_guid = c.u8()?;
            if has_guid != 0 {
                let _ = c.take(16)?;
            }
            params.push(PropTypeName {
                name: ename,
                params: Vec::new(),
            });
        }
        _ => {
            let has_guid = c.u8()?;
            if has_guid != 0 {
                let _ = c.take(16)?;
            }
        }
    }

    if size < 0 || (size as usize) > c.remaining() {
        return Err(format!("GVAS legacy property '{name}' has invalid size {size}"));
    }
    let payload = c.take(size as usize)?;
    let tname = PropTypeName {
        name: raw_type,
        params,
    };
    let value = decode_property_value(&tname, flags, payload);
    Ok(GvasProperty {
        name,
        prop_type: tname.format_compact(),
        size_bytes: size as usize,
        value,
    })
}

fn decode_property_value(type_name: &PropTypeName, flags: u8, payload: &[u8]) -> Value {
    let mut c = Cur::new(payload);
    match type_name.name.as_str() {
        "BoolProperty" => Value::Bool((flags & 0x10) != 0),
        "IntProperty" => c.i32().map(|v| json!(v)).unwrap_or(Value::Null),
        "UInt32Property" => c.u32().map(|v| json!(v)).unwrap_or(Value::Null),
        "Int64Property" => c.i64().map(|v| json!(v)).unwrap_or(Value::Null),
        "UInt64Property" => c.u64().map(|v| json!(v)).unwrap_or(Value::Null),
        "FloatProperty" => c
            .f32()
            .ok()
            .and_then(|v| serde_json::Number::from_f64(v as f64))
            .map(Value::Number)
            .unwrap_or(Value::Null),
        "DoubleProperty" => c
            .f64()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        "ByteProperty" => {
            if payload.len() == 1 {
                json!(payload[0])
            } else {
                c.fstring().map(Value::String).unwrap_or(Value::Null)
            }
        }
        "StrProperty" | "NameProperty" | "EnumProperty" => {
            c.fstring().map(Value::String).unwrap_or(Value::Null)
        }
        "StructProperty" => decode_struct_value(type_name.params.first(), payload),
        "ArrayProperty" => decode_array_value(type_name.params.first(), payload),
        "MapProperty" => decode_map_value(
            type_name.params.first(),
            type_name.params.get(1),
            payload,
        ),
        _ => json!({ "raw_bytes": payload.len() }),
    }
}

fn decode_struct_value(struct_type: Option<&PropTypeName>, payload: &[u8]) -> Value {
    let mut c = Cur::new(payload);
    match struct_type.map(|t| t.name.as_str()) {
        Some("Timespan") if payload.len() == 8 => {
            let ticks = c.i64().unwrap_or(0);
            let secs = (ticks as f64) / 10_000_000.0;
            json!({ "ticks": ticks, "seconds": (secs * 1000.0).round() / 1000.0 })
        }
        Some("DateTime") if payload.len() == 8 => {
            let ticks = c.i64().unwrap_or(0);
            json!({ "ticks": ticks })
        }
        Some("Vector") if payload.len() == 24 => {
            let x = c.f64().unwrap_or(0.0);
            let y = c.f64().unwrap_or(0.0);
            let z = c.f64().unwrap_or(0.0);
            json!({ "x": x, "y": y, "z": z })
        }
        Some("Rotator") if payload.len() == 24 => {
            let pitch = c.f64().unwrap_or(0.0);
            let yaw = c.f64().unwrap_or(0.0);
            let roll = c.f64().unwrap_or(0.0);
            json!({ "pitch": pitch, "yaw": yaw, "roll": roll })
        }
        Some("Guid") if payload.len() == 16 => {
            let hex: String = payload.iter().map(|b| format!("{b:02x}")).collect();
            json!(hex)
        }
        _ => json!({ "raw_bytes": payload.len() }),
    }
}

fn decode_array_value(elem_type: Option<&PropTypeName>, payload: &[u8]) -> Value {
    let mut c = Cur::new(payload);
    let Ok(count) = c.i32() else {
        return json!({ "raw_bytes": payload.len() });
    };
    if !(0..=100_000).contains(&count) {
        return json!({ "raw_bytes": payload.len() });
    }
    let Some(et) = elem_type else {
        return json!({ "count": count, "raw_bytes": payload.len() });
    };
    let mut out = Vec::with_capacity((count as usize).min(256));
    for _ in 0..count {
        let item = match et.name.as_str() {
            "StrProperty" | "NameProperty" => c.fstring().ok().map(Value::String),
            "IntProperty" => c.i32().ok().map(|v| json!(v)),
            "Int64Property" => c.i64().ok().map(|v| json!(v)),
            "FloatProperty" => c
                .f32()
                .ok()
                .and_then(|v| serde_json::Number::from_f64(v as f64))
                .map(Value::Number),
            "DoubleProperty" => c
                .f64()
                .ok()
                .and_then(serde_json::Number::from_f64)
                .map(Value::Number),
            "BoolProperty" => c.u8().ok().map(|v| Value::Bool(v != 0)),
            "ByteProperty" => c.u8().ok().map(|v| json!(v)),
            _ => return json!({ "count": count, "element_type": et.format_compact(), "raw_bytes": payload.len() }),
        };
        let Some(v) = item else {
            return json!({ "count": count, "element_type": et.format_compact(), "raw_bytes": payload.len() });
        };
        out.push(v);
    }
    Value::Array(out)
}

fn decode_map_value(
    key_type: Option<&PropTypeName>,
    val_type: Option<&PropTypeName>,
    payload: &[u8],
) -> Value {
    let mut c = Cur::new(payload);
    let Ok(removed) = c.i32() else {
        return json!({ "raw_bytes": payload.len() });
    };
    if removed != 0 {
        return json!({ "removed_keys": removed, "raw_bytes": payload.len() });
    }
    let Ok(count) = c.i32() else {
        return json!({ "raw_bytes": payload.len() });
    };
    if !(0..=100_000).contains(&count) {
        return json!({ "raw_bytes": payload.len() });
    }
    let (Some(kt), Some(vt)) = (key_type, val_type) else {
        return json!({ "count": count, "raw_bytes": payload.len() });
    };

    let mut map = Map::new();
    for _ in 0..count {
        let key_str = match kt.name.as_str() {
            "NameProperty" | "StrProperty" => match c.fstring() {
                Ok(s) => s,
                Err(_) => return json!({ "count": count, "raw_bytes": payload.len() }),
            },
            "IntProperty" => match c.i32() {
                Ok(n) => n.to_string(),
                Err(_) => return json!({ "count": count, "raw_bytes": payload.len() }),
            },
            _ => {
                return json!({
                    "count": count,
                    "key_type": kt.format_compact(),
                    "value_type": vt.format_compact(),
                    "raw_bytes": payload.len()
                })
            }
        };

        let val_json = match vt.name.as_str() {
            "IntProperty" => c.i32().ok().map(|v| json!(v)),
            "Int64Property" => c.i64().ok().map(|v| json!(v)),
            "BoolProperty" => c.u8().ok().map(|v| Value::Bool(v != 0)),
            "FloatProperty" => c
                .f32()
                .ok()
                .and_then(|v| serde_json::Number::from_f64(v as f64))
                .map(Value::Number),
            "DoubleProperty" => c
                .f64()
                .ok()
                .and_then(serde_json::Number::from_f64)
                .map(Value::Number),
            "StrProperty" | "NameProperty" => c.fstring().ok().map(Value::String),
            "StructProperty" => match vt.params.first().map(|t| t.name.as_str()) {
                Some("Timespan") => c.i64().ok().map(|ticks| {
                    let secs = (ticks as f64) / 10_000_000.0;
                    json!({ "ticks": ticks, "seconds": (secs * 1000.0).round() / 1000.0 })
                }),
                Some("DateTime") => c.i64().ok().map(|ticks| json!({ "ticks": ticks })),
                _ => None,
            },
            _ => None,
        };

        let Some(vj) = val_json else {
            return json!({
                "count": count,
                "key_type": kt.format_compact(),
                "value_type": vt.format_compact(),
                "raw_bytes": payload.len()
            });
        };
        map.insert(key_str, vj);
    }

    Value::Object(map)
}

/// List and summarize all `.sav` files in a VHOLUME `SaveGames` directory.
pub fn list_saves(save_dir: &Path) -> Result<Vec<SaveFileSummary>, String> {
    if !save_dir.exists() {
        return Ok(Vec::new());
    }
    let mut entries: Vec<SaveFileSummary> = Vec::new();
    for entry in fs::read_dir(save_dir).map_err(|e| format!("read {}: {e}", save_dir.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_sav = path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("sav"));
        if !is_sav {
            continue;
        }
        let filename = entry.file_name().to_string_lossy().into_owned();
        let size_bytes = entry.metadata().map(|m| m.len() as usize).unwrap_or(0);
        match inspect_save_file(&path) {
            Ok(rep) => {
                let last_level_unlocked = rep
                    .summary
                    .get("LastLevelUnlocked")
                    .and_then(Value::as_i64);
                let last_current_level = rep
                    .summary
                    .get("LastCurrentLevel")
                    .and_then(Value::as_str)
                    .map(String::from);
                let best_times_count = rep
                    .summary
                    .get("BestTimes")
                    .and_then(Value::as_object)
                    .map(|m| m.len());
                entries.push(SaveFileSummary {
                    filename,
                    size_bytes,
                    is_gvas: true,
                    engine_version: Some(rep.header.engine_version),
                    save_game_class: Some(rep.header.save_game_class),
                    property_count: rep.properties.len(),
                    last_level_unlocked,
                    last_current_level,
                    best_times_count,
                });
            }
            Err(_) => {
                entries.push(SaveFileSummary {
                    filename,
                    size_bytes,
                    is_gvas: false,
                    engine_version: None,
                    save_game_class: None,
                    property_count: 0,
                    last_level_unlocked: None,
                    last_current_level: None,
                    best_times_count: None,
                });
            }
        }
    }
    entries.sort_by(|a, b| a.filename.cmp(&b.filename));
    Ok(entries)
}
