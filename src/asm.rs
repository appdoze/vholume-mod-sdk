use crate::cache::{decode_hex, is_branch, Cache, OPCODE_WORDS};
use std::collections::HashMap;

/// Typed downward-growing stack slot handles (prevents overlap crashes by construction!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotBool(pub u16);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotI32(pub u16);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotF64(pub u16);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotPtr(pub u16);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotFName(pub u16);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotFKey(pub u16);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotFVec(pub u16);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotFRot(pub u16);

#[derive(Debug, Clone)]
pub enum KeySpec<'a> {
    /// Key already present in `staticNames` (e.g. `"SpaceBar"`, `"W"`, `"A"`, `"S"`, `"D"`, `"LeftShift"`, `"LeftControl"`, `"E"`, `"F"`, `"Tab"`).
    Static(&'a str),
    /// Key constructed via `FName(FString)` from a `globalRefs` string literal (e.g. `"F1"`, `"F2"`, `"F3"`).
    Literal(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MovementMode {
    None = 0,
    Walking = 1,
    NavWalking = 2,
    Falling = 3,
    Swimming = 4,
    Flying = 5,
    Custom = 6,
}

#[derive(Debug, Clone)]
enum Item {
    Bytes(Vec<u8>),
    Branch { op: u8, target: String, pc: usize },
}

/// High-level, crash-safe AngelScript VM assembler with automatic downward stack allocation,
/// label resolution, symbol resolution, and verified VHOLUME gameplay primitives.
pub struct VmAsm<'a> {
    cache: &'a Cache,
    base_word: usize,
    cur_word: usize,
    top_slot: u16,
    items: Vec<Item>,
    labels: HashMap<String, usize>,
    err: Option<String>,
    // Lazily allocated shared scratch slots for key checks / helpers
    scratch_fname: Option<SlotFName>,
    scratch_fkey: Option<SlotFKey>,
    scratch_b1: Option<SlotBool>,
    scratch_b2: Option<SlotBool>,
}

impl<'a> VmAsm<'a> {
    pub fn new(cache: &'a Cache, base_word: usize, existing_var_space: i32) -> Self {
        let top = existing_var_space.max(0) as u16;
        Self {
            cache,
            base_word,
            cur_word: base_word,
            top_slot: top,
            items: Vec::new(),
            labels: HashMap::new(),
            err: None,
            scratch_fname: None,
            scratch_fkey: None,
            scratch_b1: None,
            scratch_b2: None,
        }
    }

    /// Downward-growing AngelScript stack allocator:
    /// reserves `words` slots above `top_slot`, aligned cleanly, and returns the highest slot `N`
    /// so `PSF N` addresses `[fp - N*4 .. fp - (N - words)*4)` with ZERO overlap!
    fn alloc_raw(&mut self, words: u16, align: u16) -> u16 {
        let mut start = self.top_slot + 1;
        if align > 1 {
            let rem = (start + words - 1) % align;
            if rem != 0 {
                start += align - rem;
            }
        }
        let high = start + words - 1;
        self.top_slot = high;
        high
    }

    pub fn alloc_bool(&mut self) -> SlotBool { SlotBool(self.alloc_raw(1, 1)) }
    pub fn alloc_i32(&mut self) -> SlotI32 { SlotI32(self.alloc_raw(1, 1)) }
    pub fn alloc_f64(&mut self) -> SlotF64 { SlotF64(self.alloc_raw(2, 2)) }
    pub fn alloc_ptr(&mut self) -> SlotPtr { SlotPtr(self.alloc_raw(2, 2)) }
    pub fn alloc_fname(&mut self) -> SlotFName { SlotFName(self.alloc_raw(2, 2)) }
    /// Allocates 8 words (32 bytes) for UE `FKey` (24 bytes actual) — extra safety margin.
    pub fn alloc_fkey(&mut self) -> SlotFKey { SlotFKey(self.alloc_raw(8, 2)) }
    /// Allocates 8 words (32 bytes) for UE `FVector` (24 bytes actual).
    pub fn alloc_fvec(&mut self) -> SlotFVec { SlotFVec(self.alloc_raw(8, 2)) }
    /// Allocates 8 words (32 bytes) for UE `FRotator` (24 bytes actual).
    pub fn alloc_frot(&mut self) -> SlotFRot { SlotFRot(self.alloc_raw(8, 2)) }

    pub fn required_var_space(&self) -> i32 {
        (self.top_slot as i32) + 2
    }

    pub fn required_stack_needed(&self, existing_stack_needed: i32) -> i32 {
        existing_stack_needed.max((self.top_slot as i32) + 32)
    }

    pub fn words_emitted(&self) -> usize {
        self.cur_word - self.base_word
    }

    fn set_err(&mut self, msg: String) {
        if self.err.is_none() {
            self.err = Some(msg);
        }
    }

    fn push_raw(&mut self, bytes: Vec<u8>) {
        debug_assert!(bytes.len().is_multiple_of(4));
        self.cur_word += bytes.len() / 4;
        self.items.push(Item::Bytes(bytes));
    }

    pub fn emit_w1(&mut self, op: u8, s16: u16) -> &mut Self {
        let mut b = Vec::with_capacity(4);
        b.push(op);
        b.push(0);
        b.extend_from_slice(&s16.to_le_bytes());
        self.push_raw(b);
        self
    }

    pub fn emit_w2(&mut self, op: u8, s16: u16, arg: i32) -> &mut Self {
        let mut b = Vec::with_capacity(8);
        b.push(op);
        b.push(0);
        b.extend_from_slice(&s16.to_le_bytes());
        b.extend_from_slice(&arg.to_le_bytes());
        self.push_raw(b);
        self
    }

    pub fn emit_w3(&mut self, op: u8, s16: u16, u64v: u64) -> &mut Self {
        let mut b = Vec::with_capacity(12);
        b.push(op);
        b.push(0);
        b.extend_from_slice(&s16.to_le_bytes());
        b.extend_from_slice(&u64v.to_le_bytes());
        self.push_raw(b);
        self
    }

    pub fn label(&mut self, name: &str) -> &mut Self {
        self.labels.insert(name.to_string(), self.cur_word);
        self
    }

    fn emit_branch(&mut self, op: u8, target: &str) -> &mut Self {
        let pc = self.cur_word;
        self.cur_word += 2;
        self.items.push(Item::Branch {
            op,
            target: target.to_string(),
            pc,
        });
        self
    }

    pub fn jmp(&mut self, target: &str) -> &mut Self { self.emit_branch(0x0B, target) }
    pub fn jz(&mut self, target: &str) -> &mut Self { self.emit_branch(0x0C, target) }
    pub fn jnz(&mut self, target: &str) -> &mut Self { self.emit_branch(0x0D, target) }
    pub fn jlow_z(&mut self, target: &str) -> &mut Self { self.emit_branch(0xBB, target) }
    pub fn jlow_nz(&mut self, target: &str) -> &mut Self { self.emit_branch(0xBC, target) }

    // Low-level core VM instructions
    pub fn psh_vptr(&mut self, slot: u16) -> &mut Self { self.emit_w1(0x30, slot) }
    pub fn psf(&mut self, slot: u16) -> &mut Self { self.emit_w1(0x04, slot) }
    pub fn rds_ptr(&mut self) -> &mut Self { self.emit_w1(0x31, 0) }
    pub fn swap_ptr(&mut self) -> &mut Self { self.emit_w1(0x05, 0) }
    pub fn store4(&mut self) -> &mut Self { self.emit_w1(0x3B, 0) }
    pub fn psh_rptr0(&mut self) -> &mut Self { self.emit_w1(0x3A, 0) }
    pub fn psh_v4(&mut self, slot: u16) -> &mut Self { self.emit_w1(0x03, slot) }
    pub fn psh_v8(&mut self, slot: u16) -> &mut Self { self.emit_w1(0xB3, slot) }
    pub fn psh_c4(&mut self, val: i32) -> &mut Self { self.emit_w2(0x02, 0, val) }
    pub fn psh_c8(&mut self, val: f64) -> &mut Self { self.emit_w3(0x2F, 0, val.to_bits()) }
    pub fn set_v1(&mut self, slot: u16, val: u8) -> &mut Self { self.emit_w2(0x8E, slot, val as i32) }
    pub fn set_v4(&mut self, slot: u16, val: i32) -> &mut Self { self.emit_w2(0x4D, slot, val) }
    pub fn set_v8(&mut self, slot: u16, val: f64) -> &mut Self { self.emit_w3(0x4E, slot, val.to_bits()) }
    pub fn cpy_v_to_r4(&mut self, slot: u16) -> &mut Self { self.emit_w1(0x52, slot) }
    pub fn cpy_r_to_v4(&mut self, slot: u16) -> &mut Self { self.emit_w1(0x55, slot) }
    pub fn cpy_r_to_v8(&mut self, slot: u16) -> &mut Self { self.emit_w1(0x56, slot) }
    pub fn cmp_v1(&mut self, slot: u16) -> &mut Self { self.emit_w1(0xD1, slot) }
    pub fn not_v1(&mut self, slot: u16) -> &mut Self { self.emit_w1(0x06, slot) }
    pub fn rdr1(&mut self, slot: u16) -> &mut Self { self.emit_w1(0x5C, slot) }
    pub fn rdr8(&mut self, slot: u16) -> &mut Self { self.emit_w1(0x5F, slot) }
    pub fn wrtv1(&mut self, slot: u16) -> &mut Self { self.emit_w1(0x58, slot) }
    pub fn wrtv4(&mut self, slot: u16) -> &mut Self { self.emit_w1(0x5A, slot) }
    pub fn wrtv8(&mut self, slot: u16) -> &mut Self { self.emit_w1(0x5B, slot) }
    pub fn free_ptr(&mut self, slot: SlotPtr) -> &mut Self { self.emit_w1(0x43, slot.0) }
    pub fn release_ptr(&mut self, slot: SlotPtr) -> &mut Self { self.emit_w1(0x4A, slot.0) }
    pub fn itob(&mut self, dst: SlotI32, src: SlotBool) -> &mut Self { self.emit_w2(0x69, dst.0, src.0 as i32) }
    pub fn cmp_i(&mut self, slot: SlotI32, imm: i32) -> &mut Self { self.emit_w2(0x36, slot.0, imm) }
    pub fn suspend(&mut self) -> &mut Self { self.emit_w1(0x3F, 0) }
    pub fn ret(&mut self, arg_words: u16) -> &mut Self { self.emit_w1(0x0A, arg_words) }

    pub fn mul_f64(&mut self, dst_and_lhs: SlotF64, rhs: SlotF64) -> &mut Self {
        let arg = ((rhs.0 as i32) << 16) | (dst_and_lhs.0 as i32);
        self.emit_w2(0x7F, dst_and_lhs.0, arg)
    }

    pub fn load_obj(&mut self, off: u16, class_or_tid: &str) -> &mut Self {
        match self.cache.syms.resolve_type_id(class_or_tid) {
            Ok(tid) => self.emit_w2(0xB2, off, tid),
            Err(e) => { self.set_err(e); self }
        }
    }

    pub fn add_si(&mut self, off: u16, class_or_tid: &str) -> &mut Self {
        match self.cache.syms.resolve_type_id(class_or_tid) {
            Ok(tid) => self.emit_w2(0x4F, off, tid),
            Err(e) => { self.set_err(e); self }
        }
    }

    pub fn psh_gptr(&mut self, global: &str) -> &mut Self {
        match self.cache.syms.resolve_global_ptr(global) {
            Ok(ptr) => self.emit_w3(0x01, 0, ptr),
            Err(e) => { self.set_err(e); self }
        }
    }

    pub fn pga(&mut self, global_or_str: &str) -> &mut Self {
        match self.cache.syms.resolve_global_ptr(global_or_str) {
            Ok(ptr) => self.emit_w3(0x62, 0, ptr),
            Err(e) => { self.set_err(e); self }
        }
    }

    pub fn psh_static_name_idx(&mut self, name: &str) -> &mut Self {
        match self.cache.syms.resolve_static_name(name) {
            Ok(idx) => self.psh_c4(idx),
            Err(e) => { self.set_err(e); self }
        }
    }

    pub fn call_sys(&mut self, symbol: &str) -> &mut Self {
        match self.cache.syms.resolve_func_ptr(symbol) {
            Ok(ptr) => self.emit_w3(0x3D, 0, ptr),
            Err(e) => { self.set_err(e); self }
        }
    }

    pub fn call_bnd(&mut self, symbol: &str) -> &mut Self {
        match self.cache.syms.resolve_func_id(symbol) {
            Ok(fid) => self.emit_w2(0x8B, 0, fid),
            Err(e) => { self.set_err(e); self }
        }
    }

    pub fn call_script(&mut self, symbol: &str) -> &mut Self {
        match self.cache.syms.resolve_func_id(symbol) {
            Ok(fid) => self.emit_w2(0x09, 0, fid),
            Err(e) => { self.set_err(e); self }
        }
    }

    // -------------------------------------------------------------------------
    // High-Level Battle-Tested VHOLUME Gameplay Primitives
    // -------------------------------------------------------------------------

    fn ensure_scratch(&mut self) -> (SlotFName, SlotFKey, SlotBool, SlotBool) {
        let fnm = *self.scratch_fname.get_or_insert(SlotFName(0));
        let fnm = if fnm.0 == 0 {
            let s = self.alloc_fname();
            self.scratch_fname = Some(s);
            s
        } else { fnm };
        let fk = match self.scratch_fkey {
            Some(s) => s,
            None => { let s = self.alloc_fkey(); self.scratch_fkey = Some(s); s }
        };
        let b1 = match self.scratch_b1 {
            Some(s) => s,
            None => { let s = self.alloc_bool(); self.scratch_b1 = Some(s); s }
        };
        let b2 = match self.scratch_b2 {
            Some(s) => s,
            None => { let s = self.alloc_bool(); self.scratch_b2 = Some(s); s }
        };
        (fnm, fk, b1, b2)
    }

    /// Resolve the canonical `::IsValid(UObject)` non-const pointer from the cache.
    fn is_valid_uobject_ptr(&self) -> Result<u64, String> {
        let list = self
            .cache
            .syms
            .func_ptrs_by_name
            .get("::IsValid(UObject)")
            .ok_or("::IsValid(UObject) not found in funcRefs")?;
        // Match the non-const overload (c1 == false) used by vanilla & TimeControl
        for &ptr in list {
            if let Some(fr) = self.cache.func_refs.iter().find(|f| f.ptr == ptr) {
                if !fr.c1 {
                    return Ok(ptr);
                }
            }
        }
        Ok(list[0])
    }

    /// Guard that `this` (`ANewParkourCharacter`) is locally controlled; jumps to `skip_lbl` otherwise.
    pub fn guard_local_player(&mut self, skip_lbl: &str) -> &mut Self {
        let (_, _, b1, _) = self.ensure_scratch();
        self.psh_vptr(0)
            .call_sys("APawn::IsLocallyControlled")
            .cpy_r_to_v4(b1.0)
            .cmp_v1(b1.0)
            .jlow_z(skip_lbl)
    }

    /// Acquire local `APlayerController*` into `pc_slot` and verify `IsValid(pc)`; jumps to `fail_lbl` if invalid.
    /// Caller MUST call `asm.release_ptr(pc_slot)` before returning!
    pub fn acquire_player_controller(&mut self, pc_slot: SlotPtr, fail_lbl: &str) -> &mut Self {
        let (_, _, b1, _) = self.ensure_scratch();
        let is_valid = match self.is_valid_uobject_ptr() {
            Ok(p) => p,
            Err(e) => { self.set_err(e); return self; }
        };
        self.psh_c4(0)
            .psh_gptr("__WorldContext")
            .call_sys("Gameplay::GetPlayerController")
            .free_ptr(pc_slot)
            .psh_vptr(pc_slot.0)
            .emit_w3(0x3D, 0, is_valid)
            .cpy_r_to_v4(b1.0)
            .cmp_v1(b1.0)
            .jlow_z(fail_lbl)
    }

    /// Query `pc.IsInputKeyDown(key)` into `dst`, automatically constructing and destroying `FKey`.
    pub fn is_key_down(&mut self, pc: SlotPtr, key: KeySpec<'_>, dst: SlotBool) -> &mut Self {
        let (fnm, fk, _, _) = self.ensure_scratch();
        match key {
            KeySpec::Static(name) => {
                self.psh_static_name_idx(name)
                    .call_sys("::__STATIC_NAME")
                    .store4()
                    .psf(fk.0)
                    .swap_ptr()
                    .call_sys("FName::opImplConv");
            }
            KeySpec::Literal(lit) => {
                self.pga(lit)
                    .psf(fnm.0)
                    .call_sys("FName::$beh0(FString)")
                    .psf(fk.0)
                    .psf(fnm.0)
                    .call_sys("FName::opImplConv");
            }
        }
        self.psf(fk.0)
            .psh_vptr(pc.0)
            .call_sys("APlayerController::IsInputKeyDown")
            .cpy_r_to_v4(dst.0)
            .psf(fk.0)
            .call_sys("FKey::$beh2")
    }

    /// Read a 1-byte bool at `off` on `ANewParkourCharacter` (`this`) into `dst`.
    pub fn read_char_bool(&mut self, off: u16, dst: SlotBool) -> &mut Self {
        self.set_v4(dst.0, 0)
            .load_obj(off, "ANewParkourCharacter")
            .rdr1(dst.0)
    }

    /// Write a 1-byte bool `src` into `off` on `ANewParkourCharacter` (`this`).
    pub fn write_char_bool(&mut self, off: u16, src: SlotBool) -> &mut Self {
        self.load_obj(off, "ANewParkourCharacter")
            .wrtv1(src.0)
    }

    /// Rising-edge keybind toggle storing `prev` at `prev_off` and `enabled` at `state_off`
    /// on `ANewParkourCharacter` (e.g., inside the unused zero-init block `0x0870..=0x0877`).
    /// Jumps to `not_toggled_lbl` if key was NOT newly pressed this frame; otherwise flips `state_off`
    /// and leaves the new enabled state (`0` or `1`) in `out_new_state`.
    pub fn rising_edge_toggle(
        &mut self,
        pc: SlotPtr,
        key: KeySpec<'_>,
        prev_off: u16,
        state_off: u16,
        out_new_state: SlotBool,
        not_toggled_lbl: &str,
    ) -> &mut Self {
        let (_, _, b_down, b_prev) = self.ensure_scratch();
        self.is_key_down(pc, key, b_down)
            .read_char_bool(prev_off, b_prev)
            .write_char_bool(prev_off, b_down)
            .cmp_v1(b_down.0)
            .jlow_z(not_toggled_lbl)
            .cmp_v1(b_prev.0)
            .jlow_nz(not_toggled_lbl)
            .read_char_bool(state_off, out_new_state)
            .not_v1(out_new_state.0)
            .write_char_bool(state_off, out_new_state)
    }

    /// Call `this.CharacterMovement.SetMovementMode(mode, 0)`.
    pub fn set_movement_mode(&mut self, mode: MovementMode) -> &mut Self {
        let (_, _, b_mode, b_custom) = self.ensure_scratch();
        self.set_v1(b_custom.0, 0)
            .psh_v4(b_custom.0)
            .set_v1(b_mode.0, mode as u8)
            .psh_v4(b_mode.0)
            .psh_vptr(0)
            .add_si(0x0320, "ACharacter")
            .rds_ptr()
            .call_sys("UCharacterMovementComponent::SetMovementMode")
    }

    /// Construct `FVector(x, y, z)` in `dst`.
    pub fn vec_make(&mut self, dst: SlotFVec, x: f64, y: f64, z: f64) -> &mut Self {
        self.psh_c8(z)
            .psh_c8(y)
            .psh_c8(x)
            .psf(dst.0)
            .call_sys("FVector::$beh0(p81,p81,p81)")
    }

    /// `dst = src` (`FVector::opAssign`, 2-pointer ABI).
    pub fn vec_assign(&mut self, src: SlotFVec, dst: SlotFVec) -> &mut Self {
        self.psf(src.0)
            .psf(dst.0)
            .call_sys("FVector::opAssign(FVector)")
    }

    /// `dst = lhs + rhs` (`FVector::opAdd`, 3-pointer ABI — `dst` must not alias `lhs`/`rhs`).
    pub fn vec_add(&mut self, lhs: SlotFVec, rhs: SlotFVec, dst: SlotFVec) -> &mut Self {
        self.psf(rhs.0)
            .psf(dst.0)
            .psf(lhs.0)
            .call_sys("FVector::opAdd(FVector)")
    }

    /// `dst = lhs - rhs` (`FVector::opSub`, 3-pointer ABI — `dst` must not alias `lhs`/`rhs`).
    pub fn vec_sub(&mut self, lhs: SlotFVec, rhs: SlotFVec, dst: SlotFVec) -> &mut Self {
        self.psf(rhs.0)
            .psf(dst.0)
            .psf(lhs.0)
            .call_sys("FVector::opSub(FVector)")
    }

    /// `dst = vec * scale` (`FVector::opMul(f64)`).
    pub fn vec_mul_f64(&mut self, vec: SlotFVec, scale: SlotF64, dst: SlotFVec) -> &mut Self {
        self.psh_v8(scale.0)
            .psf(dst.0)
            .psf(vec.0)
            .call_sys("FVector::opMul(p81)")
    }

    /// Assign `vec` to `this.CharacterMovement.Velocity`.
    pub fn set_character_velocity(&mut self, vec: SlotFVec) -> &mut Self {
        self.psf(vec.0)
            .psh_vptr(0)
            .add_si(0x0320, "ACharacter")
            .rds_ptr()
            .add_si(0x00B8, "UMovementComponent")
            .call_sys("FVector::opAssign(FVector)")
    }

    /// Call `this.LaunchCharacter(FVector(x, y, z), xy_override, z_override)`.
    pub fn launch_character(
        &mut self,
        vec_scratch: SlotFVec,
        x: f64,
        y: f64,
        z: f64,
        xy_override: bool,
        z_override: bool,
    ) -> &mut Self {
        let (_, _, b_z, b_xy) = self.ensure_scratch();
        self.vec_make(vec_scratch, x, y, z)
            .set_v1(b_z.0, u8::from(z_override))
            .psh_v4(b_z.0)
            .set_v1(b_xy.0, u8::from(xy_override))
            .psh_v4(b_xy.0)
            .psf(vec_scratch.0)
            .psh_vptr(0)
            .call_sys("ACharacter::LaunchCharacter")
    }

    /// Query `this.CharacterMovement.IsFalling()` into `dst`.
    pub fn is_falling(&mut self, dst: SlotBool) -> &mut Self {
        self.psh_vptr(0)
            .add_si(0x0320, "ACharacter")
            .rds_ptr()
            .call_sys("UNavMovementComponent::IsFalling")
            .cpy_r_to_v4(dst.0)
    }

    pub fn get_actor_location(&mut self, dst: SlotFVec) -> &mut Self {
        self.psf(dst.0).psh_vptr(0).call_sys("AActor::GetActorLocation")
    }

    pub fn set_actor_location(&mut self, src: SlotFVec) -> &mut Self {
        self.psf(src.0).psh_vptr(0).call_sys("AActor::SetActorLocation(FVector)")
    }

    pub fn get_control_forward(&mut self, rot_scratch: SlotFRot, dst: SlotFVec) -> &mut Self {
        self.psf(rot_scratch.0)
            .psh_vptr(0)
            .call_sys("APawn::GetControlRotation")
            .psf(dst.0)
            .psf(rot_scratch.0)
            .call_sys("FRotator::GetForwardVector")
    }

    pub fn get_actor_right(&mut self, dst: SlotFVec) -> &mut Self {
        self.psf(dst.0).psh_vptr(0).call_sys("AActor::GetActorRightVector")
    }

    pub fn get_world_delta_seconds(&mut self, dst: SlotF64) -> &mut Self {
        self.psh_gptr("__WorldContext")
            .call_sys("Gameplay::GetWorldDeltaSeconds")
            .cpy_r_to_v8(dst.0)
    }

    pub fn play_jump_sound(&mut self, parkour_mode: u8) -> &mut Self {
        let (_, _, b1, _) = self.ensure_scratch();
        self.set_v1(b1.0, parkour_mode)
            .psh_v4(b1.0)
            .psh_vptr(0)
            .call_bnd("ANewParkourCharacter::PlayJumpSound")
    }

    /// Assemble symbolic text lines directly into this builder (labels, mnemonics, symbols, `@StaticName`, `"GlobalStr"`).
    pub fn emit_text(&mut self, script: &str) -> Result<&mut Self, String> {
        let script = script.trim_start_matches('\u{feff}');
        for (line_idx, raw_line) in script.lines().enumerate() {
            let line_no = line_idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let rest = if let Some((lbl, after)) = trimmed.split_once(':') {
                if !lbl.contains(char::is_whitespace) && !lbl.contains('"') {
                    self.label(lbl.trim());
                    after.trim()
                } else {
                    trimmed
                }
            } else {
                trimmed
            };
            if rest.is_empty() || rest.starts_with("//") || rest.starts_with('#') || rest.starts_with(';') {
                continue;
            }
            let toks = tokenize_asm_line(rest);
            if toks.is_empty() {
                continue;
            }
            let mn = toks[0].as_str();
            if mn.eq_ignore_ascii_case("RAW") {
                let hex = toks.get(1).ok_or_else(|| format!("line {line_no}: RAW needs hex"))?;
                let b = decode_hex(hex)?;
                if b.len() % 4 != 0 {
                    return Err(format!("line {line_no}: RAW hex must be 4-byte aligned"));
                }
                self.push_raw(b);
                continue;
            }
            if mn.eq_ignore_ascii_case("GUARD_LOCAL_PLAYER") {
                let lbl = toks
                    .get(1)
                    .ok_or_else(|| format!("line {line_no}: GUARD_LOCAL_PLAYER needs <label>"))?;
                self.guard_local_player(lbl);
                continue;
            }
            if mn.eq_ignore_ascii_case("SET_MOVEMENT_MODE") {
                let mode_str = toks
                    .get(1)
                    .ok_or_else(|| format!("line {line_no}: SET_MOVEMENT_MODE needs <mode>"))?;
                let mode = match mode_str.to_ascii_lowercase().as_str() {
                    "none" | "0" => MovementMode::None,
                    "walking" | "1" => MovementMode::Walking,
                    "navwalking" | "2" => MovementMode::NavWalking,
                    "falling" | "3" => MovementMode::Falling,
                    "swimming" | "4" => MovementMode::Swimming,
                    "flying" | "5" => MovementMode::Flying,
                    "custom" | "6" => MovementMode::Custom,
                    _ => {
                        return Err(format!(
                            "line {line_no}: unknown MovementMode '{mode_str}' (use None|Walking|NavWalking|Falling|Swimming|Flying|Custom)"
                        ))
                    }
                };
                self.set_movement_mode(mode);
                continue;
            }
            if mn.eq_ignore_ascii_case("PLAY_JUMP_SOUND") {
                let mode_v = parse_u16(
                    toks.get(1)
                        .ok_or_else(|| format!("line {line_no}: PLAY_JUMP_SOUND needs <u8>"))?,
                )?;
                self.play_jump_sound(mode_v as u8);
                continue;
            }
            let op = mnemonic_to_opcode(mn)
                .ok_or_else(|| format!("line {line_no}: unknown mnemonic '{mn}'"))?;
            let w = OPCODE_WORDS[op as usize] as usize;
            if w == 0 {
                return Err(format!("line {line_no}: invalid opcode 0x{op:02X}"));
            }
            if w == 1 {
                let s16 = if toks.len() >= 2 { parse_u16(&toks[1])? } else { 0 };
                self.emit_w1(op, s16);
            } else if w == 2 {
                if is_branch(op) {
                    let tgt = toks.get(1).ok_or_else(|| format!("line {line_no}: {mn} needs target"))?;
                    self.emit_branch(op, tgt);
                } else if op == 0x09 || op == 0x8B {
                    let sym = toks.get(1).ok_or_else(|| format!("line {line_no}: {mn} needs symbol"))?;
                    let fid = self.cache.syms.resolve_func_id(sym)?;
                    self.emit_w2(op, 0, fid);
                } else if op == 0x4F || op == 0xB2 {
                    let off = parse_u16(toks.get(1).ok_or_else(|| format!("line {line_no}: {mn} needs offset"))?)?;
                    let cls = toks.get(2).ok_or_else(|| format!("line {line_no}: {mn} needs class/tid"))?;
                    let tid = self.cache.syms.resolve_type_id(cls)?;
                    self.emit_w2(op, off, tid);
                } else if op == 0x02 {
                    let vtok = toks.get(1).ok_or_else(|| format!("line {line_no}: PshC4 needs value"))?;
                    let val = if vtok.starts_with('@') {
                        self.cache.syms.resolve_static_name(vtok)?
                    } else {
                        parse_i32(vtok)?
                    };
                    self.emit_w2(op, 0, val);
                } else {
                    let s16 = parse_u16(toks.get(1).ok_or_else(|| format!("line {line_no}: {mn} needs s16"))?)?;
                    let arg = parse_i32(toks.get(2).ok_or_else(|| format!("line {line_no}: {mn} needs i32"))?)?;
                    self.emit_w2(op, s16, arg);
                }
            } else if w == 3 {
                if op == 0x3D {
                    let sym = toks.get(1).ok_or_else(|| format!("line {line_no}: CALLSYS needs symbol"))?;
                    let ptr = self.cache.syms.resolve_func_ptr(sym)?;
                    self.emit_w3(op, 0, ptr);
                } else if op == 0x01 || op == 0x62 {
                    let g = toks.get(1).ok_or_else(|| format!("line {line_no}: {mn} needs global/string"))?;
                    let ptr = self.cache.syms.resolve_global_ptr(g)?;
                    self.emit_w3(op, 0, ptr);
                } else if op == 0x2F {
                    let ft = toks.get(1).ok_or_else(|| format!("line {line_no}: PshC8 needs f64"))?;
                    let bits = parse_f64_bits(ft)?;
                    self.emit_w3(op, 0, bits);
                } else if op == 0x4E {
                    let s16 = parse_u16(toks.get(1).ok_or_else(|| format!("line {line_no}: SetV8 needs slot"))?)?;
                    let ft = toks.get(2).ok_or_else(|| format!("line {line_no}: SetV8 needs f64"))?;
                    let bits = parse_f64_bits(ft)?;
                    self.emit_w3(op, s16, bits);
                } else {
                    let s16 = parse_u16(toks.get(1).map(String::as_str).unwrap_or("0"))?;
                    let u = parse_u64(toks.get(2).ok_or_else(|| format!("line {line_no}: {mn} needs u64"))?)?;
                    self.emit_w3(op, s16, u);
                }
            } else {
                return Err(format!("line {line_no}: 4-word op 0x{op:02X} not supported directly (use RAW)"));
            }
        }
        Ok(self)
    }

    /// Resolve all branch targets and return the final little-endian bytecode bytes.
    pub fn finish(self) -> Result<(Vec<u8>, i32, usize), String> {
        if let Some(e) = self.err {
            return Err(e);
        }
        let mut out = Vec::with_capacity((self.cur_word - self.base_word) * 4);
        for item in &self.items {
            match item {
                Item::Bytes(b) => out.extend_from_slice(b),
                Item::Branch { op, target, pc } => {
                    let rel = if let Some(&lbl_pc) = self.labels.get(target) {
                        (lbl_pc as isize - (*pc + 2) as isize) as i32
                    } else if let Some(lnum) = target.strip_prefix('L') {
                        let tpc: usize = lnum.parse().map_err(|_| format!("invalid label '{target}'"))?;
                        (tpc as isize - (*pc + 2) as isize) as i32
                    } else {
                        parse_i32(target).map_err(|_| format!("undefined branch label '{target}'"))?
                    };
                    out.push(*op);
                    out.push(0);
                    out.extend_from_slice(&0u16.to_le_bytes());
                    out.extend_from_slice(&rel.to_le_bytes());
                }
            }
        }
        Ok((out, self.required_var_space(), self.cur_word - self.base_word))
    }
}

fn parse_i32(s: &str) -> Result<i32, String> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).map(|v| v as i32).map_err(|e| e.to_string())
    } else if let Some(h) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
        i64::from_str_radix(h, 16).map(|v| -(v as i32)).map_err(|e| e.to_string())
    } else {
        t.parse::<i64>().map(|v| v as i32).map_err(|e| e.to_string())
    }
}

fn parse_u16(s: &str) -> Result<u16, String> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u16::from_str_radix(h, 16).map_err(|e| e.to_string())
    } else {
        t.parse::<i16>().map(|v| v as u16).map_err(|e| e.to_string())
    }
}

fn parse_u64(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).map_err(|e| e.to_string())
    } else {
        t.parse::<u64>().map_err(|e| e.to_string())
    }
}

fn parse_f64_bits(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.starts_with("0x") || t.starts_with("0X") {
        parse_u64(t)
    } else {
        t.parse::<f64>().map(f64::to_bits).map_err(|e| e.to_string())
    }
}

fn tokenize_asm_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut paren_depth = 0usize;
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if !in_quote {
            if ch == ';' || ch == '#' || (ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/') {
                break;
            }
            if ch == '"' {
                in_quote = true;
                cur.push(ch);
            } else if ch == '(' {
                paren_depth += 1;
                cur.push(ch);
            } else if ch == ')' {
                paren_depth = paren_depth.saturating_sub(1);
                cur.push(ch);
            } else if ch.is_whitespace() || (ch == ',' && paren_depth == 0) {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            } else {
                cur.push(ch);
            }
        } else {
            cur.push(ch);
            if ch == '"' {
                in_quote = false;
            }
        }
        i += 1;
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn mnemonic_to_opcode(name: &str) -> Option<u8> {
    if let Some(hex) = name.strip_prefix("OP_").or_else(|| name.strip_prefix("op_")) {
        return u8::from_str_radix(hex, 16).ok();
    }
    match name.to_ascii_lowercase().as_str() {
        "popptr" => Some(0x00), "pshgptr" => Some(0x01), "pshc4" => Some(0x02), "pshv4" => Some(0x03),
        "psf" => Some(0x04), "swapptr" => Some(0x05), "not" => Some(0x06), "pshg4" => Some(0x07),
        "ldgrdr4" => Some(0x08), "call" => Some(0x09), "ret" => Some(0x0A), "jmp" => Some(0x0B),
        "jz" => Some(0x0C), "jnz" => Some(0x0D), "js" => Some(0x0E), "jns" => Some(0x0F),
        "jp" => Some(0x10), "jnp" => Some(0x11), "tz" => Some(0x12), "tnz" => Some(0x13),
        "ts" => Some(0x14), "tns" => Some(0x15), "tp" => Some(0x16), "tnp" => Some(0x17),
        "pshc8" => Some(0x2F), "pshvptr" => Some(0x30), "rdsptr" => Some(0x31), "cmpd" => Some(0x32),
        "cmpii" => Some(0x36), "pshrptr0" => Some(0x3A), "store4" => Some(0x3B), "callsys" => Some(0x3D),
        "suspend" => Some(0x3F), "alloc" => Some(0x40), "free" => Some(0x43), "pshrptr" => Some(0x4A),
        "setv4" => Some(0x4D), "setv8" => Some(0x4E), "addsi" => Some(0x4F), "cpyvtov4" => Some(0x50),
        "cpyvtov8" => Some(0x51), "cpyvtor4" => Some(0x52), "cpyrtov4" => Some(0x55), "cpyrtov8" => Some(0x56),
        "wrtv1" => Some(0x58), "wrtv4" => Some(0x5A), "wrtv8" => Some(0x5B), "rdr1" => Some(0x5C),
        "rdr2" => Some(0x5D), "rdr4" => Some(0x5E), "rdr8" => Some(0x5F), "pga" => Some(0x62),
        "itob" => Some(0x69), "cpygtov4" => Some(0x72), "addd" => Some(0x7D), "subd" => Some(0x7E),
        "muld" => Some(0x7F), "divd" => Some(0x80), "callbnd" => Some(0x8B), "setv1" => Some(0x8E),
        "loadobj" => Some(0xB2), "pshv8" => Some(0xB3), "loadobj32" => Some(0xB8), "addsiv" => Some(0xB9),
        "jlowz" => Some(0xBB), "jlownz" => Some(0xBC), "cmpv1" => Some(0xD1), "isnullptr" => Some(0xD3),
        _ => None,
    }
}
