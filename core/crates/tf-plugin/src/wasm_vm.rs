//! Fuel-metered, bounds-checked WebAssembly 1.0 MVP virtual machine in pure Rust `std`.
//! Executes verified defensive WASM rule plugins (`tf_plugin_api_version`, `tf_check_line`)
//! in an isolated linear memory sandbox with instruction fuel limits, call-depth limits,
//! and zero host I/O escape paths.

use std::collections::BTreeMap;

const PAGE_SIZE: usize = 65_536;
const MAX_MEMORY_PAGES: usize = 64; // 4 MiB hard cap per plugin instance
const MAX_CALL_DEPTH: usize = 64;
const DEFAULT_FUEL: u64 = 500_000;

#[derive(Clone, Debug)]
struct FuncType {
    params: usize,
    results: usize,
}

#[derive(Clone, Debug)]
struct GlobalDef {
    mutable: bool,
    init: i32,
}

#[derive(Clone, Debug)]
enum Instr {
    Unreachable,
    Nop,
    Block {
        end_pc: usize,
        has_result: bool,
    },
    Loop {
        start_pc: usize,
        end_pc: usize,
        has_result: bool,
    },
    If {
        else_pc: Option<usize>,
        end_pc: usize,
        has_result: bool,
    },
    Else {
        end_pc: usize,
    },
    End,
    Br(u32),
    BrIf(u32),
    BrTable(Vec<u32>, u32),
    Return,
    Call(u32),
    Drop,
    Select,
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),
    I32Load(u32),
    I32Load8S(u32),
    I32Load8U(u32),
    I32Load16S(u32),
    I32Load16U(u32),
    I32Store(u32),
    I32Store8(u32),
    I32Store16(u32),
    MemorySize,
    MemoryGrow,
    I32Const(i32),
    I32Eqz,
    I32Eq,
    I32Ne,
    I32LtS,
    I32LtU,
    I32GtS,
    I32GtU,
    I32LeS,
    I32LeU,
    I32GeS,
    I32GeU,
    I32Add,
    I32Sub,
    I32Mul,
    I32DivS,
    I32DivU,
    I32RemS,
    I32RemU,
    I32And,
    I32Or,
    I32Xor,
    I32Shl,
    I32ShrS,
    I32ShrU,
    I32Rotl,
    I32Rotr,
    I32Extend8S,
    I32Extend16S,
}

#[derive(Clone, Debug)]
struct FunctionBody {
    type_idx: usize,
    extra_locals: usize,
    code: Vec<Instr>,
}

#[derive(Clone, Debug)]
struct DataSegment {
    offset: usize,
    bytes: Vec<u8>,
}

/// Instantiated, sandboxed WebAssembly module ready for repeated execution.
pub struct WasmInstance {
    types: Vec<FuncType>,
    funcs: Vec<FunctionBody>,
    exports_func: BTreeMap<String, usize>,
    globals: Vec<i32>,
    global_mut: Vec<bool>,
    memory: Vec<u8>,
    max_pages: usize,
    heap_base: usize,
}

impl WasmInstance {
    /// Parses, validates, and instantiates a WASM 1.0 binary with zero external imports.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 8 || &bytes[0..4] != b"\0asm" || &bytes[4..8] != b"\x01\x00\x00\x00" {
            return Err("invalid WASM header".into());
        }

        let mut types = Vec::new();
        let mut func_type_indices = Vec::new();
        let mut mem_min_pages: usize = 1;
        let mut mem_max_pages: usize = MAX_MEMORY_PAGES;
        let mut global_defs: Vec<GlobalDef> = Vec::new();
        let mut exports_func = BTreeMap::new();
        let mut exports_global = BTreeMap::new();
        let mut bodies: Vec<FunctionBody> = Vec::new();
        let mut data_segments: Vec<DataSegment> = Vec::new();

        let mut pos = 8usize;
        while pos < bytes.len() {
            let sec_id = bytes[pos];
            pos += 1;
            let sec_len = read_u32(bytes, &mut pos)? as usize;
            if pos + sec_len > bytes.len() {
                return Err("truncated WASM section".into());
            }
            let end = pos + sec_len;
            let mut sp = pos;

            match sec_id {
                1 => {
                    // Type section
                    let count = read_u32(bytes, &mut sp)?;
                    for _ in 0..count {
                        if sp >= end || bytes[sp] != 0x60 {
                            return Err("expected func type marker 0x60".into());
                        }
                        sp += 1;
                        let p_cnt = read_u32(bytes, &mut sp)? as usize;
                        sp = sp.checked_add(p_cnt).ok_or("overflow")?;
                        let r_cnt = read_u32(bytes, &mut sp)? as usize;
                        sp = sp.checked_add(r_cnt).ok_or("overflow")?;
                        if sp > end {
                            return Err("truncated func type".into());
                        }
                        types.push(FuncType {
                            params: p_cnt,
                            results: r_cnt,
                        });
                    }
                }
                2 => {
                    // Import section: sandbox forbids host imports during execution
                    let count = read_u32(bytes, &mut sp)?;
                    if count > 0 {
                        return Err("WASM sandbox forbids external imports".into());
                    }
                }
                3 => {
                    // Function section
                    let count = read_u32(bytes, &mut sp)?;
                    for _ in 0..count {
                        func_type_indices.push(read_u32(bytes, &mut sp)? as usize);
                    }
                }
                5 => {
                    // Memory section
                    let count = read_u32(bytes, &mut sp)?;
                    if count > 0 {
                        let flag = bytes.get(sp).copied().ok_or("truncated memory limits")?;
                        sp += 1;
                        mem_min_pages = read_u32(bytes, &mut sp)? as usize;
                        if flag == 1 {
                            mem_max_pages =
                                (read_u32(bytes, &mut sp)? as usize).min(MAX_MEMORY_PAGES);
                        }
                        if mem_min_pages > MAX_MEMORY_PAGES {
                            return Err(format!(
                                "WASM memory {} pages exceeds sandbox cap {}",
                                mem_min_pages, MAX_MEMORY_PAGES
                            ));
                        }
                    }
                }
                6 => {
                    // Global section
                    let count = read_u32(bytes, &mut sp)?;
                    for _ in 0..count {
                        if sp + 2 > end {
                            return Err("truncated global".into());
                        }
                        let _val_type = bytes[sp];
                        let mutable = bytes[sp + 1] == 1;
                        sp += 2;
                        let init = read_const_i32_expr(bytes, &mut sp, end)?;
                        global_defs.push(GlobalDef { mutable, init });
                    }
                }
                7 => {
                    // Export section
                    let count = read_u32(bytes, &mut sp)?;
                    for _ in 0..count {
                        let name = read_name(bytes, &mut sp, end)?;
                        let kind = bytes.get(sp).copied().ok_or("truncated export kind")?;
                        sp += 1;
                        let idx = read_u32(bytes, &mut sp)? as usize;
                        match kind {
                            0 => {
                                exports_func.insert(name, idx);
                            }
                            3 => {
                                exports_global.insert(name, idx);
                            }
                            _ => {}
                        }
                    }
                }
                10 => {
                    // Code section
                    let count = read_u32(bytes, &mut sp)?;
                    if count as usize != func_type_indices.len() {
                        return Err("function/code section count mismatch".into());
                    }
                    for &type_idx in &func_type_indices {
                        let body_size = read_u32(bytes, &mut sp)? as usize;
                        if sp + body_size > end {
                            return Err("truncated code body".into());
                        }
                        let body_end = sp + body_size;
                        let local_groups = read_u32(bytes, &mut sp)?;
                        let mut extra_locals = 0usize;
                        for _ in 0..local_groups {
                            let n = read_u32(bytes, &mut sp)? as usize;
                            sp = sp.checked_add(1).ok_or("overflow")?;
                            extra_locals = extra_locals.saturating_add(n);
                        }
                        let code = decode_instructions(&bytes[sp..body_end])?;
                        bodies.push(FunctionBody {
                            type_idx,
                            extra_locals,
                            code,
                        });
                        sp = body_end;
                    }
                }
                11 => {
                    // Data section
                    let count = read_u32(bytes, &mut sp)?;
                    for _ in 0..count {
                        let mode = read_u32(bytes, &mut sp)?;
                        if mode != 0 {
                            return Err(format!("unsupported WASM data segment mode {mode}"));
                        }
                        let offset = read_const_i32_expr(bytes, &mut sp, end)? as usize;
                        let len = read_u32(bytes, &mut sp)? as usize;
                        if sp + len > end {
                            return Err("truncated data segment".into());
                        }
                        data_segments.push(DataSegment {
                            offset,
                            bytes: bytes[sp..sp + len].to_vec(),
                        });
                        sp += len;
                    }
                }
                _ => {}
            }

            pos = end;
        }

        let mut memory = vec![0u8; mem_min_pages * PAGE_SIZE];
        for seg in &data_segments {
            if seg.offset + seg.bytes.len() > memory.len() {
                return Err("data segment out of linear memory bounds".into());
            }
            memory[seg.offset..seg.offset + seg.bytes.len()].copy_from_slice(&seg.bytes);
        }

        let globals: Vec<i32> = global_defs.iter().map(|g| g.init).collect();
        let global_mut: Vec<bool> = global_defs.iter().map(|g| g.mutable).collect();

        // Place scratch input buffer safely at __heap_base (or fallback near end of memory)
        let heap_base = exports_global
            .get("__heap_base")
            .and_then(|&idx| globals.get(idx))
            .map(|&v| v.max(0) as usize)
            .unwrap_or_else(|| memory.len().saturating_sub(32_768));

        Ok(Self {
            types,
            funcs: bodies,
            exports_func,
            globals,
            global_mut,
            memory,
            max_pages: mem_max_pages,
            heap_base,
        })
    }

    /// Calls an exported function taking `args` and returning an optional `i32`.
    pub fn call(&mut self, name: &str, args: &[i32]) -> Result<Option<i32>, String> {
        let &func_idx = self
            .exports_func
            .get(name)
            .ok_or_else(|| format!("exported WASM function '{name}' not found"))?;
        let mut fuel = DEFAULT_FUEL;
        self.exec_func(func_idx, args, 0, &mut fuel)
    }

    /// Writes `line` into the plugin's linear memory scratch area and invokes
    /// `tf_check_line(ptr, len) -> u32`.
    pub fn check_line(&mut self, line: &str) -> Result<bool, String> {
        let data = line.as_bytes();
        let max_len = data.len().min(16_384);
        let ptr = self.heap_base;
        if ptr + max_len > self.memory.len() {
            return Err("scratch buffer exceeds WASM linear memory".into());
        }
        self.memory[ptr..ptr + max_len].copy_from_slice(&data[..max_len]);
        let res = self.call("tf_check_line", &[ptr as i32, max_len as i32])?;
        Ok(res.unwrap_or(0) != 0)
    }

    fn exec_func(
        &mut self,
        func_idx: usize,
        args: &[i32],
        depth: usize,
        fuel: &mut u64,
    ) -> Result<Option<i32>, String> {
        if depth >= MAX_CALL_DEPTH {
            return Err("WASM trap: call stack overflow".into());
        }
        let body = self
            .funcs
            .get(func_idx)
            .ok_or_else(|| format!("invalid function index {func_idx}"))?
            .clone();
        let ftype = self
            .types
            .get(body.type_idx)
            .ok_or_else(|| format!("invalid type index {}", body.type_idx))?
            .clone();
        if args.len() != ftype.params {
            return Err(format!(
                "argument mismatch: expected {}, got {}",
                ftype.params,
                args.len()
            ));
        }

        let mut locals = vec![0i32; ftype.params + body.extra_locals];
        for (i, &a) in args.iter().enumerate() {
            locals[i] = a;
        }

        let mut stack: Vec<i32> = Vec::with_capacity(64);
        let mut labels: Vec<ControlLabel> = vec![ControlLabel {
            target_pc: body.code.len(),
            stack_height: 0,
            has_result: ftype.results > 0,
            is_loop: false,
        }];

        let mut pc = 0usize;
        while pc < body.code.len() {
            if *fuel == 0 {
                return Err("WASM trap: out of instruction fuel".into());
            }
            *fuel -= 1;

            match &body.code[pc] {
                Instr::Unreachable => return Err("WASM trap: unreachable".into()),
                Instr::Nop => pc += 1,
                Instr::Block { end_pc, has_result } => {
                    labels.push(ControlLabel {
                        target_pc: *end_pc + 1,
                        stack_height: stack.len(),
                        has_result: *has_result,
                        is_loop: false,
                    });
                    pc += 1;
                }
                Instr::Loop {
                    start_pc,
                    has_result,
                    ..
                } => {
                    labels.push(ControlLabel {
                        target_pc: *start_pc + 1,
                        stack_height: stack.len(),
                        has_result: *has_result,
                        is_loop: true,
                    });
                    pc += 1;
                }
                Instr::If {
                    else_pc,
                    end_pc,
                    has_result,
                } => {
                    let cond = pop_i32(&mut stack)?;
                    labels.push(ControlLabel {
                        target_pc: *end_pc + 1,
                        stack_height: stack.len(),
                        has_result: *has_result,
                        is_loop: false,
                    });
                    if cond != 0 {
                        pc += 1;
                    } else if let Some(ep) = else_pc {
                        pc = *ep + 1;
                    } else {
                        labels.pop();
                        pc = *end_pc + 1;
                    }
                }
                Instr::Else { end_pc } => {
                    labels.pop();
                    pc = *end_pc + 1;
                }
                Instr::End => {
                    labels.pop();
                    if labels.is_empty() {
                        break;
                    }
                    pc += 1;
                }
                Instr::Br(rel_depth) => {
                    pc = branch(&mut stack, &mut labels, *rel_depth as usize)?;
                }
                Instr::BrIf(rel_depth) => {
                    let cond = pop_i32(&mut stack)?;
                    if cond != 0 {
                        pc = branch(&mut stack, &mut labels, *rel_depth as usize)?;
                    } else {
                        pc += 1;
                    }
                }
                Instr::BrTable(targets, default) => {
                    let idx = pop_i32(&mut stack)? as u32 as usize;
                    let chosen = targets.get(idx).copied().unwrap_or(*default);
                    pc = branch(&mut stack, &mut labels, chosen as usize)?;
                }
                Instr::Return => break,
                Instr::Call(callee) => {
                    let callee_idx = *callee as usize;
                    let callee_body = self.funcs.get(callee_idx).ok_or("invalid call target")?;
                    let callee_type = self
                        .types
                        .get(callee_body.type_idx)
                        .ok_or("invalid callee type")?
                        .clone();
                    if stack.len() < callee_type.params {
                        return Err("WASM stack underflow on call".into());
                    }
                    let split = stack.len() - callee_type.params;
                    let call_args: Vec<i32> = stack.drain(split..).collect();
                    if let Some(rv) = self.exec_func(callee_idx, &call_args, depth + 1, fuel)? {
                        stack.push(rv);
                    }
                    pc += 1;
                }
                Instr::Drop => {
                    pop_i32(&mut stack)?;
                    pc += 1;
                }
                Instr::Select => {
                    let c = pop_i32(&mut stack)?;
                    let v2 = pop_i32(&mut stack)?;
                    let v1 = pop_i32(&mut stack)?;
                    stack.push(if c != 0 { v1 } else { v2 });
                    pc += 1;
                }
                Instr::LocalGet(idx) => {
                    let v = *locals.get(*idx as usize).ok_or("local.get OOB")?;
                    stack.push(v);
                    pc += 1;
                }
                Instr::LocalSet(idx) => {
                    let v = pop_i32(&mut stack)?;
                    let slot = locals.get_mut(*idx as usize).ok_or("local.set OOB")?;
                    *slot = v;
                    pc += 1;
                }
                Instr::LocalTee(idx) => {
                    let v = *stack.last().ok_or("local.tee underflow")?;
                    let slot = locals.get_mut(*idx as usize).ok_or("local.tee OOB")?;
                    *slot = v;
                    pc += 1;
                }
                Instr::GlobalGet(idx) => {
                    let v = *self.globals.get(*idx as usize).ok_or("global.get OOB")?;
                    stack.push(v);
                    pc += 1;
                }
                Instr::GlobalSet(idx) => {
                    let i = *idx as usize;
                    if !self.global_mut.get(i).copied().unwrap_or(false) {
                        return Err("attempt to write immutable global".into());
                    }
                    let v = pop_i32(&mut stack)?;
                    self.globals[i] = v;
                    pc += 1;
                }
                Instr::I32Load(off) => {
                    let addr = mem_addr(pop_i32(&mut stack)?, *off, 4, self.memory.len())?;
                    let v = i32::from_le_bytes(
                        self.memory[addr..addr + 4]
                            .try_into()
                            .map_err(|_| "slice err")?,
                    );
                    stack.push(v);
                    pc += 1;
                }
                Instr::I32Load8S(off) => {
                    let addr = mem_addr(pop_i32(&mut stack)?, *off, 1, self.memory.len())?;
                    stack.push(self.memory[addr] as i8 as i32);
                    pc += 1;
                }
                Instr::I32Load8U(off) => {
                    let addr = mem_addr(pop_i32(&mut stack)?, *off, 1, self.memory.len())?;
                    stack.push(self.memory[addr] as i32);
                    pc += 1;
                }
                Instr::I32Load16S(off) => {
                    let addr = mem_addr(pop_i32(&mut stack)?, *off, 2, self.memory.len())?;
                    let v = i16::from_le_bytes([self.memory[addr], self.memory[addr + 1]]);
                    stack.push(v as i32);
                    pc += 1;
                }
                Instr::I32Load16U(off) => {
                    let addr = mem_addr(pop_i32(&mut stack)?, *off, 2, self.memory.len())?;
                    let v = u16::from_le_bytes([self.memory[addr], self.memory[addr + 1]]);
                    stack.push(v as i32);
                    pc += 1;
                }
                Instr::I32Store(off) => {
                    let v = pop_i32(&mut stack)?;
                    let addr = mem_addr(pop_i32(&mut stack)?, *off, 4, self.memory.len())?;
                    self.memory[addr..addr + 4].copy_from_slice(&v.to_le_bytes());
                    pc += 1;
                }
                Instr::I32Store8(off) => {
                    let v = pop_i32(&mut stack)?;
                    let addr = mem_addr(pop_i32(&mut stack)?, *off, 1, self.memory.len())?;
                    self.memory[addr] = v as u8;
                    pc += 1;
                }
                Instr::I32Store16(off) => {
                    let v = pop_i32(&mut stack)?;
                    let addr = mem_addr(pop_i32(&mut stack)?, *off, 2, self.memory.len())?;
                    self.memory[addr..addr + 2].copy_from_slice(&(v as u16).to_le_bytes());
                    pc += 1;
                }
                Instr::MemorySize => {
                    stack.push((self.memory.len() / PAGE_SIZE) as i32);
                    pc += 1;
                }
                Instr::MemoryGrow => {
                    let delta = pop_i32(&mut stack)? as u32 as usize;
                    let cur = self.memory.len() / PAGE_SIZE;
                    if cur.saturating_add(delta) > self.max_pages {
                        stack.push(-1);
                    } else {
                        self.memory.resize((cur + delta) * PAGE_SIZE, 0);
                        stack.push(cur as i32);
                    }
                    pc += 1;
                }
                Instr::I32Const(v) => {
                    stack.push(*v);
                    pc += 1;
                }
                Instr::I32Eqz => {
                    let a = pop_i32(&mut stack)?;
                    stack.push(i32::from(a == 0));
                    pc += 1;
                }
                Instr::I32Eq => bin_op(&mut stack, |a, b| i32::from(a == b), &mut pc)?,
                Instr::I32Ne => bin_op(&mut stack, |a, b| i32::from(a != b), &mut pc)?,
                Instr::I32LtS => bin_op(&mut stack, |a, b| i32::from(a < b), &mut pc)?,
                Instr::I32LtU => bin_op(
                    &mut stack,
                    |a, b| i32::from((a as u32) < (b as u32)),
                    &mut pc,
                )?,
                Instr::I32GtS => bin_op(&mut stack, |a, b| i32::from(a > b), &mut pc)?,
                Instr::I32GtU => bin_op(
                    &mut stack,
                    |a, b| i32::from((a as u32) > (b as u32)),
                    &mut pc,
                )?,
                Instr::I32LeS => bin_op(&mut stack, |a, b| i32::from(a <= b), &mut pc)?,
                Instr::I32LeU => bin_op(
                    &mut stack,
                    |a, b| i32::from((a as u32) <= (b as u32)),
                    &mut pc,
                )?,
                Instr::I32GeS => bin_op(&mut stack, |a, b| i32::from(a >= b), &mut pc)?,
                Instr::I32GeU => bin_op(
                    &mut stack,
                    |a, b| i32::from((a as u32) >= (b as u32)),
                    &mut pc,
                )?,
                Instr::I32Add => bin_op(&mut stack, i32::wrapping_add, &mut pc)?,
                Instr::I32Sub => bin_op(&mut stack, i32::wrapping_sub, &mut pc)?,
                Instr::I32Mul => bin_op(&mut stack, i32::wrapping_mul, &mut pc)?,
                Instr::I32DivS => {
                    let b = pop_i32(&mut stack)?;
                    let a = pop_i32(&mut stack)?;
                    if b == 0 || (a == i32::MIN && b == -1) {
                        return Err("WASM trap: integer division error".into());
                    }
                    stack.push(a.wrapping_div(b));
                    pc += 1;
                }
                Instr::I32DivU => {
                    let b = pop_i32(&mut stack)? as u32;
                    let a = pop_i32(&mut stack)? as u32;
                    if b == 0 {
                        return Err("WASM trap: divide by zero".into());
                    }
                    stack.push(a.wrapping_div(b) as i32);
                    pc += 1;
                }
                Instr::I32RemS => {
                    let b = pop_i32(&mut stack)?;
                    let a = pop_i32(&mut stack)?;
                    if b == 0 {
                        return Err("WASM trap: remainder by zero".into());
                    }
                    stack.push(a.wrapping_rem(b));
                    pc += 1;
                }
                Instr::I32RemU => {
                    let b = pop_i32(&mut stack)? as u32;
                    let a = pop_i32(&mut stack)? as u32;
                    if b == 0 {
                        return Err("WASM trap: remainder by zero".into());
                    }
                    stack.push(a.wrapping_rem(b) as i32);
                    pc += 1;
                }
                Instr::I32And => bin_op(&mut stack, |a, b| a & b, &mut pc)?,
                Instr::I32Or => bin_op(&mut stack, |a, b| a | b, &mut pc)?,
                Instr::I32Xor => bin_op(&mut stack, |a, b| a ^ b, &mut pc)?,
                Instr::I32Shl => bin_op(&mut stack, |a, b| a.wrapping_shl(b as u32), &mut pc)?,
                Instr::I32ShrS => bin_op(&mut stack, |a, b| a.wrapping_shr(b as u32), &mut pc)?,
                Instr::I32ShrU => bin_op(
                    &mut stack,
                    |a, b| ((a as u32).wrapping_shr(b as u32)) as i32,
                    &mut pc,
                )?,
                Instr::I32Rotl => bin_op(&mut stack, |a, b| a.rotate_left(b as u32), &mut pc)?,
                Instr::I32Rotr => bin_op(&mut stack, |a, b| a.rotate_right(b as u32), &mut pc)?,
                Instr::I32Extend8S => {
                    let a = pop_i32(&mut stack)?;
                    stack.push(a as i8 as i32);
                    pc += 1;
                }
                Instr::I32Extend16S => {
                    let a = pop_i32(&mut stack)?;
                    stack.push(a as i16 as i32);
                    pc += 1;
                }
            }
        }

        if ftype.results > 0 {
            Ok(Some(pop_i32(&mut stack)?))
        } else {
            Ok(None)
        }
    }
}

fn pop_i32(stack: &mut Vec<i32>) -> Result<i32, String> {
    stack
        .pop()
        .ok_or_else(|| "WASM stack underflow".to_string())
}

fn bin_op(
    stack: &mut Vec<i32>,
    op: impl FnOnce(i32, i32) -> i32,
    pc: &mut usize,
) -> Result<(), String> {
    let b = pop_i32(stack)?;
    let a = pop_i32(stack)?;
    stack.push(op(a, b));
    *pc += 1;
    Ok(())
}

fn mem_addr(base: i32, offset: u32, width: usize, mem_len: usize) -> Result<usize, String> {
    let addr = (base as u32 as u64)
        .checked_add(offset as u64)
        .ok_or("addr overflow")? as usize;
    if addr.checked_add(width).is_none_or(|end| end > mem_len) {
        return Err(format!("WASM trap: memory access out of bounds at {addr}"));
    }
    Ok(addr)
}

fn branch<L: Copy + LabelInfo>(
    stack: &mut Vec<i32>,
    labels: &mut Vec<L>,
    rel_depth: usize,
) -> Result<usize, String> {
    if rel_depth >= labels.len() {
        return Err("invalid branch depth".into());
    }
    let idx = labels.len() - 1 - rel_depth;
    let target = labels[idx];
    let val = if target.has_result() {
        Some(pop_i32(stack)?)
    } else {
        None
    };
    stack.truncate(target.stack_height());
    if let Some(v) = val {
        stack.push(v);
    }
    // For a loop, keep the loop label on the stack; for block/if/func, unwind past it.
    if target.is_loop() {
        labels.truncate(idx + 1);
    } else {
        labels.truncate(idx);
    }
    Ok(target.target_pc())
}

trait LabelInfo {
    fn target_pc(&self) -> usize;
    fn stack_height(&self) -> usize;
    fn has_result(&self) -> bool;
    fn is_loop(&self) -> bool;
}

// Rework Label cleanly outside exec_func for trait impl
#[derive(Clone, Copy)]
struct ControlLabel {
    target_pc: usize,
    stack_height: usize,
    has_result: bool,
    is_loop: bool,
}

impl LabelInfo for ControlLabel {
    fn target_pc(&self) -> usize {
        self.target_pc
    }
    fn stack_height(&self) -> usize {
        self.stack_height
    }
    fn has_result(&self) -> bool {
        self.has_result
    }
    fn is_loop(&self) -> bool {
        self.is_loop
    }
}

fn decode_instructions(bytes: &[u8]) -> Result<Vec<Instr>, String> {
    let mut code = Vec::new();
    let mut ctrl_stack: Vec<(usize, Option<usize>)> = Vec::new(); // (start_pc, else_pc)
    let mut pos = 0usize;

    while pos < bytes.len() {
        let op = bytes[pos];
        pos += 1;
        let instr = match op {
            0x00 => Instr::Unreachable,
            0x01 => Instr::Nop,
            0x02 => {
                let bt = bytes.get(pos).copied().ok_or("truncated blocktype")?;
                pos += 1;
                let has_result = bt != 0x40;
                ctrl_stack.push((code.len(), None));
                Instr::Block {
                    end_pc: 0,
                    has_result,
                }
            }
            0x03 => {
                let bt = bytes.get(pos).copied().ok_or("truncated loop blocktype")?;
                pos += 1;
                let has_result = bt != 0x40;
                let start_pc = code.len();
                ctrl_stack.push((start_pc, None));
                Instr::Loop {
                    start_pc,
                    end_pc: 0,
                    has_result,
                }
            }
            0x04 => {
                let bt = bytes.get(pos).copied().ok_or("truncated if blocktype")?;
                pos += 1;
                let has_result = bt != 0x40;
                ctrl_stack.push((code.len(), None));
                Instr::If {
                    else_pc: None,
                    end_pc: 0,
                    has_result,
                }
            }
            0x05 => {
                let else_idx = code.len();
                if let Some(top) = ctrl_stack.last_mut() {
                    top.1 = Some(else_idx);
                } else {
                    return Err("unmatched else opcode".into());
                }
                Instr::Else { end_pc: 0 }
            }
            0x0b => {
                let end_idx = code.len();
                if let Some((start_idx, else_opt)) = ctrl_stack.pop() {
                    match &mut code[start_idx] {
                        Instr::Block { end_pc, .. } | Instr::Loop { end_pc, .. } => {
                            *end_pc = end_idx;
                        }
                        Instr::If {
                            else_pc, end_pc, ..
                        } => {
                            *else_pc = else_opt;
                            *end_pc = end_idx;
                        }
                        _ => {}
                    }
                    if let Some(ep) = else_opt {
                        if let Instr::Else { end_pc } = &mut code[ep] {
                            *end_pc = end_idx;
                        }
                    }
                }
                Instr::End
            }
            0x0c => Instr::Br(read_u32(bytes, &mut pos)?),
            0x0d => Instr::BrIf(read_u32(bytes, &mut pos)?),
            0x0e => {
                let cnt = read_u32(bytes, &mut pos)? as usize;
                let mut targets = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    targets.push(read_u32(bytes, &mut pos)?);
                }
                let def = read_u32(bytes, &mut pos)?;
                Instr::BrTable(targets, def)
            }
            0x0f => Instr::Return,
            0x10 => Instr::Call(read_u32(bytes, &mut pos)?),
            0x1a => Instr::Drop,
            0x1b => Instr::Select,
            0x20 => Instr::LocalGet(read_u32(bytes, &mut pos)?),
            0x21 => Instr::LocalSet(read_u32(bytes, &mut pos)?),
            0x22 => Instr::LocalTee(read_u32(bytes, &mut pos)?),
            0x23 => Instr::GlobalGet(read_u32(bytes, &mut pos)?),
            0x24 => Instr::GlobalSet(read_u32(bytes, &mut pos)?),
            0x28 => {
                let _align = read_u32(bytes, &mut pos)?;
                Instr::I32Load(read_u32(bytes, &mut pos)?)
            }
            0x2c => {
                let _align = read_u32(bytes, &mut pos)?;
                Instr::I32Load8S(read_u32(bytes, &mut pos)?)
            }
            0x2d => {
                let _align = read_u32(bytes, &mut pos)?;
                Instr::I32Load8U(read_u32(bytes, &mut pos)?)
            }
            0x2e => {
                let _align = read_u32(bytes, &mut pos)?;
                Instr::I32Load16S(read_u32(bytes, &mut pos)?)
            }
            0x2f => {
                let _align = read_u32(bytes, &mut pos)?;
                Instr::I32Load16U(read_u32(bytes, &mut pos)?)
            }
            0x36 => {
                let _align = read_u32(bytes, &mut pos)?;
                Instr::I32Store(read_u32(bytes, &mut pos)?)
            }
            0x3a => {
                let _align = read_u32(bytes, &mut pos)?;
                Instr::I32Store8(read_u32(bytes, &mut pos)?)
            }
            0x3b => {
                let _align = read_u32(bytes, &mut pos)?;
                Instr::I32Store16(read_u32(bytes, &mut pos)?)
            }
            0x3f => {
                pos += 1;
                Instr::MemorySize
            }
            0x40 => {
                pos += 1;
                Instr::MemoryGrow
            }
            0x41 => Instr::I32Const(read_i32(bytes, &mut pos)?),
            0x45 => Instr::I32Eqz,
            0x46 => Instr::I32Eq,
            0x47 => Instr::I32Ne,
            0x48 => Instr::I32LtS,
            0x49 => Instr::I32LtU,
            0x4a => Instr::I32GtS,
            0x4b => Instr::I32GtU,
            0x4c => Instr::I32LeS,
            0x4d => Instr::I32LeU,
            0x4e => Instr::I32GeS,
            0x4f => Instr::I32GeU,
            0x6a => Instr::I32Add,
            0x6b => Instr::I32Sub,
            0x6c => Instr::I32Mul,
            0x6d => Instr::I32DivS,
            0x6e => Instr::I32DivU,
            0x6f => Instr::I32RemS,
            0x70 => Instr::I32RemU,
            0x71 => Instr::I32And,
            0x72 => Instr::I32Or,
            0x73 => Instr::I32Xor,
            0x74 => Instr::I32Shl,
            0x75 => Instr::I32ShrS,
            0x76 => Instr::I32ShrU,
            0x77 => Instr::I32Rotl,
            0x78 => Instr::I32Rotr,
            0xc0 => Instr::I32Extend8S,
            0xc1 => Instr::I32Extend16S,
            other => return Err(format!("unsupported WASM opcode 0x{other:02x}")),
        };
        code.push(instr);
    }

    Ok(code)
}

fn read_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    let mut result = 0u32;
    let mut shift = 0u32;
    loop {
        if *pos >= bytes.len() {
            return Err("truncated LEB128 u32".into());
        }
        let b = bytes[*pos];
        *pos += 1;
        result |= ((b & 0x7f) as u32) << shift;
        if b & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 35 {
            return Err("LEB128 u32 overflow".into());
        }
    }
}

fn read_i32(bytes: &[u8], pos: &mut usize) -> Result<i32, String> {
    let mut result = 0i64;
    let mut shift = 0u32;
    loop {
        if *pos >= bytes.len() {
            return Err("truncated LEB128 i32".into());
        }
        let b = bytes[*pos];
        *pos += 1;
        result |= ((b & 0x7f) as i64) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            if shift < 32 && (b & 0x40) != 0 {
                result |= !0i64 << shift;
            }
            return Ok(result as i32);
        }
        if shift >= 35 {
            return Err("LEB128 i32 overflow".into());
        }
    }
}

fn read_const_i32_expr(bytes: &[u8], pos: &mut usize, end: usize) -> Result<i32, String> {
    if *pos >= end || bytes[*pos] != 0x41 {
        return Err("expected i32.const in init expr".into());
    }
    *pos += 1;
    let val = read_i32(bytes, pos)?;
    if *pos >= end || bytes[*pos] != 0x0b {
        return Err("expected end (0x0b) in init expr".into());
    }
    *pos += 1;
    Ok(val)
}

fn read_name(bytes: &[u8], pos: &mut usize, end: usize) -> Result<String, String> {
    let len = read_u32(bytes, pos)? as usize;
    if *pos + len > end {
        return Err("truncated WASM name".into());
    }
    let s = String::from_utf8(bytes[*pos..*pos + len].to_vec()).map_err(|e| e.to_string())?;
    *pos += len;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_execute_real_compiled_example_wasm_rule() {
        let wasm_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("plugins")
            .join("example-wasm-rule")
            .join("example_wasm_rule.wasm");
        if !wasm_path.exists() {
            return;
        }
        let bytes = std::fs::read(&wasm_path).expect("read wasm binary");
        let mut vm = WasmInstance::from_bytes(&bytes).expect("instantiate real wasm binary");
        assert_eq!(
            vm.call("tf_plugin_api_version", &[]).expect("api version"),
            Some(1)
        );
        assert!(!vm.check_line("DEBUG=false").expect("clean line"));
        assert!(!vm.check_line("").expect("empty line"));
        assert!(vm
            .check_line("ALLOW_INSECURE_DEBUG=1")
            .expect("matching line"));
        assert!(vm
            .check_line("prefix ALLOW_INSECURE_DEBUG suffix")
            .expect("substring match"));
        assert!(!vm
            .check_line("ALLOW_INSECURE_DEBU")
            .expect("partial mismatch"));
    }

    #[test]
    fn test_wasm_vm_traps_on_infinite_loop_fuel_exhaustion() {
        // Minimal WASM module with exported fn `spin() -> i32`: loop { br 0 } end
        let mut b = Vec::new();
        b.extend_from_slice(b"\0asm\x01\x00\x00\x00");
        // Type section: () -> i32
        b.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]);
        // Function section: 1 func of type 0
        b.extend_from_slice(&[3, 2, 1, 0]);
        // Export section: "spin" -> func 0
        b.extend_from_slice(&[7, 8, 1, 4, b's', b'p', b'i', b'n', 0, 0]);
        // Code section: body = 0 locals, loop void (0x03 0x40), br 0 (0x0c 0x00), end (0x0b), i32.const 0 (0x41 0x00), end (0x0b)
        b.extend_from_slice(&[
            10, 11, 1, 9, 0, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00, 0x0b,
        ]);

        let mut vm = WasmInstance::from_bytes(&b).expect("instantiate spin wasm");
        let err = vm.call("spin", &[]).expect_err("expected fuel trap");
        assert!(err.contains("out of instruction fuel"), "got: {err}");
    }

    #[test]
    fn test_wasm_vm_traps_on_out_of_bounds_memory_load() {
        // Exported fn `oob() -> i32`: i32.const 999999, i32.load 0, end
        let mut b = Vec::new();
        b.extend_from_slice(b"\0asm\x01\x00\x00\x00");
        b.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]);
        b.extend_from_slice(&[3, 2, 1, 0]);
        b.extend_from_slice(&[5, 3, 1, 0, 1]); // 1 page = 65536 bytes
        b.extend_from_slice(&[7, 7, 1, 3, b'o', b'o', b'b', 0, 0]);
        // i32.const 0x20000 (131072 = 0x80 0x80 0x08), i32.load align=2 offset=0
        b.extend_from_slice(&[
            10, 11, 1, 9, 0, 0x41, 0x80, 0x80, 0x08, 0x28, 0x02, 0x00, 0x0b,
        ]);

        let mut vm = WasmInstance::from_bytes(&b).expect("instantiate oob wasm");
        let err = vm.call("oob", &[]).expect_err("expected memory trap");
        assert!(err.contains("memory access out of bounds"), "got: {err}");
    }
}
