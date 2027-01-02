//! Degraded inputs: the output must stay correct and say what it could not do.
//! Hand-assembled snippets, no context.

use abyss_decomp::*;

fn dec(arch: Arch, code: &[u8]) -> Decompiled {
    decompile(
        arch,
        code,
        0x1000,
        None,
        &TypeTable::default(),
        &NoContext,
        &Options::default(),
    )
}

fn warns(d: &Decompiled, what: &str) -> bool {
    d.warnings.iter().any(|w| w.contains(what))
}

#[test]
fn a_small_second_loop_entry_is_copied_instead_of_jumped_to() {
    // test edi,edi; jz L2; L1: inc dword [rdx]; L2: dec esi; jnz L1; ret   (two loop entries)
    // One statement is shared by the two ways into the loop: each gets its own copy,
    // and what is left is an ordinary loop.
    let code = [
        0x85, 0xff, 0x74, 0x02, 0xff, 0x02, 0xff, 0xce, 0x75, 0xfa, 0xc3,
    ];
    let d = dec(Arch::X86_64, &code);
    assert_eq!(d.stats.gotos, 0, "{}", d.text);
    assert!(!d.text.contains("goto"), "{}", d.text);
    assert_eq!(d.text.matches("++").count(), 2, "one increment before the loop, one in it:\n{}", d.text);
    assert!(d.text.contains("--") || d.text.contains("- 1"), "{}", d.text);

    // On RISC-V: beqz a0, L2; L1: sw a1,0(a2); addi a1,a1,-1; L2: bnez a1, L1; ret
    let rv = [0x19, 0xc1, 0x0c, 0xc2, 0xfd, 0x15, 0xf5, 0xfd, 0x82, 0x80];
    let d = dec(Arch::Riscv64, &rv);
    assert_eq!(d.stats.gotos, 0, "{}", d.text);
}

#[test]
fn irreducible_loop_uses_goto_and_says_so() {
    // test edi,edi; jz L2; L1: inc dword [rdx]; inc dword [rdx+4]; inc dword [rdx+8];
    // inc dword [rdx+12]; L2: dec esi; jnz L1; ret   (two loop entries, and too much
    // between them to repeat)
    let code = [
        0x85, 0xff, 0x74, 0x0b, 0xff, 0x02, 0xff, 0x42, 0x04, 0xff, 0x42, 0x08, 0xff, 0x42, 0x0c, 0xff, 0xce, 0x75, 0xf1, 0xc3,
    ];
    let d = dec(Arch::X86_64, &code);
    assert!(
        d.stats.gotos > 0 && d.text.contains("goto L_"),
        "{}",
        d.text
    );
    assert!(warns(&d, "goto"), "{:?}", d.warnings);
    // Both register updates and the loop test are still there.
    assert!(
        d.text.contains("++") || d.text.contains("+ 1"),
        "{}",
        d.text
    );
    assert!(
        d.text.contains("--") || d.text.contains("- 1"),
        "{}",
        d.text
    );
    let blocks = control_flow(Arch::X86_64, &code, 0x1000, &NoContext);
    assert_eq!(blocks.len(), 4, "{blocks:?}");
    assert_eq!(
        blocks[2].succs,
        vec![0x1004, 0x1013],
        "taken target first: {blocks:?}"
    );
    assert!(blocks[3].exits && !blocks[0].exits);

    // The same shape on RISC-V: beqz a0, L2; L1: sw a1,0(a2); sw a1,4(a2); sw a1,8(a2);
    // sw a1,12(a2); addi a1,a1,-1; L2: bnez a1, L1; ret
    let rv = [
        0x11, 0xc5, 0x0c, 0xc2, 0x4c, 0xc2, 0x0c, 0xc6, 0x4c, 0xc6, 0xfd, 0x15, 0xfd, 0xf9, 0x82, 0x80,
    ];
    let d = dec(Arch::Riscv64, &rv);
    assert!(
        d.stats.gotos > 0 && warns(&d, "goto"),
        "{}\n{:?}",
        d.text,
        d.warnings
    );
}

#[test]
fn unresolved_jump_table_is_a_computed_goto_with_a_warning() {
    // lea rax,[rip+0x100]; movsxd rcx,[rax+rdi*4]; add rax,rcx; jmp rax  (table unreadable)
    let code = [
        0x48, 0x8d, 0x05, 0x00, 0x01, 0x00, 0x00, 0x48, 0x63, 0x0c, 0xb8, 0x48, 0x01, 0xc8, 0xff,
        0xe0,
    ];
    let d = dec(Arch::X86_64, &code);
    assert!(d.text.contains("goto *"), "{}", d.text);
    assert!(warns(&d, "jump table"), "{:?}", d.warnings);
    let blocks = control_flow(Arch::X86_64, &code, 0x1000, &NoContext);
    assert!(
        blocks.len() == 1 && blocks[0].exits && blocks[0].succs.is_empty(),
        "{blocks:?}"
    );
}

#[test]
fn tail_call_through_pointer_is_an_indirect_call() {
    // jmp [rdi+8]
    let d = dec(Arch::X86_64, &[0xff, 0x67, 0x08]);
    assert!(
        d.text.contains("return (*") && d.text.contains("arg0 + 8"),
        "{}",
        d.text
    );
    assert!(!d.text.contains("goto"), "{}", d.text);
    // jr a5 (c.jr): tail call through a register on RISC-V
    let d = dec(Arch::Riscv64, &[0x82, 0x87]);
    assert!(d.text.contains("(*"), "{}", d.text);
}

#[test]
fn unlifted_instruction_is_shown_as_asm_with_its_registers() {
    // mov ecx, edi; rdmsr; mov eax, edx; ret
    let d = dec(Arch::X86_64, &[0x89, 0xf9, 0x0f, 0x32, 0x89, 0xd0, 0xc3]);
    assert_eq!(d.stats.unlifted, 1);
    assert!(d.text.contains("__asm(\"rdmsr\""), "{}", d.text);
    // rdmsr reads ecx (set from the argument) and the result read afterwards is the
    // register it wrote, not a stale value.
    assert!(d.text.contains("rcx = "), "{}", d.text);
    assert!(d.text.contains("= rdx;"), "{}", d.text);
    assert!(warns(&d, "__asm"), "{:?}", d.warnings);
}

#[test]
fn dynamic_stack_adjustment_is_reported() {
    // push rbp; mov rbp,rsp; sub rsp,rdi; mov [rsp],esi; mov eax,[rsp]; leave; ret
    let code = [
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x29, 0xfc, 0x89, 0x34, 0x24, 0x8b, 0x04, 0x24, 0xc9, 0xc3,
    ];
    let d = dec(Arch::X86_64, &code);
    assert!(warns(&d, "stack pointer"), "{}\n{:?}", d.text, d.warnings);
    // The store below the moved stack pointer is not dropped.
    assert!(d.text.contains(" = arg1;"), "{}", d.text);
}

#[test]
fn invalid_bytes_inside_a_function() {
    // nop; (bad); ret  and an instruction of a custom extension on RISC-V
    let d = dec(Arch::X86_64, &[0x90, 0x06, 0xc3]);
    assert!(d.text.contains("__asm(\".byte 0x06\")"), "{}", d.text);
    assert!(!d.warnings.is_empty());
    let d = dec(Arch::Riscv64, &[0x0b, 0x00, 0x00, 0x00, 0x82, 0x80]);
    assert!(
        d.text.contains("__asm(\".byte 0x0b, 0x00, 0x00, 0x00\")"),
        "{}",
        d.text
    );
    assert_eq!(d.stats.unlifted, 1);
}

#[test]
fn empty_and_tiny_inputs() {
    for arch in [Arch::X86_64, Arch::Riscv64] {
        assert!(disassemble(arch, &[], 0).is_empty());
        assert!(control_flow(arch, &[], 0, &NoContext).is_empty());
        let d = dec(arch, &[]);
        assert!(!d.text.is_empty() && !d.warnings.is_empty());
        let d = dec(arch, &[0x00]);
        assert!(!d.text.is_empty());
    }
    // A lone `ret` on each architecture.
    let d = dec(Arch::X86_64, &[0xc3]);
    assert!(d.text.starts_with("void sub_1000(void)"), "{}", d.text);
    let d = dec(Arch::Riscv64, &[0x82, 0x80]);
    assert!(d.text.starts_with("void sub_1000(void)"), "{}", d.text);
}
