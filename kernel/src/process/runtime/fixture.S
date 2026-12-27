// SPDX-License-Identifier: Apache-2.0
// Original native test applications, embedded as ELF files in boot-image rodata.
// They are copied by the same untrusted ELF loader used for future boot modules.
.section .rodata
.macro APPLICATION name, data_address
.balign 16
.global \name
\name:
    .byte 0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0
    .zero 7
    .short 2, 62
    .long 1
    .quad 0x400000, 64, 0
    .long 0
    .short 64, 56, 2, 0, 0, 0
    .long 1, 5
    .quad 4096, 0x400000, 0, .Lcode_end\@ - .Lcode\@, .Lcode_end\@ - .Lcode\@, 4096
    .long 1, 6
    .quad 8192, \data_address, 0, 8, 4096, 4096
    .zero 4096 - (. - \name)
.Lcode\@:
    mov r13, rdi
    mov r14, rsi
    mov r15, rdx
    mov ebx, \data_address
    test rsp, 15
    jnz .Lfail\@
    mov ax, cs
    cmp ax, 0x2b
    jne .Lfail\@
    mov ax, ss
    cmp ax, 0x23
    jne .Lfail\@
    cmp qword ptr [rbx], 0x11223344
    jne .Lfail\@
    mov ecx, 8
.Lbss\@:
    cmp qword ptr [rbx + rcx], 0
    jne .Lfail\@
    add ecx, 8
    cmp ecx, 4096
    jne .Lbss\@
    mov [rbx + 8], r15
    mov r8d, 8
    mov r9d, 9
    mov r10d, 10
    mov r11d, 11
    mov ecx, 12
    mov edx, 13
    mov esi, 14
    mov ebp, 15
    std
    xor eax, eax
    int 128
    cmp eax, 0x10000
    jne .Lfail\@
    pushfq
    pop rax
    cld
    test eax, 0x400
    jz .Lfail\@
    test eax, 0x3000
    jnz .Lfail\@
    cmp r8d, 8
    jne .Lfail\@
    cmp r9d, 9
    jne .Lfail\@
    cmp r10d, 10
    jne .Lfail\@
    cmp r11d, 11
    jne .Lfail\@
    cmp ecx, 12
    jne .Lfail\@
    cmp edx, 13
    jne .Lfail\@
    cmp esi, 14
    jne .Lfail\@
    cmp ebp, 15
    jne .Lfail\@
    mov eax, 3
    int 128
    test rax, rax
    jz .Lfail\@
    mov [rbx + 16], rax
    mov eax, 0xffff
    int 128
    cmp rax, -1
    jne .Lfail\@
    cmp r13, 0
    je .Lworker\@
    cmp r13, 1
    je .Lspin\@
    cmp r13, 2
    je .Lread\@
    cmp r13, 3
    je .Lwrite\@
    cmp r13, 4
    je .Lexecute\@
    cmp r13, 5
    je .Lcli\@
    cmp r13, 6
    je .Lud\@
    cmp r13, 7
    je .Lfp\@
    cmp r13, 8
    je .Lgate\@
    cmp r13, 9
    je .Lstack\@
    cmp r13, 10
    je .Lquota\@
    cmp r13, 11
    je .Lsyscall\@
    cmp r13, 12
    je .Lport\@
    cmp r13, 13
    je .Lhalt\@
    cmp r13, 14
    je .Lfast_stack\@
    jmp .Lfail\@
.Lworker\@:
    mov eax, 2
    mov rdi, r15
    int 128
    test rax, rax
    jnz .Lfail\@
    cmp [rbx + 8], r15
    jne .Lfail\@
    mov eax, 3
    int 128
    cmp [rbx + 16], rax
    jne .Lfail\@
    mov rdi, r15
    mov eax, 1
    int 128
    ud2
.Lspin\@:
    cmp [rbx + 8], r15
    jne .Lfail\@
    inc qword ptr [rbx + 24]
    inc r12
    jmp .Lspin\@
.Lread\@:
    mov rax, [r14]
    jmp .Lfail\@
.Lwrite\@:
    mov [r14], r15
    jmp .Lfail\@
.Lexecute\@:
    call r14
    jmp .Lfail\@
.Lcli\@:
    cli
    jmp .Lfail\@
.Lud\@:
    ud2
.Lfp\@:
    stmxcsr dword ptr [rbx + 160]
    cmp dword ptr [rbx + 160], 0x1f80
    jne .Lfail\@
    fnstcw word ptr [rbx + 164]
    cmp word ptr [rbx + 164], 0x037f
    jne .Lfail\@
    mov [rbx + 32], r14
    mov [rbx + 40], r15
    mov [rbx + 48], r15
    mov [rbx + 56], r14
    mov [rbx + 64], r15
    movdqa xmm0, [rbx + 32]
    movdqa xmm1, [rbx + 48]
    fild qword ptr [rbx + 64]
    fld1
    faddp
    mov r12d, 4
.Lfp_yield\@:
    mov eax, 3
    syscall
    cmp [rbx + 16], rax
    jne .Lfail\@
    dec r12d
    jnz .Lfp_yield\@
    mov eax, 15
    xor edi, edi
    xor esi, esi
    xor edx, edx
    syscall
    mov [rbx + 80], rax
    xor r12d, r12d
.Lfp_spin\@:
    inc r12
    mov edx, 500000
.Lfp_burn\@:
    dec edx
    jnz .Lfp_burn\@
    mov eax, 15
    xor edi, edi
    xor esi, esi
    xor edx, edx
    syscall
    sub rax, [rbx + 80]
    cmp rax, 3
    jb .Lfp_spin\@
    fistp qword ptr [rbx + 96]
    mov rax, r15
    inc rax
    cmp [rbx + 96], rax
    jne .Lfail\@
    movdqa [rbx + 112], xmm0
    movdqa [rbx + 128], xmm1
    cmp [rbx + 112], r14
    jne .Lfail\@
    cmp [rbx + 120], r15
    jne .Lfail\@
    cmp [rbx + 128], r15
    jne .Lfail\@
    cmp [rbx + 136], r14
    jne .Lfail\@
    paddq xmm0, xmm1
    movdqa [rbx + 144], xmm0
    mov rax, r14
    add rax, r15
    cmp [rbx + 144], rax
    jne .Lfail\@
    cmp [rbx + 152], rax
    jne .Lfail\@
    mov rdi, r15
    mov eax, 1
    syscall
    ud2
.Lgate\@:
    int 129
    jmp .Lfail\@
.Lstack\@:
    mov rsp, 0x0000800000000000
    mov eax, 0
    int 128
    jmp .Lfail\@
.Lsyscall\@:
    mov ebp, 0x55aa1234
    mov r12d, 0x12345678
    std
    xor eax, eax
    syscall
    cmp rax, 0x10000
    jne .Lfail\@
    pushfq
    pop rax
    cld
    test eax, 0x400
    jz .Lfail\@
    test eax, 0x3000
    jnz .Lfail\@
    cmp rbp, 0x55aa1234
    jne .Lfail\@
    cmp r12, 0x12345678
    jne .Lfail\@
    mov eax, 3
    syscall
    cmp [rbx + 16], rax
    jne .Lfail\@
    mov eax, 0xffff
    syscall
    cmp rax, -1
    jne .Lfail\@
    mov eax, 2
    mov rdi, r15
    syscall
    test rax, rax
    jnz .Lfail\@
    mov rdi, r15
    mov eax, 1
    syscall
    ud2
// Zero-argument GET_PID is served by the lock-free fast path, so an unusable
// stack pointer must be refused there and not only by the ordinary syscall path.
.Lfast_stack\@:
    xor edi, edi
    xor esi, esi
    xor edx, edx
    mov rsp, r14
    mov eax, 3
    syscall
    jmp .Lfail\@
.Lport\@:
    mov dx, 0x80
    out dx, al
    jmp .Lfail\@
.Lhalt\@:
    hlt
    jmp .Lfail\@
.Lquota\@:
    mov r12d, 8
.Lreports\@:
    mov eax, 2
    mov rdi, r15
    int 128
    test rax, rax
    jnz .Lfail\@
    dec r12d
    jnz .Lreports\@
    mov eax, 2
    int 128
    cmp rax, -2
    jne .Lfail\@
    mov eax, 1
    mov rdi, r15
    int 128
.Lfail\@:
    mov eax, 1
    mov edi, 0xbad
    int 128
    ud2
.Lcode_end\@:
    .zero 8192 - (. - \name)
    .quad 0x11223344
.global \name\()_end
\name\()_end:
.endm
APPLICATION rustic_user_elf, 0x600000
APPLICATION rustic_victim_elf, 0x700000

// Position-independent ET_DYN ELF64 fixture with PT_DYNAMIC (R_X86_64_RELATIVE)
// and Variant-II PT_TLS (.tdata + .tbss) verified live across main + worker threads.
.balign 16
.global rustic_pie_tls_elf
rustic_pie_tls_elf:
    // ELF64 Header (64 bytes): ET_DYN (3), EM_X86_64 (62), e_entry = 0, e_phnum = 4
    .byte 0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0
    .zero 7
    .short 3, 62
    .long 1
    .quad 0, 64, 0
    .long 0
    .short 64, 56, 4, 0, 0, 0
    // Phdr 0: PT_LOAD RX (code + .rela.dyn at +0x800), vaddr 0x0000, file 0x1000
    .long 1, 5
    .quad 0x1000, 0x0000, 0, 0x1000, 0x1000, 0x1000
    // Phdr 1: PT_LOAD RW (reloc_ptr + sentinel + PT_DYNAMIC + PT_TLS), vaddr 0x1000, file 0x2000
    .long 1, 6
    .quad 0x2000, 0x1000, 0, 0x0300, 0x1000, 0x1000
    // Phdr 2: PT_DYNAMIC, vaddr 0x1100, file 0x2100, size 64
    .long 2, 6
    .quad 0x2100, 0x1100, 0, 64, 64, 8
    // Phdr 3: PT_TLS, vaddr 0x1200, file 0x2200, filesz 16, memsz 32, align 16
    .long 7, 4
    .quad 0x2200, 0x1200, 0, 16, 32, 16
    .zero 0x1000 - (. - rustic_pie_tls_elf)

.Lpie_code:
    // Compute PIE load base via RIP-relative LEA and verify it lies in the page-aligned
    // Ring-0 ASLR PIE band [0x02000000, 0x06000000).
    lea r12, [rip + .Lpie_code]
    test r12, 0xfff
    jnz .Lpie_fail
    mov rax, 0x02000000
    cmp r12, rax
    jb .Lpie_fail
    mov rax, 0x06000000
    cmp r12, rax
    jae .Lpie_fail
    // Verify R_X86_64_RELATIVE patched [base + 0x1000] to (base + 0x1008) pointing to sentinel.
    lea rbx, [r12 + 0x1000]
    mov r8, qword ptr [rbx]
    lea rcx, [rbx + 8]
    cmp r8, rcx
    jne .Lpie_fail
    mov rax, 0x5049455f544c5321
    cmp qword ptr [r8], rax
    jne .Lpie_fail
    // Verify main thread Variant-II PT_TLS: fs:[0] == tp != 0, .tdata initialized, .tbss zeroed.
    mov r9, qword ptr fs:[0]
    test r9, r9
    jz .Lpie_fail
    mov rax, 0x1122334455667788
    cmp qword ptr fs:[-32], rax
    jne .Lpie_fail
    mov rax, 0xaabbccddeeff0011
    cmp qword ptr fs:[-24], rax
    jne .Lpie_fail
    cmp qword ptr fs:[-16], 0
    jne .Lpie_fail
    cmp qword ptr fs:[-8], 0
    jne .Lpie_fail
    // Mutate main thread's .tbss slot before spawning worker.
    mov rax, 0x4d41494e544c5301
    mov qword ptr fs:[-16], rax
    // Spawn worker thread with fs_base = 0 so kernel auto-initializes PT_TLS on worker stack.
    mov eax, 30
    lea rdi, [rip + .Lpie_worker]
    mov rsi, r9
    xor edx, edx
    syscall
    test rax, rax
    jz .Lpie_fail
    mov r13, rax
    // Join worker thread and require exit code 0x77.
    mov eax, 32
    mov rdi, r13
    xor esi, esi
    xor edx, edx
    syscall
    cmp rax, 0x77
    jne .Lpie_fail
    // Re-verify main thread TLS was untouched by worker.
    mov rax, 0x4d41494e544c5301
    cmp qword ptr fs:[-16], rax
    jne .Lpie_fail
    // Clean exit(0).
    mov eax, 1
    xor edi, edi
    syscall
    ud2

.Lpie_worker:
    // Worker verifies its own distinct Variant-II PT_TLS block initialized fresh from template.
    mov r10, qword ptr fs:[0]
    test r10, r10
    jz .Lpie_wfail
    cmp r10, rdi
    je .Lpie_wfail
    mov rax, 0x1122334455667788
    cmp qword ptr fs:[-32], rax
    jne .Lpie_wfail
    mov rax, 0xaabbccddeeff0011
    cmp qword ptr fs:[-24], rax
    jne .Lpie_wfail
    cmp qword ptr fs:[-16], 0
    jne .Lpie_wfail
    cmp qword ptr fs:[-8], 0
    jne .Lpie_wfail
    mov rax, 0x574f524b544c5302
    mov qword ptr fs:[-16], rax
    mov eax, 31
    mov edi, 0x77
    syscall
    ud2

.Lpie_wfail:
    mov eax, 31
    mov edi, 0xbad2
    syscall
    ud2

.Lpie_fail:
    mov eax, 1
    mov edi, 0xbad1
    syscall
    ud2

    // Pad code segment to offset +0x800 for .rela.dyn table (file 0x1800, vaddr 0x0800).
    .zero 0x1800 - (. - rustic_pie_tls_elf)
    // Single Elf64_Rela: r_offset = 0x1000, r_info = R_X86_64_RELATIVE (8), r_addend = 0x1008
    .quad 0x1000, 8, 0x1008

    // Pad to file 0x2000 (RW PT_LOAD vaddr 0x1000).
    .zero 0x2000 - (. - rustic_pie_tls_elf)
    // +0x000: relocation target (initially 0; kernel patches to PIE_LOAD_BASE + 0x1008)
    .quad 0
    // +0x008: sentinel qword "PIE_TLS!"
    .quad 0x5049455f544c5321

    // Pad to file 0x2100 (PT_DYNAMIC vaddr 0x1100): DT_RELA, DT_RELASZ, DT_RELAENT, DT_NULL
    .zero 0x2100 - (. - rustic_pie_tls_elf)
    .quad 7, 0x0800
    .quad 8, 24
    .quad 9, 24
    .quad 0, 0

    // Pad to file 0x2200 (PT_TLS .tdata template vaddr 0x1200): 16 initialized bytes
    .zero 0x2200 - (. - rustic_pie_tls_elf)
    .quad 0x1122334455667788
    .quad 0xaabbccddeeff0011

    // Pad to file 0x2300 (end of RW file_size).
    .zero 0x2300 - (. - rustic_pie_tls_elf)
.global rustic_pie_tls_elf_end
rustic_pie_tls_elf_end:
