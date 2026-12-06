.code

GF2_ADD MACRO dst, src, tmp
    mov tmp, dst
    or dst, src
    and tmp, src
    sub dst, tmp
ENDM

GF2_XTIME MACRO reg, tmp1, tmp2
    mov tmp1, reg
    sar tmp1, 63
    and tmp1, 01Bh
    shl reg, 1
    GF2_ADD reg, tmp1, tmp2
ENDM

GF2_POLY_MIX MACRO reg, t1, t4, tmp1, tmp2
    mov t1, reg
    GF2_XTIME t1, tmp1, tmp2
    mov t4, t1
    GF2_XTIME t4, tmp1, tmp2
    GF2_XTIME t4, tmp1, tmp2
    GF2_XTIME t4, tmp1, tmp2
    GF2_ADD reg, t1, tmp1
    GF2_ADD reg, t4, tmp1
ENDM

ARX_G MACRO a, b, c, d
    add a, b
    GF2_ADD d, a, rax
    ror d, 32
    add c, d
    GF2_ADD b, c, rax
    ror b, 24
    add a, b
    GF2_ADD d, a, rax
    ror d, 16
    add c, d
    GF2_ADD b, c, rax
    ror b, 63
ENDM

NL_MIX MACRO dst, a, b
    mov rax, a
    not rax
    and rax, b
    GF2_ADD dst, rax, rdx
ENDM

QCRF_STEP MACRO dst, src, c1, c2, key_slot
    mov rax, src
    shl rax, 1
    or rax, 1
    imul rax, dst
    mov rdx, rax
    ror rdx, 32
    GF2_ADD rax, rdx, rsi
    GF2_ADD dst, rax, rsi
    mov rax, dst
    mov qword ptr [rsp + 32], rcx
    GF2_POLY_MIX rax, rdx, rcx, rbx, rsi
    mov rcx, qword ptr [rsp + 32]
    mov dst, rax
    mov rax, src
    and rax, c1
    and rax, c2
    mov rdx, src
    not rdx
    and rdx, c1
    add rax, rdx
    ror rax, 19
    GF2_ADD dst, rax, rsi
    mov rax, src
    and rax, key_slot
    mov rdx, key_slot
    not rdx
    and rdx, dst
    ror rdx, cl
    GF2_ADD rax, rdx, rsi
    GF2_ADD dst, rax, rsi
    add dst, qword ptr [rsp + 16]
ENDM

DIFF_MIX_LANE MACRO reg, dst_off, src_off, cross_off, rot_imm, c_reg
    mov reg, qword ptr [rdi + dst_off]
    add reg, c_reg
    mov rax, qword ptr [rsi + src_off]
    shl rax, 1
    or rax, 1
    imul reg, rax
    mov rax, qword ptr [rsi + cross_off]
    ror rax, rot_imm
    GF2_ADD reg, rax, rdx
ENDM

PUBLIC quentra_asm_capabilities
quentra_asm_capabilities PROC
    push rbx
    mov r8d, 0

    mov eax, 0
    cpuid
    mov r9d, eax

    cmp r9d, 1
    jb caps_done

    mov eax, 1
    mov ecx, 0
    cpuid
    bt ecx, 25
    jnc caps_check_avx2
    or r8d, 2

caps_check_avx2:
    cmp r9d, 7
    jb caps_done

    mov eax, 7
    mov ecx, 0
    cpuid
    bt ebx, 5
    jnc caps_done
    or r8d, 1

caps_done:
    mov eax, r8d
    pop rbx
    ret
quentra_asm_capabilities ENDP

PUBLIC quentra_asm_diffuse_mix
quentra_asm_diffuse_mix PROC
    test rcx, rcx
    jz diff_ret
    test rdx, rdx
    jz diff_ret

    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15

    mov rdi, rcx
    mov rsi, rdx
    mov rbp, 09E3779B97F4A7C15h

    DIFF_MIX_LANE r8,  0,  0,  24, 13, rbp
    DIFF_MIX_LANE r9,  8,  8,  32, 19, rbp
    DIFF_MIX_LANE r10, 16, 16, 40, 29, rbp
    DIFF_MIX_LANE r11, 24, 24, 48, 31, rbp
    DIFF_MIX_LANE r12, 32, 32, 56, 37, rbp
    DIFF_MIX_LANE r13, 40, 40, 0,  41, rbp
    DIFF_MIX_LANE r14, 48, 48, 8,  47, rbp
    DIFF_MIX_LANE r15, 56, 56, 16, 53, rbp

    ARX_G r8, r10, r12, r14
    ARX_G r9, r11, r13, r15
    ARX_G r8, r11, r12, r15
    ARX_G r9, r10, r13, r14

    GF2_POLY_MIX r8,  rax, rdx, rbx, rcx
    GF2_POLY_MIX r9,  rax, rdx, rbx, rcx
    GF2_POLY_MIX r10, rax, rdx, rbx, rcx
    GF2_POLY_MIX r11, rax, rdx, rbx, rcx
    GF2_POLY_MIX r12, rax, rdx, rbx, rcx
    GF2_POLY_MIX r13, rax, rdx, rbx, rcx
    GF2_POLY_MIX r14, rax, rdx, rbx, rcx
    GF2_POLY_MIX r15, rax, rdx, rbx, rcx

    ARX_G r8, r10, r12, r14
    ARX_G r9, r11, r13, r15
    ARX_G r8, r11, r12, r15
    ARX_G r9, r10, r13, r14

    mov qword ptr [rdi],      r8
    mov qword ptr [rdi + 8],  r9
    mov qword ptr [rdi + 16], r10
    mov qword ptr [rdi + 24], r11
    mov qword ptr [rdi + 32], r12
    mov qword ptr [rdi + 40], r13
    mov qword ptr [rdi + 48], r14
    mov qword ptr [rdi + 56], r15

    mov r8d, 0
    mov r9d, 0
    mov r10d, 0
    mov r11d, 0
    mov eax, 0
    mov edx, 0
    mov ecx, 0
    mov ebx, 0
    mov ebp, 0

    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbp
    pop rbx

diff_ret:
    ret
quentra_asm_diffuse_mix ENDP

PUBLIC quentra_asm_permute_block
quentra_asm_permute_block PROC
    test rcx, rcx
    jz perm_ret
    test rdx, rdx
    jz perm_ret
    test r8d, r8d
    jz perm_ret

    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56

    mov rdi, rcx
    mov rsi, rdx
    mov dword ptr [rsp], r8d
    mov rax, 06A09E667F3BCC908h
    mov qword ptr [rsp + 48], rax
    mov rbp, 09E3779B97F4A7C15h

    mov r8,  qword ptr [rdi]
    mov r9,  qword ptr [rdi + 8]
    mov r10, qword ptr [rdi + 16]
    mov r11, qword ptr [rdi + 24]
    mov r12, qword ptr [rdi + 32]
    mov r13, qword ptr [rdi + 40]
    mov r14, qword ptr [rdi + 48]
    mov r15, qword ptr [rdi + 56]

    mov rax, 0BB67AE8584CAA73Bh
    GF2_ADD r8, rax, rdx
    add r9, qword ptr [rsp + 48]
    mov rax, 0243F6A8885A308D3h
    GF2_ADD r10, rax, rdx
    add r11, rbp
    mov rax, 0B7E151628AED2A6Bh
    GF2_ADD r12, rax, rdx

perm_loop:
    mov rax, 0243F6A8885A308D3h
    add rax, rbp
    add rax, qword ptr [rsp + 48]
    mov rdx, 0BB67AE8584CAA73Bh
    imul rax, rdx
    mov qword ptr [rsp + 48], rbp
    mov rbp, rax
    mov rbx, rax

    mov rax, qword ptr [rsi]
    GF2_ADD rax, rbx, rdx
    GF2_ADD r8, rax, rdx
    add r9, qword ptr [rsi + 8]
    mov rax, qword ptr [rsi + 16]
    GF2_ADD r10, rax, rdx
    add r11, qword ptr [rsi + 24]
    mov rax, rbx
    ror rax, 21
    mov rcx, qword ptr [rsi + 32]
    GF2_ADD rax, rcx, rdx
    GF2_ADD r12, rax, rdx
    add r13, qword ptr [rsi + 40]
    mov rax, qword ptr [rsi + 48]
    GF2_ADD r14, rax, rdx
    add r15, qword ptr [rsi + 56]

    ARX_G r8, r10, r12, r14
    ARX_G r9, r11, r13, r15

    mov rax, rbx
    mov rdx, qword ptr [rsi + 24]
    GF2_ADD rax, rdx, rcx
    mov qword ptr [rsp + 8], rax
    mov rax, rbx
    shr rax, 58
    or eax, 1
    mov ecx, eax
    mov qword ptr [rsp + 16], rbx
    mov qword ptr [rsp + 40], rsi

    QCRF_STEP r8,  r9,  r10, r11, qword ptr [rsp + 8]
    QCRF_STEP r10, r11, r12, r13, qword ptr [rsp + 8]
    QCRF_STEP r12, r13, r14, r15, qword ptr [rsp + 8]
    QCRF_STEP r14, r15, r8,  r9,  qword ptr [rsp + 8]

    mov rsi, qword ptr [rsp + 40]

    NL_MIX r8,  r9,  r10
    NL_MIX r11, r12, r13
    NL_MIX r14, r15, r8
    NL_MIX r9,  r10, r11
    NL_MIX r12, r13, r14
    NL_MIX r15, r8,  r9
    NL_MIX r10, r11, r12
    NL_MIX r13, r14, r15

    ARX_G r8, r11, r12, r15
    ARX_G r9, r10, r13, r14

    dec dword ptr [rsp]
    jnz perm_loop

    mov qword ptr [rdi],      r8
    mov qword ptr [rdi + 8],  r9
    mov qword ptr [rdi + 16], r10
    mov qword ptr [rdi + 24], r11
    mov qword ptr [rdi + 32], r12
    mov qword ptr [rdi + 40], r13
    mov qword ptr [rdi + 48], r14
    mov qword ptr [rdi + 56], r15

    mov eax, 0
    mov ecx, 0
    mov edx, 0
    mov ebx, 0
    mov ebp, 0
    mov r8d, 0
    mov r9d, 0
    mov r10d, 0
    mov r11d, 0
    mov qword ptr [rsp], 0
    mov qword ptr [rsp + 8], 0
    mov qword ptr [rsp + 16], 0
    mov qword ptr [rsp + 24], 0
    mov qword ptr [rsp + 32], 0
    mov qword ptr [rsp + 40], 0
    mov qword ptr [rsp + 48], 0

    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbp
    pop rbx

perm_ret:
    ret
quentra_asm_permute_block ENDP

END
