/*
 * csu_gadget.S —— 复刻老版本 GCC 生成的 __libc_csu_init 指令序列
 *
 * 只需要保证两段代码的相对布局与经典二进制一致：
 *   __libc_csu_init+0x00: mov rdx, r13; mov rsi, r14; mov edi, r15d;
 *                         call qword ptr [r12 + rbx*8]; add rbx, 1;
 *                         cmp rbx, rbp; jnz ...
 *   __libc_csu_init+0x1a: add rsp, 8; pop rbx; pop rbp; pop r12;
 *                         pop r13; pop r14; pop r15; ret
 * 第二段的 0x1a 相对偏移来自经典布局（0x400600 与 0x40061a 之差）。
 */
    .text
    .globl __libc_csu_init
    .type  __libc_csu_init, @function
__libc_csu_init:
    push   %r15
    push   %r14
    mov    %edi, %r15d
    push   %r13
    push   %r12
    xor    %r12d, %r12d
    push   %rbp
    xor    %ebp, %ebp
    push   %rbx
    mov    %rsi, %r14
    mov    %rdx, %r13
    sub    %r12, %rbp
    sub    $8, %rsp
    sar    $3, %rbp
    nop
    test   %rbp, %rbp
    je     2f
    xor    %ebx, %ebx
1:
    mov    %r13, %rdx
    mov    %r14, %rsi
    mov    %r15d, %edi
    call   *(%r12, %rbx, 8)
    add    $1, %rbx
    cmp    %rbp, %rbx
    jne    1b
2:
    add    $8, %rsp
    pop    %rbx
    pop    %rbp
    pop    %r12
    pop    %r13
    pop    %r14
    pop    %r15
    ret
    .size  __libc_csu_init, .-__libc_csu_init

    .section .note.GNU-stack, "", @progbits
