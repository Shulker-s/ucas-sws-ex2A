/*
 * ret2shellcode —— 课上原版（ctf-wiki）：gets 溢出 + strncpy 把输入拷进 .bss 的 buf2
 *
 * 说明（重要）：
 *   原题依赖老内核的 READ_IMPLIES_EXEC 行为（32 位程序带可执行栈时，所有可读页也一并可执行），
 *   因此在当年 .bss 里的 buf2 可以直接执行 shellcode。现代内核（本机 6.18）已经收紧了这个行为，
 *   实测 .bss 只剩 rw-，跳到 buf2 会 SIGSEGV。
 *   为了让这道题在现代环境仍可复现，这里只在原题逻辑上增加了一行 mprotect，把 buf2 所在页
 *   显式设为 RWX；其余代码与原题完全一致。报告中对此有说明。
 *
 * 编译：gcc -m32 -fno-stack-protector -no-pie -fno-pic -z execstack -O0 -g -o ret2shellcode ret2shellcode.c
 */
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

char buf2[100];

int main(void)
{
    setvbuf(stdout, 0LL, 2, 0LL);
    setvbuf(stdin, 0LL, 1, 0LL);

    char buf[100];

    /* 仅为现代内核复现而加：把 buf2 所在页设为 RWX */
    mprotect((void *)((unsigned long)buf2 & ~0xfffUL), 0x1000,
             PROT_READ | PROT_WRITE | PROT_EXEC);

    printf("No system for you this time !!!\n");
    gets(buf);
    strncpy(buf2, buf, 100);
    printf("bye bye ~");

    return 0;
}
