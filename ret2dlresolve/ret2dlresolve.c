/*
 * ret2dlresolve —— 高级 ROP：伪造重定位表项，让动态链接器替我们解析 system
 *
 * 编译：gcc -m32 -fno-stack-protector -no-pie -fno-pic -mpreferred-stack-boundary=2 \
 *            -Wl,-z,relro,-z,lazy -O0 -o ret2dlresolve ret2dlresolve.c
 * 保护：Partial RELRO（.dynamic/.rel.plt 只读，但 .bss 可写）/ NX / No PIE / No Canary
 *
 * 漏洞点：gets(s) 溢出。
 * 利用点：程序既没有 system 也没有 "/bin/sh"，甚至连 system 的导入记录都没有。
 *         于是把伪造的重定位表项、符号表项、字符串表项写进 .bss，再调用
 *         PLT0，用伪造的 reloc_offset 让 _dl_runtime_resolve 解析出 system。
 */
#include <stdio.h>

char buf[0x400];   /* 供第一阶段 gets 写入伪造的动态链接结构 */

int main(void)
{
    char s[100];

    puts("Welcome to ret2dlresolve~!");
    gets(s);

    return 0;
}
