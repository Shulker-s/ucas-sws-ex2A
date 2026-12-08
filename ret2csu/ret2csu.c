/*
 * ret2csu —— 中级 ROP：利用 __libc_csu_init 中的通用 gadget 控制 rdi/rsi/rdx
 *
 * 编译：gcc -m64 -fno-stack-protector -no-pie -fno-pic -o ret2csu ret2csu.c csu_gadget.S
 * 保护：NX enabled / No PIE / No Canary
 *
 * 说明：glibc 2.34 之后，链接器不再把 __libc_csu_init 链入可执行文件，
 *       因此这里用 csu_gadget.S 显式复刻了老版本 GCC 生成的 __libc_csu_init
 *       指令序列，以便在较新的环境中完整复现 ret2csu 技术。
 *
 * 漏洞点：vuln() 中 gets(s) 溢出，可覆盖返回地址。
 * 利用点：程序中没有出现 "/bin/sh"，system() 虽然被导入但参数与利用无关；
 *         借助 csu gadget 先 read(0, buf, n) 把 "/bin/sh" 写进 .bss，
 *         再以 buf 为参数调用 system()。
 */
#include <stdio.h>
#include <stdlib.h>

char buf[0x100];

void secure(void)
{
    system("echo 'system() imported but not useful'");
}

void vuln(void)
{
    char s[0x20];

    gets(s);
}

int main(void)
{
    puts("Welcome to ret2csu~!");
    vuln();
    puts("Bye.");
    return 0;
}
