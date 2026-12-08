# 实验 2A：栈溢出与 ROP 利用 —— 题目构建
#
# 目录说明：
#   ret2text/ ret2syscall/ ret2libc1/ ret2libc2/ ret2libc3/
#       这 5 个二进制是课上原题（ctf-wiki）编译好的产物，随源码一起提交。
#       ⚠ 不要重编：一旦用本机 gcc 重编，函数地址和栈布局都会变，exp 里的偏移就失效了。
#         它们的 .c 只作对照阅读；若要重编，见各文件头部注释里的原始编译命令。
#
#   ret2shellcode/   原题依赖老内核行为，本机适配加了 mprotect（见源码注释），
#                    因此这里可以重编；原版二进制保留为 ret2shellcode_orig。
#   ret2csu/         64 位中级题，用汇编桩复刻 __libc_csu_init。
#   ret2dlresolve/   32 位高级题，伪造动态链接结构。
#
# 用法：
#   make        只构建需要现场编译的 3 个目标
#   make clean  只清理这 3 个目标（课上原题二进制不受影响）

CC       := gcc
CFLAGS32 := -m32 -fno-stack-protector -no-pie -fno-pic -O0 -g
CFLAGS64 := -m64 -fno-stack-protector -no-pie -fno-pic -O0 -g

# 只有这 3 个是从源码现编的
BINS := ret2shellcode/ret2shellcode \
        ret2csu/ret2csu \
        ret2dlresolve/ret2dlresolve

.PHONY: all clean check
all: $(BINS)

# 课上原题二进制：不构建，只检查是否存在
check:
	@for b in ret2text/ret2text ret2syscall/ret2syscall ret2libc1/ret2libc1 \
	          ret2libc2/ret2libc2 ret2libc3/ret2libc3; do \
	  [ -x "$$b" ] || echo "缺少课上原题二进制: $$b"; \
	done; echo "课上原题二进制检查完毕"

ret2shellcode/ret2shellcode: ret2shellcode/ret2shellcode.c
	$(CC) $(CFLAGS32) -z execstack -mpreferred-stack-boundary=2 -o $@ $<

ret2csu/ret2csu: ret2csu/ret2csu.c ret2csu/csu_gadget.S
	$(CC) $(CFLAGS64) -o $@ $^

ret2dlresolve/ret2dlresolve: ret2dlresolve/ret2dlresolve.c
	$(CC) $(CFLAGS32) -Wl,-z,relro,-z,lazy -o $@ $<

clean:
	rm -f $(BINS)
