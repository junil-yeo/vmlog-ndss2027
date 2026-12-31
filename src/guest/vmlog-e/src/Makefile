# VMLog-E: the eBPF object and the loader.  Neither names a kernel build: the object
# is relocated against the running kernel's BTF, the loader is static.
#
#   make            both, with the distribution's clang and libbpf
#   make STATIC=1   the loader with everything linked in (needs libbpf.a, libelf.a,
#                   libz.a, libzstd.a)
CLANG   ?= clang
CC      ?= cc
ARCHINC ?= /usr/include/x86_64-linux-gnu
HOSTABI ?= ../../../host/vmlog_host
VMLOG   ?= ../../vmlog/include
LIBBPF  ?=
INC     := -Iinclude -I$(HOSTABI) $(LIBBPF)
ifeq ($(STATIC),1)
LIBS    := -static -lbpf -lelf -lz -lzstd
else
LIBS    := -lbpf
endif

all: bpf/vmlog_e.bpf.o loader/vmlog_e_loader

bpf/vmlog_e.bpf.o: bpf/vmlog_e.bpf.c include/vmlog_e.h include/ve_table.h $(HOSTABI)/frontend_abi.h
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 $(INC) -I$(ARCHINC) -c $< -o $@

loader/vmlog_e_loader: loader/vmlog_e_loader.c loader/abi_check.c include/vmlog_e.h $(HOSTABI)/frontend_abi.h
	$(CC) -O2 -Wall -I$(VMLOG) $(INC) -o $@ loader/vmlog_e_loader.c loader/abi_check.c $(LDPATH) $(LIBS)

clean:
	rm -f bpf/vmlog_e.bpf.o loader/vmlog_e_loader
.PHONY: all clean
