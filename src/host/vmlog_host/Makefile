# vmlog_host.ko -- VMLog's host side beside an unmodified KVM.
# Builds against the headers of any kernel from 5.15 on; nothing of KVM is needed
# but its public headers.  KVER=... or KDIR=... picks another kernel.
KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build

obj-m := vmlog_host.o
vmlog_host-y := hooks.o isolate.o protect.o cr3g.o debug.o frontend.o vmexit.o \
		frontend_blob.o vmlog_staging_buffer.o logger_trampoline.o
ccflags-y := -I$(src)
asflags-y := -I$(src)
# data pages in assembler clothing; objtool has nothing to say about them
OBJECT_FILES_NON_STANDARD_logger_trampoline.o := y
OBJECT_FILES_NON_STANDARD_frontend_blob.o := y

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules
clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
