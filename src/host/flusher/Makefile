# vmlog_flusher -- drains each VM's rings to its own log file.
#
# Build ../vmlog_host first: this reads its Module.symvers and headers.
KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build
# Resolved from this Makefile's own location, not $(CURDIR): kbuild re-enters
# with the kernel tree as the working directory.
_SELF    := $(abspath $(lastword $(MAKEFILE_LIST)))
HOSTBUILD ?= $(abspath $(dir $(_SELF))../vmlog_host)
export HOSTBUILD

obj-m += vmlog_flusher.o
ccflags-y += -I$(src) -I$(HOSTBUILD)

# CURDIR, not PWD: `make -C` updates only the former.
all:
	grep vmlog_ $(HOSTBUILD)/Module.symvers > $(CURDIR)/host.symvers
	$(MAKE) -C $(KDIR) M=$(CURDIR) KBUILD_EXTRA_SYMBOLS=$(CURDIR)/host.symvers modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
	rm -f host.symvers
