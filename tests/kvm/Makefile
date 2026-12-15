# KVM smoke test: runs on the Pi runner (needs /dev/kvm and a C compiler).
CC     ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11 -D_GNU_SOURCE

.PHONY: run build clean
run: build
	./kvm_smoke

build: kvm_smoke

kvm_smoke: kvm_smoke.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f kvm_smoke
