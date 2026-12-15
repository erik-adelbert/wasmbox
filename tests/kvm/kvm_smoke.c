// SPDX-License-Identifier: Apache-2.0
/*
 * kvm_smoke: minimal proof that KVM works on this arm64 host.
 *
 * Creates a VM with one vCPU and one page of guest RAM holding four AArch64
 * instructions that store 42 to the unmapped guest-physical address 0x1000.
 * The store leaves the guest as KVM_EXIT_MMIO; we check the address, size and
 * value. No QEMU, no guest kernel, and no in-kernel GIC needed.
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#if !defined(__aarch64__)
#error "kvm_smoke targets arm64 hosts (Raspberry Pi runner)"
#endif

#define GUEST_BASE 0x10000UL
#define MMIO_ADDR 0x1000UL
#define MAGIC 42U

#define CORE_REG(x)                                                            \
	(KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM_CORE |                 \
	 (offsetof(struct kvm_regs, x) / sizeof(__u32)))

static const uint32_t guest_code[] = {
    0xd2820000, /* movz x0, #0x1000 */
    0xd2800541, /* movz x1, #42     */
    0xb9000001, /* str  w1, [x0]    */
    0x14000000, /* b    .           */
};

static int fail(const char *what)
{
	fprintf(stderr, "kvm_smoke: %s: %s\n", what, strerror(errno));
	return EXIT_FAILURE;
}

int main(void)
{
	int kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
	if (kvm < 0)
		return fail("open /dev/kvm");

	int api = ioctl(kvm, KVM_GET_API_VERSION, 0);
	if (api != KVM_API_VERSION) {
		fprintf(stderr, "kvm_smoke: unexpected KVM API %d\n", api);
		return EXIT_FAILURE;
	}

	int vm = ioctl(kvm, KVM_CREATE_VM, 0);
	if (vm < 0)
		return fail("KVM_CREATE_VM");

	/* One host page, at least 64 KiB, so 4K/16K/64K host kernels all work.
	 */
	long page = sysconf(_SC_PAGESIZE);
	size_t mem_size = page > 0x10000 ? (size_t)page : 0x10000;
	void *mem = mmap(NULL, mem_size, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mem == MAP_FAILED)
		return fail("mmap guest memory");
	memcpy(mem, guest_code, sizeof(guest_code));

	struct kvm_userspace_memory_region region = {
	    .slot = 0,
	    .guest_phys_addr = GUEST_BASE,
	    .memory_size = mem_size,
	    .userspace_addr = (uint64_t)(uintptr_t)mem,
	};
	if (ioctl(vm, KVM_SET_USER_MEMORY_REGION, &region) < 0)
		return fail("KVM_SET_USER_MEMORY_REGION");

	int vcpu = ioctl(vm, KVM_CREATE_VCPU, 0);
	if (vcpu < 0)
		return fail("KVM_CREATE_VCPU");

	struct kvm_vcpu_init init;
	memset(&init, 0, sizeof(init));
	if (ioctl(vm, KVM_ARM_PREFERRED_TARGET, &init) < 0)
		return fail("KVM_ARM_PREFERRED_TARGET");
	if (ioctl(vcpu, KVM_ARM_VCPU_INIT, &init) < 0)
		return fail("KVM_ARM_VCPU_INIT");

	uint64_t pc = GUEST_BASE;
	struct kvm_one_reg reg = {
	    .id = CORE_REG(regs.pc),
	    .addr = (uint64_t)(uintptr_t)&pc,
	};
	if (ioctl(vcpu, KVM_SET_ONE_REG, &reg) < 0)
		return fail("KVM_SET_ONE_REG(pc)");

	int run_size = ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0);
	if (run_size < (int)sizeof(struct kvm_run))
		return fail("KVM_GET_VCPU_MMAP_SIZE");
	struct kvm_run *run = mmap(NULL, (size_t)run_size,
				   PROT_READ | PROT_WRITE, MAP_SHARED, vcpu, 0);
	if (run == MAP_FAILED)
		return fail("mmap kvm_run");

	if (ioctl(vcpu, KVM_RUN, 0) < 0)
		return fail("KVM_RUN");

	if (run->exit_reason != KVM_EXIT_MMIO) {
		fprintf(stderr,
			"kvm_smoke: exit_reason=%u, want KVM_EXIT_MMIO\n",
			run->exit_reason);
		return EXIT_FAILURE;
	}
	uint32_t value = 0;
	memcpy(&value, run->mmio.data, sizeof(value));
	if (!run->mmio.is_write || run->mmio.phys_addr != MMIO_ADDR ||
	    run->mmio.len != 4 || value != MAGIC) {
		fprintf(stderr,
			"kvm_smoke: bad MMIO exit: write=%u addr=%#llx len=%u "
			"val=%u\n",
			run->mmio.is_write,
			(unsigned long long)run->mmio.phys_addr, run->mmio.len,
			value);
		return EXIT_FAILURE;
	}

	printf("kvm_smoke: OK (guest wrote %u to %#lx via MMIO exit)\n", value,
	       MMIO_ADDR);
	return EXIT_SUCCESS;
}
