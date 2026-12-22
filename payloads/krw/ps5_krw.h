/*
 * ps5_krw.h - minimal kernel read/write helpers for PS5 firmware 14.23
 *
 * Runs inside an SDK payload executed by the 14.23 chain (PR #417 style):
 * payload_args carries the overlapped IPv6 socket pair, the pipe fds and the
 * kernel pipe object address, so crt's kernel_copyout()/kernel_copyin()
 * provide a pipe-backed arbitrary kernel read/write primitive.
 *
 * All offsets below were verified against a live 14.23 kernel dump
 * (build r230729/releases/14.23 Nov 17 2026 03:16:55, slide 0x49a70000).
 */
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <ps5/kernel.h>

/* 14.23 link-time image segment bases (add slide at runtime) */
#define K14_TEXT_BASE     0xffffffff80210000ULL   /* .text  R-X  size 0xce0000  */
#define K14_RODATA_BASE   0xffffffff80ef0000ULL   /* .rodata R-  size 0xda5000  */
#define K14_DATA_BASE     0xffffffff81c95000ULL   /* .data  RW-  filesz 0x12dcc28, memsz 0x23dd040, ends 0xffffffff84072040 */

/* text-relative offsets (runtime address = K14_TEXT_BASE + slide + off) */
#define K14_OFF_SECURITY_FLAGS  0x1a84064ULL      /* 0xffffffff81c94064, validated: 0x17 after chain */
#define K14_OFF_TARGETID        0x1a8406dULL
#define K14_OFF_QA_FLAGS        0x1a84088ULL
#define K14_OFF_UTOKEN_FLAGS    0x1a840f0ULL
#define K14_OFF_SYSENT_NATIVE   0x0e9a950ULL      /* 0xffffffff810aa950, 735 * 0x30, handler @ +0x08 */
#define K14_OFF_SYSENT_COMPAT   0x0e920c0ULL      /* 0xffffffff810a20c0, 677 * 0x30 */
#define K14_OFF_BUILD_STRING    0x1ab4380ULL      /* "r230729/releases/14.23 Nov 17 2026 03:16:55" */
#define K14_OFF_PRISON0         0x2c26fe0ULL      /* 0xffffffff82e36fe0 */
#define K14_OFF_PIDHASH_MASK    0x35b9e30ULL      /* 0xffffffff837c9e30 */
#define K14_OFF_PIDHASHTBL      0x35b9e38ULL      /* 0xffffffff837c9e38 */
#define K14_OFF_ALLPROC_LOCK    0x35b9e80ULL      /* 0xffffffff837c9e80 */
#define K14_OFF_ALLPROC         0x35b9ea0ULL      /* 0xffffffff837c9ea0 */
#define K14_OFF_ROOTVNODE       0x3e3b510ULL      /* 0xffffffff8404b510 */

/* struct offsets (14.22 static analysis, carried by the live 14.23 reads) */
#define K14_PROC_P_UCRED   0x40ULL
#define K14_PROC_P_FD      0x48ULL
#define K14_PROC_P_STATE   0xb8ULL
#define K14_PROC_P_PID     0xbcULL
#define K14_PROC_P_HASHNEXT 0xc0ULL
#define K14_UCRED_UID      0x04ULL
#define K14_UCRED_RUID     0x08ULL
#define K14_UCRED_SVUID    0x0cULL
#define K14_UCRED_PRISON   0x30ULL
#define K14_UCRED_AUTHID   0x58ULL
#define K14_UCRED_CAPS0    0x60ULL
#define K14_UCRED_CAPS1    0x68ULL
#define K14_UCRED_ATTRS    0x80ULL

static inline uint64_t krw_slide(void) {
  return (uint64_t)KERNEL_ADDRESS_TEXT_BASE - K14_TEXT_BASE;
}
static inline uint64_t krw_sym(uint64_t text_rel_off) {
  return K14_TEXT_BASE + krw_slide() + text_rel_off;
}

static inline int krw_read(uint64_t addr, void *buf, size_t len) {
  return kernel_copyout((unsigned long)addr, buf, (unsigned long)len);
}
static inline int krw_write(uint64_t addr, const void *buf, size_t len) {
  return kernel_copyin(buf, (unsigned long)addr, (unsigned long)len);
}
static inline uint64_t krw_read64(uint64_t addr) {
  uint64_t v = 0;
  krw_read(addr, &v, sizeof(v));
  return v;
}
static inline uint32_t krw_read32(uint64_t addr) {
  uint32_t v = 0;
  krw_read(addr, &v, sizeof(v));
  return v;
}
static inline int krw_write64(uint64_t addr, uint64_t val) {
  return krw_write(addr, &val, sizeof(val));
}

/* Walk pidhashtbl (pfind layout: proc+0xBC p_pid, proc+0xC0 p_hash_next). */
static inline uint64_t krw_find_proc(uint32_t pid) {
  uint64_t mask = krw_read64(krw_sym(K14_OFF_PIDHASH_MASK));
  if (mask == 0 || mask > 0x100000ull) return 0;
  uint64_t bucket = krw_sym(K14_OFF_PIDHASHTBL) + (uint64_t)(pid & (uint32_t)mask) * 8ull;
  uint64_t proc = krw_read64(bucket);
  for (int i = 0; proc && i < 8192; i++) {
    if (krw_read32(proc + K14_PROC_P_PID) == pid) return proc;
    proc = krw_read64(proc + K14_PROC_P_HASHNEXT);
  }
  return 0;
}
