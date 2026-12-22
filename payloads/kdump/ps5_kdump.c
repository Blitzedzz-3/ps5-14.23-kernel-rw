/*
 * ps5_kdump.c - PS5 14.2x kernel memory dumper (ps5-payload-sdk payload)
 *
 * Listens on TCP 0.0.0.0:9999, accepts one connection, then streams:
 *   "INFO ...\n"  "BEGIN\n"
 *   repeated records: struct kd_rec { char tag[16]; uint64_t addr; uint64_t len; } + len bytes
 *   final record: tag "END", len 0
 *
 * Sections use the 14.22 static image layout (rodata/data/bss), rebased by the
 * per-boot KASLR slide derived from KERNEL_ADDRESS_TEXT_BASE (i.e. the value the
 * loader passed in payload_args.kdata_base_addr, 0xffffffff80ef0000 + slide).
 *
 * kernel .text is execute-only (XOM) on PS5 and kernel copyout from .text is
 * guarded/fault-prone. Text dump is opt-in (-DDUMP_TEXT=1) and runs last, after
 * rodata/data/bss have already been streamed to the host.
 *
 * Build (ps5-payload-sdk v0.50 prebuilt, -O2):
 *   prospero-clang -O2 -o kdump_raw.elf ps5_kdump.c
 *   (then apply tools/patch_fw_1422_to_1423.py to make the SDK crt pick the
 *    14.22 offset branch on firmware 14.23)
 */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <ps5/kernel.h>

#ifndef DUMP_PORT
#define DUMP_PORT 9999
#endif
#ifndef DUMP_TEXT
#define DUMP_TEXT 0
#endif

#define CHUNK         (64u * 1024u)
#define KIMG_TEXT     0xffffffff80210000ULL
#define KIMG_RODATA   0xffffffff80ef0000ULL
#define KIMG_DATA     0xffffffff81c95000ULL
#define KSZ_TEXT      0x0000000000ce0000ULL
#define KSZ_RODATA    0x0000000000da5000ULL
#define KFILE_DATA    0x00000000012dcc28ULL
#define KTOT_DATA     0x00000000023dd040ULL

struct kd_rec {
  char     tag[16];
  uint64_t addr;
  uint64_t len;
} __attribute__((packed));

static int send_all(int fd, const void *buf, size_t len) {
  const unsigned char *p = (const unsigned char *)buf;
  while (len > 0) {
    ssize_t n = send(fd, p, len, 0);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

static void send_line(int fd, const char *s) {
  send_all(fd, s, strlen(s));
}

static int dump_section(int fd, const char *tag, uint64_t addr, uint64_t len,
                        unsigned char *buf) {
  uint64_t off = 0;
  while (off < len) {
    uint64_t n = len - off;
    if (n > CHUNK) n = CHUNK;

    struct kd_rec r;
    memset(&r, 0, sizeof(r));
    int rc = kernel_copyout((unsigned long)(addr + off), buf, (unsigned long)n);
    if (rc != 0) {
      snprintf(r.tag, sizeof(r.tag), "FAIL_%.10s", tag);
      r.addr = addr + off;
      r.len = 0;
      if (send_all(fd, &r, sizeof(r)) != 0) return -1;
      off += n;
      continue;
    }
    snprintf(r.tag, sizeof(r.tag), "%s", tag);
    r.addr = addr + off;
    r.len = n;
    if (send_all(fd, &r, sizeof(r)) != 0) return -1;
    if (send_all(fd, buf, (size_t)n) != 0) return -1;
    off += n;
  }
  return 0;
}

static int listen_host(uint16_t port) {
  int one = 1;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_ANY);
  sa.sin_port = htons(port);
  if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
    printf("kdump: bind %u failed: %s\n", port, strerror(errno));
    close(fd);
    return -1;
  }
  if (listen(fd, 1) != 0) {
    printf("kdump: listen failed: %s\n", strerror(errno));
    close(fd);
    return -1;
  }
  printf("kdump: listening on 0.0.0.0:%u\n", port);
  int cfd = accept(fd, NULL, NULL);
  close(fd);
  return cfd;
}

int main(int argc, char **argv, char **envp) {
  (void)argc; (void)argv; (void)envp;

  int fd = listen_host(DUMP_PORT);
  if (fd < 0) {
    printf("kdump: no connection\n");
    return 1;
  }

  uint64_t slide = 0;
  if ((uint64_t)KERNEL_ADDRESS_TEXT_BASE >= KIMG_TEXT) {
    slide = (uint64_t)KERNEL_ADDRESS_TEXT_BASE - KIMG_TEXT;
  }

  uint32_t sf = 0;
  int sf_rc = kernel_get_secflags(&sf);
  uint64_t allproc = 0, rootvnode = 0;
  int ap_rc = kernel_copyout((unsigned long)KERNEL_ADDRESS_ALLPROC, &allproc, 8);
  int rv_rc = kernel_copyout((unsigned long)KERNEL_ADDRESS_ROOTVNODE, &rootvnode, 8);

  char line[1024];
  snprintf(line, sizeof(line),
           "INFO ps5-kdump fw=0x%08x uid=%d euid=%d slide=0x%llx "
           "ktext=0x%llx kdata=0x%llx allproc=0x%llx rootvnode=0x%llx "
           "secflags=0x%llx qa=0x%llx utok=0x%llx "
           "secflags_rc=%d secflags_val=0x%08x allproc_rc=%d allproc_val=0x%llx "
           "rootvnode_rc=%d rootvnode_val=0x%llx text_dump=%d\n",
           kernel_get_fw_version(), getuid(), geteuid(),
           (unsigned long long)slide,
           (unsigned long long)KERNEL_ADDRESS_TEXT_BASE,
           (unsigned long long)KERNEL_ADDRESS_DATA_BASE,
           (unsigned long long)KERNEL_ADDRESS_ALLPROC,
           (unsigned long long)KERNEL_ADDRESS_ROOTVNODE,
           (unsigned long long)KERNEL_ADDRESS_SECURITY_FLAGS,
           (unsigned long long)KERNEL_ADDRESS_QA_FLAGS,
           (unsigned long long)KERNEL_ADDRESS_UTOKEN_FLAGS,
           sf_rc, sf, ap_rc, (unsigned long long)allproc, rv_rc, (unsigned long long)rootvnode,
           DUMP_TEXT);
  printf("kdump: %s", line);
  send_line(fd, line);
  send_line(fd, "BEGIN\n");

  unsigned char *buf = (unsigned char *)malloc(CHUNK);
  if (!buf) {
    send_line(fd, "FATAL malloc\n");
    close(fd);
    return 1;
  }

  if (slide != 0) {
    if (dump_section(fd, "rodata", KIMG_RODATA + slide, KSZ_RODATA, buf) != 0) goto done;
    if (dump_section(fd, "data", KIMG_DATA + slide, KFILE_DATA, buf) != 0) goto done;
    if (dump_section(fd, "bss", KIMG_DATA + slide + KFILE_DATA,
                     KTOT_DATA - KFILE_DATA, buf) != 0) goto done;
#if DUMP_TEXT
    if (dump_section(fd, "text", KIMG_TEXT + slide, KSZ_TEXT, buf) != 0) goto done;
#endif
  } else {
    send_line(fd, "FATAL no_slide\n");
  }

done:
  {
    struct kd_rec r;
    memset(&r, 0, sizeof(r));
    strcpy(r.tag, "END");
    send_all(fd, &r, sizeof(r));
  }
  free(buf);
  close(fd);
  printf("kdump: done\n");
  return 0;
}
