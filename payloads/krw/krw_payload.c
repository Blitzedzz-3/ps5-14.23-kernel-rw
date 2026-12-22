/*
 * krw_payload.c - PS5 14.23 kernel read/write server payload (ps5-payload-sdk)
 *
 * Loaded by the 14.23 chain (PR #417 bundle, kdump.elf slot). Binds TCP 0.0.0.0:9998,
 * accepts one client, and serves a line protocol:
 *   PING | STATUS | SELFTEST | QUIT
 *   R <hexaddr> <len>          -> "OK <hex>"      (len <= 0x4000)
 *   W <hexaddr> <hexbytes>     -> "OK <nbytes>"   (nbytes <= 0x4000, RW kernel memory only)
 *   R64 <hexaddr> / W64 <hexaddr> <hexval>
 *   PROC <pid>                 -> proc/ucred/fd pointers from pidhashtbl
 *   CRED <pid>                 -> uid/ruid/svid, prison, authid, caps0/1, attrs
 *   STR <hexaddr> <max>        -> printable C string
 *
 * NOTE: W uses kernel_copyin (pipe write). It works on ordinary RW kernel memory
 * (heap, .data, .bss). Do NOT target the write-protected LOAD2 flags page
 * (security_flags/QA, 0x1a84064/0x1a84088) with W; the chain reaches that page
 * via GPU DMA because direct CPU writes fault/panic.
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
#include "ps5_krw.h"

#ifndef KRW_PORT
#define KRW_PORT 9998
#endif
#define MAX_IO   0x4000u
#define MAX_LINE (MAX_IO * 2 + 1024)

static int send_all(int fd, const void *buf, size_t len) {
  const unsigned char *p = buf;
  while (len) {
    ssize_t n = send(fd, p, len, 0);
    if (n <= 0) { if (n < 0 && errno == EINTR) continue; return -1; }
    p += n; len -= (size_t)n;
  }
  return 0;
}
static void send_str(int fd, const char *s) { send_all(fd, s, strlen(s)); }

static int hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}
static int parse_hex_bytes(const char *s, unsigned char *out, size_t max) {
  size_t n = strlen(s), i;
  if (n == 0 || (n & 1) || n > max * 2) return -1;
  for (i = 0; i < n; i += 2) {
    int hi = hexval((unsigned char)s[i]), lo = hexval((unsigned char)s[i+1]);
    if (hi < 0 || lo < 0) return -1;
    out[i/2] = (unsigned char)((hi << 4) | lo);
  }
  return (int)(n / 2);
}

static int listen_port(uint16_t port) {
  int one = 1;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_ANY); sa.sin_port = htons(port);
  if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
    printf("krw: bind %u failed: %s\n", port, strerror(errno)); close(fd); return -1;
  }
  if (listen(fd, 1) != 0) {
    printf("krw: listen failed: %s\n", strerror(errno)); close(fd); return -1;
  }
  printf("krw: listening on 0.0.0.0:%u\n", port);
  int c = accept(fd, NULL, NULL);
  close(fd);
  return c;
}

static int read_line(int fd, char *buf, size_t cap) {
  size_t n = 0;
  for (;;) {
    char c;
    ssize_t r = recv(fd, &c, 1, 0);
    if (r <= 0) return -1;
    if (c == '\n') break;
    if (c == '\r') continue;
    if (n + 1 >= cap) return -2;
    buf[n++] = c;
  }
  buf[n] = 0;
  return (int)n;
}

static void read_build_string(char *out, size_t cap) {
  char tmp[96];
  memset(tmp, 0, sizeof(tmp));
  krw_read(krw_sym(K14_OFF_BUILD_STRING), tmp, sizeof(tmp) - 1);
  size_t j = 0;
  for (size_t i = 0; i < sizeof(tmp) - 1 && tmp[i] && j + 1 < cap; i++) {
    unsigned char c = (unsigned char)tmp[i];
    out[j++] = (c >= 32 && c < 127) ? (char)c : '.';
  }
  out[j] = 0;
}

static void cmd_status(int fd) {
  char line[1024], build[96];
  uint32_t sf = 0;
  int sfr = krw_read(krw_sym(K14_OFF_SECURITY_FLAGS), &sf, sizeof(sf));
  uint64_t sf64 = 0;
  krw_read(krw_sym(K14_OFF_SECURITY_FLAGS), &sf64, sizeof(sf64));
  read_build_string(build, sizeof(build));
  snprintf(line, sizeof(line),
    "OK fw=0x%08x uid=%d euid=%d slide=0x%llx text=0x%llx data=0x%llx "
    "secflags=0x%llx(sf_rc=%d,sf=0x%08x,sf64=0x%016llx) allproc=0x%llx(val=0x%llx) "
    "rootvnode=0x%llx(val=0x%llx) pidhashtbl=0x%llx(mask=0x%llx) build=\"%s\"\n",
    kernel_get_fw_version(), getuid(), geteuid(),
    (unsigned long long)krw_slide(),
    (unsigned long long)krw_sym(0),
    (unsigned long long)krw_sym(0x1a85000ULL),
    (unsigned long long)krw_sym(K14_OFF_SECURITY_FLAGS), sfr, sf,
    (unsigned long long)sf64,
    (unsigned long long)krw_sym(K14_OFF_ALLPROC),
    (unsigned long long)krw_read64(krw_sym(K14_OFF_ALLPROC)),
    (unsigned long long)krw_sym(K14_OFF_ROOTVNODE),
    (unsigned long long)krw_read64(krw_sym(K14_OFF_ROOTVNODE)),
    (unsigned long long)krw_sym(K14_OFF_PIDHASHTBL),
    (unsigned long long)krw_read64(krw_sym(K14_OFF_PIDHASH_MASK)),
    build);
  send_str(fd, line);
}

static void cmd_selftest(int fd) {
  char out[512];
  uint64_t allproc = krw_sym(K14_OFF_ALLPROC);
  uint64_t orig = 0, back = 0;
  int r1 = krw_read(allproc, &orig, 8);
  int w = krw_write(allproc, &orig, 8);          /* write the identical qword: no-op change */
  int r2 = krw_read(allproc, &back, 8);
  int ok = (r1 == 0 && w == 0 && r2 == 0 && orig == back && orig != 0);
  snprintf(out, sizeof(out),
    "OK selftest=%s read1_rc=%d write_rc=%d read2_rc=%d orig=0x%016llx back=0x%016llx\n",
    ok ? "PASS" : "FAIL", r1, w, r2,
    (unsigned long long)orig, (unsigned long long)back);
  send_str(fd, out);
}

static void cmd_proc(int fd, uint32_t pid) {
  char out[512];
  uint64_t proc = krw_find_proc(pid);
  if (!proc) { snprintf(out, sizeof(out), "ERR proc_not_found pid=%u\n", pid); send_str(fd, out); return; }
  uint64_t ucred = krw_read64(proc + K14_PROC_P_UCRED);
  uint64_t fd_tbl = krw_read64(proc + K14_PROC_P_FD);
  snprintf(out, sizeof(out), "OK pid=%u proc=0x%llx ucred=0x%llx fd=0x%llx state=%u\n",
    pid, (unsigned long long)proc, (unsigned long long)ucred, (unsigned long long)fd_tbl,
    krw_read32(proc + K14_PROC_P_STATE));
  send_str(fd, out);
}

static void cmd_cred(int fd, uint32_t pid) {
  char out[768];
  uint64_t proc = krw_find_proc(pid);
  if (!proc) { snprintf(out, sizeof(out), "ERR proc_not_found pid=%u\n", pid); send_str(fd, out); return; }
  uint64_t uc = krw_read64(proc + K14_PROC_P_UCRED);
  if (!uc) { snprintf(out, sizeof(out), "ERR no_ucred pid=%u proc=0x%llx\n", pid, (unsigned long long)proc); send_str(fd, out); return; }
  uint32_t uid = krw_read32(uc + K14_UCRED_UID);
  uint32_t ruid = krw_read32(uc + K14_UCRED_RUID);
  uint32_t svuid = krw_read32(uc + K14_UCRED_SVUID);
  uint64_t prison = krw_read64(uc + K14_UCRED_PRISON);
  uint64_t authid = krw_read64(uc + K14_UCRED_AUTHID);
  uint64_t caps0 = krw_read64(uc + K14_UCRED_CAPS0);
  uint64_t caps1 = krw_read64(uc + K14_UCRED_CAPS1);
  uint32_t attr_lo = krw_read32(uc + K14_UCRED_ATTRS);
  uint32_t attr_hi = krw_read32(uc + K14_UCRED_ATTRS + 4);
  snprintf(out, sizeof(out),
    "OK pid=%u proc=0x%llx ucred=0x%llx uid=%u ruid=%u svuid=%u prison=0x%llx authid=0x%llx caps0=0x%llx caps1=0x%llx attrs=0x%08x%08x\n",
    pid, (unsigned long long)proc, (unsigned long long)uc, uid, ruid, svuid,
    (unsigned long long)prison, (unsigned long long)authid,
    (unsigned long long)caps0, (unsigned long long)caps1, attr_lo, attr_hi);
  send_str(fd, out);
}

int main(int argc, char **argv, char **envp) {
  (void)argc; (void)argv; (void)envp;
  int cfd = listen_port(KRW_PORT);
  if (cfd < 0) { printf("krw: no connection\n"); return 1; }

  printf("krw: client connected\n");
  char *line = (char *)malloc(MAX_LINE);
  unsigned char *io = (unsigned char *)malloc(MAX_IO);
  char *hex = (char *)malloc(MAX_IO * 2 + 64);
  if (!line || !io || !hex) { send_str(cfd, "ERR oom\n"); return 1; }

  while (read_line(cfd, line, MAX_LINE) > 0) {
    char cmd[16] = {0}, a1[64] = {0}, a2[MAX_IO * 2 + 8] = {0};
    char resp[256];
    int n = sscanf(line, "%15s %63s %32767s", cmd, a1, a2);
    if (n < 1) continue;

    if (!strcmp(cmd, "QUIT") || !strcmp(cmd, "EXIT") || !strcmp(cmd, "quit")) {
      send_str(cfd, "OK bye\n"); break;
    } else if (!strcmp(cmd, "PING")) {
      send_str(cfd, "PONG\n");
    } else if (!strcmp(cmd, "STATUS")) {
      cmd_status(cfd);
    } else if (!strcmp(cmd, "SELFTEST")) {
      cmd_selftest(cfd);
    } else if (!strcmp(cmd, "R") && n >= 3) {
      uint64_t addr = strtoull(a1, NULL, 16);
      unsigned long len = strtoul(a2, NULL, 10);
      if (len == 0 || len > MAX_IO) { send_str(cfd, "ERR len\n"); continue; }
      if (krw_read(addr, io, len) != 0) { send_str(cfd, "ERR read\n"); continue; }
      memcpy(hex, "OK ", 3);
      static const char hx[] = "0123456789abcdef";
      for (unsigned long i = 0; i < len; i++) { hex[3 + i*2] = hx[io[i] >> 4]; hex[4 + i*2] = hx[io[i] & 15]; }
      hex[3 + len*2] = '\n'; hex[4 + len*2] = 0;
      send_str(cfd, hex);
    } else if (!strcmp(cmd, "W") && n >= 3) {
      uint64_t addr = strtoull(a1, NULL, 16);
      int blen = parse_hex_bytes(a2, io, MAX_IO);
      if (blen <= 0) { send_str(cfd, "ERR hex\n"); continue; }
      int rc = krw_write(addr, io, (size_t)blen);
      if (rc != 0) { snprintf(resp, sizeof(resp), "ERR write rc=%d\n", rc); send_str(cfd, resp); continue; }
      snprintf(resp, sizeof(resp), "OK %d\n", blen); send_str(cfd, resp);
    } else if (!strcmp(cmd, "R64") && n >= 2) {
      uint64_t addr = strtoull(a1, NULL, 16), v = krw_read64(addr);
      snprintf(resp, sizeof(resp), "OK 0x%016llx\n", (unsigned long long)v); send_str(cfd, resp);
    } else if (!strcmp(cmd, "W64") && n >= 3) {
      uint64_t addr = strtoull(a1, NULL, 16), v = strtoull(a2, NULL, 16);
      int rc = krw_write64(addr, v);
      snprintf(resp, sizeof(resp), rc == 0 ? "OK\n" : "ERR write rc=%d\n", rc); send_str(cfd, resp);
    } else if (!strcmp(cmd, "PROC") && n >= 2) {
      cmd_proc(cfd, (uint32_t)strtoul(a1, NULL, 0));
    } else if (!strcmp(cmd, "CRED") && n >= 2) {
      cmd_cred(cfd, (uint32_t)strtoul(a1, NULL, 0));
    } else if (!strcmp(cmd, "STR") && n >= 3) {
      uint64_t addr = strtoull(a1, NULL, 16);
      unsigned long max = strtoul(a2, NULL, 10);
      if (max == 0 || max > 256) max = 256;
      char s[257]; memset(s, 0, sizeof(s));
      krw_read(addr, s, max);
      for (unsigned long i = 0; i < max && s[i]; i++) if ((unsigned char)s[i] < 32 || (unsigned char)s[i] > 126) s[i] = '.';
      send_str(cfd, "OK \""); send_str(cfd, s); send_str(cfd, "\"\n");
    } else {
      send_str(cfd, "ERR unknown_command\n");
    }
  }

  free(line); free(io); free(hex); close(cfd);
  printf("krw: session closed\n");
  return 0;
}
