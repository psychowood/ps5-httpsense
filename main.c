#include "mongoose.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_ROUTES 48
#define MAX_NAME_LEN 48
#define MAX_HOST_LEN 64
#define MAX_TITLE_LEN 96
#define MAX_ICON_PATH_LEN 192
#define MAX_ICON_BYTES (64 * 1024)
#define LOG_RING_SIZE 96
#define LOG_LINE_LEN 224

struct icon_cache {
  uint8_t *data;
  size_t len;
  char content_type[64];
  int state; /* 0 = uncached, 1 = fetching, 2 = ready */
};

struct route {
  char name[MAX_NAME_LEN];
  char title[MAX_TITLE_LEN];
  char host[MAX_HOST_LEN];
  int port;
  char base_path[128];
  char icon_path[MAX_ICON_PATH_LEN];
  int manual;
  int hidden;
  struct icon_cache icon;
};

struct log_ring {
  char lines[LOG_RING_SIZE][LOG_LINE_LEN];
  int head;
  int count;
};

struct override_entry {
  char key[96];
  char name[MAX_NAME_LEN];
  char title[MAX_TITLE_LEN];
  char host[MAX_HOST_LEN];
  int port;
  char base_path[128];
  char icon_path[MAX_ICON_PATH_LEN];
  int manual;
  int hidden;
};

struct proxy_state {
  struct route routes[MAX_ROUTES];
  int route_count;
  struct route discovered[MAX_ROUTES];
  int discovered_count;
  struct override_entry overrides[MAX_ROUTES];
  int override_count;
  char listen_url[128];
  int listen_port;
  int announce_port;
  char data_dir[128];
  char discovery_path[192];
  char overrides_path[192];
  char auth_path[192];
  char auth_user[64];
  char auth_pass[64];
  char auth_token[96];
  int auth_configured;
  int auth_setup_required;
  char *tls_cert;
  char *tls_key;
  int tls_enabled;
  int no_tls;
  int scan_start;
  int scan_end;
  char lan_ip_str[INET_ADDRSTRLEN];
  int has_lan_ip;
  struct log_ring access_logs;
  struct log_ring proxy_logs;
};

struct backend_ctx {
  struct mg_connection *client;
  char target_name[MAX_NAME_LEN];
  int sent_cookie;
  int is_upgrade;
};

struct icon_fetch_ctx {
  struct mg_connection *client;
  struct route *route;
  int try_png;
  uint8_t buf[MAX_ICON_BYTES];
  size_t len;
};

static struct proxy_state g_state;
static volatile sig_atomic_t g_running = 1;

static void handle_sigterm(int sig) {
  (void) sig;
  g_running = 0;
}

static const char *k_logo_svg =
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64' fill='none'>"
    "<rect width='64' height='64' rx='14' fill='#0b0f19'/>"
    "<path d='M15 50 C14 34, 15 20, 21 11 L25 14 C23 24, 23 36, 24 50 Z' fill='#e5e7eb'/>"
    "<path d='M49 50 C50 34, 49 20, 43 11 L39 14 C41 24, 41 36, 40 50 Z' fill='#e5e7eb'/>"
    "<path d='M32 16 V49' stroke='#3b82f6' stroke-width='4.5' stroke-linecap='round'/>"
    "<circle cx='32' cy='11' r='2.8' fill='#60a5fa'/>"
    "</svg>";

static const char *k_fallback_svg =
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'>"
    "<rect width='64' height='64' rx='14' fill='#1c2438'/>"
    "<path d='M20 22h24v6H20zm0 11h24v6H20zm0 11h16v6H20z' fill='#3b82f6'/>"
    "</svg>";

static void trim(char *s) {
  size_t n = strlen(s);
  while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
    s[--n] = '\0';
  }
  char *p = s;
  while (*p == ' ' || *p == '\t') p++;
  if (p != s) memmove(s, p, strlen(p) + 1);
}

static void sanitize_field(char *s) {
  for (; *s; s++) {
    if (*s == '|' || *s == '\n' || *s == '\r') *s = ' ';
  }
}

static void log_ring_push(struct log_ring *ring, const char *line) {
  snprintf(ring->lines[ring->head], LOG_LINE_LEN, "%s", line);
  ring->head = (ring->head + 1) % LOG_RING_SIZE;
  if (ring->count < LOG_RING_SIZE) ring->count++;
}

static void log_proxy(const char *fmt, ...) {
  char msg[180];
  char full[LOG_LINE_LEN];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(msg, sizeof(msg), fmt, ap);
  va_end(ap);
  unsigned long sec = (unsigned long) (mg_millis() / 1000);
  snprintf(full, sizeof(full), "[+%lus] %s", sec, msg);
  log_ring_push(&g_state.proxy_logs, full);
  MG_INFO(("%s", msg));
}

static void log_access(struct mg_connection *c, struct mg_http_message *hm, const char *target) {
  char ip[48] = {0};
  mg_snprintf(ip, sizeof(ip), "%M", mg_print_ip, &c->rem);
  unsigned long sec = (unsigned long) (mg_millis() / 1000);
  char line[LOG_LINE_LEN];
  snprintf(line, sizeof(line), "[+%lus] %s %.*s %.*s -> %s",
           sec, ip,
           (int) hm->method.len, hm->method.buf,
           (int) (hm->uri.len > 64 ? 64 : hm->uri.len), hm->uri.buf,
           target ? target : "-");
  log_ring_push(&g_state.access_logs, line);
}

static char *read_file_alloc(const char *path) {
  FILE *fp = fopen(path, "rb");
  if (!fp) return NULL;
  if (fseek(fp, 0, SEEK_END) != 0) {
    fclose(fp);
    return NULL;
  }
  long sz = ftell(fp);
  if (sz <= 0 || sz > 65536) {
    fclose(fp);
    return NULL;
  }
  rewind(fp);
  char *buf = malloc((size_t) sz + 1);
  if (!buf) {
    fclose(fp);
    return NULL;
  }
  size_t n = fread(buf, 1, (size_t) sz, fp);
  fclose(fp);
  buf[n] = '\0';
  return buf;
}

static void write_file_str(const char *path, const char *data, size_t len) {
  FILE *fp = fopen(path, "wb");
  if (!fp) return;
  fwrite(data, 1, len, fp);
  fclose(fp);
}

static void cleanup_legacy_ps5_proxy(void) {
  const char *legacy_files[] = {
      "/data/ps5-proxy/cert.pem",
      "/data/ps5-proxy/key.pem",
      "/data/ps5-proxy/routes.conf",
      "/data/ps5-proxy/auth.conf",
      NULL};
  int removed = 0;
  for (int i = 0; legacy_files[i]; i++) {
    if (unlink(legacy_files[i]) == 0) removed++;
  }
  if (rmdir("/data/ps5-proxy") == 0) removed++;
  if (removed > 0) {
    log_proxy("Cleaned up legacy /data/ps5-proxy data (%d items)", removed);
  }
}

static int parse_listen_port(const char *url) {
  const char *colon = strrchr(url, ':');
  return colon ? atoi(colon + 1) : 0;
}

static int is_self_route(const char *name, const char *host, int port) {
  if (strcmp(name, "httpsense") == 0 || strcmp(name, "ps5-proxy") == 0) return 1;
  if (((g_state.listen_port > 0 && port == g_state.listen_port) ||
       (g_state.announce_port > 0 && port == g_state.announce_port)) &&
      (strcmp(host, "127.0.0.1") == 0 || strcmp(host, "localhost") == 0 ||
       strcmp(host, "0.0.0.0") == 0)) {
    return 1;
  }
  return 0;
}

static int is_excluded_port(int port) {
  if (port == g_state.listen_port || (g_state.announce_port > 0 && port == g_state.announce_port)) {
    return 1;
  }
  /* Known non-HTTP/system/loader ports on PS5 */
  switch (port) {
    case 21:
    case 2120:
    case 2121:
    case 2323:
    case 3232:
    case 9020:
    case 9021:
    case 9295:
      return 1;
    default:
      return 0;
  }
}

/* Minimal DER/ASN.1 helpers for ECDSA P-256 self-signed cert & key */
struct der_buf {
  uint8_t *p;
  size_t cap;
  size_t len;
};

static void der_put(struct der_buf *b, const void *src, size_t n) {
  if (b->len + n <= b->cap) memcpy(b->p + b->len, src, n);
  b->len += n;
}

static void der_put_byte(struct der_buf *b, uint8_t v) { der_put(b, &v, 1); }

static void der_put_len(struct der_buf *b, size_t len) {
  if (len < 128) {
    der_put_byte(b, (uint8_t) len);
  } else if (len < 256) {
    der_put_byte(b, 0x81);
    der_put_byte(b, (uint8_t) len);
  } else {
    der_put_byte(b, 0x82);
    der_put_byte(b, (uint8_t) (len >> 8));
    der_put_byte(b, (uint8_t) (len & 0xff));
  }
}

static void der_put_tlv(struct der_buf *b, uint8_t tag, const void *val, size_t vlen) {
  der_put_byte(b, tag);
  der_put_len(b, vlen);
  der_put(b, val, vlen);
}

static void der_put_int_pos(struct der_buf *b, const uint8_t *val, size_t vlen) {
  while (vlen > 1 && val[0] == 0) {
    val++;
    vlen--;
  }
  der_put_byte(b, 0x02);
  if (val[0] & 0x80) {
    der_put_len(b, vlen + 1);
    der_put_byte(b, 0x00);
    der_put(b, val, vlen);
  } else {
    der_put_len(b, vlen);
    der_put(b, val, vlen);
  }
}

static size_t pem_encode(const char *label, const uint8_t *der, size_t dlen,
                         char *out, size_t out_cap) {
  char b64[2048];
  size_t blen = mg_base64_encode(der, dlen, b64, sizeof(b64));
  size_t off = (size_t) snprintf(out, out_cap, "-----BEGIN %s-----\n", label);
  for (size_t i = 0; i < blen && off + 80 < out_cap; i += 64) {
    size_t chunk = (blen - i > 64) ? 64 : (blen - i);
    memcpy(out + off, b64 + i, chunk);
    off += chunk;
    out[off++] = '\n';
  }
  off += (size_t) snprintf(out + off, out_cap - off, "-----END %s-----\n", label);
  return off;
}

static void detect_lan_identity(const char *listen_url, uint8_t ip4[4], int *has_ip,
                                char *dns_name, size_t dns_cap) {
  *has_ip = 0;
  dns_name[0] = '\0';

  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;

  const char *host = strstr(listen_url, "://");
  host = host ? host + 3 : listen_url;
  const char *colon = strchr(host, ':');
  if (colon && (size_t) (colon - host) < 64) {
    char hbuf[64];
    size_t hlen = (size_t) (colon - host);
    memcpy(hbuf, host, hlen);
    hbuf[hlen] = '\0';
    struct in_addr explicit_addr;
    if (strcmp(hbuf, "0.0.0.0") != 0 && inet_pton(AF_INET, hbuf, &explicit_addr) == 1) {
      sa.sin_addr = explicit_addr;
      memcpy(ip4, &sa.sin_addr.s_addr, 4);
      *has_ip = 1;
    }
  }

  if (!*has_ip) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd >= 0) {
      struct sockaddr_in dst;
      memset(&dst, 0, sizeof(dst));
      dst.sin_family = AF_INET;
      dst.sin_port = htons(80);
      inet_pton(AF_INET, "1.1.1.1", &dst.sin_addr);
      if (connect(fd, (struct sockaddr *) &dst, sizeof(dst)) == 0) {
        socklen_t slen = sizeof(sa);
        if (getsockname(fd, (struct sockaddr *) &sa, &slen) == 0 &&
            sa.sin_addr.s_addr != 0) {
          memcpy(ip4, &sa.sin_addr.s_addr, 4);
          *has_ip = 1;
        }
      }
      close(fd);
    }
  }

  if (*has_ip) {
    char ip_str[INET_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET, &sa.sin_addr, ip_str, sizeof(ip_str));
    if (getnameinfo((struct sockaddr *) &sa, sizeof(sa), dns_name,
                    (socklen_t) dns_cap, NULL, 0, NI_NAMEREQD) == 0) {
      if (strcmp(dns_name, ip_str) == 0) dns_name[0] = '\0';
    } else {
      dns_name[0] = '\0';
    }
  }
}

static int generate_self_signed_p256(const char *listen_url, char **cert_out, char **key_out) {
  uint8_t pub[64], priv[32];
  if (!mg_p256_make_key(pub, priv)) return 0;

  uint8_t lan_ip4[4] = {0};
  int has_lan_ip = 0;
  char rev_dns[128] = {0};
  detect_lan_identity(listen_url, lan_ip4, &has_lan_ip, rev_dns, sizeof(rev_dns));

  static const uint8_t oid_p256[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
  uint8_t pub_uncomp[65];
  pub_uncomp[0] = 0x04;
  memcpy(pub_uncomp + 1, pub, 64);

  uint8_t key_inner[256];
  struct der_buf kb = {key_inner, sizeof(key_inner), 0};
  uint8_t ver1 = 1;
  der_put_tlv(&kb, 0x02, &ver1, 1);
  der_put_tlv(&kb, 0x04, priv, 32);
  der_put_tlv(&kb, 0xa0, oid_p256, sizeof(oid_p256));

  uint8_t bit_pub[66];
  bit_pub[0] = 0x00;
  memcpy(bit_pub + 1, pub_uncomp, 65);
  uint8_t pub_tlv[70];
  struct der_buf pkb = {pub_tlv, sizeof(pub_tlv), 0};
  der_put_tlv(&pkb, 0x03, bit_pub, sizeof(bit_pub));
  der_put_tlv(&kb, 0xa1, pub_tlv, pkb.len);

  uint8_t key_der[300];
  struct der_buf kfull = {key_der, sizeof(key_der), 0};
  der_put_tlv(&kfull, 0x30, key_inner, kb.len);

  static const uint8_t alg_ecdsa_sha256[] = {
      0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};
  static const uint8_t alg_ec_pubkey[] = {
      0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
      0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
  static const uint8_t name_cn[] = {
      0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03,
      0x0c, 0x09, 'h',  't',  't',  'p',  's',  'e',  'n',  's',  'e'};
  static const uint8_t validity[] = {
      0x30, 0x1e,
      0x17, 0x0d, '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
      0x17, 0x0d, '3', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'};

  uint8_t serial[8];
  mg_random(serial, sizeof(serial));
  serial[0] &= 0x7f;
  if (serial[0] == 0) serial[0] = 1;

  uint8_t spki[128];
  struct der_buf sb = {spki, sizeof(spki), 0};
  der_put(&sb, alg_ec_pubkey, sizeof(alg_ec_pubkey));
  der_put_tlv(&sb, 0x03, bit_pub, sizeof(bit_pub));

  uint8_t san_names[256];
  struct der_buf snb = {san_names, sizeof(san_names), 0};
  if (rev_dns[0] != '\0') der_put_tlv(&snb, 0x82, rev_dns, strlen(rev_dns));
  der_put_tlv(&snb, 0x82, "localhost", 9);
  if (has_lan_ip) der_put_tlv(&snb, 0x87, lan_ip4, 4);
  uint8_t lo_ip4[4] = {127, 0, 0, 1};
  der_put_tlv(&snb, 0x87, lo_ip4, 4);

  uint8_t san_seq[280];
  struct der_buf ssq = {san_seq, sizeof(san_seq), 0};
  der_put_tlv(&ssq, 0x30, san_names, snb.len);

  static const uint8_t oid_san[] = {0x06, 0x03, 0x55, 0x1d, 0x11};
  uint8_t san_ext_inner[300];
  struct der_buf sei = {san_ext_inner, sizeof(san_ext_inner), 0};
  der_put(&sei, oid_san, sizeof(oid_san));
  der_put_tlv(&sei, 0x04, san_seq, ssq.len);

  uint8_t san_ext[320];
  struct der_buf sef = {san_ext, sizeof(san_ext), 0};
  der_put_tlv(&sef, 0x30, san_ext_inner, sei.len);

  uint8_t exts_seq[340];
  struct der_buf esb = {exts_seq, sizeof(exts_seq), 0};
  der_put_tlv(&esb, 0x30, san_ext, sef.len);

  uint8_t tbs_inner[820];
  struct der_buf tb = {tbs_inner, sizeof(tbs_inner), 0};
  uint8_t v3[3] = {0x02, 0x01, 0x02};
  der_put_tlv(&tb, 0xa0, v3, sizeof(v3));
  der_put_int_pos(&tb, serial, sizeof(serial));
  der_put(&tb, alg_ecdsa_sha256, sizeof(alg_ecdsa_sha256));
  der_put(&tb, name_cn, sizeof(name_cn));
  der_put(&tb, validity, sizeof(validity));
  der_put(&tb, name_cn, sizeof(name_cn));
  der_put_tlv(&tb, 0x30, spki, sb.len);
  der_put_tlv(&tb, 0xa3, exts_seq, esb.len);

  uint8_t tbs_der[860];
  struct der_buf tbf = {tbs_der, sizeof(tbs_der), 0};
  der_put_tlv(&tbf, 0x30, tbs_inner, tb.len);

  uint8_t hash[32], sig[64];
  mg_sha256(hash, tbs_der, tbf.len);
  if (!mg_p256_sign(priv, hash, sizeof(hash), sig)) return 0;

  uint8_t sig_inner[80];
  struct der_buf sib = {sig_inner, sizeof(sig_inner), 0};
  der_put_int_pos(&sib, sig, 32);
  der_put_int_pos(&sib, sig + 32, 32);

  uint8_t sig_seq[90];
  struct der_buf ssf = {sig_seq, sizeof(sig_seq), 0};
  der_put_byte(&ssf, 0x00);
  der_put_tlv(&ssf, 0x30, sig_inner, sib.len);

  uint8_t cert_inner[1024];
  struct der_buf cb = {cert_inner, sizeof(cert_inner), 0};
  der_put(&cb, tbs_der, tbf.len);
  der_put(&cb, alg_ecdsa_sha256, sizeof(alg_ecdsa_sha256));
  der_put_tlv(&cb, 0x03, sig_seq, ssf.len);

  uint8_t cert_der[1060];
  struct der_buf cf = {cert_der, sizeof(cert_der), 0};
  der_put_tlv(&cf, 0x30, cert_inner, cb.len);

  char *cert_pem = malloc(2048);
  char *key_pem = malloc(1024);
  if (!cert_pem || !key_pem) {
    free(cert_pem);
    free(key_pem);
    return 0;
  }
  pem_encode("CERTIFICATE", cert_der, cf.len, cert_pem, 2048);
  pem_encode("EC PRIVATE KEY", key_der, kfull.len, key_pem, 1024);
  *cert_out = cert_pem;
  *key_out = key_pem;

  if (has_lan_ip) {
    log_proxy("SAN cert includes IP %u.%u.%u.%u%s%s",
              lan_ip4[0], lan_ip4[1], lan_ip4[2], lan_ip4[3],
              rev_dns[0] ? " and DNS " : "", rev_dns[0] ? rev_dns : "");
  }
  return 1;
}

/* Layered configuration: autodiscovery.conf (base) + overrides.conf (user edits) */
static void save_discovery_file(void) {
  if (g_state.discovery_path[0] == '\0') return;
  mkdir(g_state.data_dir, 0755);
  FILE *fp = fopen(g_state.discovery_path, "w");
  if (!fp) return;
  fprintf(fp, "# name|host|port|base_path|title|icon_path\n");
  for (int i = 0; i < g_state.discovered_count; i++) {
    struct route *r = &g_state.discovered[i];
    fprintf(fp, "%s|%s|%d|%s|%s|%s\n",
            r->name, r->host, r->port,
            r->base_path[0] ? r->base_path : "/",
            r->title[0] ? r->title : r->name,
            r->icon_path[0] ? r->icon_path : "/favicon.ico");
  }
  fclose(fp);
}

static void save_overrides_file(void) {
  if (g_state.overrides_path[0] == '\0') return;
  mkdir(g_state.data_dir, 0755);
  FILE *fp = fopen(g_state.overrides_path, "w");
  if (!fp) return;
  fprintf(fp, "# key|host|port|base_path|slug|title|icon_path|manual|hidden\n");
  for (int i = 0; i < g_state.override_count; i++) {
    struct override_entry *o = &g_state.overrides[i];
    fprintf(fp, "%s|%s|%d|%s|%s|%s|%s|%d|%d\n",
            o->key, o->host, o->port,
            o->base_path[0] ? o->base_path : "/",
            o->name, o->title, o->icon_path,
            o->manual, o->hidden);
  }
  fclose(fp);
}

static struct route *find_route_by_name(const char *name, size_t len) {
  for (int i = 0; i < g_state.route_count; i++) {
    if (strlen(g_state.routes[i].name) == len &&
        strncmp(g_state.routes[i].name, name, len) == 0) {
      return &g_state.routes[i];
    }
  }
  return NULL;
}

static struct route *find_discovered_by_addr(const char *host, int port) {
  for (int i = 0; i < g_state.discovered_count; i++) {
    if (g_state.discovered[i].port == port && strcmp(g_state.discovered[i].host, host) == 0) {
      return &g_state.discovered[i];
    }
  }
  return NULL;
}

static struct override_entry *find_override_by_key(const char *key) {
  for (int i = 0; i < g_state.override_count; i++) {
    if (strcmp(g_state.overrides[i].key, key) == 0) {
      return &g_state.overrides[i];
    }
  }
  return NULL;
}

static struct override_entry *upsert_override(const char *key, const char *host, int port,
                                              const char *base_path, const char *name,
                                              const char *title, const char *icon_path,
                                              int manual, int hidden) {
  struct override_entry *o = find_override_by_key(key);
  if (!o) {
    if (g_state.override_count >= MAX_ROUTES) return NULL;
    o = &g_state.overrides[g_state.override_count++];
    memset(o, 0, sizeof(*o));
    snprintf(o->key, sizeof(o->key), "%s", key);
  }
  snprintf(o->host, MAX_HOST_LEN, "%s", host);
  o->port = port;
  snprintf(o->base_path, sizeof(o->base_path), "%s",
           (base_path && base_path[0]) ? base_path : "/");
  if (name) snprintf(o->name, MAX_NAME_LEN, "%s", name);
  if (title) snprintf(o->title, MAX_TITLE_LEN, "%s", title);
  if (icon_path) snprintf(o->icon_path, MAX_ICON_PATH_LEN, "%s", icon_path);
  o->manual = manual;
  o->hidden = hidden;
  return o;
}

static int route_cmp_alpha(const void *a, const void *b) {
  const struct route *ra = (const struct route *) a;
  const struct route *rb = (const struct route *) b;
  const char *ta = ra->title[0] ? ra->title : ra->name;
  const char *tb = rb->title[0] ? rb->title : rb->name;
  int c = strcasecmp(ta, tb);
  return c != 0 ? c : strcasecmp(ra->name, rb->name);
}

static void rebuild_effective_routes(void) {
  struct route prev[MAX_ROUTES];
  int prev_count = g_state.route_count;
  memcpy(prev, g_state.routes, sizeof(struct route) * (size_t) prev_count);

  g_state.route_count = 0;

  /* Layer 1: auto-discovered routes */
  for (int i = 0; i < g_state.discovered_count && g_state.route_count < MAX_ROUTES; i++) {
    struct route *src = &g_state.discovered[i];
    if (is_self_route(src->name, src->host, src->port)) continue;
    struct route *dst = &g_state.routes[g_state.route_count++];
    *dst = *src;
    memset(&dst->icon, 0, sizeof(dst->icon));
  }

  /* Layer 2: user overrides and manual routes */
  for (int i = 0; i < g_state.override_count; i++) {
    struct override_entry *o = &g_state.overrides[i];
    if (is_self_route(o->name, o->host, o->port)) continue;
    if (!o->manual) {
      for (int j = 0; j < g_state.route_count; j++) {
        struct route *r = &g_state.routes[j];
        if (!r->manual && r->port == o->port && strcmp(r->host, o->host) == 0) {
          if (o->name[0]) snprintf(r->name, MAX_NAME_LEN, "%s", o->name);
          if (o->title[0]) snprintf(r->title, MAX_TITLE_LEN, "%s", o->title);
          if (o->icon_path[0]) snprintf(r->icon_path, MAX_ICON_PATH_LEN, "%s", o->icon_path);
          if (o->base_path[0]) snprintf(r->base_path, sizeof(r->base_path), "%s", o->base_path);
          r->hidden = o->hidden;
          break;
        }
      }
    } else if (g_state.route_count < MAX_ROUTES) {
      struct route *r = &g_state.routes[g_state.route_count++];
      memset(r, 0, sizeof(*r));
      snprintf(r->name, MAX_NAME_LEN, "%s", o->name);
      snprintf(r->host, MAX_HOST_LEN, "%s", o->host);
      r->port = o->port;
      snprintf(r->base_path, sizeof(r->base_path), "%s",
               o->base_path[0] ? o->base_path : "/");
      snprintf(r->title, MAX_TITLE_LEN, "%s", o->title[0] ? o->title : o->name);
      snprintf(r->icon_path, MAX_ICON_PATH_LEN, "%s",
               o->icon_path[0] ? o->icon_path : "/favicon.ico");
      r->manual = 1;
      r->hidden = o->hidden;
    }
  }

  /* Preserve cached icon bytes across rebuilds when host:port+icon_path match */
  for (int i = 0; i < prev_count; i++) {
    int reused = 0;
    if (prev[i].icon.state == 2 && prev[i].icon.data) {
      for (int j = 0; j < g_state.route_count; j++) {
        if (g_state.routes[j].port == prev[i].port &&
            strcmp(g_state.routes[j].host, prev[i].host) == 0 &&
            strcmp(g_state.routes[j].icon_path, prev[i].icon_path) == 0 &&
            g_state.routes[j].icon.data == NULL) {
          g_state.routes[j].icon = prev[i].icon;
          reused = 1;
          break;
        }
      }
      if (!reused) free(prev[i].icon.data);
    }
  }

  if (g_state.route_count > 1) {
    qsort(g_state.routes, (size_t) g_state.route_count, sizeof(struct route), route_cmp_alpha);
  }
}

static void load_discovery_file(void) {
  FILE *fp = fopen(g_state.discovery_path, "r");
  if (!fp) return;
  g_state.discovered_count = 0;
  char line[512];
  while (fgets(line, sizeof(line), fp) && g_state.discovered_count < MAX_ROUTES) {
    trim(line);
    if (line[0] == '\0' || line[0] == '#') continue;
    char *fields[6] = {0};
    int nf = 0;
    char *p = line;
    fields[nf++] = p;
    while (*p && nf < 6) {
      if (*p == '|') {
        *p = '\0';
        fields[nf++] = p + 1;
      }
      p++;
    }
    if (nf < 3) continue;
    int port = atoi(fields[2]);
    if (port <= 0 || port > 65535 || is_self_route(fields[0], fields[1], port)) continue;
    struct route *r = &g_state.discovered[g_state.discovered_count++];
    memset(r, 0, sizeof(*r));
    snprintf(r->name, MAX_NAME_LEN, "%s", fields[0]);
    snprintf(r->host, MAX_HOST_LEN, "%s", fields[1]);
    r->port = port;
    snprintf(r->base_path, sizeof(r->base_path), "%s",
             (nf > 3 && fields[3][0]) ? fields[3] : "/");
    snprintf(r->title, MAX_TITLE_LEN, "%s", (nf > 4 && fields[4][0]) ? fields[4] : fields[0]);
    snprintf(r->icon_path, MAX_ICON_PATH_LEN, "%s",
             (nf > 5 && fields[5][0]) ? fields[5] : "/favicon.ico");
  }
  fclose(fp);
}

static void load_overrides_file(void) {
  FILE *fp = fopen(g_state.overrides_path, "r");
  if (!fp) return;
  g_state.override_count = 0;
  char line[512];
  while (fgets(line, sizeof(line), fp) && g_state.override_count < MAX_ROUTES) {
    trim(line);
    if (line[0] == '\0' || line[0] == '#') continue;
    char *fields[9] = {0};
    int nf = 0;
    char *p = line;
    fields[nf++] = p;
    while (*p && nf < 9) {
      if (*p == '|') {
        *p = '\0';
        fields[nf++] = p + 1;
      }
      p++;
    }
    if (nf < 5) continue;
    int port = atoi(fields[2]);
    if (port <= 0 || port > 65535) continue;
    upsert_override(fields[0], fields[1], port,
                    fields[3], fields[4],
                    nf > 5 ? fields[5] : "",
                    nf > 6 ? fields[6] : "",
                    nf > 7 ? atoi(fields[7]) : 0,
                    nf > 8 ? atoi(fields[8]) : 0);
  }
  fclose(fp);
}

/* Case-insensitive substring search for bounded/unbounded buffers */
static const char *ci_find(const char *hay, size_t hay_len, const char *needle) {
  size_t nlen = strlen(needle);
  if (nlen == 0 || hay_len < nlen) return NULL;
  for (size_t i = 0; i <= hay_len - nlen; i++) {
    if (strncasecmp(hay + i, needle, nlen) == 0) return hay + i;
  }
  return NULL;
}

static void extract_html_meta(const char *body, size_t blen,
                              char *title_out, size_t title_cap,
                              char *icon_out, size_t icon_cap) {
  title_out[0] = '\0';
  icon_out[0] = '\0';

  const char *t1 = ci_find(body, blen, "<title");
  if (t1) {
    const char *gt = memchr(t1, '>', (size_t) ((body + blen) - t1));
    if (gt) {
      gt++;
      const char *t2 = ci_find(gt, (size_t) ((body + blen) - gt), "</title>");
      if (t2 && t2 > gt) {
        size_t len = (size_t) (t2 - gt);
        if (len >= title_cap) len = title_cap - 1;
        memcpy(title_out, gt, len);
        title_out[len] = '\0';
        trim(title_out);
        sanitize_field(title_out);
      }
    }
  }

  /* Look for <link ... rel="...icon..." ... href="..."> */
  const char *cur = body;
  const char *end = body + blen;
  while (cur < end) {
    const char *lk = ci_find(cur, (size_t) (end - cur), "<link");
    if (!lk) break;
    const char *gt = memchr(lk, '>', (size_t) (end - lk));
    if (!gt) break;
    size_t tag_len = (size_t) (gt - lk);
    if (ci_find(lk, tag_len, "icon")) {
      const char *hf = ci_find(lk, tag_len, "href=");
      if (hf) {
        hf += 5;
        char q = (*hf == '"' || *hf == '\'') ? *hf++ : 0;
        const char *he = hf;
        while (he < gt && (q ? (*he != q) : (*he != ' ' && *he != '\t' && *he != '>'))) {
          he++;
        }
        if (he > hf) {
          size_t ilen = (size_t) (he - hf);
          if (ilen >= icon_cap) ilen = icon_cap - 1;
          memcpy(icon_out, hf, ilen);
          icon_out[ilen] = '\0';
          sanitize_field(icon_out);
          break;
        }
      }
    }
    cur = gt + 1;
  }
}

static void make_slug(const char *title, int port, char *slug_out, size_t cap) {
  size_t w = 0;
  int prev_dash = 1;
  int words = 0;
  for (const char *p = title; *p && w + 1 < cap; p++) {
    unsigned char ch = (unsigned char) *p;
    if (isalnum(ch)) {
      slug_out[w++] = (char) tolower(ch);
      prev_dash = 0;
    } else if (!prev_dash) {
      words++;
      if (words >= 3 || w >= 20) break;
      slug_out[w++] = '-';
      prev_dash = 1;
    }
  }
  while (w > 0 && slug_out[w - 1] == '-') w--;
  slug_out[w] = '\0';
  if (slug_out[0] == '\0') {
    snprintf(slug_out, cap, "app-%d", port);
  }
}

static int probe_http_html(const char *host, int port, const char *req_path,
                           int *is_html, char *title_out, size_t title_cap,
                           char *icon_out, size_t icon_cap, char *reason, size_t reason_cap) {
  *is_html = 0;
  title_out[0] = '\0';
  icon_out[0] = '\0';
  snprintf(reason, reason_cap, "connect failed");

  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons((uint16_t) port);
  if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
    snprintf(reason, reason_cap, "invalid host");
    return 0;
  }

  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return 0;

  int flags = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, flags | O_NONBLOCK);

  int rc = connect(fd, (struct sockaddr *) &sa, sizeof(sa));
  if (rc < 0 && errno != EINPROGRESS) {
    close(fd);
    return 0;
  }

  struct pollfd pfd = {fd, POLLOUT, 0};
  if (poll(&pfd, 1, 250) <= 0) {
    close(fd);
    snprintf(reason, reason_cap, "connect timeout");
    return 0;
  }
  int so_err = 0;
  socklen_t slen = sizeof(so_err);
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
    close(fd);
    return 0;
  }

  char req[384];
  int rlen = snprintf(req, sizeof(req),
                      "GET %s HTTP/1.1\r\n"
                      "Host: %s:%d\r\n"
                      "Accept: text/html,*/*\r\n"
                      "Accept-Encoding: identity\r\n"
                      "Connection: close\r\n\r\n",
                      (req_path && req_path[0]) ? req_path : "/", host, port);
  send(fd, req, (size_t) rlen, MSG_NOSIGNAL);

  char *resp = malloc(8192);
  if (!resp) {
    close(fd);
    snprintf(reason, reason_cap, "out of memory");
    return 1;
  }
  size_t total = 0;
  while (total + 1 < 8192) {
    pfd.events = POLLIN;
    int pr = poll(&pfd, 1, 350);
    if (pr <= 0) break;
    ssize_t n = recv(fd, resp + total, 8191 - total, 0);
    if (n <= 0) break;
    total += (size_t) n;
  }
  close(fd);
  resp[total] = '\0';

  if (total == 0) {
    free(resp);
    snprintf(reason, reason_cap, "no HTTP response");
    return 1;
  }

  struct mg_http_message hm;
  memset(&hm, 0, sizeof(hm));
  if (mg_http_parse(resp, total, &hm) <= 0) {
    free(resp);
    snprintf(reason, reason_cap, "non-HTTP response");
    return 1;
  }

  int status = mg_http_status(&hm);
  struct mg_str *ct = mg_http_get_header(&hm, "Content-Type");
  int ct_html = (ct && ci_find(ct->buf, ct->len, "text/html") != NULL);
  size_t body_avail = 0;
  if (hm.body.buf && hm.body.buf >= resp && hm.body.buf <= resp + total) {
    size_t max_b = (size_t) ((resp + total) - hm.body.buf);
    body_avail = hm.body.len < max_b ? hm.body.len : max_b;
  }
  int body_html = (body_avail > 0 &&
                   (ci_find(hm.body.buf, body_avail, "<html") != NULL ||
                    ci_find(hm.body.buf, body_avail, "<!doctype") != NULL));

  if ((ct_html || body_html) && status >= 200 && status < 400) {
    *is_html = 1;
    if (body_avail > 0) {
      extract_html_meta(hm.body.buf, body_avail, title_out, title_cap, icon_out, icon_cap);
    }
    if (title_out[0] == '\0') {
      if (port == 8888) {
        snprintf(title_out, title_cap, "PS5 Web File Manager");
      } else {
        snprintf(title_out, title_cap, "Service %d", port);
      }
    }
    if (icon_out[0] == '\0') {
      snprintf(icon_out, icon_cap, "/favicon.ico");
    }
    snprintf(reason, reason_cap, "HTTP %d text/html", status);
  } else {
    snprintf(reason, reason_cap, "HTTP %d (%.*s)",
             status,
             ct ? (int) (ct->len > 32 ? 32 : ct->len) : 7,
             ct ? ct->buf : "no-html");
  }
  free(resp);
  return 1;
}

static int probe_ports_list(const char *host_ip, const int *ports_in, int nports,
                            int *open_out, int max_out) {
  int found_count = 0;
  const int batch = 32;
  struct in_addr addr_in;
  if (inet_pton(AF_INET, host_ip, &addr_in) != 1) return 0;

  for (int base = 0; base < nports; base += batch) {
    struct pollfd pfds[32];
    int ports[32];
    int nfds = 0;

    for (int i = base; i < base + batch && i < nports; i++) {
      int p = ports_in[i];
      if (p <= 0 || p > 65535 || is_excluded_port(p)) continue;
      int fd = socket(AF_INET, SOCK_STREAM, 0);
      if (fd < 0) continue;
      int fl = fcntl(fd, F_GETFL, 0);
      fcntl(fd, F_SETFL, fl | O_NONBLOCK);

      struct sockaddr_in sa;
      memset(&sa, 0, sizeof(sa));
      sa.sin_family = AF_INET;
      sa.sin_port = htons((uint16_t) p);
      sa.sin_addr = addr_in;

      int rc = connect(fd, (struct sockaddr *) &sa, sizeof(sa));
      if (rc == 0) {
        if (found_count < max_out) open_out[found_count++] = p;
        close(fd);
      } else if (errno == EINPROGRESS) {
        pfds[nfds].fd = fd;
        pfds[nfds].events = POLLOUT;
        pfds[nfds].revents = 0;
        ports[nfds] = p;
        nfds++;
      } else {
        close(fd);
      }
    }

    if (nfds > 0) {
      poll(pfds, (nfds_t) nfds, 25);
      for (int i = 0; i < nfds; i++) {
        if (pfds[i].revents & (POLLOUT | POLLERR | POLLHUP)) {
          int so_err = 0;
          socklen_t slen = sizeof(so_err);
          if (getsockopt(pfds[i].fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
            if (found_count < max_out) open_out[found_count++] = ports[i];
          }
        }
        close(pfds[i].fd);
      }
    }
  }
  return found_count;
}

static void discover_from_open_ports(const char *host_ip, const int *found_ports, int found_count) {
  g_state.discovered_count = 0;
  int accepted = 0, discarded = 0;

  for (int i = 0; i < found_count && g_state.discovered_count < MAX_ROUTES; i++) {
    int p = found_ports[i];
    int is_html = 0;
    char title[MAX_TITLE_LEN], icon_path[MAX_ICON_PATH_LEN], reason[64];
    probe_http_html(host_ip, p, "/", &is_html, title, sizeof(title),
                    icon_path, sizeof(icon_path), reason, sizeof(reason));

    if (!is_html) {
      discarded++;
      log_proxy("Discarded %s:%d (%s)", host_ip, p, reason);
      continue;
    }

    char slug[MAX_NAME_LEN];
    make_slug(title, p, slug, sizeof(slug));
    if (is_self_route(slug, host_ip, p)) continue;

    /* Ensure unique slug among discovered entries */
    for (int j = 0; j < g_state.discovered_count; j++) {
      if (strcmp(g_state.discovered[j].name, slug) == 0) {
        char tmp[MAX_NAME_LEN];
        snprintf(tmp, sizeof(tmp), "%.38s-%d", slug, p);
        snprintf(slug, sizeof(slug), "%s", tmp);
        break;
      }
    }

    struct route *r = &g_state.discovered[g_state.discovered_count++];
    memset(r, 0, sizeof(*r));
    snprintf(r->name, MAX_NAME_LEN, "%s", slug);
    snprintf(r->host, MAX_HOST_LEN, "%s", host_ip);
    r->port = p;
    snprintf(r->base_path, sizeof(r->base_path), "/");
    snprintf(r->title, MAX_TITLE_LEN, "%s", title);
    snprintf(r->icon_path, MAX_ICON_PATH_LEN, "%s", icon_path);

    accepted++;
    log_proxy("Discovered /%s/ on %s:%d (title='%s', icon='%s')",
              slug, host_ip, p, title, icon_path);
  }

  log_proxy("Autodiscovery complete: %d open, %d HTML accepted, %d discarded",
            found_count, accepted, discarded);
  save_discovery_file();
  rebuild_effective_routes();
}

static const char *scan_target_ip(void) {
  return (g_state.has_lan_ip && g_state.lan_ip_str[0]) ? g_state.lan_ip_str : "127.0.0.1";
}

static void run_autodiscovery(void) {
  const char *target_ip = scan_target_ip();
  log_proxy("Autodiscovery started on %s:%d-%d", target_ip, g_state.scan_start, g_state.scan_end);

  int found_ports[128];
  int found_count = 0;
  const int batch = 32;

  for (int base = g_state.scan_start; base <= g_state.scan_end; base += batch) {
    int pbatch[32];
    int n = 0;
    for (int p = base; p < base + batch && p <= g_state.scan_end; p++) pbatch[n++] = p;
    int got = probe_ports_list(target_ip, pbatch, n, found_ports + found_count, 128 - found_count);
    found_count += got;
  }

  discover_from_open_ports(target_ip, found_ports, found_count);
}

static int run_quickscan(void) {
  static const int known_ports[] = {5905, 6969, 8080, 8082, 8084, 8095, 8833, 8844, 8888, 8889};
  const char *target_ip = scan_target_ip();
  int check_ports[MAX_ROUTES + 16];
  int ncheck = 0;

  for (int i = 0; i < g_state.discovered_count; i++) {
    int p = g_state.discovered[i].port;
    if (p >= g_state.scan_start && p <= g_state.scan_end) {
      check_ports[ncheck++] = p;
    }
  }
  for (size_t i = 0; i < sizeof(known_ports) / sizeof(known_ports[0]); i++) {
    int p = known_ports[i];
    if (p < g_state.scan_start || p > g_state.scan_end) continue;
    int dup = 0;
    for (int j = 0; j < ncheck; j++) {
      if (check_ports[j] == p) { dup = 1; break; }
    }
    if (!dup && ncheck < (int) (sizeof(check_ports) / sizeof(check_ports[0]))) {
      check_ports[ncheck++] = p;
    }
  }

  if (ncheck == 0) return 0;

  int open_ports[64];
  int nopen = probe_ports_list(target_ip, check_ports, ncheck, open_ports, 64);

  int changed = 0;
  for (int i = 0; i < g_state.discovered_count; i++) {
    int still_open = 0;
    for (int j = 0; j < nopen; j++) {
      if (open_ports[j] == g_state.discovered[i].port) { still_open = 1; break; }
    }
    if (!still_open) { changed = 1; break; }
  }
  if (!changed) {
    for (int j = 0; j < nopen; j++) {
      if (!find_discovered_by_addr(target_ip, open_ports[j])) {
        changed = 1;
        break;
      }
    }
  }

  if (changed) {
    log_proxy("Quickscan detected port change (%d open)", nopen);
    discover_from_open_ports(target_ip, open_ports, nopen);
  }
  return changed;
}

static void compute_auth_token(void) {
  if (g_state.auth_pass[0] == '\0') {
    g_state.auth_token[0] = '\0';
    return;
  }
  uint64_t h1 = 14695981039346656037ULL;
  uint64_t h2 = 1099511628211ULL;
  for (const char *u = g_state.auth_user; *u; u++) {
    h1 ^= (uint8_t) *u;
    h1 *= 1099511628211ULL;
  }
  h1 ^= ':';
  h1 *= 1099511628211ULL;
  for (const char *p = g_state.auth_pass; *p; p++) {
    h1 ^= (uint8_t) *p;
    h1 *= 1099511628211ULL;
    h2 = (h2 * 1315423911ULL) ^ (uint8_t) *p;
  }
  snprintf(g_state.auth_token, sizeof(g_state.auth_token), "%016llx%016llx",
           (unsigned long long) h1, (unsigned long long) h2);
}

static void load_auth_file(const char *path) {
  FILE *fp = fopen(path, "r");
  if (!fp) return;
  char line[256];
  while (fgets(line, sizeof(line), fp)) {
    trim(line);
    if (line[0] == '\0' || line[0] == '#') continue;
    char *eq = strchr(line, '=');
    if (!eq) continue;
    *eq = '\0';
    char *k = line, *v = eq + 1;
    trim(k);
    trim(v);
    if (strcmp(k, "user") == 0) {
      snprintf(g_state.auth_user, sizeof(g_state.auth_user), "%s", v);
    } else if (strcmp(k, "pass") == 0) {
      snprintf(g_state.auth_pass, sizeof(g_state.auth_pass), "%s", v);
      if (g_state.auth_pass[0] != '\0') g_state.auth_configured = 1;
    } else if (strcmp(k, "disabled") == 0 && strcmp(v, "1") == 0) {
      g_state.auth_pass[0] = '\0';
      g_state.auth_configured = 1;
    }
  }
  fclose(fp);
}

static int extract_cookie(struct mg_http_message *hm, const char *key, char *out, size_t out_len) {
  struct mg_str *cookie = mg_http_get_header(hm, "Cookie");
  if (!cookie) return 0;
  size_t klen = strlen(key);
  const char *p = cookie->buf, *end = p + cookie->len;
  while (p < end) {
    while (p < end && (*p == ' ' || *p == ';')) p++;
    if ((size_t) (end - p) > klen + 1 && strncmp(p, key, klen) == 0 && p[klen] == '=') {
      p += klen + 1;
      const char *semi = memchr(p, ';', (size_t) (end - p));
      size_t vlen = semi ? (size_t) (semi - p) : (size_t) (end - p);
      if (vlen >= out_len) vlen = out_len - 1;
      memcpy(out, p, vlen);
      out[vlen] = '\0';
      return 1;
    }
    const char *semi = memchr(p, ';', (size_t) (end - p));
    if (!semi) break;
    p = semi + 1;
  }
  return 0;
}

static int parse_port_str(const char *s, size_t len) {
  if (len == 0 || len > 5) return 0;
  int val = 0;
  for (size_t i = 0; i < len; i++) {
    if (!isdigit((unsigned char) s[i])) return 0;
    val = val * 10 + (s[i] - '0');
  }
  return (val > 0 && val <= 65535) ? val : 0;
}

static struct route *make_dyn_proxy_route(struct route *dyn, int port) {
  const char *tip = scan_target_ip();
  if (port <= 0 || port > 65535 || is_self_route("proxy", tip, port)) return NULL;
  memset(dyn, 0, sizeof(*dyn));
  snprintf(dyn->name, sizeof(dyn->name), "proxy:%d", port);
  snprintf(dyn->host, sizeof(dyn->host), "%s", tip);
  dyn->port = port;
  snprintf(dyn->base_path, sizeof(dyn->base_path), "/");
  return dyn;
}

static struct route *resolve_route(struct mg_http_message *hm, struct mg_str *stripped_uri,
                                   int *needs_trailing_slash, struct route *dyn_out,
                                   int *is_dyn_proxy) {
  *needs_trailing_slash = 0;
  *is_dyn_proxy = 0;
  *stripped_uri = hm->uri;

  if (hm->uri.len > 1 && hm->uri.buf[0] == '/') {
    const char *start = hm->uri.buf + 1;
    const char *end = hm->uri.buf + hm->uri.len;
    const char *slash = memchr(start, '/', (size_t) (end - start));
    size_t seg_len = slash ? (size_t) (slash - start) : (size_t) (end - start);

    /* Direct dynamic port forwarding: /proxy/<port> or /proxy/<port>/... */
    if (seg_len == 5 && strncmp(start, "proxy", 5) == 0 && slash && slash + 1 < end) {
      const char *pstart = slash + 1;
      const char *pslash = memchr(pstart, '/', (size_t) (end - pstart));
      size_t plen = pslash ? (size_t) (pslash - pstart) : (size_t) (end - pstart);
      int port = parse_port_str(pstart, plen);
      struct route *dr = make_dyn_proxy_route(dyn_out, port);
      if (dr) {
        *is_dyn_proxy = 1;
        if (!pslash) {
          *needs_trailing_slash = 1;
          *stripped_uri = mg_str("/");
        } else {
          stripped_uri->buf = (char *) pslash;
          stripped_uri->len = (size_t) (end - pslash);
        }
        return dr;
      }
      return NULL;
    }

    struct route *r = find_route_by_name(start, seg_len);
    if (r) {
      if (!slash) {
        *needs_trailing_slash = 1;
        *stripped_uri = mg_str("/");
      } else {
        stripped_uri->buf = (char *) slash;
        stripped_uri->len = (size_t) (end - slash);
      }
      return r;
    }
  }

  struct mg_str *ref = mg_http_get_header(hm, "Referer");
  if (ref && ref->len > 0) {
    const char *scheme = strstr(ref->buf, "://");
    const char *p = ref->buf, *end = ref->buf + ref->len;
    const char *path_start = NULL;
    if (scheme && scheme < end) {
      path_start = memchr(scheme + 3, '/', (size_t) (end - (scheme + 3)));
    } else if (p[0] == '/') {
      path_start = p;
    }
    if (path_start && path_start + 1 < end) {
      const char *seg = path_start + 1;
      const char *seg_end = memchr(seg, '/', (size_t) (end - seg));
      size_t seg_len = seg_end ? (size_t) (seg_end - seg) : (size_t) (end - seg);
      if (seg_len == 5 && strncmp(seg, "proxy", 5) == 0 && seg_end && seg_end + 1 < end) {
        const char *pstart = seg_end + 1;
        const char *pslash = memchr(pstart, '/', (size_t) (end - pstart));
        size_t plen = pslash ? (size_t) (pslash - pstart) : (size_t) (end - pstart);
        int port = parse_port_str(pstart, plen);
        struct route *dr = make_dyn_proxy_route(dyn_out, port);
        if (dr) {
          *is_dyn_proxy = 1;
          return dr;
        }
      }
      struct route *r = find_route_by_name(seg, seg_len);
      if (r) return r;
    }
  }

  char target[MAX_NAME_LEN];
  if (extract_cookie(hm, "hs_target", target, sizeof(target))) {
    if (strncmp(target, "proxy:", 6) == 0) {
      int port = parse_port_str(target + 6, strlen(target + 6));
      struct route *dr = make_dyn_proxy_route(dyn_out, port);
      if (dr) {
        *is_dyn_proxy = 1;
        return dr;
      }
    }
    struct route *r = find_route_by_name(target, strlen(target));
    if (r) return r;
  }
  return NULL;
}

static int is_authenticated(struct mg_http_message *hm) {
  if (g_state.auth_setup_required) return 0;
  if (g_state.auth_pass[0] == '\0') return 1;
  char user[64] = {0}, pass[128] = {0};
  mg_http_creds(hm, user, sizeof(user), pass, sizeof(pass));
  if (user[0] != '\0') {
    return strcmp(user, g_state.auth_user) == 0 && strcmp(pass, g_state.auth_pass) == 0;
  }
  if (pass[0] != '\0') {
    return strcmp(pass, g_state.auth_token) == 0 || strcmp(pass, g_state.auth_pass) == 0;
  }
  return 0;
}

static size_t append_html_escaped(char *dst, size_t cap, size_t off, const char *src) {
  for (; *src && off + 8 < cap; src++) {
    if (*src == '<') {
      memcpy(dst + off, "&lt;", 4);
      off += 4;
    } else if (*src == '>') {
      memcpy(dst + off, "&gt;", 4);
      off += 4;
    } else if (*src == '&') {
      memcpy(dst + off, "&amp;", 5);
      off += 5;
    } else if (*src == '"') {
      memcpy(dst + off, "&quot;", 6);
      off += 6;
    } else if (*src == '\'') {
      memcpy(dst + off, "&#39;", 5);
      off += 5;
    } else {
      dst[off++] = *src;
    }
  }
  dst[off] = '\0';
  return off;
}

static void serve_login_page(struct mg_connection *c, int failed) {
  mg_http_reply(
      c, failed ? 401 : 200,
      "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n",
      "<!doctype html><html><head><meta charset=utf-8>"
      "<meta name=viewport content='width=device-width,initial-scale=1'>"
      "<link rel=icon type=image/svg+xml href=/favicon.svg>"
      "<title>HTTPSense - Sign In</title>"
      "<style>"
      "*{box-sizing:border-box}"
      "body{font-family:system-ui,-apple-system,sans-serif;background:#0b0f19;color:#e5e7eb;"
      "display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:16px}"
      "form{background:#131a2a;padding:28px;border-radius:14px;width:100%%;max-width:340px;"
      "border:1px solid #243047;box-shadow:0 16px 40px rgba(0,0,0,.45)}"
      "h3{margin:0 0 6px;font-size:20px;color:#fff}"
      "p{margin:0 0 18px;font-size:13px;color:#94a3b8}"
      "input,button{width:100%%;padding:11px 12px;margin:7px 0;border-radius:8px;font-size:15px}"
      "input{border:1px solid #2a3750;background:#0b101b;color:#fff}"
      "button{background:#2563eb;border:0;color:#fff;font-weight:600;cursor:pointer;margin-top:12px}"
      "button:hover{background:#1d4ed8}"
      ".err{background:rgba(239,68,68,.15);border:1px solid #ef4444;color:#fca5a5;"
      "padding:8px 10px;border-radius:8px;font-size:13px;margin-bottom:10px}"
      "</style></head><body>"
      "<form method=post action=/login>"
      "<div style='display:flex;align-items:center;gap:12px;margin-bottom:8px'>"
      "<img src=/favicon.svg alt='' width=36 height=36 style='border-radius:9px;border:1px solid #1e293b'>"
      "<h3 style='margin:0'>HTTPSense</h3></div>"
      "<p>Sign in to access payload services</p>%s"
      "<input name=user placeholder='Username' value='%s' required>"
      "<input name=pass type=password placeholder='Password' autofocus required>"
      "<button type=submit>Sign In</button>"
      "</form></body></html>",
      failed ? "<div class=err>Invalid credentials</div>" : "", g_state.auth_user);
}

static void strip_ini_chars(char *s) {
  char *d = s;
  for (; *s; s++) {
    if (*s != '\r' && *s != '\n' && *s != '=') *d++ = *s;
  }
  *d = '\0';
}

static void serve_setup_page(struct mg_connection *c, const char *err_msg) {
  char err_html[320] = {0};
  if (err_msg && err_msg[0]) {
    size_t off = snprintf(err_html, sizeof(err_html), "<div class=err>");
    off = append_html_escaped(err_html, sizeof(err_html), off, err_msg);
    snprintf(err_html + off, sizeof(err_html) - off, "</div>");
  }
  char esc_user[128] = {0};
  append_html_escaped(esc_user, sizeof(esc_user), 0, g_state.auth_user);
  mg_http_reply(
      c, err_msg ? 400 : 200,
      "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n",
      "<!doctype html><html><head><meta charset=utf-8>"
      "<meta name=viewport content='width=device-width,initial-scale=1'>"
      "<link rel=icon type=image/svg+xml href=/favicon.svg>"
      "<title>HTTPSense - First-Run Setup</title>"
      "<style>"
      "*{box-sizing:border-box}"
      "body{font-family:system-ui,-apple-system,sans-serif;background:#0b0f19;color:#e5e7eb;"
      "display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:16px}"
      ".card{background:#131a2a;padding:28px;border-radius:14px;width:100%%;max-width:400px;"
      "border:1px solid #243047;box-shadow:0 16px 40px rgba(0,0,0,.45)}"
      "h3{margin:0;font-size:20px;color:#fff}"
      "p{margin:8px 0 16px;font-size:13px;color:#94a3b8;line-height:1.45}"
      "input[type=text],input[type=password],button{width:100%%;padding:11px 12px;margin:6px 0;"
      "border-radius:8px;font-size:15px}"
      "input[type=text],input[type=password]{border:1px solid #2a3750;background:#0b101b;color:#fff}"
      "button{background:#2563eb;border:0;color:#fff;font-weight:600;cursor:pointer;margin-top:10px}"
      "button:hover{background:#1d4ed8}"
      ".err{background:rgba(239,68,68,.15);border:1px solid #ef4444;color:#fca5a5;"
      "padding:8px 10px;border-radius:8px;font-size:13px;margin-bottom:12px}"
      ".warn{background:rgba(245,158,11,.12);border:1px solid #d97706;color:#fcd34d;"
      "padding:10px 12px;border-radius:8px;font-size:12px;line-height:1.45;margin:14px 0 8px}"
      ".chk{display:flex;align-items:flex-start;gap:8px;font-size:12px;color:#cbd5e1;margin:8px 0;cursor:pointer}"
      ".chk input{margin-top:2px}"
      ".btn-warn{background:#7f1d1d;border:1px solid #b91c1c;color:#fecaca}"
      ".btn-warn:hover{background:#991b1b}"
      "hr{border:0;border-top:1px solid #243047;margin:18px 0}"
      "</style></head><body><div class=card>"
      "<div style='display:flex;align-items:center;gap:12px;margin-bottom:8px'>"
      "<img src=/favicon.svg alt='' width=36 height=36 style='border-radius:9px;border:1px solid #1e293b'>"
      "<h3>HTTPSense Setup</h3></div>"
      "<p>No authentication configuration was found. Create an admin password to protect your PS5 payloads on the network.</p>%s"
      "<form method=post action=/login>"
      "<input type=hidden name=action value=set>"
      "<input type=text name=user placeholder='Username' value='%s' required>"
      "<input type=password name=pass placeholder='New password' autofocus required>"
      "<input type=password name=pass2 placeholder='Confirm password' required>"
      "<button type=submit>Save Password &amp; Continue</button>"
      "</form><hr>"
      "<div class=warn><strong>Security Warning:</strong> PS5 has no userland firewall. "
      "Disabling authentication exposes all discovered payloads, file managers, and console ports "
      "to any device on your local network without a password.</div>"
      "<form method=post action=/login>"
      "<input type=hidden name=action value=disable>"
      "<label class=chk><input type=checkbox name=confirm value=1 required>"
      "<span>I understand the security risks and want to disable authentication</span></label>"
      "<button type=submit class=btn-warn>Disable Authentication</button>"
      "</form></div></body></html>",
      err_html, esc_user);
}

static void handle_setup_post(struct mg_connection *c, struct mg_http_message *hm) {
  char action[16] = {0}, user[64] = {0}, pass[64] = {0}, pass2[64] = {0}, confirm[8] = {0};
  mg_http_get_var(&hm->body, "action", action, sizeof(action));
  mg_http_get_var(&hm->body, "user", user, sizeof(user));
  mg_http_get_var(&hm->body, "pass", pass, sizeof(pass));
  mg_http_get_var(&hm->body, "pass2", pass2, sizeof(pass2));
  mg_http_get_var(&hm->body, "confirm", confirm, sizeof(confirm));

  if (strcmp(action, "disable") == 0) {
    if (strcmp(confirm, "1") != 0) {
      serve_setup_page(c, "Please confirm the security warning before disabling authentication.");
      return;
    }
    const char *cfg = "disabled=1\n";
    write_file_str(g_state.auth_path, cfg, strlen(cfg));
    g_state.auth_pass[0] = '\0';
    g_state.auth_token[0] = '\0';
    g_state.auth_configured = 1;
    g_state.auth_setup_required = 0;
    log_proxy("First-run setup: authentication disabled by user");
    mg_http_reply(c, 302, "Location: /\r\n", "");
    return;
  }

  strip_ini_chars(user);
  strip_ini_chars(pass);
  strip_ini_chars(pass2);
  if (pass[0] == '\0') {
    serve_setup_page(c, "Password cannot be empty.");
    return;
  }
  if (strcmp(pass, pass2) != 0) {
    serve_setup_page(c, "Passwords do not match.");
    return;
  }
  if (user[0] != '\0') {
    snprintf(g_state.auth_user, sizeof(g_state.auth_user), "%s", user);
  }
  snprintf(g_state.auth_pass, sizeof(g_state.auth_pass), "%s", pass);
  compute_auth_token();
  g_state.auth_configured = 1;
  g_state.auth_setup_required = 0;

  char cfg[192];
  int len = snprintf(cfg, sizeof(cfg), "user=%s\npass=%s\n", g_state.auth_user, g_state.auth_pass);
  if (len > 0) write_file_str(g_state.auth_path, cfg, (size_t) len);
  log_proxy("First-run setup: password configured for '%s'", g_state.auth_user);

  mg_printf(c,
            "HTTP/1.1 302 Found\r\n"
            "Location: /\r\n"
            "Set-Cookie: access_token=%s; Path=/; HttpOnly; SameSite=Lax\r\n"
            "Content-Length: 0\r\n\r\n",
            g_state.auth_token);
}

static void serve_index(struct mg_connection *c, int edit_mode) {
  char *buf = malloc(32768);
  if (!buf) {
    mg_http_reply(c, 500, "", "Out of memory\n");
    return;
  }
  size_t cap = 32768;
  size_t off = 0;

  int visible_count = 0;
  for (int i = 0; i < g_state.route_count; i++) {
    if (!g_state.routes[i].hidden) visible_count++;
  }

  off += (size_t) snprintf(
      buf + off, cap - off,
      "<!doctype html><html><head><meta charset=utf-8>"
      "<meta name=viewport content='width=device-width,initial-scale=1'>"
      "<link rel=icon type=image/svg+xml href=/favicon.svg>"
      "<title>HTTPSense</title>"
      "<style>"
      "*{box-sizing:border-box}"
      "body{font-family:system-ui,-apple-system,sans-serif;background:#0b0f19;color:#e5e7eb;"
      "margin:0;padding:24px 16px}"
      ".wrap{max-width:860px;margin:0 auto}"
      ".hdr{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px;flex-wrap:wrap;gap:10px}"
      ".title{margin:0;font-size:22px;font-weight:700;color:#fff;letter-spacing:-.2px}"
      ".sub{font-size:13px;color:#94a3b8;margin-top:2px}"
      ".acts{display:flex;gap:8px;align-items:center;flex-wrap:wrap}"
      ".search{padding:7px 11px;border-radius:8px;border:1px solid #243047;background:#131a2a;"
      "color:#fff;font-size:13px;width:160px}"
      ".btn{color:#e5e7eb;font-size:13px;text-decoration:none;padding:7px 12px;"
      "border:1px solid #243047;border-radius:8px;background:#131a2a;cursor:pointer}"
      ".btn:hover{border-color:#3b82f6;color:#fff}"
      ".btn.on{background:#1d4ed8;border-color:#3b82f6;color:#fff}"
      ".panel{background:#131a2a;border:1px solid #243047;border-radius:12px;padding:16px;margin-bottom:16px}"
      ".panel h3{margin:0 0 10px;font-size:15px;color:#fff}"
      ".row{display:flex;gap:8px;flex-wrap:wrap}"
      ".row input{flex:1;min-width:160px;padding:8px 10px;border-radius:8px;border:1px solid #2a3750;"
      "background:#0b101b;color:#fff;font-size:13px}"
      ".grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px}"
      ".card{display:flex;flex-direction:column;gap:10px;padding:14px;background:#131a2a;"
      "border-radius:12px;border:1px solid #243047;transition:border-color .15s,background .15s}"
      ".card:hover{border-color:#3b82f6;background:#182238}"
      ".card.dim{opacity:.5;border-style:dashed}"
      ".card-link{display:flex;align-items:center;gap:12px;color:#fff;text-decoration:none}"
      ".ico{width:38px;height:38px;border-radius:9px;background:#0b101b;flex-shrink:0;"
      "object-fit:contain;padding:4px;border:1px solid #1e293b}"
      ".meta{min-width:0;flex:1}"
      ".name{font-weight:600;font-size:15px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}"
      ".addr{font-size:12px;color:#94a3b8;font-family:monospace;margin-top:2px}"
      ".edit-bar{display:flex;gap:6px;justify-content:space-between;align-items:center;"
      "border-top:1px solid #1e293b;padding-top:8px;flex-wrap:wrap}"
      ".edit-form{display:flex;flex-direction:column;gap:6px;border-top:1px solid #1e293b;padding-top:8px}"
      ".edit-form input{width:100%%;padding:5px 8px;border-radius:6px;border:1px solid #2a3750;"
      "background:#0b101b;color:#fff;font-size:12px}"
      ".mini{font-size:12px;padding:4px 9px;border-radius:6px;border:1px solid #2a3750;"
      "background:#0b101b;color:#cbd5e1;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;gap:4px}"
      ".mini:hover{border-color:#3b82f6;color:#fff}"
      ".mini.ok{background:#1d4ed8;border-color:#3b82f6;color:#fff}"
      ".mini.del:hover{border-color:#ef4444;color:#fca5a5}"
      "</style></head><body><div class=wrap>"
      "<div class=hdr><div style='display:flex;align-items:center;gap:12px'>"
      "<img src=/favicon.svg alt='' width=36 height=36 style='border-radius:9px;border:1px solid #1e293b'>"
      "<div><h1 class=title>HTTPSense</h1>"
      "<div class=sub>%d active (%d total) &middot; %s</div></div></div>"
      "<div class=acts>"
      "<input id=q class=search type=search placeholder='Filter...' oninput='f()'>"
      "<a class=btn href='/rescan'>Refresh</a>"
      "<a class='btn%s' href='%s'>%s</a>"
      "<a class=btn href='/httpsense/'>Logs</a>"
      "%s</div></div>",
      visible_count, g_state.route_count, g_state.tls_enabled ? "HTTPS" : "HTTP",
      edit_mode ? " on" : "",
      edit_mode ? "/" : "/?edit=1",
      edit_mode ? "Done" : "Edit",
      g_state.auth_pass[0] ? "<a class=btn href=/logout>Logout</a>" : "");

  if (edit_mode) {
    off += (size_t) snprintf(
        buf + off, cap - off,
        "<div class=panel>"
        "<h3>Add Custom URL</h3>"
        "<form class=row method=post action=/api/add>"
        "<input name=url placeholder='http://127.0.0.1:8181' required>"
        "<input name=title placeholder='Title (optional, auto-detected)'>"
        "<input name=icon placeholder='Icon URL (optional, auto-detected)'>"
        "<button class='btn on' type=submit>Add</button>"
        "</form></div>");
  }

  off += (size_t) snprintf(buf + off, cap - off, "<div class=grid id=g>");

  for (int i = 0; i < g_state.route_count && off + 512 < cap; i++) {
    struct route *r = &g_state.routes[i];
    if (!edit_mode && r->hidden) continue;

    off += (size_t) snprintf(buf + off, cap - off, "<div class='card%s' data-n='",
                             r->hidden ? " dim" : "");
    off = append_html_escaped(buf, cap, off, r->title[0] ? r->title : r->name);
    off += (size_t) snprintf(buf + off, cap - off, " ");
    off = append_html_escaped(buf, cap, off, r->name);
    off += (size_t) snprintf(
        buf + off, cap - off,
        "'><a class=card-link href='/%s/'>"
        "<img class=ico src='/icon/%s' alt=''>"
        "<div class=meta><div class=name>",
        r->name, r->name);
    off = append_html_escaped(buf, cap, off, r->title[0] ? r->title : r->name);
    off += (size_t) snprintf(
        buf + off, cap - off,
        "</div><div class=addr>/%s &middot; %s:%d</div></div></a>",
        r->name, r->host, r->port);

    if (edit_mode) {
      off += (size_t) snprintf(
          buf + off, cap - off,
          "<form class=edit-form method=post action=/api/edit>"
          "<input type=hidden name=orig value='%s'>"
          "<input name=title placeholder='Title' value='",
          r->name);
      off = append_html_escaped(buf, cap, off, r->title[0] ? r->title : r->name);
      off += (size_t) snprintf(buf + off, cap - off, "'><input name=slug placeholder='Slug' value='");
      off = append_html_escaped(buf, cap, off, r->name);
      off += (size_t) snprintf(buf + off, cap - off, "'><input name=icon placeholder='Icon URL/path' value='");
      off = append_html_escaped(buf, cap, off, r->icon_path);
      off += (size_t) snprintf(
          buf + off, cap - off,
          "'><div class=edit-bar>"
          "<button class='mini ok' type=submit>Save</button>"
          "<a class=mini href='#' title='Open direct port in new tab' "
          "onclick=\"return openDirect(%d,'%s')\">"
          "<svg width=12 height=12 viewBox='0 0 24 24' fill=none stroke=currentColor stroke-width=2.2>"
          "<path d='M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6'/>"
          "<polyline points='15 3 21 3 21 9'/><line x1=10 y1=14 x2=21 y2=3'/></svg>:%d</a>"
          "</div></form>"
          "<div class=edit-bar>"
          "<form method=post action=/api/toggle style='margin:0'>"
          "<input type=hidden name=name value='%s'>"
          "<button class=mini type=submit>%s</button></form>",
          r->port, r->base_path[0] ? r->base_path : "/", r->port,
          r->name, r->hidden ? "Show" : "Hide");
      if (r->manual) {
        off += (size_t) snprintf(
            buf + off, cap - off,
            "<form method=post action=/api/delete style='margin:0'>"
            "<input type=hidden name=name value='%s'>"
            "<button class='mini del' type=submit>Remove</button></form>",
            r->name);
      }
      off += (size_t) snprintf(buf + off, cap - off, "</div>");
    }
    off += (size_t) snprintf(buf + off, cap - off, "</div>");
  }

  snprintf(buf + off, cap - off,
           "</div></div>"
           "<script>"
           "function f(){var q=document.getElementById('q').value.toLowerCase();"
           "var cs=document.getElementById('g').children;"
           "for(var i=0;i<cs.length;i++){"
           "var n=cs[i].getAttribute('data-n').toLowerCase();"
           "cs[i].style.display=n.indexOf(q)!==-1?'flex':'none';}}"
           "function openDirect(p,bp){"
           "window.open('http://'+window.location.hostname+':'+p+bp,'_blank','noopener');"
           "return false;}"
           "%s"
           "</script></body></html>",
           edit_mode ? ""
                     : "try{var x=new XMLHttpRequest();x.open('GET','/api/quickscan',true);"
                       "x.onreadystatechange=function(){if(x.readyState===4&&x.status===200){"
                       "if(x.responseText.indexOf('\"changed\":true')!==-1){window.location.reload();}"
                       "}};x.send(null);}catch(e){}");

  mg_http_reply(c, 200, "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n",
                "%s", buf);
  free(buf);
}

static size_t append_ring_lines(char *dst, size_t cap, size_t off, const struct log_ring *ring) {
  if (ring->count == 0) {
    off += (size_t) snprintf(dst + off, cap - off, "(empty)\n");
    return off;
  }
  for (int i = 0; i < ring->count && off + 64 < cap; i++) {
    int idx = (ring->head - 1 - i + LOG_RING_SIZE) % LOG_RING_SIZE;
    off = append_html_escaped(dst, cap, off, ring->lines[idx]);
    if (off + 1 < cap) {
      dst[off++] = '\n';
      dst[off] = '\0';
    }
  }
  return off;
}

static void serve_logs_page(struct mg_connection *c) {
  char *buf = malloc(49152);
  if (!buf) {
    mg_http_reply(c, 500, "", "Out of memory\n");
    return;
  }
  size_t cap = 49152;
  size_t off = 0;
  off += (size_t) snprintf(
      buf + off, cap - off,
      "<!doctype html><html><head><meta charset=utf-8>"
      "<meta name=viewport content='width=device-width,initial-scale=1'>"
      "<link rel=icon type=image/svg+xml href=/favicon.svg>"
      "<title>HTTPSense - Logs</title>"
      "<style>"
      "*{box-sizing:border-box}"
      "body{font-family:system-ui,-apple-system,sans-serif;background:#0b0f19;color:#e5e7eb;"
      "margin:0;padding:24px 16px}"
      ".wrap{max-width:960px;margin:0 auto}"
      ".hdr{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px;flex-wrap:wrap;gap:10px}"
      ".title{margin:0;font-size:22px;font-weight:700;color:#fff}"
      ".sub{font-size:13px;color:#94a3b8;margin-top:2px}"
      ".btn{color:#e5e7eb;font-size:13px;text-decoration:none;padding:7px 12px;"
      "border:1px solid #243047;border-radius:8px;background:#131a2a}"
      ".btn:hover{border-color:#3b82f6;color:#fff}"
      ".box{background:#131a2a;border:1px solid #243047;border-radius:12px;padding:16px;margin-bottom:16px}"
      "h2{margin:0 0 10px;font-size:15px;color:#93c5fd}"
      "pre{margin:0;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;"
      "line-height:1.5;color:#cbd5e1;white-space:pre-wrap;word-break:break-all;max-height:360px;overflow:auto}"
      "</style></head><body><div class=wrap>"
      "<div class=hdr><div><h1 class=title>HTTPSense Logs</h1>"
      "<div class=sub>Listening on port %d (%s, auth %s, %d routes)</div></div>"
      "<div style='display:flex;gap:8px'><a class=btn href='/rescan?next=/httpsense/'>Rescan &amp; Refresh</a>"
      "<a class=btn href='/httpsense/'>Refresh</a>"
      "<a class=btn href='/'>Back to Hub</a></div></div>"
      "<div class=box><h2>Proxy &amp; Autodiscovery Log (latest %d)</h2><pre>",
      g_state.listen_port, g_state.tls_enabled ? "HTTPS" : "HTTP",
      g_state.auth_pass[0] ? "enabled" : "disabled", g_state.route_count,
      g_state.proxy_logs.count);

  off = append_ring_lines(buf, cap, off, &g_state.proxy_logs);
  off += (size_t) snprintf(buf + off, cap - off,
                           "</pre></div><div class=box><h2>Access Log (latest %d)</h2><pre>",
                           g_state.access_logs.count);
  off = append_ring_lines(buf, cap, off, &g_state.access_logs);
  snprintf(buf + off, cap - off, "</pre></div></div></body></html>");

  mg_http_reply(c, 200, "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n",
                "%s", buf);
  free(buf);
}

static void serve_cached_icon(struct mg_connection *c, const struct route *r) {
  if (r->icon.data && r->icon.len > 0) {
    mg_printf(c,
              "HTTP/1.1 200 OK\r\n"
              "Content-Type: %s\r\n"
              "Cache-Control: public, max-age=86400\r\n"
              "Content-Length: %lu\r\n\r\n",
              r->icon.content_type[0] ? r->icon.content_type : "image/x-icon",
              (unsigned long) r->icon.len);
    mg_send(c, r->icon.data, r->icon.len);
  } else {
    mg_http_reply(c, 200,
                  "Content-Type: image/svg+xml\r\nCache-Control: public, max-age=3600\r\n",
                  "%s", k_fallback_svg);
  }
}

static void fn_icon_fetch(struct mg_connection *c, int ev, void *ev_data) {
  struct icon_fetch_ctx *ctx = (struct icon_fetch_ctx *) c->fn_data;
  if (!ctx) {
    if (ev == MG_EV_READ) c->recv.len = 0;
    return;
  }

  if (ev == MG_EV_READ) {
    size_t avail = sizeof(ctx->buf) - ctx->len;
    size_t copy = c->recv.len < avail ? c->recv.len : avail;
    if (copy > 0) {
      memcpy(ctx->buf + ctx->len, c->recv.buf, copy);
      ctx->len += copy;
    }
    c->recv.len = 0;
  } else if (ev == MG_EV_ERROR || ev == MG_EV_CLOSE) {
    struct mg_http_message hm;
    memset(&hm, 0, sizeof(hm));
    int ok = 0;
    if (ctx->len > 0 && mg_http_parse((const char *) ctx->buf, ctx->len, &hm) > 0) {
      int status = mg_http_status(&hm);
      if (status == 200 && hm.body.len > 0 && hm.body.len <= MAX_ICON_BYTES) {
        ctx->route->icon.data = malloc(hm.body.len);
        if (ctx->route->icon.data) {
          memcpy(ctx->route->icon.data, hm.body.buf, hm.body.len);
          ctx->route->icon.len = hm.body.len;
          struct mg_str *ct = mg_http_get_header(&hm, "Content-Type");
          if (ct && ct->len > 0 && ct->len < sizeof(ctx->route->icon.content_type)) {
            snprintf(ctx->route->icon.content_type, sizeof(ctx->route->icon.content_type),
                     "%.*s", (int) ct->len, ct->buf);
          } else {
            snprintf(ctx->route->icon.content_type, sizeof(ctx->route->icon.content_type),
                     "%s", ctx->try_png ? "image/png" : "image/x-icon");
          }
          ok = 1;
        }
      }
    }

    if (!ok && !ctx->try_png && ctx->client) {
      ctx->try_png = 1;
      ctx->len = 0;
      char addr[96];
      snprintf(addr, sizeof(addr), "tcp://%s:%d", ctx->route->host, ctx->route->port);
      struct mg_connection *bc = mg_connect(c->mgr, addr, fn_icon_fetch, ctx);
      if (bc) {
        mg_printf(bc, "GET /favicon.png HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n",
                  ctx->route->host, ctx->route->port);
        c->fn_data = NULL;
        return;
      }
    }

    ctx->route->icon.state = 2;
    if (ctx->client) {
      serve_cached_icon(ctx->client, ctx->route);
      ctx->client->fn_data = NULL;
    }
    free(ctx);
    c->fn_data = NULL;
  }
}

static void handle_icon_request(struct mg_connection *c, struct route *r) {
  if (r->icon.state == 2) {
    serve_cached_icon(c, r);
    return;
  }
  if (r->icon.state == 1) {
    mg_http_reply(c, 200, "Content-Type: image/svg+xml\r\n", "%s", k_fallback_svg);
    return;
  }
  /* If user specified an external http(s):// icon URL, redirect browser there */
  if (strncmp(r->icon_path, "http://", 7) == 0 || strncmp(r->icon_path, "https://", 8) == 0) {
    mg_http_reply(c, 302, "", "");
    c->send.len = 0;
    mg_printf(c, "HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\n\r\n",
              r->icon_path);
    return;
  }

  struct icon_fetch_ctx *ctx = calloc(1, sizeof(*ctx));
  if (!ctx) {
    serve_cached_icon(c, r);
    return;
  }
  ctx->client = c;
  ctx->route = r;
  r->icon.state = 1;

  char addr[96];
  snprintf(addr, sizeof(addr), "tcp://%s:%d", r->host, r->port);
  struct mg_connection *bc = mg_connect(c->mgr, addr, fn_icon_fetch, ctx);
  if (!bc) {
    r->icon.state = 2;
    free(ctx);
    serve_cached_icon(c, r);
    return;
  }
  c->fn_data = bc;
  const char *ipath = "/favicon.ico";
  if (r->icon_path[0] == '/') {
    ipath = r->icon_path;
  } else if (r->icon_path[0] == '.' && r->icon_path[1] == '/') {
    ipath = r->icon_path + 1;
  }
  mg_printf(bc, "GET %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n",
            ipath, r->host, r->port);
}

static const char *find_crlf(const void *buf, size_t len) {
  const char *p = (const char *) buf;
  for (size_t i = 0; i + 1 < len; i++) {
    if (p[i] == '\r' && p[i + 1] == '\n') return p + i;
  }
  return NULL;
}

static void fn_backend(struct mg_connection *c, int ev, void *ev_data) {
  struct backend_ctx *ctx = (struct backend_ctx *) c->fn_data;
  if (!ctx) {
    if (ev == MG_EV_READ) c->recv.len = 0;
    return;
  }

  if (ev == MG_EV_ERROR) {
    log_proxy("Backend %s error: %s", ctx->target_name,
              ev_data ? (const char *) ev_data : "connect error");
    if (ctx->client) {
      mg_http_reply(ctx->client, 502, "Content-Type: text/plain\r\n",
                    "Bad Gateway: backend %s unreachable\n", ctx->target_name);
      ctx->client->fn_data = NULL;
    }
    free(ctx);
    c->fn_data = NULL;
    c->is_closing = 1;
  } else if (ev == MG_EV_READ) {
    if (ctx->client && c->recv.len > 0) {
      if (!ctx->sent_cookie && ctx->target_name[0] != '\0') {
        const char *crlf = find_crlf(c->recv.buf, c->recv.len);
        if (crlf) {
          size_t head_len = (size_t) (crlf - (const char *) c->recv.buf) + 2;
          mg_send(ctx->client, c->recv.buf, head_len);
          mg_printf(ctx->client,
                    "Set-Cookie: hs_target=%s; Path=/; SameSite=Lax\r\n",
                    ctx->target_name);
          mg_send(ctx->client, c->recv.buf + head_len, c->recv.len - head_len);
          ctx->sent_cookie = 1;
        } else {
          mg_send(ctx->client, c->recv.buf, c->recv.len);
        }
      } else {
        mg_send(ctx->client, c->recv.buf, c->recv.len);
      }
    }
    c->recv.len = 0;
  } else if (ev == MG_EV_CLOSE) {
    if (ctx->client) {
      ctx->client->is_draining = 1;
      ctx->client->fn_data = NULL;
    }
    free(ctx);
    c->fn_data = NULL;
  }
}

static void forward_request(struct mg_connection *c, struct mg_http_message *hm,
                            const struct route *r, struct mg_str stripped_uri) {
  char addr[96];
  snprintf(addr, sizeof(addr), "tcp://%s:%d", r->host, r->port);

  struct mg_str *hdr_upgrade = mg_http_get_header(hm, "Upgrade");
  struct mg_str *hdr_conn = mg_http_get_header(hm, "Connection");
  int is_upgrade = (hdr_upgrade != NULL && hdr_upgrade->len > 0) ||
                   (hdr_conn != NULL &&
                    ci_find(hdr_conn->buf, hdr_conn->len, "upgrade") != NULL);

  struct backend_ctx *ctx = calloc(1, sizeof(*ctx));
  if (!ctx) {
    mg_http_reply(c, 500, "", "Out of memory\n");
    return;
  }
  ctx->client = c;
  ctx->is_upgrade = is_upgrade;
  if (is_upgrade) {
    ctx->sent_cookie = 1;
  }
  snprintf(ctx->target_name, sizeof(ctx->target_name), "%s", r->name);

  struct mg_connection *bc = mg_connect(c->mgr, addr, fn_backend, ctx);
  if (!bc) {
    free(ctx);
    mg_http_reply(c, 502, "", "Failed to connect to backend\n");
    return;
  }
  c->fn_data = bc;
  if (is_upgrade) {
    /* Switch client connection from HTTP parser to raw bidirectional tunnel */
    c->pfn = NULL;
    c->pfn_data = NULL;
  }

  /* Prepend base_path if route has a non-root base_path */
  const char *bp = (r->base_path[0] && strcmp(r->base_path, "/") != 0) ? r->base_path : "";
  if (hm->query.len > 0) {
    mg_printf(bc, "%.*s %s%.*s?%.*s HTTP/1.1\r\n",
              (int) hm->method.len, hm->method.buf,
              bp, (int) stripped_uri.len, stripped_uri.buf,
              (int) hm->query.len, hm->query.buf);
  } else {
    mg_printf(bc, "%.*s %s%.*s HTTP/1.1\r\n",
              (int) hm->method.len, hm->method.buf,
              bp, (int) stripped_uri.len, stripped_uri.buf);
  }
  if (is_upgrade) {
    mg_printf(bc, "Host: %s:%d\r\n", r->host, r->port);
    if (!hdr_conn || hdr_conn->len == 0) {
      mg_printf(bc, "Connection: Upgrade\r\n");
    }
  } else {
    mg_printf(bc, "Host: %s:%d\r\nConnection: close\r\n", r->host, r->port);
  }

  for (size_t i = 0; i < MG_MAX_HTTP_HEADERS && hm->headers[i].name.len > 0; i++) {
    struct mg_str name = hm->headers[i].name;
    struct mg_str val = hm->headers[i].value;
    if (name.len == 4 && strncasecmp(name.buf, "Host", 4) == 0) continue;
    if (!is_upgrade && name.len == 10 && strncasecmp(name.buf, "Connection", 10) == 0) continue;
    if (name.len == 15 && strncasecmp(name.buf, "Accept-Encoding", 15) == 0) continue;
    if (name.len == 6 && strncasecmp(name.buf, "Origin", 6) == 0) {
      mg_printf(bc, "Origin: http://%s:%d\r\n", r->host, r->port);
      continue;
    }
    if (name.len == 7 && strncasecmp(name.buf, "Referer", 7) == 0) {
      mg_printf(bc, "Referer: http://%s:%d/\r\n", r->host, r->port);
      continue;
    }
    if (g_state.auth_pass[0] != '\0' &&
        name.len == 13 && strncasecmp(name.buf, "Authorization", 13) == 0 &&
        val.len >= 6 && strncmp(val.buf, "Basic ", 6) == 0) {
      continue;
    }
    mg_printf(bc, "%.*s: %.*s\r\n", (int) name.len, name.buf, (int) val.len, val.buf);
  }
  mg_send(bc, "\r\n", 2);
  if (hm->body.len > 0) {
    mg_send(bc, hm->body.buf, hm->body.len);
  }
}

static void handle_add_url(struct mg_connection *c, struct mg_http_message *hm) {
  char url[256] = {0}, title[MAX_TITLE_LEN] = {0}, icon[MAX_ICON_PATH_LEN] = {0};
  mg_http_get_var(&hm->body, "url", url, sizeof(url));
  mg_http_get_var(&hm->body, "title", title, sizeof(title));
  mg_http_get_var(&hm->body, "icon", icon, sizeof(icon));
  trim(url);
  trim(title);
  trim(icon);
  sanitize_field(title);
  sanitize_field(icon);

  const char *p = url;
  if (strncmp(p, "http://", 7) == 0) p += 7;
  else if (strncmp(p, "https://", 8) == 0) p += 8;

  char host[MAX_HOST_LEN] = "127.0.0.1";
  int port = 80;
  char base_path[128] = "/";

  const char *slash = strchr(p, '/');
  size_t hp_len = slash ? (size_t) (slash - p) : strlen(p);
  if (slash && strlen(slash) < sizeof(base_path)) {
    snprintf(base_path, sizeof(base_path), "%s", slash);
  }
  char hp[MAX_HOST_LEN] = {0};
  if (hp_len >= sizeof(hp)) hp_len = sizeof(hp) - 1;
  memcpy(hp, p, hp_len);
  char *colon = strchr(hp, ':');
  if (colon) {
    *colon = '\0';
    if (hp[0]) snprintf(host, sizeof(host), "%s", hp);
    port = atoi(colon + 1);
  } else if (hp[0]) {
    snprintf(host, sizeof(host), "%s", hp);
  }

  if (port <= 0 || port > 65535) {
    mg_http_reply(c, 302, "Location: /?edit=1\r\n", "");
    return;
  }

  /* If title or icon omitted, attempt autodiscovery from target server */
  if (title[0] == '\0' || icon[0] == '\0') {
    int is_html = 0;
    char d_title[MAX_TITLE_LEN], d_icon[MAX_ICON_PATH_LEN], reason[64];
    probe_http_html(host, port, base_path, &is_html, d_title, sizeof(d_title),
                    d_icon, sizeof(d_icon), reason, sizeof(reason));
    if (title[0] == '\0') {
      snprintf(title, sizeof(title), "%s", d_title[0] ? d_title : host);
    }
    if (icon[0] == '\0') {
      snprintf(icon, sizeof(icon), "%s", d_icon[0] ? d_icon : "/favicon.ico");
    }
  }

  char slug[MAX_NAME_LEN];
  make_slug(title, port, slug, sizeof(slug));
  if (find_route_by_name(slug, strlen(slug))) {
    char tmp[MAX_NAME_LEN];
    snprintf(tmp, sizeof(tmp), "%.38s-%d", slug, port);
    snprintf(slug, sizeof(slug), "%s", tmp);
  }

  char key[96];
  snprintf(key, sizeof(key), "manual:%s", slug);
  if (upsert_override(key, host, port, base_path, slug, title, icon, 1, 0)) {
    log_proxy("Added manual route /%s/ -> %s:%d%s (title='%s')",
              slug, host, port, base_path, title);
    save_overrides_file();
    rebuild_effective_routes();
  }
  mg_http_reply(c, 302, "Location: /?edit=1\r\n", "");
}

static void handle_edit_route(struct mg_connection *c, struct mg_http_message *hm) {
  char orig[MAX_NAME_LEN] = {0}, title[MAX_TITLE_LEN] = {0};
  char slug[MAX_NAME_LEN] = {0}, icon[MAX_ICON_PATH_LEN] = {0};
  mg_http_get_var(&hm->body, "orig", orig, sizeof(orig));
  mg_http_get_var(&hm->body, "title", title, sizeof(title));
  mg_http_get_var(&hm->body, "slug", slug, sizeof(slug));
  mg_http_get_var(&hm->body, "icon", icon, sizeof(icon));
  trim(orig);
  trim(title);
  trim(slug);
  trim(icon);
  sanitize_field(title);
  sanitize_field(icon);

  struct route *r = find_route_by_name(orig, strlen(orig));
  if (r) {
    char clean_slug[MAX_NAME_LEN];
    if (slug[0]) {
      make_slug(slug, r->port, clean_slug, sizeof(clean_slug));
    } else {
      snprintf(clean_slug, sizeof(clean_slug), "%s", r->name);
    }
    if (is_self_route(clean_slug, r->host, r->port)) {
      snprintf(clean_slug, sizeof(clean_slug), "%s", r->name);
    }
    char key[96];
    if (r->manual) {
      snprintf(key, sizeof(key), "manual:%s", r->name);
      struct override_entry *o = find_override_by_key(key);
      if (o) {
        snprintf(o->key, sizeof(o->key), "manual:%s", clean_slug);
      }
      snprintf(key, sizeof(key), "manual:%s", clean_slug);
    } else {
      snprintf(key, sizeof(key), "%s:%d", r->host, r->port);
    }
    upsert_override(key, r->host, r->port,
                    r->base_path[0] ? r->base_path : "/",
                    clean_slug,
                    title[0] ? title : r->title,
                    icon[0] ? icon : r->icon_path,
                    r->manual, r->hidden);
    log_proxy("Updated route /%s/ (title='%s', icon='%s')",
              clean_slug, title[0] ? title : r->title, icon[0] ? icon : r->icon_path);
    save_overrides_file();
    rebuild_effective_routes();
  }
  mg_http_reply(c, 302, "Location: /?edit=1\r\n", "");
}

static int is_loopback_peer(const struct mg_connection *c) {
  if (!c->rem.is_ip6) {
    return c->rem.addr.ip[0] == 127;
  }
  static const uint8_t lo6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  return memcmp(c->rem.addr.ip, lo6, 16) == 0;
}

static int parse_loopback_callback_url(const char *url, int expected_port,
                                       char *path_out, size_t path_cap) {
  if (!url || strncmp(url, "http://", 7) != 0) return 0;
  const char *hp = url + 7;
  const char *slash = strchr(hp, '/');
  size_t hp_len = slash ? (size_t) (slash - hp) : strlen(hp);
  if (hp_len == 0 || hp_len >= 96) return 0;

  char hostport[96];
  memcpy(hostport, hp, hp_len);
  hostport[hp_len] = '\0';

  char *colon = strchr(hostport, ':');
  if (!colon) return 0; /* Explicit port matching expected_port is mandatory */
  *colon = '\0';
  int url_port = atoi(colon + 1);
  if (url_port != expected_port) return 0;
  if (strcmp(hostport, "127.0.0.1") != 0 && strcmp(hostport, "localhost") != 0) return 0;

  const char *p = slash ? slash : "/";
  if (strlen(p) >= path_cap) return 0;
  for (const char *q = p; *q; q++) {
    if (*q == '\r' || *q == '\n' || *q == ' ' || *q == '\t') return 0;
  }
  snprintf(path_out, path_cap, "%s", p);
  return 1;
}

static int verify_announce_callback(int port, const char *cb_path,
                                    char *cb_name, size_t cb_name_cap,
                                    char *cb_title, size_t cb_title_cap,
                                    char *cb_base, size_t cb_base_cap,
                                    char *cb_icon, size_t cb_icon_cap) {
  uint8_t rnd[16];
  mg_random(rnd, sizeof(rnd));
  char challenge[33];
  for (int i = 0; i < 16; i++) {
    snprintf(challenge + i * 2, 3, "%02x", rnd[i]);
  }
  challenge[32] = '\0';

  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return 0;

  struct timeval tv;
  tv.tv_sec = 0;
  tv.tv_usec = 800000;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons((uint16_t) port);
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

  if (connect(fd, (struct sockaddr *) &sa, sizeof(sa)) != 0) {
    close(fd);
    return 0;
  }

  const char *sep = strchr(cb_path, '?') ? "&" : "?";
  char req[384];
  int req_len = snprintf(
      req, sizeof(req),
      "GET %s%schallenge=%s HTTP/1.1\r\n"
      "Host: 127.0.0.1:%d\r\n"
      "Connection: close\r\n\r\n",
      cb_path, sep, challenge, port);
  if (req_len <= 0 || send(fd, req, (size_t) req_len, MSG_NOSIGNAL) <= 0) {
    close(fd);
    return 0;
  }

  char buf[4096];
  size_t total = 0;
  while (total + 1 < sizeof(buf)) {
    ssize_t n = recv(fd, buf + total, sizeof(buf) - 1 - total, 0);
    if (n <= 0) break;
    total += (size_t) n;
  }
  close(fd);
  buf[total] = '\0';

  if (strncmp(buf, "HTTP/1.", 7) != 0) return 0;
  const char *sp = strchr(buf, ' ');
  if (!sp || atoi(sp + 1) != 200) return 0;
  const char *hdr_end = strstr(buf, "\r\n\r\n");
  if (!hdr_end) return 0;
  const char *body_ptr = hdr_end + 4;
  struct mg_str json = mg_str(body_ptr);

  long cb_ver = mg_json_get_long(json, "$.announce_version", 0);
  long cb_port = mg_json_get_long(json, "$.port", 0);
  char *cb_chal = mg_json_get_str(json, "$.challenge");
  int ok = (cb_ver == 1 && cb_port == port && cb_chal && strcmp(cb_chal, challenge) == 0);
  free(cb_chal);
  if (!ok) return 0;

  char *s_name = mg_json_get_str(json, "$.name");
  if (s_name) {
    if (s_name[0]) snprintf(cb_name, cb_name_cap, "%s", s_name);
    free(s_name);
  }
  char *s_title = mg_json_get_str(json, "$.title");
  if (s_title) {
    if (s_title[0]) snprintf(cb_title, cb_title_cap, "%s", s_title);
    free(s_title);
  }
  char *s_base = mg_json_get_str(json, "$.base_path");
  if (s_base) {
    if (s_base[0]) snprintf(cb_base, cb_base_cap, "%s", s_base);
    free(s_base);
  }
  char *s_icon = mg_json_get_str(json, "$.icon");
  if (s_icon) {
    if (s_icon[0]) snprintf(cb_icon, cb_icon_cap, "%s", s_icon);
    free(s_icon);
  }
  return 1;
}

static void handle_announce(struct mg_connection *c, struct mg_http_message *hm) {
  if (!is_loopback_peer(c)) {
    mg_http_reply(c, 403, "Content-Type: application/json\r\n",
                  "{\"ok\":false,\"error\":\"announce allowed from loopback only\"}\n");
    return;
  }

  struct mg_str body = hm->body;
  long ver = mg_json_get_long(body, "$.announce_version", 0);
  long port_l = mg_json_get_long(body, "$.port", 0);
  char *cb_url = mg_json_get_str(body, "$.callback_url");

  if (ver != 1 || port_l < 1 || port_l > 65535 || !cb_url) {
    free(cb_url);
    mg_http_reply(c, 400, "Content-Type: application/json\r\n",
                  "{\"ok\":false,\"error\":\"require announce_version=1, valid port, and callback_url\"}\n");
    return;
  }

  int port = (int) port_l;
  if (is_excluded_port(port)) {
    free(cb_url);
    mg_http_reply(c, 400, "Content-Type: application/json\r\n",
                  "{\"ok\":false,\"error\":\"port is reserved or excluded\"}\n");
    return;
  }

  char cb_path[192] = {0};
  int url_ok = parse_loopback_callback_url(cb_url, port, cb_path, sizeof(cb_path));
  free(cb_url);
  if (!url_ok) {
    mg_http_reply(c, 400, "Content-Type: application/json\r\n",
                  "{\"ok\":false,\"error\":\"callback_url must be http://127.0.0.1:<port>/...\"}\n");
    return;
  }

  char name[MAX_NAME_LEN] = {0};
  char title[MAX_TITLE_LEN] = {0};
  char base_path[64] = "/";
  char icon[MAX_ICON_PATH_LEN] = {0};

  char *j_name = mg_json_get_str(body, "$.name");
  char *j_title = mg_json_get_str(body, "$.title");
  char *j_base = mg_json_get_str(body, "$.base_path");
  char *j_icon = mg_json_get_str(body, "$.icon");
  if (j_name) { snprintf(name, sizeof(name), "%s", j_name); free(j_name); }
  if (j_title) { snprintf(title, sizeof(title), "%s", j_title); free(j_title); }
  if (j_base) {
    if (j_base[0] == '/') snprintf(base_path, sizeof(base_path), "%s", j_base);
    free(j_base);
  }
  if (j_icon) { snprintf(icon, sizeof(icon), "%s", j_icon); free(j_icon); }

  if (!verify_announce_callback(port, cb_path, name, sizeof(name), title, sizeof(title),
                                base_path, sizeof(base_path), icon, sizeof(icon))) {
    log_proxy("Rejected /api/announce on port %d (callback verification failed)", port);
    mg_http_reply(c, 403, "Content-Type: application/json\r\n",
                  "{\"ok\":false,\"error\":\"callback verification failed\"}\n");
    return;
  }

  sanitize_field(title);
  sanitize_field(base_path);
  sanitize_field(icon);
  if (base_path[0] != '/') snprintf(base_path, sizeof(base_path), "/");

  char slug[MAX_NAME_LEN] = {0};
  make_slug(name[0] ? name : (title[0] ? title : "app"), port, slug, sizeof(slug));
  if (is_self_route(slug, "127.0.0.1", port)) {
    mg_http_reply(c, 400, "Content-Type: application/json\r\n",
                  "{\"ok\":false,\"error\":\"reserved route name\"}\n");
    return;
  }
  if (!title[0]) snprintf(title, sizeof(title), "%s", slug);

  struct route *existing = find_discovered_by_addr("127.0.0.1", port);
  if (!existing && g_state.discovered_count < MAX_ROUTES) {
    existing = &g_state.discovered[g_state.discovered_count++];
  }
  if (!existing) {
    mg_http_reply(c, 507, "Content-Type: application/json\r\n",
                  "{\"ok\":false,\"error\":\"route table full\"}\n");
    return;
  }
  memset(existing, 0, sizeof(*existing));
  snprintf(existing->name, MAX_NAME_LEN, "%s", slug);
  snprintf(existing->host, MAX_HOST_LEN, "127.0.0.1");
  existing->port = port;
  snprintf(existing->base_path, sizeof(existing->base_path), "%s", base_path);
  snprintf(existing->title, MAX_TITLE_LEN, "%s", title);
  snprintf(existing->icon_path, MAX_ICON_PATH_LEN, "%s", icon);

  save_discovery_file();
  rebuild_effective_routes();
  log_proxy("Announced /%s/ -> 127.0.0.1:%d (verified)", slug, port);

  mg_http_reply(c, 200, "Content-Type: application/json\r\n",
                "{\"ok\":true,\"slug\":\"%s\",\"port\":%d,\"url\":\"/%s/\"}\n",
                slug, port, slug);
}

static void fn_announce_server(struct mg_connection *c, int ev, void *ev_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (mg_match(hm->uri, mg_str("/api/announce"), NULL) &&
        mg_match(hm->method, mg_str("POST"), NULL)) {
      handle_announce(c, hm);
    } else {
      mg_http_reply(c, 404, "Content-Type: application/json\r\n",
                    "{\"ok\":false,\"error\":\"announce endpoint only\"}\n");
    }
  }
}

static void fn_server(struct mg_connection *c, int ev, void *ev_data) {
  if (ev == MG_EV_ACCEPT && g_state.tls_enabled) {
    struct mg_tls_opts opts = {.cert = mg_str(g_state.tls_cert),
                               .key = mg_str(g_state.tls_key)};
    mg_tls_init(c, &opts);
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;

    if (mg_match(hm->uri, mg_str("/favicon.svg"), NULL)) {
      mg_http_reply(c, 200, "Content-Type: image/svg+xml\r\nCache-Control: public, max-age=86400\r\n",
                    "%s", k_logo_svg);
      return;
    }

    if (mg_match(hm->uri, mg_str("/login"), NULL)) {
      if (g_state.auth_setup_required) {
        if (mg_match(hm->method, mg_str("POST"), NULL)) {
          handle_setup_post(c, hm);
        } else {
          serve_setup_page(c, NULL);
        }
        return;
      }
      if (g_state.auth_pass[0] == '\0') {
        mg_http_reply(c, 302, "Location: /\r\n", "");
        return;
      }
      if (mg_match(hm->method, mg_str("POST"), NULL)) {
        char user[64] = {0}, pass[64] = {0};
        mg_http_get_var(&hm->body, "user", user, sizeof(user));
        mg_http_get_var(&hm->body, "pass", pass, sizeof(pass));
        if (strcmp(user, g_state.auth_user) == 0 && strcmp(pass, g_state.auth_pass) == 0) {
          mg_printf(c,
                    "HTTP/1.1 302 Found\r\n"
                    "Location: /\r\n"
                    "Set-Cookie: access_token=%s; Path=/; HttpOnly; SameSite=Lax\r\n"
                    "Content-Length: 0\r\n\r\n",
                    g_state.auth_token);
        } else {
          serve_login_page(c, 1);
        }
      } else {
        serve_login_page(c, 0);
      }
      return;
    }

    if (mg_match(hm->uri, mg_str("/logout"), NULL)) {
      mg_http_reply(c, 302,
                    "Location: /login\r\nSet-Cookie: access_token=; Path=/; Max-Age=0\r\n",
                    "");
      return;
    }

    if (mg_match(hm->uri, mg_str("/api/announce"), NULL) &&
        mg_match(hm->method, mg_str("POST"), NULL)) {
      handle_announce(c, hm);
      return;
    }

    if (!is_authenticated(hm)) {
      struct mg_str *accept = mg_http_get_header(hm, "Accept");
      if (accept && mg_match(*accept, mg_str("*text/html*"), NULL)) {
        mg_http_reply(c, 302, "Location: /login\r\n", "");
      } else {
        mg_http_reply(c, 401, "WWW-Authenticate: Basic realm=\"HTTPSense\"\r\n",
                      "Unauthorized\n");
      }
      return;
    }

    if (mg_match(hm->uri, mg_str("/"), NULL)) {
      char edit_q[8] = {0};
      mg_http_get_var(&hm->query, "edit", edit_q, sizeof(edit_q));
      log_access(c, hm, "hub");
      serve_index(c, strcmp(edit_q, "1") == 0);
      return;
    }

    if (mg_match(hm->uri, mg_str("/rescan"), NULL)) {
      log_access(c, hm, "rescan");
      run_autodiscovery();
      char next_url[64] = "/";
      mg_http_get_var(&hm->query, "next", next_url, sizeof(next_url));
      if (next_url[0] != '/' || next_url[1] == '/') {
        snprintf(next_url, sizeof(next_url), "/");
      }
      mg_printf(c, "HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\n\r\n", next_url);
      return;
    }

    if (mg_match(hm->uri, mg_str("/api/quickscan"), NULL)) {
      int changed = run_quickscan();
      mg_http_reply(c, 200,
                    "Content-Type: application/json\r\nCache-Control: no-store\r\n",
                    "{\"changed\":%s,\"count\":%d}\n",
                    changed ? "true" : "false", g_state.route_count);
      return;
    }

    if (mg_match(hm->uri, mg_str("/api/add"), NULL) && mg_match(hm->method, mg_str("POST"), NULL)) {
      log_access(c, hm, "api/add");
      handle_add_url(c, hm);
      return;
    }

    if (mg_match(hm->uri, mg_str("/api/edit"), NULL) && mg_match(hm->method, mg_str("POST"), NULL)) {
      log_access(c, hm, "api/edit");
      handle_edit_route(c, hm);
      return;
    }

    if (mg_match(hm->uri, mg_str("/api/toggle"), NULL) && mg_match(hm->method, mg_str("POST"), NULL)) {
      char name[MAX_NAME_LEN] = {0};
      mg_http_get_var(&hm->body, "name", name, sizeof(name));
      struct route *r = find_route_by_name(name, strlen(name));
      if (r) {
        char key[96];
        if (r->manual) {
          snprintf(key, sizeof(key), "manual:%s", r->name);
        } else {
          snprintf(key, sizeof(key), "%s:%d", r->host, r->port);
        }
        upsert_override(key, r->host, r->port,
                        r->base_path[0] ? r->base_path : "/",
                        r->name, r->title, r->icon_path,
                        r->manual, !r->hidden);
        log_proxy("Route /%s/ %s", r->name, !r->hidden ? "hidden" : "shown");
        save_overrides_file();
        rebuild_effective_routes();
      }
      mg_http_reply(c, 302, "Location: /?edit=1\r\n", "");
      return;
    }

    if (mg_match(hm->uri, mg_str("/api/delete"), NULL) && mg_match(hm->method, mg_str("POST"), NULL)) {
      char name[MAX_NAME_LEN] = {0};
      mg_http_get_var(&hm->body, "name", name, sizeof(name));
      char key[96];
      snprintf(key, sizeof(key), "manual:%s", name);
      for (int i = 0; i < g_state.override_count; i++) {
        if (g_state.overrides[i].manual &&
            (strcmp(g_state.overrides[i].key, key) == 0 ||
             strcmp(g_state.overrides[i].name, name) == 0)) {
          for (int j = i; j + 1 < g_state.override_count; j++) {
            g_state.overrides[j] = g_state.overrides[j + 1];
          }
          g_state.override_count--;
          log_proxy("Removed manual route /%s/", name);
          save_overrides_file();
          rebuild_effective_routes();
          break;
        }
      }
      mg_http_reply(c, 302, "Location: /?edit=1\r\n", "");
      return;
    }

    if (mg_match(hm->uri, mg_str("/httpsense"), NULL) ||
        mg_match(hm->uri, mg_str("/httpsense/"), NULL)) {
      log_access(c, hm, "httpsense");
      serve_logs_page(c);
      return;
    }

    if (hm->uri.len > 6 && strncmp(hm->uri.buf, "/icon/", 6) == 0) {
      struct route *r = find_route_by_name(hm->uri.buf + 6, hm->uri.len - 6);
      if (r) {
        handle_icon_request(c, r);
      } else {
        mg_http_reply(c, 200, "Content-Type: image/svg+xml\r\n", "%s", k_fallback_svg);
      }
      return;
    }

    struct mg_str stripped_uri;
    int needs_slash = 0;
    int is_dyn = 0;
    struct route dyn_route;
    struct route *r = resolve_route(hm, &stripped_uri, &needs_slash, &dyn_route, &is_dyn);
    if (!r) {
      log_access(c, hm, "404");
      mg_http_reply(c, 404, "Content-Type: text/plain\r\n", "Unknown payload route\n");
      return;
    }

    log_access(c, hm, r->name);
    if (needs_slash) {
      if (is_dyn) {
        mg_printf(c,
                  "HTTP/1.1 302 Found\r\n"
                  "Location: /proxy/%d/\r\n"
                  "Set-Cookie: hs_target=%s; Path=/; SameSite=Lax\r\n"
                  "Content-Length: 0\r\n\r\n",
                  r->port, r->name);
      } else {
        mg_printf(c,
                  "HTTP/1.1 302 Found\r\n"
                  "Location: /%s/\r\n"
                  "Set-Cookie: hs_target=%s; Path=/; SameSite=Lax\r\n"
                  "Content-Length: 0\r\n\r\n",
                  r->name, r->name);
      }
      return;
    }

    forward_request(c, hm, r, stripped_uri);
  } else if (ev == MG_EV_READ && c->pfn == NULL) {
    struct mg_connection *bc = (struct mg_connection *) c->fn_data;
    if (bc && c->recv.len > 0) {
      mg_send(bc, c->recv.buf, c->recv.len);
      c->recv.len = 0;
    }
  } else if (ev == MG_EV_CLOSE) {
    struct mg_connection *bc = (struct mg_connection *) c->fn_data;
    if (bc) {
      struct backend_ctx *ctx = (struct backend_ctx *) bc->fn_data;
      if (ctx) ctx->client = NULL;
      bc->is_draining = 1;
      c->fn_data = NULL;
    }
  }
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  signal(SIGTERM, handle_sigterm);
  signal(SIGINT, handle_sigterm);
  snprintf(g_state.listen_url, sizeof(g_state.listen_url), "http://0.0.0.0:443");
  snprintf(g_state.data_dir, sizeof(g_state.data_dir), "/data/httpsense");
  snprintf(g_state.auth_user, sizeof(g_state.auth_user), "admin");
  g_state.scan_start = 1024;
  g_state.scan_end = 10000;

  const char *auth_path = NULL;
  const char *cert_path = NULL;
  const char *key_path = NULL;
  const char *disc_path = NULL;
  int custom_listen = 0;

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "-l") == 0 && i + 1 < argc) {
      snprintf(g_state.listen_url, sizeof(g_state.listen_url), "%s", argv[++i]);
      custom_listen = 1;
    } else if (strcmp(argv[i], "-d") == 0 && i + 1 < argc) {
      snprintf(g_state.data_dir, sizeof(g_state.data_dir), "%s", argv[++i]);
    } else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
      disc_path = argv[++i];
    } else if (strcmp(argv[i], "-a") == 0 && i + 1 < argc) {
      auth_path = argv[++i];
    } else if (strcmp(argv[i], "-C") == 0 && i + 1 < argc) {
      cert_path = argv[++i];
    } else if (strcmp(argv[i], "-K") == 0 && i + 1 < argc) {
      key_path = argv[++i];
    } else if (strcmp(argv[i], "-n") == 0) {
      g_state.no_tls = 1;
    }
  }

  const char *env_listen = getenv("HTTPSENSE_LISTEN");
  if (env_listen && env_listen[0]) {
    snprintf(g_state.listen_url, sizeof(g_state.listen_url), "%s", env_listen);
    custom_listen = 1;
  }
  const char *env_notls = getenv("HTTPSENSE_NO_TLS");
  if (env_notls && strcmp(env_notls, "1") == 0) g_state.no_tls = 1;
  if (!custom_listen && g_state.no_tls) {
    snprintf(g_state.listen_url, sizeof(g_state.listen_url), "http://0.0.0.0:80");
  }
  const char *env_range = getenv("HTTPSENSE_SCAN_RANGE");
  if (env_range && env_range[0]) {
    int s = 0, e = 0;
    if (sscanf(env_range, "%d-%d", &s, &e) == 2 && s > 0 && e >= s && e <= 65535) {
      g_state.scan_start = s;
      g_state.scan_end = e;
    }
  }

  char def_auth[192], def_cert[192], def_key[192];
  snprintf(g_state.discovery_path, sizeof(g_state.discovery_path), "%s",
           disc_path ? disc_path : "");
  if (!disc_path) {
    snprintf(g_state.discovery_path, sizeof(g_state.discovery_path),
             "%s/autodiscovery.conf", g_state.data_dir);
  }
  snprintf(g_state.overrides_path, sizeof(g_state.overrides_path),
           "%s/overrides.conf", g_state.data_dir);
  if (!auth_path) {
    snprintf(def_auth, sizeof(def_auth), "%s/auth.conf", g_state.data_dir);
    auth_path = def_auth;
  }
  if (!cert_path) {
    snprintf(def_cert, sizeof(def_cert), "%s/cert.pem", g_state.data_dir);
    cert_path = def_cert;
  }
  if (!key_path) {
    snprintf(def_key, sizeof(def_key), "%s/key.pem", g_state.data_dir);
    key_path = def_key;
  }

  mkdir(g_state.data_dir, 0755);
  cleanup_legacy_ps5_proxy();

  /* Terminate previous HTTPSense instance if PID file exists */
  char pid_path[192];
  snprintf(pid_path, sizeof(pid_path), "%s/httpsense.pid", g_state.data_dir);
  char *old_pid_str = read_file_alloc(pid_path);
  if (old_pid_str) {
    int old_pid = atoi(old_pid_str);
    free(old_pid_str);
    if (old_pid > 1 && old_pid != (int) getpid()) {
      if (kill((pid_t) old_pid, SIGTERM) == 0) {
        log_proxy("Stopped previous HTTPSense instance (pid %d)", old_pid);
        usleep(300000);
      }
    }
  }
  {
    char pid_buf[32];
    int plen = snprintf(pid_buf, sizeof(pid_buf), "%d\n", (int) getpid());
    if (plen > 0) write_file_str(pid_path, pid_buf, (size_t) plen);
  }

  snprintf(g_state.auth_path, sizeof(g_state.auth_path), "%s", auth_path);
  load_auth_file(g_state.auth_path);

  if (!g_state.no_tls) {
    g_state.tls_cert = read_file_alloc(cert_path);
    g_state.tls_key = read_file_alloc(key_path);
    if (!g_state.tls_cert || !g_state.tls_key) {
      free(g_state.tls_cert);
      free(g_state.tls_key);
      g_state.tls_cert = NULL;
      g_state.tls_key = NULL;
      if (generate_self_signed_p256(g_state.listen_url, &g_state.tls_cert, &g_state.tls_key)) {
        write_file_str(cert_path, g_state.tls_cert, strlen(g_state.tls_cert));
        write_file_str(key_path, g_state.tls_key, strlen(g_state.tls_key));
        log_proxy("Generated self-signed ECDSA P-256 certificate (%s)", cert_path);
      }
    }
    if (g_state.tls_cert && g_state.tls_key) g_state.tls_enabled = 1;
  }

  const char *env_user = getenv("HTTPSENSE_USER");
  const char *env_pass = getenv("HTTPSENSE_PASS");
  const char *env_no_auth = getenv("HTTPSENSE_NO_AUTH");
  if (env_user && env_user[0]) snprintf(g_state.auth_user, sizeof(g_state.auth_user), "%s", env_user);
  if (env_pass && env_pass[0]) {
    snprintf(g_state.auth_pass, sizeof(g_state.auth_pass), "%s", env_pass);
    g_state.auth_configured = 1;
  } else if (env_no_auth && strcmp(env_no_auth, "1") == 0) {
    g_state.auth_pass[0] = '\0';
    g_state.auth_configured = 1;
  }
  g_state.auth_setup_required = !g_state.auth_configured;
  compute_auth_token();

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_log_set(MG_LL_INFO);

  if (!mg_http_listen(&mgr, g_state.listen_url, fn_server, NULL)) {
    if (!custom_listen) {
      int fallback_port = g_state.no_tls ? 8080 : 8443;
      log_proxy("Port %d unavailable, falling back to %d",
                g_state.no_tls ? 80 : 443, fallback_port);
      snprintf(g_state.listen_url, sizeof(g_state.listen_url), "http://0.0.0.0:%d", fallback_port);
      if (!mg_http_listen(&mgr, g_state.listen_url, fn_server, NULL)) {
        MG_ERROR(("Failed to listen on %s", g_state.listen_url));
        return 1;
      }
    } else {
      MG_ERROR(("Failed to listen on %s", g_state.listen_url));
      return 1;
    }
  }

  g_state.listen_port = parse_listen_port(g_state.listen_url);
  {
    const char *ann_listen = getenv("HTTPSENSE_ANNOUNCE_LISTEN");
    char ann_buf[128] = {0};
    if (!ann_listen && g_state.tls_enabled) {
      ann_listen = "http://127.0.0.1:444";
    }
    if (ann_listen && ann_listen[0] && strcmp(ann_listen, "none") != 0) {
      snprintf(ann_buf, sizeof(ann_buf), "%s", ann_listen);
      if (mg_http_listen(&mgr, ann_buf, fn_announce_server, NULL)) {
        g_state.announce_port = parse_listen_port(ann_buf);
        log_proxy("Announce HTTP listener on %s (loopback only)", ann_buf);
      } else {
        log_proxy("Announce HTTP listener failed on %s", ann_buf);
      }
    }
  }
  {
    uint8_t ip4[4] = {0};
    char rdns[128] = {0};
    detect_lan_identity(g_state.listen_url, ip4, &g_state.has_lan_ip, rdns, sizeof(rdns));
    if (g_state.has_lan_ip) {
      snprintf(g_state.lan_ip_str, sizeof(g_state.lan_ip_str), "%u.%u.%u.%u",
               ip4[0], ip4[1], ip4[2], ip4[3]);
    }
  }
  load_discovery_file();
  load_overrides_file();
  run_autodiscovery();

  log_proxy("HTTPSense listening on %s (%d routes, auth=%s, tls=%s)",
            g_state.listen_url, g_state.route_count,
            g_state.auth_pass[0] ? "enabled" : "disabled",
            g_state.tls_enabled ? "enabled" : "disabled");

  while (g_running) {
    mg_mgr_poll(&mgr, 500);
  }

  unlink(pid_path);
  mg_mgr_free(&mgr);
  return 0;
}
