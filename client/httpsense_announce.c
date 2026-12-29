/*
 * Standalone HTTPSense Push-to-Proxy client helper (POSIX / OrbisOS compatible).
 * SPDX-License-Identifier: MIT
 */

#include "httpsense_announce.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static size_t json_escape(const char *src, char *dst, size_t cap) {
  size_t off = 0;
  if (!src || cap == 0) {
    if (cap > 0) dst[0] = '\0';
    return 0;
  }
  for (; *src && off + 2 < cap; src++) {
    unsigned char ch = (unsigned char) *src;
    if (ch == '"' || ch == '\\') {
      dst[off++] = '\\';
      dst[off++] = (char) ch;
    } else if (ch >= 0x20) {
      dst[off++] = (char) ch;
    }
  }
  dst[off] = '\0';
  return off;
}

static int extract_challenge(const char *req_uri, char *out, size_t out_cap) {
  if (!req_uri || out_cap < 2) return -1;
  const char *q = strchr(req_uri, '?');
  if (!q) return -1;
  q++;
  while (*q) {
    const char *amp = strchr(q, '&');
    size_t len = amp ? (size_t) (amp - q) : strlen(q);
    if (len > 10 && strncmp(q, "challenge=", 10) == 0) {
      const char *val = q + 10;
      size_t vlen = len - 10;
      if (vlen == 0 || vlen >= out_cap) return -1;
      for (size_t i = 0; i < vlen; i++) {
        char c = val[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                 (c >= 'A' && c <= 'Z') || c == '_' || c == '-';
        if (!ok) return -1;
      }
      memcpy(out, val, vlen);
      out[vlen] = '\0';
      return 0;
    }
    if (!amp) break;
    q = amp + 1;
  }
  return -1;
}

int httpsense_build_callback_json(const char *req_uri, int port,
                                  const char *name, const char *title,
                                  char *out, size_t out_cap) {
  char challenge[96];
  if (port < 1 || port > 65535 || !out || out_cap < 64) return -1;
  if (extract_challenge(req_uri, challenge, sizeof(challenge)) != 0) return -1;

  char esc_name[96], esc_title[192];
  json_escape(name ? name : "", esc_name, sizeof(esc_name));
  json_escape(title ? title : "", esc_title, sizeof(esc_title));

  int n = snprintf(
      out, out_cap,
      "{\"announce_version\":%d,\"port\":%d,\"challenge\":\"%s\","
      "\"name\":\"%s\",\"title\":\"%s\"}",
      HTTPSENSE_ANNOUNCE_VERSION, port, challenge, esc_name, esc_title);
  if (n < 0 || (size_t) n >= out_cap) return -1;
  return n;
}

int httpsense_handle_callback_fd(int client_fd, const char *req_uri, int port,
                                 const char *name, const char *title) {
  char json[512];
  int jlen = httpsense_build_callback_json(req_uri, port, name, title,
                                           json, sizeof(json));
  if (jlen < 0) {
    const char *bad =
        "HTTP/1.1 400 Bad Request\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 31\r\nConnection: close\r\n\r\n"
        "{\"error\":\"missing challenge\"}\n";
    send(client_fd, bad, strlen(bad), MSG_NOSIGNAL);
    return -1;
  }
  char hdr[256];
  int hlen = snprintf(
      hdr, sizeof(hdr),
      "HTTP/1.1 200 OK\r\n"
      "Content-Type: application/json\r\n"
      "Cache-Control: no-store\r\n"
      "Content-Length: %d\r\n"
      "Connection: close\r\n\r\n",
      jlen);
  if (hlen < 0) return -1;
  if (send(client_fd, hdr, (size_t) hlen, MSG_NOSIGNAL) <= 0) return -1;
  if (send(client_fd, json, (size_t) jlen, MSG_NOSIGNAL) <= 0) return -1;
  return 0;
}

static int try_post_announce(int hs_port, const char *body, size_t body_len) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;

  struct timeval tv;
  tv.tv_sec = 2;
  tv.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons((uint16_t) hs_port);
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

  if (connect(fd, (struct sockaddr *) &sa, sizeof(sa)) != 0) {
    close(fd);
    return -1;
  }

  char hdr[256];
  int hlen = snprintf(
      hdr, sizeof(hdr),
      "POST /api/announce HTTP/1.1\r\n"
      "Host: 127.0.0.1:%d\r\n"
      "Content-Type: application/json\r\n"
      "Content-Length: %zu\r\n"
      "Connection: close\r\n\r\n",
      hs_port, body_len);
  if (hlen <= 0 ||
      send(fd, hdr, (size_t) hlen, MSG_NOSIGNAL) <= 0 ||
      send(fd, body, body_len, MSG_NOSIGNAL) <= 0) {
    close(fd);
    return -1;
  }

  char resp[512];
  size_t total = 0;
  while (total + 1 < sizeof(resp)) {
    ssize_t n = recv(fd, resp + total, sizeof(resp) - 1 - total, 0);
    if (n <= 0) break;
    total += (size_t) n;
  }
  close(fd);
  resp[total] = '\0';

  if (strncmp(resp, "HTTP/1.", 7) != 0) return -1;
  const char *sp = strchr(resp, ' ');
  return (sp && atoi(sp + 1) == 200) ? 0 : -1;
}

int httpsense_announce(const struct httpsense_announce_cfg *cfg) {
  if (!cfg || cfg->port < 1 || cfg->port > 65535) return -1;

  char esc_name[96], esc_title[192], esc_base[128], esc_icon[256];
  char esc_ver[64], esc_desc[256];
  json_escape(cfg->name ? cfg->name : "", esc_name, sizeof(esc_name));
  json_escape(cfg->title ? cfg->title : "", esc_title, sizeof(esc_title));
  json_escape((cfg->base_path && cfg->base_path[0]) ? cfg->base_path : "/",
              esc_base, sizeof(esc_base));
  json_escape(cfg->icon ? cfg->icon : "", esc_icon, sizeof(esc_icon));
  json_escape(cfg->version ? cfg->version : "", esc_ver, sizeof(esc_ver));
  json_escape(cfg->description ? cfg->description : "", esc_desc, sizeof(esc_desc));

  char body[1400];
  int blen = snprintf(
      body, sizeof(body),
      "{\"announce_version\":%d,\"port\":%d,"
      "\"callback_url\":\"http://127.0.0.1:%d%s\","
      "\"name\":\"%s\",\"title\":\"%s\",\"base_path\":\"%s\","
      "\"icon\":\"%s\",\"version\":\"%s\",\"description\":\"%s\"}",
      HTTPSENSE_ANNOUNCE_VERSION, cfg->port, cfg->port, HTTPSENSE_CALLBACK_PATH,
      esc_name, esc_title, esc_base, esc_icon, esc_ver, esc_desc);
  if (blen <= 0 || (size_t) blen >= sizeof(body)) return -1;

  if (cfg->httpsense_port > 0) {
    return try_post_announce(cfg->httpsense_port, body, (size_t) blen);
  }

  static const int ports[] = {444, 80, 8080};
  for (size_t i = 0; i < sizeof(ports) / sizeof(ports[0]); i++) {
    if (try_post_announce(ports[i], body, (size_t) blen) == 0) return 0;
  }
  return -1;
}
