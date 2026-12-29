/*
 * Standalone HTTPSense Push-to-Proxy client helper (POSIX / OrbisOS compatible).
 * SPDX-License-Identifier: MIT
 */

#ifndef HTTPSENSE_ANNOUNCE_H
#define HTTPSENSE_ANNOUNCE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HTTPSENSE_ANNOUNCE_VERSION 1
#define HTTPSENSE_CALLBACK_PATH "/.well-known/httpsense-announce"

struct httpsense_announce_cfg {
  int port;                /* Mandatory: local TCP port owned by your payload */
  const char *name;        /* Optional slug (e.g. "dump-forge") */
  const char *title;       /* Optional human-readable title */
  const char *base_path;   /* Optional backend base path (default "/") */
  const char *icon;        /* Optional icon path (e.g. "/favicon.ico") */
  const char *version;     /* Optional payload version string */
  const char *description; /* Optional short description */
  int httpsense_port;      /* Optional HTTPSense port (0 = auto-try 444, 80, 8080) */
};

/*
 * Build the JSON payload for GET /.well-known/httpsense-announce?challenge=...
 * Returns the number of bytes written (excluding NUL), or -1 on invalid input.
 */
int httpsense_build_callback_json(const char *req_uri, int port,
                                  const char *name, const char *title,
                                  char *out, size_t out_cap);

/*
 * Convenience helper for raw-socket HTTP servers: writes a complete HTTP/1.1
 * 200 OK JSON response to client_fd for a callback request URI.
 * Returns 0 on success, -1 on error.
 */
int httpsense_handle_callback_fd(int client_fd, const char *req_uri, int port,
                                 const char *name, const char *title);

/*
 * Announce this payload to HTTPSense on 127.0.0.1.
 * Your payload's HTTP server must already be listening on cfg->port and ready
 * to answer GET /.well-known/httpsense-announce?challenge=<token> before calling.
 * Returns 0 on success, -1 if HTTPSense is unreachable or rejected the announce.
 */
int httpsense_announce(const struct httpsense_announce_cfg *cfg);

#ifdef __cplusplus
}
#endif

#endif /* HTTPSENSE_ANNOUNCE_H */
