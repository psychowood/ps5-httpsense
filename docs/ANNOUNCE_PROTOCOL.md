# HTTPSense Push-to-Proxy Announce Protocol (`v1`)

HTTPSense supports verified Push-to-Proxy registration so PS5 payloads (especially payloads bound to `127.0.0.1` only) can register themselves at startup without waiting for a port scan.

## Security Model & Anti-Spoofing Constraints
To prevent any process or LAN client from registering a fake service on someone else's port:

1. **Loopback-only registration**: `POST /api/announce` is accepted **only** from `127.0.0.1` or `::1`. Remote LAN callers receive `403 Forbidden`.
2. **Protocol version**: `announce_version` must be `1`.
3. **Mandatory same-port callback URL**: `callback_url` must be `http://127.0.0.1:<port>/...` or `http://localhost:<port>/...`, and its port **must strictly match** the `port` field in the announcement.
4. **Live Challenge-Response Verification**: Before adding the route, HTTPSense generates a random 128-bit hex `challenge` and sends:
   ```http
   GET <callback_path>?challenge=<token> HTTP/1.1
   Host: 127.0.0.1:<port>
   ```
   The service listening on `127.0.0.1:<port>` must answer `200 OK` with JSON echoing `"announce_version": 1`, `"port": <port>`, and `"challenge": "<token>"`.

Because only the process actually bound to `127.0.0.1:<port>` can answer the challenge, a process cannot spoof another payload's port.

---

## Transport Endpoints

- **Loopback Plain-HTTP Announce Port (recommended for C payloads without TLS)**:
  `http://127.0.0.1:444/api/announce` (started automatically when TLS is enabled; override with `HTTPSENSE_ANNOUNCE_LISTEN`, or disable with `HTTPSENSE_ANNOUNCE_LISTEN=none`).
- **Main HTTPS / HTTP Listener**:
  `POST /api/announce` on `443` / `8443` (HTTPS) or `80` / `8080` (`-n` / `HTTPSENSE_NO_TLS=1`).

---

## Wire Format

### 1. Announcement Request (`POST /api/announce`)
```json
{
  "announce_version": 1,
  "port": 8095,
  "callback_url": "http://127.0.0.1:8095/.well-known/httpsense-announce",
  "name": "dump-forge",
  "title": "Dump Forge",
  "base_path": "/",
  "icon": "/favicon.ico",
  "version": "1.0.0",
  "description": "PS5 Game Dumper"
}
```

### 2. Callback Verification (`GET /.well-known/httpsense-announce?challenge=<hex>`)
Your payload must respond with `200 OK` (`Content-Type: application/json`):
```json
{
  "announce_version": 1,
  "port": 8095,
  "challenge": "<exact_challenge_from_query>",
  "name": "dump-forge",
  "title": "Dump Forge"
}
```
*(Optional metadata fields `name`, `title`, `base_path`, `icon` returned by the callback take precedence.)*

### 3. Success Response (`200 OK`)
```json
{"ok":true,"slug":"dump-forge","port":8095,"url":"/dump-forge/"}
```

---

## C Payload Integration (`client/httpsense_announce.c`)

Copy [`client/httpsense_announce.h`](../client/httpsense_announce.h) and [`client/httpsense_announce.c`](../client/httpsense_announce.c) into your payload repository (both files are **MIT-licensed** so they can be vendored into any payload regardless of its license). They use only standard POSIX sockets (no OpenSSL, no `memmem`, `MSG_NOSIGNAL` safe) and compile cleanly with `ps5-payload-sdk`.

1. **In your payload's HTTP request handler**, answer `GET /.well-known/httpsense-announce`:
   ```c
   #include "httpsense_announce.h"

   if (strncmp(req_uri, HTTPSENSE_CALLBACK_PATH,
               strlen(HTTPSENSE_CALLBACK_PATH)) == 0) {
     httpsense_handle_callback_fd(client_fd, req_uri, my_port,
                                  "my-payload", "My Payload");
     return;
   }
   ```
2. **After your HTTP server starts listening** (e.g. in a detached thread or right after `listen()`):
   ```c
   struct httpsense_announce_cfg cfg = {
     .port = my_port,
     .name = "my-payload",
     .title = "My Payload",
     .base_path = "/",
     .icon = "/favicon.ico",
     .version = "1.0.0",
   };
   httpsense_announce(&cfg); /* auto-tries 127.0.0.1:444, 80, 8080 */
   ```
