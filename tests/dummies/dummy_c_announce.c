/*
 * Minimal dummy PS5-style C payload exercising client/httpsense_announce.c.
 * Listens on 127.0.0.1:<ephemeral>, announces itself to HTTPSense, and serves
 * /.well-known/httpsense-announce, /, and /api/info.
 */

#include "../../client/httpsense_announce.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static int g_srv_fd = -1;

static void on_sig(int sig) {
  (void) sig;
  g_stop = 1;
  if (g_srv_fd >= 0) close(g_srv_fd);
}

struct ann_args {
  int port;
  int hs_port;
};

static void *announce_thread(void *arg) {
  struct ann_args *a = (struct ann_args *) arg;
  struct httpsense_announce_cfg cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.port = a->port;
  cfg.name = "dummy-c";
  cfg.title = "Dummy C Payload";
  cfg.base_path = "/";
  cfg.icon = "/favicon.ico";
  cfg.version = "0.1.0";
  cfg.description = "C announce dummy payload";
  cfg.httpsense_port = a->hs_port;

  int rc = httpsense_announce(&cfg);
  printf("ANNOUNCE=%d\n", rc);
  fflush(stdout);
  return NULL;
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  signal(SIGTERM, on_sig);
  signal(SIGINT, on_sig);

  int hs_port = (argc > 1) ? atoi(argv[1]) : 444;

  g_srv_fd = socket(AF_INET, SOCK_STREAM, 0);
  if (g_srv_fd < 0) return 1;
  int yes = 1;
  setsockopt(g_srv_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sa.sin_port = 0;
  if (bind(g_srv_fd, (struct sockaddr *) &sa, sizeof(sa)) != 0) return 1;
  if (listen(g_srv_fd, 16) != 0) return 1;

  socklen_t slen = sizeof(sa);
  if (getsockname(g_srv_fd, (struct sockaddr *) &sa, &slen) != 0) return 1;
  int port = ntohs(sa.sin_port);
  printf("PORT=%d\n", port);
  fflush(stdout);

  struct ann_args args = {.port = port, .hs_port = hs_port};
  pthread_t tid;
  pthread_create(&tid, NULL, announce_thread, &args);
  pthread_detach(tid);

  while (!g_stop) {
    int cfd = accept(g_srv_fd, NULL, NULL);
    if (cfd < 0) break;

    char req[2048];
    ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
    if (n > 0) {
      req[n] = '\0';
      char method[16] = {0}, uri[512] = {0};
      sscanf(req, "%15s %511s", method, uri);
      if (strncmp(uri, HTTPSENSE_CALLBACK_PATH, strlen(HTTPSENSE_CALLBACK_PATH)) == 0) {
        httpsense_handle_callback_fd(cfd, uri, port, "dummy-c", "Dummy C Payload");
      } else if (strcmp(uri, "/api/info") == 0) {
        char body[128];
        int blen = snprintf(body, sizeof(body), "{\"payload\":\"dummy-c\",\"port\":%d}\n", port);
        dprintf(cfd,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                "Content-Length: %d\r\nConnection: close\r\n\r\n%s",
                blen, body);
      } else {
        const char *html = "<html><head><title>Dummy C Payload</title></head><body>ok</body></html>";
        dprintf(cfd,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                strlen(html), html);
      }
    }
    close(cfd);
  }
  return 0;
}
