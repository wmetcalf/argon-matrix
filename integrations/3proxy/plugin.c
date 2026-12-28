#include "structures.h"
extern int am_start(size_t, char **);
extern int am_reject(const unsigned char *, size_t);

static void *start(void *data, struct srvparam *srv) { return data; }
static FILTER_ACTION client(void *data, struct clientparam *param, void **state) {
    *state = data;
    return CONTINUE;
}
static FILTER_ACTION request(void *state, struct clientparam *param, unsigned char **buf,
                             int *cap, int offset, int *len) {
    if (!buf || !*buf || offset != 0 || *len <= 0 || *len > *cap) return REJECT;
    return am_reject(*buf, *len) ? REJECT : CONTINUE;
}
static struct filter hook = {.instance = "argon-http", .data = &hook,
    .filter_open = start, .filter_client = client, .filter_request = request};

int argon_http_plugin(struct pluginlink *pl, int argc, char **argv) {
    if (argc < 3 || am_start(argc - 1, argv + 1)) return 1;
    hook.next = pl->conf->filters;
    pl->conf->filters = &hook;
    return 0;
}
