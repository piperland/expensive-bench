#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/vfs.h>
#include <unistd.h>

#ifndef PROC_SUPER_MAGIC
#define PROC_SUPER_MAGIC 0x9fa0
#endif

typedef struct {
    int32_t pid;
    uint64_t ino;
    uint8_t seen_this_step;
} UnrelatedEntry;

typedef struct {
    int32_t root_sid;
    size_t len;
    size_t cap;
    UnrelatedEntry *items;
} ObserverCache;

typedef struct {
    int32_t pid;
    int32_t ppid;
    int32_t pgid;
    int32_t sid;
    uint64_t ino;
    char state;
    uint8_t flags; /* bit0: descendant, bit1: observed_in, bit2: live_target */
} ProcEntry;

typedef struct {
    int32_t dir_entries_scanned;
    int32_t stat_files_read;
    int32_t cache_hits;
    int32_t cache_evictions;
    int32_t cgroup_files_read;
    int32_t error_code;
    int32_t error_pid;
    int32_t session_cache_active;
} StepStats;

ObserverCache *observer_cache_new(void) {
    ObserverCache *c = (ObserverCache *)calloc(1, sizeof(ObserverCache));
    return c;
}

void observer_cache_free(ObserverCache *c) {
    if (!c) return;
    free(c->items);
    free(c);
}

static int cmp_unrelated(const void *a, const void *b) {
    int32_t pa = ((const UnrelatedEntry *)a)->pid;
    int32_t pb = ((const UnrelatedEntry *)b)->pid;
    return (pa > pb) - (pa < pb);
}

static int cmp_i32(const void *a, const void *b) {
    int32_t pa = *(const int32_t *)a;
    int32_t pb = *(const int32_t *)b;
    return (pa > pb) - (pa < pb);
}

/*
 * Read an entire small procfs file into buf (up to cap - 1 bytes), retrying EINTR.
 * Returns:
 *   >= 0 : total bytes read (NUL-terminated)
 *   -1   : vanished (ENOENT / ESRCH)
 *   -2   : I/O or permission error
 *   -3   : truncated (file exceeded cap - 1 bytes)
 */
static ssize_t read_all_small(int fd, char *buf, size_t cap) {
    size_t total = 0;
    while (total < cap - 1) {
        ssize_t n = read(fd, buf + total, (cap - 1) - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOENT || errno == ESRCH) return -1;
            return -2;
        }
        if (n == 0) {
            buf[total] = '\0';
            return (ssize_t)total;
        }
        total += (size_t)n;
    }
    /* Probe 1 more byte to detect truncation */
    char extra = 0;
    for (;;) {
        ssize_t n = read(fd, &extra, 1);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOENT || errno == ESRCH) return -1;
            return -2;
        }
        if (n == 0) {
            buf[total] = '\0';
            return (ssize_t)total;
        }
        return -3;
    }
}

static int cache_lookup_and_mark(ObserverCache *c, int32_t pid, uint64_t ino) {
    if (!c || c->len == 0) return 0;
    size_t lo = 0, hi = c->len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int32_t mp = c->items[mid].pid;
        if (mp == pid) {
            if (c->items[mid].ino == ino) {
                c->items[mid].seen_this_step = 1;
                return 1;
            }
            /* PID inode changed: leave seen_this_step=0 so stale entry is evicted/replaced */
            return 0;
        }
        if (mp < pid) lo = mid + 1;
        else hi = mid;
    }
    return 0;
}

static int cache_add_or_update(ObserverCache *c, int32_t pid, uint64_t ino) {
    if (!c) return 0;
    for (size_t i = 0; i < c->len; ++i) {
        if (c->items[i].pid == pid) {
            c->items[i].ino = ino;
            c->items[i].seen_this_step = 1;
            return 0;
        }
    }
    if (c->len == c->cap) {
        size_t ncap = c->cap ? c->cap * 2 : 512;
        UnrelatedEntry *next = (UnrelatedEntry *)realloc(c->items, ncap * sizeof(UnrelatedEntry));
        if (!next) return -1;
        c->items = next;
        c->cap = ncap;
    }
    c->items[c->len].pid = pid;
    c->items[c->len].ino = ino;
    c->items[c->len].seen_this_step = 1;
    c->len++;
    return 0;
}

static int32_t cache_sweep_unseen(ObserverCache *c) {
    if (!c || c->len == 0) return 0;
    size_t write_idx = 0;
    int32_t evicted = 0;
    for (size_t i = 0; i < c->len; ++i) {
        if (c->items[i].seen_this_step) {
            if (write_idx != i) {
                c->items[write_idx] = c->items[i];
            }
            write_idx++;
        } else {
            evicted++;
        }
    }
    c->len = write_idx;
    return evicted;
}

static int parse_decimal_name(const char *s, int32_t *out) {
    if (!s || !*s) return 0;
    int64_t val = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        if (*p < '0' || *p > '9') return 0;
        val = val * 10 + (*p - '0');
        if (val > 2147483647LL) return 0;
    }
    *out = (int32_t)val;
    return 1;
}

static int parse_i32_token(const char **cursor, const char *end, int32_t *out) {
    const char *p = *cursor;
    while (p < end && (*p == ' ' || *p == '\t')) ++p;
    if (p >= end) return -1;
    int neg = 0;
    if (*p == '-') {
        neg = 1;
        ++p;
    } else if (*p == '+') {
        ++p;
    }
    if (p >= end || *p < '0' || *p > '9') return -1;
    int64_t val = 0;
    while (p < end && *p >= '0' && *p <= '9') {
        val = val * 10 + (*p - '0');
        if (val > 2147483648LL) return -1;
        ++p;
    }
    if (p < end && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') return -1;
    if (neg) val = -val;
    if (val < -2147483648LL || val > 2147483647LL) return -1;
    *out = (int32_t)val;
    *cursor = p;
    return 0;
}

static int parse_stat_buf(
    const char *buf,
    ssize_t len,
    int32_t *ppid_out,
    int32_t *pgid_out,
    int32_t *sid_out,
    char *state_out
) {
    const char *rparen = NULL;
    for (ssize_t i = len - 1; i >= 0; --i) {
        if (buf[i] == ')') {
            rparen = buf + i;
            break;
        }
    }
    if (!rparen) return -1;
    const char *end = buf + len;
    const char *p = rparen + 2;
    if (p >= end) return -1;
    while (p < end && (*p == ' ' || *p == '\t')) ++p;
    if (p >= end) return -1;
    char st = *p++;
    if (st == '\n' || st == '\r') return -1;
    if (p < end && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') return -1;

    int32_t ppid = 0, pgid = 0, sid = -1;
    if (parse_i32_token(&p, end, &ppid) != 0) return -1;
    if (parse_i32_token(&p, end, &pgid) != 0) return -1;
    if (parse_i32_token(&p, end, &sid) != 0) {
        sid = -1;
    }

    *ppid_out = ppid;
    *pgid_out = pgid;
    *sid_out = sid;
    *state_out = st;
    return 0;
}

static int covers_cgroup(const char *actual, const char *expected) {
    size_t elen = strlen(expected);
    while (elen > 0 && expected[elen - 1] == '/') elen--;
    if (elen == 0) {
        return actual[0] == '/';
    }
    if (strncmp(actual, expected, elen) != 0) return 0;
    return actual[elen] == '\0' || actual[elen] == '/';
}

/*
 * Returns:
 *   1: covered
 *   0: escaped (not covered)
 *   2: vanished (ENOENT / ESRCH)
 *  -23: no unified cgroup ("0::") membership
 *  -24: I/O or permission error reading /proc/<pid>/cgroup
 *  -25: /proc/<pid>/cgroup exceeded buffer (truncated)
 */
static int check_pid_cgroup(int proc_fd, int32_t pid, const char *expected_cg) {
    char rel[64];
    snprintf(rel, sizeof(rel), "%d/cgroup", pid);
    int fd = openat(proc_fd, rel, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT || errno == ESRCH) return 2;
        return -24;
    }
    char buf[16384];
    ssize_t n = read_all_small(fd, buf, sizeof(buf));
    close(fd);
    if (n == -1) return 2;
    if (n == -2) return -24;
    if (n == -3) return -25;

    char *line = buf;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        size_t llen = strlen(line);
        if (llen > 0 && line[llen - 1] == '\r') {
            line[llen - 1] = '\0';
        }
        if (strncmp(line, "0::", 3) == 0) {
            return covers_cgroup(line + 3, expected_cg) ? 1 : 0;
        }
        line = nl ? (nl + 1) : NULL;
    }
    return -23;
}

static int in_list(const int32_t *arr, int32_t len, int32_t val) {
    for (int32_t i = 0; i < len; ++i) {
        if (arr[i] == val) return 1;
    }
    return 0;
}

/*
 * Perform one process-containment inspection step matching runtime.HierarchySampler._check_processes().
 *
 * use_session_cache:
 *   0 = always full scan
 *   1 = enable session-invariant cache ONLY if proc_root is Linux procfs (PROC_SUPER_MAGIC)
 *       AND root_pid is confirmed to be its own session leader (root_sid == root_pid)
 *   2 = force session-invariant cache (for deterministic parity tests on synthetic /proc fixtures,
 *       still requiring root_sid == root_pid)
 *
 * Return codes (all negative values MUST be treated as fail-closed incomplete measurements):
 *   0   : success
 *  -10  : failed to open proc_root
 *  -11  : fdopendir failed
 *  -12  : OOM
 *  -13  : readdir() directory enumeration error
 *  -20  : openat(<pid>/stat) non-ENOENT/ESRCH error
 *  -21  : read(<pid>/stat) non-ENOENT/ESRCH error
 *  -22  : malformed /proc/<pid>/stat
 *  -23  : PID has no unified cgroup membership ("0::")
 *  -24  : error reading /proc/<pid>/cgroup
 *  -25  : /proc/<pid>/stat or /proc/<pid>/cgroup truncated
 *  -30  : out_live_pids buffer too small
 *  -31  : out_escaped_pids buffer too small
 */
int observer_check_containment(
    const char *proc_root,
    int32_t root_pid,
    int32_t pgid,
    const char *expected_cgroup,
    const int32_t *observed_in,
    int32_t observed_in_len,
    ObserverCache *cache,
    int32_t use_session_cache,
    int32_t *out_live_pids,
    int32_t *out_live_len,
    int32_t *out_escaped_pids,
    int32_t *out_escaped_len,
    int32_t *out_placement_obs,
    int32_t max_out,
    StepStats *stats_out
) {
    *out_live_len = 0;
    *out_escaped_len = 0;
    *out_placement_obs = 0;
    if (stats_out) {
        memset(stats_out, 0, sizeof(*stats_out));
    }

    int proc_fd = open(proc_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (proc_fd < 0) {
        if (stats_out) stats_out->error_code = -10;
        return -10;
    }

    int cache_requested = 0;
    if (cache != NULL && use_session_cache != 0) {
        if (use_session_cache == 2) {
            cache_requested = 1;
        } else {
            struct statfs sfs;
            if (fstatfs(proc_fd, &sfs) == 0 && (unsigned long)sfs.f_type == (unsigned long)PROC_SUPER_MAGIC) {
                cache_requested = 1;
            }
        }
    }

    /*
     * Only use existing cache entries when root_pid is confirmed to be its own
     * session leader (cache->root_sid == root_pid && root_pid == pgid).
     * Otherwise retain full-scan behavior so sibling processes in a shared session
     * can never be skipped.
     */
    int cache_lookup_active = (
        cache_requested &&
        cache != NULL &&
        cache->root_sid > 0 &&
        cache->root_sid == root_pid &&
        pgid == root_pid
    );

    if (cache != NULL) {
        for (size_t i = 0; i < cache->len; ++i) {
            cache->items[i].seen_this_step = 0;
        }
    }

    DIR *dir = fdopendir(proc_fd);
    if (!dir) {
        close(proc_fd);
        if (stats_out) stats_out->error_code = -11;
        return -11;
    }

    size_t cap = 128;
    size_t count = 0;
    ProcEntry *entries = (ProcEntry *)malloc(cap * sizeof(ProcEntry));
    if (!entries) {
        closedir(dir);
        if (stats_out) stats_out->error_code = -12;
        return -12;
    }

    char rel[64];
    char sbuf[4096];
    int rc = 0;
    int32_t err_pid = 0;

    for (;;) {
        errno = 0;
        struct dirent *de = readdir(dir);
        if (de == NULL) {
            if (errno != 0) {
                rc = -13;
            }
            break;
        }
        int32_t pid = 0;
        if (!parse_decimal_name(de->d_name, &pid)) continue;
        if (stats_out) stats_out->dir_entries_scanned++;

        uint64_t ino = (uint64_t)de->d_ino;
        int is_observed = in_list(observed_in, observed_in_len, pid);

        if (cache_lookup_active && pid != root_pid && !is_observed) {
            if (cache_lookup_and_mark(cache, pid, ino)) {
                if (stats_out) stats_out->cache_hits++;
                continue;
            }
        }

        snprintf(rel, sizeof(rel), "%d/stat", pid);
        int fd = openat(proc_fd, rel, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            if (errno == ENOENT || errno == ESRCH) continue;
            err_pid = pid;
            rc = -20;
            break;
        }
        ssize_t n = read_all_small(fd, sbuf, sizeof(sbuf));
        close(fd);
        if (n == -1) continue; /* vanished */
        if (n == -2) {
            err_pid = pid;
            rc = -21;
            break;
        }
        if (n == -3) {
            err_pid = pid;
            rc = -25;
            break;
        }
        if (stats_out) stats_out->stat_files_read++;

        int32_t ppid = 0, pgrp = 0, sid = -1;
        char state = 0;
        if (parse_stat_buf(sbuf, n, &ppid, &pgrp, &sid, &state) != 0) {
            err_pid = pid;
            rc = -22;
            break;
        }

        if (pid == root_pid && cache != NULL) {
            if (sid == root_pid && pgid == root_pid) {
                cache->root_sid = sid;
            } else {
                /* Root is not a session leader: disable session caching & retain full scan */
                cache->root_sid = -1;
                cache->len = 0;
                cache_lookup_active = 0;
            }
        }

        if (count == cap) {
            cap *= 2;
            ProcEntry *next = (ProcEntry *)realloc(entries, cap * sizeof(ProcEntry));
            if (!next) {
                rc = -12;
                break;
            }
            entries = next;
        }

        uint8_t fl = 0;
        if (pid == root_pid) fl |= 1;
        if (is_observed) fl |= 2;

        entries[count].pid = pid;
        entries[count].ppid = ppid;
        entries[count].pgid = pgrp;
        entries[count].sid = sid;
        entries[count].ino = ino;
        entries[count].state = state;
        entries[count].flags = fl;
        count++;
    }

    int cache_populate_active = (
        cache_requested &&
        cache != NULL &&
        cache->root_sid > 0 &&
        cache->root_sid == root_pid &&
        pgid == root_pid
    );
    if (stats_out) stats_out->session_cache_active = cache_populate_active ? 1 : 0;

    if (rc == 0) {
        /* Evict any previously cached PID that exited before this step */
        if (cache != NULL && cache_lookup_active) {
            int32_t ev = cache_sweep_unseen(cache);
            if (stats_out) stats_out->cache_evictions = ev;
        }

        /* Exact fixed-point descendant expansion matching Python reference */
        int changed = 1;
        while (changed) {
            changed = 0;
            for (size_t i = 0; i < count; ++i) {
                if ((entries[i].flags & 1) || entries[i].state == 'Z' || entries[i].state == 'X') {
                    continue;
                }
                int32_t pp = entries[i].ppid;
                if (pp == root_pid) {
                    entries[i].flags |= 1;
                    changed = 1;
                    continue;
                }
                for (size_t j = 0; j < count; ++j) {
                    if (entries[j].pid == pp && (entries[j].flags & 1)) {
                        entries[i].flags |= 1;
                        changed = 1;
                        break;
                    }
                }
            }
        }

        int cache_dirty = 0;
        for (size_t i = 0; i < count; ++i) {
            int is_live_state = (entries[i].state != 'Z' && entries[i].state != 'X');
            int is_target = is_live_state && (
                entries[i].pgid == pgid ||
                (entries[i].flags & 1) ||
                (entries[i].flags & 2)
            );
            if (is_target) {
                entries[i].flags |= 4;
                if (*out_live_len >= max_out) {
                    rc = -30;
                    break;
                }
                out_live_pids[(*out_live_len)++] = entries[i].pid;
            } else if (
                cache_populate_active &&
                is_live_state &&
                entries[i].pid != root_pid &&
                entries[i].pgid != pgid &&
                !(entries[i].flags & 1) &&
                !(entries[i].flags & 2) &&
                entries[i].sid >= 0 &&
                entries[i].sid != cache->root_sid
            ) {
                if (cache_add_or_update(cache, entries[i].pid, entries[i].ino) != 0) {
                    rc = -12;
                    break;
                }
                cache_dirty = 1;
            }
        }

        if (rc == 0 && cache_dirty && cache->len > 1) {
            qsort(cache->items, cache->len, sizeof(UnrelatedEntry), cmp_unrelated);
        }

        if (rc == 0 && *out_live_len > 1) {
            qsort(out_live_pids, (size_t)(*out_live_len), sizeof(int32_t), cmp_i32);
        }

        if (rc == 0) {
            for (int32_t k = 0; k < *out_live_len; ++k) {
                int32_t pid = out_live_pids[k];
                int cg_res = check_pid_cgroup(proc_fd, pid, expected_cgroup);
                if (stats_out) stats_out->cgroup_files_read++;
                if (cg_res == 2) continue; /* vanished */
                if (cg_res < 0) {
                    err_pid = pid;
                    rc = cg_res;
                    break;
                }
                if (cg_res == 0) {
                    if (*out_escaped_len >= max_out) {
                        rc = -31;
                        break;
                    }
                    out_escaped_pids[(*out_escaped_len)++] = pid;
                } else {
                    (*out_placement_obs)++;
                }
            }
        }
    }

    free(entries);
    closedir(dir);
    if (stats_out) {
        stats_out->error_code = rc;
        stats_out->error_pid = err_pid;
    }
    return rc;
}
