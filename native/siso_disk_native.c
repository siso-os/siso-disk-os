/*
 * siso_disk_native.c - Fast, zero-dependency, read-only C11 disk telemetry engine.
 *
 * MIT License. Standard POSIX / Linux / macOS system headers only.
 *
 * Subcommands:
 *   version
 *   walk <root> [--depth N] [--least BYTES] [--same-btrfs-fs] [--threads N]
 *   git-probe <root1> [root2 ...] [--max-depth N]
 *   sqlite-probe <path1> [path2 ...]
 *   fast-audit [root1 ...]
 */

#if defined(__linux__)
#  ifndef _GNU_SOURCE
#    define _GNU_SOURCE
#  endif
#elif defined(__APPLE__)
#  ifndef _DARWIN_C_SOURCE
#    define _DARWIN_C_SOURCE
#  endif
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#  include <sys/ioctl.h>
#  include <sys/sysmacros.h>
#  include <sys/vfs.h>
#elif defined(__APPLE__)
#  include <sys/attr.h>
#  include <sys/mount.h>
#  include <sys/param.h>
#  include <sys/resource.h>
#  include <sys/vnode.h>
#endif

/* =========================================================================
 * Platform identification & kernel ABI constants
 * ========================================================================= */

#if defined(__APPLE__)
#  define SISO_OS_NAME "darwin"
#elif defined(__linux__)
#  define SISO_OS_NAME "linux"
#else
#  define SISO_OS_NAME "unknown"
#endif

#if defined(__aarch64__) || defined(__arm64__)
#  define SISO_ARCH_NAME "arm64"
#elif defined(__x86_64__) || defined(_M_X64)
#  define SISO_ARCH_NAME "x64"
#else
#  define SISO_ARCH_NAME "unknown"
#endif

#if defined(__linux__)
#  ifndef BTRFS_SUPER_MAGIC
#    define BTRFS_SUPER_MAGIC 0x9123683eU
#  endif

/* Exact 1024-byte kernel ABI for BTRFS_IOC_FS_INFO without needing btrfs-progs headers. */
struct siso_btrfs_fs_info_args {
    uint64_t max_id;
    uint64_t num_devices;
    uint8_t  fsid[16];
    uint32_t nodesize;
    uint32_t sectorsize;
    uint32_t clone_alignment;
    uint16_t csum_type;
    uint16_t csum_size;
    uint64_t flags;
    uint64_t generation;
    uint8_t  metadata_uuid[16];
    uint8_t  reserved[944];
};

_Static_assert(sizeof(struct siso_btrfs_fs_info_args) == 1024,
               "btrfs fs_info ABI struct must be exactly 1024 bytes");

#  define SISO_BTRFS_IOC_FS_INFO _IOR(0x94, 31, struct siso_btrfs_fs_info_args)
#  define SISO_BTRFS_IOC_SUBVOL_GETFLAGS _IOR(0x94, 25, uint64_t)
#  define SISO_BTRFS_SUBVOL_RDONLY (1ULL << 1)
#endif

#if defined(__APPLE__)
#  ifndef SF_FIRMLINK
#    define SF_FIRMLINK 0x00800000U
#  endif
#  ifndef FSOPT_PACK_INVAL_ATTRS
#    define FSOPT_PACK_INVAL_ATTRS 0x00000008U
#  endif
#  ifndef FSOPT_ATTR_CMN_EXTENDED
#    define FSOPT_ATTR_CMN_EXTENDED 0x00000020U
#  endif
#  ifndef ATTR_CMNEXT_CLONEID
#    define ATTR_CMNEXT_CLONEID 0x00000100U
#  endif
#  ifndef ATTR_CMNEXT_EXT_FLAGS
#    define ATTR_CMNEXT_EXT_FLAGS 0x00000200U
#  endif
#  ifndef SISO_EF_SHARES_ALL_BLOCKS
#    define SISO_EF_SHARES_ALL_BLOCKS 0x00000040ULL
#  endif
#  ifndef IOPOL_TYPE_VFS_ATIME_UPDATES
#    define IOPOL_TYPE_VFS_ATIME_UPDATES 2
#  endif
#  ifndef IOPOL_ATIME_UPDATES_OFF
#    define IOPOL_ATIME_UPDATES_OFF 1
#  endif
#  ifndef IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES
#    define IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES 3
#  endif
#  ifndef IOPOL_MATERIALIZE_DATALESS_FILES_OFF
#    define IOPOL_MATERIALIZE_DATALESS_FILES_OFF 1
#  endif
#  ifndef IOPOL_SCOPE_PROCESS
#    define IOPOL_SCOPE_PROCESS 0
#  endif
#  define APPLE_BULK_BUF_SIZE (64 * 1024)
#endif

/* =========================================================================
 * Common helpers: timing, paths, safe string/file IO, strict JSON emission
 * ========================================================================= */

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t elapsed_ms_since(uint64_t start_ns) {
    uint64_t now = monotonic_ns();
    if (now <= start_ns) {
        return 0;
    }
    return (now - start_ns) / 1000000ULL;
}

static char *xstrdup(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *out = malloc(n + 1);
    if (!out) return NULL;
    memcpy(out, s, n + 1);
    return out;
}

static void copy_str_bounded(char *dst, size_t dst_sz, const char *src) {
    if (dst_sz == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strnlen(src, dst_sz - 1);
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static char *path_join_alloc(const char *a, const char *b) {
    size_t la = strlen(a);
    while (la > 1 && a[la - 1] == '/') {
        la--;
    }
    while (b[0] == '/' && b[1] == '/') {
        b++;
    }
    if (b[0] == '/' && la > 0) {
        b++;
    }
    size_t lb = strlen(b);
    int need_slash = (la > 0 && a[la - 1] != '/' && lb > 0) ? 1 : 0;
    char *out = malloc(la + (size_t)need_slash + lb + 1);
    if (!out) return NULL;
    memcpy(out, a, la);
    if (need_slash) {
        out[la] = '/';
    }
    memcpy(out + la + need_slash, b, lb);
    out[la + need_slash + lb] = '\0';
    return out;
}

static bool path_join_buf(char *dst, size_t dst_sz, const char *a, const char *b) {
    size_t la = strlen(a);
    while (la > 1 && a[la - 1] == '/') {
        la--;
    }
    while (b[0] == '/' && b[1] == '/') {
        b++;
    }
    if (b[0] == '/' && la > 0) {
        b++;
    }
    size_t lb = strlen(b);
    size_t need_slash = (la > 0 && a[la - 1] != '/' && lb > 0) ? 1 : 0;
    if (la + need_slash + lb + 1 > dst_sz) {
        return false;
    }
    memcpy(dst, a, la);
    if (need_slash) {
        dst[la] = '/';
    }
    memcpy(dst + la + need_slash, b, lb);
    dst[la + need_slash + lb] = '\0';
    return true;
}

static char *resolve_realpath_or_dup(const char *path) {
    char buf[PATH_MAX];
    if (realpath(path, buf) != NULL) {
        return xstrdup(buf);
    }
    return xstrdup(path);
}

static bool parse_u64_arg(const char *s, uint64_t *out) {
    if (!s || !isdigit((unsigned char)s[0])) return false;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') return false;
    *out = (uint64_t)v;
    return true;
}

/* Read up to cap-1 bytes from path into buf, NUL-terminated. Returns bytes read or -1. */
static ssize_t read_file_small(const char *path, char *buf, size_t cap) {
    if (cap == 0) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t total = 0;
    while (total + 1 < cap) {
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    return (ssize_t)total;
}

#if defined(__linux__)
static bool read_u64_file(const char *path, uint64_t *out) {
    char buf[64];
    ssize_t n = read_file_small(path, buf, sizeof(buf));
    if (n <= 0) return false;
    char *p = buf;
    while (*p && isspace((unsigned char)*p)) p++;
    if (!isdigit((unsigned char)*p)) return false;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(p, &end, 10);
    if (errno != 0 || end == p) return false;
    *out = (uint64_t)v;
    return true;
}
#endif

/* Strict RFC 8259 JSON string emitter with UTF-8 validation (replaces invalid bytes with U+FFFD). */
static void json_write_str(FILE *f, const char *s) {
    fputc('"', f);
    if (!s) {
        fputc('"', f);
        return;
    }
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        unsigned char c = *p;
        if (c == '"') {
            fputs("\\\"", f);
            p++;
        } else if (c == '\\') {
            fputs("\\\\", f);
            p++;
        } else if (c == '\b') {
            fputs("\\b", f);
            p++;
        } else if (c == '\f') {
            fputs("\\f", f);
            p++;
        } else if (c == '\n') {
            fputs("\\n", f);
            p++;
        } else if (c == '\r') {
            fputs("\\r", f);
            p++;
        } else if (c == '\t') {
            fputs("\\t", f);
            p++;
        } else if (c < 0x20) {
            fprintf(f, "\\u%04x", (unsigned int)c);
            p++;
        } else if (c < 0x80) {
            fputc((int)c, f);
            p++;
        } else if ((c & 0xE0) == 0xC0 && p[1] && (p[1] & 0xC0) == 0x80 && c >= 0xC2) {
            fwrite(p, 1, 2, f);
            p += 2;
        } else if ((c & 0xF0) == 0xE0 && p[1] && p[2] &&
                   (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80 &&
                   !(c == 0xE0 && p[1] < 0xA0) &&
                   !(c == 0xED && p[1] >= 0xA0)) {
            fwrite(p, 1, 3, f);
            p += 3;
        } else if ((c & 0xF8) == 0xF0 && p[1] && p[2] && p[3] &&
                   (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80 &&
                   !(c == 0xF0 && p[1] < 0x90) &&
                   !(c == 0xF4 && p[1] >= 0x90) &&
                   c <= 0xF4) {
            fwrite(p, 1, 4, f);
            p += 4;
        } else {
            fputs("\\uFFFD", f);
            p++;
        }
    }
    fputc('"', f);
}

static void json_write_str_or_null(FILE *f, const char *s) {
    if (!s) {
        fputs("null", f);
    } else {
        json_write_str(f, s);
    }
}

static void json_write_double(FILE *f, double v) {
    if (!isfinite(v)) {
        fputs("0.0", f);
    } else {
        fprintf(f, "%.2f", v);
    }
}

/* =========================================================================
 * Compact open-addressed hash sets for hardlink / APFS clone deduplication
 * ========================================================================= */

static inline uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

#define SEEN_SHARDS 64U

#if defined(__APPLE__)
#define SEEN64_SHARD_MAX_CAP (1ULL << 18) /* 64 * 256K = 16M slots (128 MiB cap) */

typedef struct {
    uint64_t *keys;
    size_t cap;
    size_t count;
    bool has_zero;
    pthread_mutex_t mu;
} seen64_shard_t;

typedef struct {
    seen64_shard_t shards[SEEN_SHARDS];
} seen64_t;

static void seen64_init(seen64_t *s) {
    memset(s, 0, sizeof(*s));
    for (size_t i = 0; i < SEEN_SHARDS; i++) {
        pthread_mutex_init(&s->shards[i].mu, NULL);
    }
}

static void seen64_destroy(seen64_t *s) {
    for (size_t i = 0; i < SEEN_SHARDS; i++) {
        free(s->shards[i].keys);
        pthread_mutex_destroy(&s->shards[i].mu);
    }
}

static bool seen64_shard_grow(seen64_shard_t *s) {
    size_t new_cap = (s->cap == 0) ? 256 : (s->cap * 2);
    if (new_cap > SEEN64_SHARD_MAX_CAP) return false;
    uint64_t *nk = calloc(new_cap, sizeof(uint64_t));
    if (!nk) return false;
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < s->cap; i++) {
        uint64_t k = s->keys[i];
        if (k == 0) continue;
        size_t idx = (size_t)splitmix64(k) & mask;
        while (nk[idx] != 0) {
            idx = (idx + 1) & mask;
        }
        nk[idx] = k;
    }
    free(s->keys);
    s->keys = nk;
    s->cap = new_cap;
    return true;
}

/* Returns true if newly inserted (first sighting), false if already seen. */
static bool seen64_first(seen64_t *table, uint64_t key) {
    uint64_t h = splitmix64(key);
    seen64_shard_t *s = &table->shards[(size_t)(h >> 58) & (SEEN_SHARDS - 1U)];
    pthread_mutex_lock(&s->mu);
    if (key == 0) {
        bool first = !s->has_zero;
        s->has_zero = true;
        pthread_mutex_unlock(&s->mu);
        return first;
    }
    if (s->cap == 0 || (s->count + 1) * 10 >= s->cap * 7) {
        if (!seen64_shard_grow(s) && s->cap == 0) {
            pthread_mutex_unlock(&s->mu);
            return true;
        }
    }
    if (s->count >= s->cap - 1) {
        pthread_mutex_unlock(&s->mu);
        return true;
    }
    size_t mask = s->cap - 1;
    size_t idx = (size_t)h & mask;
    while (s->keys[idx] != 0) {
        if (s->keys[idx] == key) {
            pthread_mutex_unlock(&s->mu);
            return false;
        }
        idx = (idx + 1) & mask;
    }
    s->keys[idx] = key;
    s->count++;
    pthread_mutex_unlock(&s->mu);
    return true;
}
#endif

#if defined(__linux__)
#define SEEN128_SHARD_MAX_CAP (1ULL << 17) /* 64 * 128K = 8M slots (128 MiB cap) */

typedef struct {
    uint64_t dev;
    uint64_t ino;
} dev_ino_t;

typedef struct {
    dev_ino_t *keys;
    size_t cap;
    size_t count;
    bool has_zero;
    pthread_mutex_t mu;
} seen128_shard_t;

typedef struct {
    seen128_shard_t shards[SEEN_SHARDS];
} seen128_t;

static void seen128_init(seen128_t *s) {
    memset(s, 0, sizeof(*s));
    for (size_t i = 0; i < SEEN_SHARDS; i++) {
        pthread_mutex_init(&s->shards[i].mu, NULL);
    }
}

static void seen128_destroy(seen128_t *s) {
    for (size_t i = 0; i < SEEN_SHARDS; i++) {
        free(s->shards[i].keys);
        pthread_mutex_destroy(&s->shards[i].mu);
    }
}

static inline uint64_t hash_dev_ino(uint64_t dev, uint64_t ino) {
    return splitmix64(ino ^ splitmix64(dev + 0x517cc1b727220a95ULL));
}

static bool seen128_shard_grow(seen128_shard_t *s) {
    size_t new_cap = (s->cap == 0) ? 256 : (s->cap * 2);
    if (new_cap > SEEN128_SHARD_MAX_CAP) return false;
    dev_ino_t *nk = calloc(new_cap, sizeof(dev_ino_t));
    if (!nk) return false;
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < s->cap; i++) {
        if (s->keys[i].dev == 0 && s->keys[i].ino == 0) continue;
        size_t idx = (size_t)hash_dev_ino(s->keys[i].dev, s->keys[i].ino) & mask;
        while (nk[idx].dev != 0 || nk[idx].ino != 0) {
            idx = (idx + 1) & mask;
        }
        nk[idx] = s->keys[i];
    }
    free(s->keys);
    s->keys = nk;
    s->cap = new_cap;
    return true;
}

static bool seen128_first(seen128_t *table, uint64_t dev, uint64_t ino) {
    uint64_t h = hash_dev_ino(dev, ino);
    seen128_shard_t *s = &table->shards[(size_t)(h >> 58) & (SEEN_SHARDS - 1U)];
    pthread_mutex_lock(&s->mu);
    if (dev == 0 && ino == 0) {
        bool first = !s->has_zero;
        s->has_zero = true;
        pthread_mutex_unlock(&s->mu);
        return first;
    }
    if (s->cap == 0 || (s->count + 1) * 10 >= s->cap * 7) {
        if (!seen128_shard_grow(s) && s->cap == 0) {
            pthread_mutex_unlock(&s->mu);
            return true;
        }
    }
    if (s->count >= s->cap - 1) {
        pthread_mutex_unlock(&s->mu);
        return true;
    }
    size_t mask = s->cap - 1;
    size_t idx = (size_t)h & mask;
    while (s->keys[idx].dev != 0 || s->keys[idx].ino != 0) {
        if (s->keys[idx].dev == dev && s->keys[idx].ino == ino) {
            pthread_mutex_unlock(&s->mu);
            return false;
        }
        idx = (idx + 1) & mask;
    }
    s->keys[idx].dev = dev;
    s->keys[idx].ino = ino;
    s->count++;
    pthread_mutex_unlock(&s->mu);
    return true;
}
#endif

/* =========================================================================
 * Linux Btrfs sysfs & leaked loop device probes (used by walk & fast-audit)
 * ========================================================================= */

typedef struct {
    uint64_t bytes_used;
    uint64_t total_bytes;
    double   dup_factor;
    uint64_t phys_used_bytes;
    uint64_t phys_total_bytes;
    char     profile[32];
} btrfs_kind_t;

typedef struct {
    bool         valid;
    char         uuid[64];
    uint64_t     device_bytes;
    btrfs_kind_t data;
    btrfs_kind_t metadata;
    btrfs_kind_t system;
    uint64_t     allocated_bytes;
    uint64_t     unallocated_bytes;
} btrfs_info_t;

typedef struct {
    char     device[64];
    char    *backing_file;
    uint64_t size_bytes;
} leaked_loop_t;

typedef struct {
    leaked_loop_t *items;
    size_t len;
    size_t cap;
} leaked_loop_list_t;

static void leaked_loop_list_free(leaked_loop_list_t *list) {
    for (size_t i = 0; i < list->len; i++) {
        free(list->items[i].backing_file);
    }
    free(list->items);
    memset(list, 0, sizeof(*list));
}

static void write_leaked_loops_json(FILE *f, const leaked_loop_list_t *list) {
    fputc('[', f);
    for (size_t i = 0; i < list->len; i++) {
        if (i > 0) fputc(',', f);
        fputs("{\"device\":", f);
        json_write_str(f, list->items[i].device);
        fputs(",\"backing_file\":", f);
        json_write_str(f, list->items[i].backing_file);
        fprintf(f, ",\"size_bytes\":%" PRIu64 "}", list->items[i].size_bytes);
    }
    fputc(']', f);
}

static void write_btrfs_kind_json(FILE *f, const btrfs_kind_t *k) {
    fprintf(f, "{\"bytes_used\":%" PRIu64 ",\"total_bytes\":%" PRIu64 ",\"profile\":",
            k->bytes_used, k->total_bytes);
    json_write_str(f, k->profile);
    fputs(",\"dup_factor\":", f);
    json_write_double(f, k->dup_factor);
    fprintf(f, ",\"phys_used_bytes\":%" PRIu64 ",\"phys_total_bytes\":%" PRIu64 "}",
            k->phys_used_bytes, k->phys_total_bytes);
}

static void write_btrfs_info_json(FILE *f, const btrfs_info_t *b) {
    if (!b || !b->valid) {
        fputs("{}", f);
        return;
    }
    fputs("{\"uuid\":", f);
    json_write_str(f, b->uuid);
    fprintf(f, ",\"device_bytes\":%" PRIu64 ",\"data\":", b->device_bytes);
    write_btrfs_kind_json(f, &b->data);
    fputs(",\"metadata\":", f);
    write_btrfs_kind_json(f, &b->metadata);
    fputs(",\"system\":", f);
    write_btrfs_kind_json(f, &b->system);
    fprintf(f, ",\"allocated_bytes\":%" PRIu64 ",\"unallocated_bytes\":%" PRIu64 "}",
            b->allocated_bytes, b->unallocated_bytes);
}

#if defined(__linux__)
static void format_uuid(const uint8_t fsid[16], char out[37]) {
    snprintf(out, 37,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             fsid[0], fsid[1], fsid[2], fsid[3],
             fsid[4], fsid[5],
             fsid[6], fsid[7],
             fsid[8], fsid[9],
             fsid[10], fsid[11], fsid[12], fsid[13], fsid[14], fsid[15]);
}

static double btrfs_profile_ratio_name(const char *name) {
    if (strcasecmp(name, "dup") == 0) return 2.0;
    if (strcasecmp(name, "raid1") == 0) return 2.0;
    if (strcasecmp(name, "raid10") == 0) return 2.0;
    if (strcasecmp(name, "raid1c3") == 0) return 3.0;
    if (strcasecmp(name, "raid1c4") == 0) return 4.0;
    if (strcasecmp(name, "single") == 0) return 1.0;
    if (strcasecmp(name, "raid0") == 0) return 1.0;
    return 0.0;
}

static void probe_btrfs_kind(const char *alloc_dir, const char *kind, btrfs_kind_t *out) {
    memset(out, 0, sizeof(*out));
    out->dup_factor = 1.0;
    copy_str_bounded(out->profile, sizeof(out->profile), "single");

    char kind_dir[PATH_MAX];
    char pbuf[PATH_MAX];
    if (!path_join_buf(kind_dir, sizeof(kind_dir), alloc_dir, kind)) return;

    if (path_join_buf(pbuf, sizeof(pbuf), kind_dir, "bytes_used")) {
        (void)read_u64_file(pbuf, &out->bytes_used);
    }
    if (path_join_buf(pbuf, sizeof(pbuf), kind_dir, "total_bytes")) {
        (void)read_u64_file(pbuf, &out->total_bytes);
    }

    DIR *dp = opendir(kind_dir);
    if (dp) {
        double best = 0.0;
        struct dirent *ent;
        while ((ent = readdir(dp)) != NULL) {
            if (ent->d_name[0] == '.') continue;
            double r = btrfs_profile_ratio_name(ent->d_name);
            if (r > 0.0) {
                struct stat st;
                if (path_join_buf(pbuf, sizeof(pbuf), kind_dir, ent->d_name) &&
                    lstat(pbuf, &st) == 0 && S_ISDIR(st.st_mode)) {
                    if (r >= best) {
                        best = r;
                        out->dup_factor = r;
                        copy_str_bounded(out->profile, sizeof(out->profile), ent->d_name);
                    }
                }
            }
        }
        closedir(dp);
    }

    out->phys_used_bytes = (uint64_t)((double)out->bytes_used * out->dup_factor);
    out->phys_total_bytes = (uint64_t)((double)out->total_bytes * out->dup_factor);
}

static bool probe_btrfs_uuid(const char *uuid, btrfs_info_t *out) {
    memset(out, 0, sizeof(*out));
    char fs_dir[PATH_MAX];
    char alloc_dir[PATH_MAX];
    char dev_dir[PATH_MAX];
    if (!path_join_buf(fs_dir, sizeof(fs_dir), "/sys/fs/btrfs", uuid)) return false;
    if (!path_join_buf(alloc_dir, sizeof(alloc_dir), fs_dir, "allocation")) return false;

    struct stat st;
    if (stat(alloc_dir, &st) != 0 || !S_ISDIR(st.st_mode)) return false;

    copy_str_bounded(out->uuid, sizeof(out->uuid), uuid);
    probe_btrfs_kind(alloc_dir, "data", &out->data);
    probe_btrfs_kind(alloc_dir, "metadata", &out->metadata);
    probe_btrfs_kind(alloc_dir, "system", &out->system);

    if (path_join_buf(dev_dir, sizeof(dev_dir), fs_dir, "devices")) {
        DIR *dp = opendir(dev_dir);
        if (dp) {
            struct dirent *ent;
            char dpath[PATH_MAX];
            char spath[PATH_MAX];
            while ((ent = readdir(dp)) != NULL) {
                if (ent->d_name[0] == '.') continue;
                if (path_join_buf(dpath, sizeof(dpath), dev_dir, ent->d_name) &&
                    path_join_buf(spath, sizeof(spath), dpath, "size")) {
                    uint64_t sectors = 0;
                    if (read_u64_file(spath, &sectors)) {
                        out->device_bytes += sectors * 512ULL;
                    }
                }
            }
            closedir(dp);
        }
    }

    out->allocated_bytes = out->data.phys_total_bytes +
                           out->metadata.phys_total_bytes +
                           out->system.phys_total_bytes;
    out->unallocated_bytes = (out->device_bytes > out->allocated_bytes)
                                 ? (out->device_bytes - out->allocated_bytes)
                                 : 0;
    out->valid = true;
    return true;
}

static size_t scan_all_btrfs(btrfs_info_t **out_arr) {
    *out_arr = NULL;
    DIR *dp = opendir("/sys/fs/btrfs");
    if (!dp) return 0;

    btrfs_info_t *arr = NULL;
    size_t len = 0, cap = 0;
    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        if (strcmp(ent->d_name, "features") == 0) continue;
        btrfs_info_t info;
        if (probe_btrfs_uuid(ent->d_name, &info)) {
            if (len == cap) {
                size_t ncap = cap ? cap * 2 : 4;
                btrfs_info_t *na = realloc(arr, ncap * sizeof(*na));
                if (!na) break;
                arr = na;
                cap = ncap;
            }
            arr[len++] = info;
        }
    }
    closedir(dp);
    *out_arr = arr;
    return len;
}

static void scan_leaked_loops(leaked_loop_list_t *out) {
    memset(out, 0, sizeof(*out));
    DIR *dp = opendir("/sys/block");
    if (!dp) return;

    struct dirent *ent;
    char ldir[PATH_MAX];
    char bpath[PATH_MAX];
    char spath[PATH_MAX];
    char buf[PATH_MAX + 64];

    while ((ent = readdir(dp)) != NULL) {
        if (strncmp(ent->d_name, "loop", 4) != 0 || !isdigit((unsigned char)ent->d_name[4])) {
            continue;
        }
        if (!path_join_buf(ldir, sizeof(ldir), "/sys/block", ent->d_name)) continue;
        if (!path_join_buf(bpath, sizeof(bpath), ldir, "loop/backing_file")) continue;

        ssize_t n = read_file_small(bpath, buf, sizeof(buf));
        if (n <= 0) continue;
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
            buf[--n] = '\0';
        }
        static const char suffix[] = " (deleted)";
        size_t slen = sizeof(suffix) - 1;
        if ((size_t)n < slen || strcmp(buf + (size_t)n - slen, suffix) != 0) {
            continue;
        }

        uint64_t size_bytes = 0;
        if (path_join_buf(spath, sizeof(spath), ldir, "size")) {
            uint64_t sectors = 0;
            if (read_u64_file(spath, &sectors)) {
                size_bytes = sectors * 512ULL;
            }
        }
        if (size_bytes == 0 && path_join_buf(spath, sizeof(spath), ldir, "loop/sizelimit")) {
            (void)read_u64_file(spath, &size_bytes);
        }

        if (out->len == out->cap) {
            size_t ncap = out->cap ? out->cap * 2 : 8;
            leaked_loop_t *ni = realloc(out->items, ncap * sizeof(*ni));
            if (!ni) break;
            out->items = ni;
            out->cap = ncap;
        }
        copy_str_bounded(out->items[out->len].device, sizeof(out->items[out->len].device), ent->d_name);
        out->items[out->len].backing_file = xstrdup(buf);
        out->items[out->len].size_bytes = size_bytes;
        if (out->items[out->len].backing_file) {
            out->len++;
        }
    }
    closedir(dp);
}
#else
static void scan_leaked_loops(leaked_loop_list_t *out) {
    memset(out, 0, sizeof(*out));
}
#endif

/* =========================================================================
 * Subcommand 1: version
 * ========================================================================= */

static int cmd_version(void) {
    printf("siso-disk-native %s-%s\n", SISO_OS_NAME, SISO_ARCH_NAME);
    return 0;
}

/* =========================================================================
 * Subcommand 2: walk
 * ========================================================================= */

typedef struct {
    char    *path;
    int32_t  parent_id;
    int      depth;
    uint64_t bytes;
    uint64_t files;
    int64_t  mtime;
    int64_t  atime;
    bool     active;
} region_t;

typedef struct {
    char    *path;
    uint32_t region_id;
    int      depth;
} walk_task_t;

typedef struct {
    uint64_t dev;
    bool     allowed;
} dev_cache_entry_t;

typedef struct {
    char   *root;
    int     max_depth;
    uint64_t least_bytes;
    bool    same_btrfs_fs;
    int     num_threads;

    uint64_t root_dev;

#if defined(__linux__)
    bool     root_is_btrfs;
    bool     has_root_fsid;
    uint8_t  root_fsid[16];
    char     root_mount_src[PATH_MAX];
    dev_cache_entry_t *dev_cache;
    size_t   dev_cache_len;
    size_t   dev_cache_cap;
    pthread_mutex_t dev_mu;
    seen128_t links;
#elif defined(__APPLE__)
    seen64_t links;
    seen64_t clones;
    char   **skip_paths;
    size_t   skip_len;
#endif

    region_t *regions;
    size_t    regions_len;
    size_t    regions_cap;
    pthread_mutex_t regions_mu;

    char  **unread;
    size_t  unread_len;
    size_t  unread_cap;
    pthread_mutex_t unread_mu;

    walk_task_t *queue;
    size_t       queue_len;
    size_t       queue_cap;
    size_t       active_workers;
    pthread_mutex_t queue_mu;
    pthread_cond_t  queue_cv;
} walker_t;

static void walker_add_unread(walker_t *w, const char *path) {
    pthread_mutex_lock(&w->unread_mu);
    if (w->unread_len == w->unread_cap) {
        size_t ncap = w->unread_cap ? w->unread_cap * 2 : 32;
        char **nu = realloc(w->unread, ncap * sizeof(*nu));
        if (!nu) {
            pthread_mutex_unlock(&w->unread_mu);
            return;
        }
        w->unread = nu;
        w->unread_cap = ncap;
    }
    char *copy = xstrdup(path);
    if (copy) {
        w->unread[w->unread_len++] = copy;
    }
    pthread_mutex_unlock(&w->unread_mu);
}

static uint32_t walker_add_region(walker_t *w, const char *path, int32_t parent_id, int depth) {
    pthread_mutex_lock(&w->regions_mu);
    if (w->regions_len == w->regions_cap) {
        size_t ncap = w->regions_cap ? w->regions_cap * 2 : 256;
        region_t *nr = realloc(w->regions, ncap * sizeof(*nr));
        if (!nr) {
            pthread_mutex_unlock(&w->regions_mu);
            return (parent_id >= 0) ? (uint32_t)parent_id : 0U;
        }
        w->regions = nr;
        w->regions_cap = ncap;
    }
    uint32_t id = (uint32_t)w->regions_len;
    region_t *r = &w->regions[w->regions_len++];
    memset(r, 0, sizeof(*r));
    r->path = xstrdup(path);
    r->parent_id = parent_id;
    r->depth = depth;
    r->active = true;
    pthread_mutex_unlock(&w->regions_mu);
    return id;
}

static void walker_merge_region(walker_t *w, uint32_t rid,
                                uint64_t bytes, uint64_t files,
                                int64_t mtime, int64_t atime) {
    pthread_mutex_lock(&w->regions_mu);
    if (rid < w->regions_len) {
        region_t *r = &w->regions[rid];
        r->bytes += bytes;
        r->files += files;
        if (mtime > r->mtime) r->mtime = mtime;
        if (atime > r->atime) r->atime = atime;
    }
    pthread_mutex_unlock(&w->regions_mu);
}

static void walker_push_batch_and_finish(walker_t *w, walk_task_t *batch, size_t nbatch, bool dec_active) {
    pthread_mutex_lock(&w->queue_mu);
    if (nbatch > 0) {
        if (w->queue_len + nbatch > w->queue_cap) {
            size_t ncap = w->queue_cap ? w->queue_cap * 2 : 256;
            while (ncap < w->queue_len + nbatch) ncap *= 2;
            walk_task_t *nq = realloc(w->queue, ncap * sizeof(*nq));
            if (nq) {
                w->queue = nq;
                w->queue_cap = ncap;
            }
        }
        if (w->queue_len + nbatch <= w->queue_cap) {
            /* Push in reverse order onto LIFO stack so traversal order stays clean. */
            for (size_t i = nbatch; i > 0; i--) {
                w->queue[w->queue_len++] = batch[i - 1];
            }
        } else {
            for (size_t i = 0; i < nbatch; i++) {
                free(batch[i].path);
            }
        }
    }
    if (dec_active && w->active_workers > 0) {
        w->active_workers--;
    }
    if (nbatch > 1 || (w->queue_len == 0 && w->active_workers == 0)) {
        pthread_cond_broadcast(&w->queue_cv);
    } else if (nbatch == 1) {
        pthread_cond_signal(&w->queue_cv);
    }
    pthread_mutex_unlock(&w->queue_mu);
}

#if defined(__linux__)
static void unescape_mount_path(const char *in, char *out, size_t out_sz) {
    size_t j = 0;
    for (size_t i = 0; in[i] && j + 1 < out_sz; i++) {
        if (in[i] == '\\' && in[i + 1] >= '0' && in[i + 1] <= '7' &&
            in[i + 2] >= '0' && in[i + 2] <= '7' &&
            in[i + 3] >= '0' && in[i + 3] <= '7') {
            int ch = ((in[i + 1] - '0') << 6) | ((in[i + 2] - '0') << 3) | (in[i + 3] - '0');
            out[j++] = (char)ch;
            i += 3;
        } else {
            out[j++] = in[i];
        }
    }
    out[j] = '\0';
}

static void walker_dev_cache_put(walker_t *w, uint64_t dev, bool allowed) {
    pthread_mutex_lock(&w->dev_mu);
    for (size_t i = 0; i < w->dev_cache_len; i++) {
        if (w->dev_cache[i].dev == dev) {
            w->dev_cache[i].allowed = allowed;
            pthread_mutex_unlock(&w->dev_mu);
            return;
        }
    }
    if (w->dev_cache_len == w->dev_cache_cap) {
        size_t ncap = w->dev_cache_cap ? w->dev_cache_cap * 2 : 32;
        dev_cache_entry_t *nc = realloc(w->dev_cache, ncap * sizeof(*nc));
        if (!nc) {
            pthread_mutex_unlock(&w->dev_mu);
            return;
        }
        w->dev_cache = nc;
        w->dev_cache_cap = ncap;
    }
    w->dev_cache[w->dev_cache_len].dev = dev;
    w->dev_cache[w->dev_cache_len].allowed = allowed;
    w->dev_cache_len++;
    pthread_mutex_unlock(&w->dev_mu);
}

/* Returns 1 if cached allowed, 0 if cached disallowed, -1 if unknown. */
static int walker_dev_cache_get(walker_t *w, uint64_t dev) {
    pthread_mutex_lock(&w->dev_mu);
    for (size_t i = 0; i < w->dev_cache_len; i++) {
        if (w->dev_cache[i].dev == dev) {
            int res = w->dev_cache[i].allowed ? 1 : 0;
            pthread_mutex_unlock(&w->dev_mu);
            return res;
        }
    }
    pthread_mutex_unlock(&w->dev_mu);
    return -1;
}

/*
 * Parse /proc/self/mountinfo to:
 * 1) Find the backing device source of <root> (longest matching mount prefix or exact major:minor).
 * 2) Pre-seed dev_cache with any mounted Btrfs subvolumes sharing that exact backing source.
 */
static void linux_load_btrfs_mountinfo(walker_t *w) {
    FILE *fp = fopen("/proc/self/mountinfo", "r");
    if (!fp) return;

    char line[4096];
    char best_src[PATH_MAX] = "";
    size_t best_mp_len = 0;
    size_t root_len = strlen(w->root);

    typedef struct {
        uint64_t dev;
        char     src[PATH_MAX];
    } btrfs_mnt_t;
    btrfs_mnt_t *mnts = NULL;
    size_t mnts_len = 0, mnts_cap = 0;

    while (fgets(line, sizeof(line), fp)) {
        char *sep = strstr(line, " - ");
        if (!sep) continue;
        *sep = '\0';
        char *right = sep + 3;

        /* Left side fields: id parent_id major:minor root mount_point ... */
        char *save = NULL;
        char *f0 = strtok_r(line, " \t", &save);
        char *f1 = strtok_r(NULL, " \t", &save);
        char *f2 = strtok_r(NULL, " \t", &save); /* major:minor */
        char *f3 = strtok_r(NULL, " \t", &save); /* subvol root */
        char *f4 = strtok_r(NULL, " \t", &save); /* mount point */
        (void)f0; (void)f1; (void)f3;
        if (!f2 || !f4) continue;

        unsigned int maj = 0, min = 0;
        if (sscanf(f2, "%u:%u", &maj, &min) != 2) continue;
        uint64_t mdev = (uint64_t)makedev(maj, min);

        char mp[PATH_MAX];
        unescape_mount_path(f4, mp, sizeof(mp));

        char *rsave = NULL;
        char *fstype = strtok_r(right, " \t\r\n", &rsave);
        char *src = strtok_r(NULL, " \t\r\n", &rsave);
        if (!fstype || !src) continue;
        if (strcmp(fstype, "btrfs") != 0) continue;

        char resolved_src[PATH_MAX];
        if (src[0] == '/' && realpath(src, resolved_src) != NULL) {
            /* use canonical block device path */
        } else {
            copy_str_bounded(resolved_src, sizeof(resolved_src), src);
        }

        if (mnts_len == mnts_cap) {
            size_t ncap = mnts_cap ? mnts_cap * 2 : 16;
            btrfs_mnt_t *nm = realloc(mnts, ncap * sizeof(*nm));
            if (nm) {
                mnts = nm;
                mnts_cap = ncap;
            }
        }
        if (mnts_len < mnts_cap) {
            mnts[mnts_len].dev = mdev;
            copy_str_bounded(mnts[mnts_len].src, sizeof(mnts[mnts_len].src), resolved_src);
            mnts_len++;
        }

        size_t mpl = strlen(mp);
        bool match = false;
        if (mdev == w->root_dev) {
            match = true;
            mpl = PATH_MAX; /* exact dev match wins */
        } else if (strcmp(mp, "/") == 0) {
            match = true;
        } else if (root_len >= mpl && strncmp(w->root, mp, mpl) == 0 &&
                   (w->root[mpl] == '\0' || w->root[mpl] == '/')) {
            match = true;
        }
        if (match && mpl >= best_mp_len) {
            best_mp_len = mpl;
            copy_str_bounded(best_src, sizeof(best_src), resolved_src);
        }
    }
    fclose(fp);

    if (best_src[0] != '\0') {
        copy_str_bounded(w->root_mount_src, sizeof(w->root_mount_src), best_src);
        for (size_t i = 0; i < mnts_len; i++) {
            if (strcmp(mnts[i].src, best_src) == 0) {
                walker_dev_cache_put(w, mnts[i].dev, true);
            }
        }
    }
    free(mnts);
}

static bool linux_is_dev_allowed(walker_t *w, int dirfd, uint64_t dev) {
    if (dev == w->root_dev) return true;
    if (!w->same_btrfs_fs || !w->root_is_btrfs) return false;

    int cached = walker_dev_cache_get(w, dev);
    if (cached >= 0) return cached == 1;

    bool allowed = false;
    struct statfs sfs;
    if (fstatfs(dirfd, &sfs) == 0 && (uint64_t)sfs.f_type == BTRFS_SUPER_MAGIC) {
        if (w->has_root_fsid) {
            struct siso_btrfs_fs_info_args fi;
            memset(&fi, 0, sizeof(fi));
            if (ioctl(dirfd, SISO_BTRFS_IOC_FS_INFO, &fi) == 0 &&
                memcmp(fi.fsid, w->root_fsid, 16) == 0) {
                /* Skip read-only Btrfs snapshots (e.g. Snapper/Timeshift) so CoW snapshots are never double-counted. */
                uint64_t subvol_flags = 0;
                if (ioctl(dirfd, SISO_BTRFS_IOC_SUBVOL_GETFLAGS, &subvol_flags) == 0 &&
                    (subvol_flags & SISO_BTRFS_SUBVOL_RDONLY) != 0) {
                    allowed = false;
                } else {
                    allowed = true;
                }
            }
        }
    }
    walker_dev_cache_put(w, dev, allowed);
    return allowed;
}

static void walk_dir_linux(walker_t *w, const walk_task_t *task,
                           walk_task_t **children_out, size_t *nchildren_out, size_t *cap_out) {
    int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    if (task->depth > 0) {
        flags |= O_NOFOLLOW;
    }
    int dfd = open(task->path, flags);
    if (dfd < 0) {
        if (errno == EACCES || errno == EPERM) {
            walker_add_unread(w, task->path);
        }
        return;
    }

    struct stat dst;
    if (fstat(dfd, &dst) != 0) {
        close(dfd);
        return;
    }
    if (!linux_is_dev_allowed(w, dfd, (uint64_t)dst.st_dev)) {
        close(dfd);
        return;
    }

    DIR *dp = fdopendir(dfd);
    if (!dp) {
        close(dfd);
        if (errno == EACCES || errno == EPERM) {
            walker_add_unread(w, task->path);
        }
        return;
    }

    uint32_t cur_rid = (task->depth > 0 && task->depth <= w->max_depth)
                           ? walker_add_region(w, task->path, (int32_t)task->region_id, task->depth)
                           : task->region_id;

    uint64_t dir_bytes = 0;
    uint64_t dir_files = 0;
    int64_t  dir_mtime = 0;
    int64_t  dir_atime = 0;

    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        const char *name = ent->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
            continue;
        }

        bool is_dir = false;
#ifdef DT_DIR
        if (ent->d_type == DT_DIR) {
            is_dir = true;
        }
#endif
        struct stat st;
        if (!is_dir) {
            if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                continue;
            }
            if (S_ISDIR(st.st_mode)) {
                is_dir = true;
            }
        }

        if (is_dir) {
            char *child_path = path_join_alloc(task->path, name);
            if (!child_path) continue;

            if (*nchildren_out == *cap_out) {
                size_t ncap = *cap_out ? (*cap_out * 2) : 32;
                walk_task_t *nc = realloc(*children_out, ncap * sizeof(*nc));
                if (!nc) {
                    free(child_path);
                    continue;
                }
                *children_out = nc;
                *cap_out = ncap;
            }
            (*children_out)[*nchildren_out].path = child_path;
            (*children_out)[*nchildren_out].region_id = cur_rid;
            (*children_out)[*nchildren_out].depth = task->depth + 1;
            (*nchildren_out)++;
        } else {
            dir_files++;
            if ((int64_t)st.st_mtime > dir_mtime) dir_mtime = (int64_t)st.st_mtime;
            if ((int64_t)st.st_atime > dir_atime) dir_atime = (int64_t)st.st_atime;
            uint64_t alloc_bytes = (st.st_blocks > 0) ? ((uint64_t)st.st_blocks * 512ULL) : 0ULL;
            if (st.st_nlink < 2 || seen128_first(&w->links, (uint64_t)st.st_dev, (uint64_t)st.st_ino)) {
                dir_bytes += alloc_bytes;
            }
        }
    }

    closedir(dp); /* closes dfd */
    walker_merge_region(w, cur_rid, dir_bytes, dir_files, dir_mtime, dir_atime);
}
#endif

#if defined(__APPLE__)
static const char *const MACOS_TCC_DIRS[] = {
    "Desktop",
    "Documents",
    "Downloads",
    "Movies",
    "Music",
    "Pictures",
    "Library/Photos",
    "Library/Containers",
    "Library/Group Containers",
    "Library/Mobile Documents",
    "Library/CloudStorage",
};

static void apple_init_tcc_skips(walker_t *w) {
    const char *home_env = getenv("HOME");
    if (!home_env || home_env[0] == '\0') return;
    char *real_home = resolve_realpath_or_dup(home_env);
    if (!real_home) return;

    size_t n = sizeof(MACOS_TCC_DIRS) / sizeof(MACOS_TCC_DIRS[0]);
    bool has_data_alias = (strncmp(real_home, "/Users/", 7) == 0);
    size_t total = n * (has_data_alias ? 2 : 1);
    w->skip_paths = calloc(total, sizeof(char *));
    if (!w->skip_paths) {
        free(real_home);
        return;
    }
    size_t idx = 0;
    for (size_t i = 0; i < n; i++) {
        char *p = path_join_alloc(real_home, MACOS_TCC_DIRS[i]);
        if (p) w->skip_paths[idx++] = p;
        if (has_data_alias) {
            char data_home[PATH_MAX];
            if (path_join_buf(data_home, sizeof(data_home), "/System/Volumes/Data", real_home)) {
                char *dp = path_join_alloc(data_home, MACOS_TCC_DIRS[i]);
                if (dp) w->skip_paths[idx++] = dp;
            }
        }
    }
    w->skip_len = idx;
    free(real_home);
}

static bool apple_is_tcc_skipped(const walker_t *w, const char *path) {
    for (size_t i = 0; i < w->skip_len; i++) {
        if (strcmp(w->skip_paths[i], path) == 0) {
            return true;
        }
    }
    return false;
}

static void walk_dir_apple(walker_t *w, const walk_task_t *task, uint8_t *bulk_buf,
                           walk_task_t **children_out, size_t *nchildren_out, size_t *cap_out) {
    int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    if (task->depth > 0) {
        flags |= O_NOFOLLOW;
    }
    int dfd = open(task->path, flags);
    if (dfd < 0) {
        if (errno == EACCES || errno == EPERM) {
            walker_add_unread(w, task->path);
        }
        return;
    }

    struct stat dst;
    if (fstat(dfd, &dst) != 0 || (uint64_t)dst.st_dev != w->root_dev) {
        close(dfd);
        return;
    }

    uint32_t cur_rid = (task->depth > 0 && task->depth <= w->max_depth)
                           ? walker_add_region(w, task->path, (int32_t)task->region_id, task->depth)
                           : task->region_id;

    struct attrlist alist;
    memset(&alist, 0, sizeof(alist));
    alist.bitmapcount = ATTR_BIT_MAP_COUNT;
    alist.commonattr = ATTR_CMN_RETURNED_ATTRS |
                       ATTR_CMN_NAME |
                       ATTR_CMN_OBJTYPE |
                       ATTR_CMN_MODTIME |
                       ATTR_CMN_ACCTIME |
                       ATTR_CMN_FLAGS |
                       ATTR_CMN_FILEID;
    alist.fileattr = ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE;
    alist.forkattr = ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS;

    uint64_t options = (uint64_t)(FSOPT_ATTR_CMN_EXTENDED | FSOPT_PACK_INVAL_ATTRS);

    uint64_t dir_bytes = 0;
    uint64_t dir_files = 0;
    int64_t  dir_mtime = 0;
    int64_t  dir_atime = 0;

    for (;;) {
        int count = getattrlistbulk(dfd, &alist, bulk_buf, APPLE_BULK_BUF_SIZE, options);
        if (count < 0) {
            if (errno == EACCES || errno == EPERM) {
                walker_add_unread(w, task->path);
            }
            break;
        }
        if (count == 0) break;

        size_t off = 0;
        for (int i = 0; i < count; i++) {
            if (off + sizeof(uint32_t) > APPLE_BULK_BUF_SIZE) break;
            uint32_t entry_len = 0;
            memcpy(&entry_len, bulk_buf + off, sizeof(entry_len));
            if (entry_len < sizeof(uint32_t) || off + entry_len > APPLE_BULK_BUF_SIZE) break;

            const uint8_t *p = bulk_buf + off + sizeof(uint32_t);
            const uint8_t *end = bulk_buf + off + entry_len;

            /* 1. ATTR_CMN_RETURNED_ATTRS */
            attribute_set_t ret;
            if (p + sizeof(ret) > end) { off += entry_len; continue; }
            memcpy(&ret, p, sizeof(ret));
            p += sizeof(ret);

            /* 2. ATTR_CMN_NAME */
            const uint8_t *name_ref_pos = p;
            attrreference_t name_ref;
            if (p + sizeof(name_ref) > end) { off += entry_len; continue; }
            memcpy(&name_ref, p, sizeof(name_ref));
            p += sizeof(name_ref);

            /* 3. ATTR_CMN_OBJTYPE */
            fsobj_type_t obj_type = 0;
            if (p + sizeof(obj_type) > end) { off += entry_len; continue; }
            memcpy(&obj_type, p, sizeof(obj_type));
            p += sizeof(obj_type);

            /* 4. ATTR_CMN_MODTIME */
            struct timespec mod_ts;
            if (p + sizeof(mod_ts) > end) { off += entry_len; continue; }
            memcpy(&mod_ts, p, sizeof(mod_ts));
            p += sizeof(mod_ts);

            /* 5. ATTR_CMN_ACCTIME */
            struct timespec acc_ts;
            if (p + sizeof(acc_ts) > end) { off += entry_len; continue; }
            memcpy(&acc_ts, p, sizeof(acc_ts));
            p += sizeof(acc_ts);

            /* 6. ATTR_CMN_FLAGS */
            uint32_t bsd_flags = 0;
            if (p + sizeof(bsd_flags) > end) { off += entry_len; continue; }
            memcpy(&bsd_flags, p, sizeof(bsd_flags));
            p += sizeof(bsd_flags);

            /* 7. ATTR_CMN_FILEID */
            uint64_t file_id = 0;
            if (p + sizeof(file_id) > end) { off += entry_len; continue; }
            memcpy(&file_id, p, sizeof(file_id));
            p += sizeof(file_id);

            if (obj_type == (fsobj_type_t)VREG) {
                uint32_t link_count = 1;
                off_t alloc_size = 0;
                uint64_t clone_id = 0;
                uint64_t ext_flags = 0;

                if (p + sizeof(link_count) <= end) {
                    memcpy(&link_count, p, sizeof(link_count));
                    p += sizeof(link_count);
                }
                if (p + sizeof(alloc_size) <= end) {
                    memcpy(&alloc_size, p, sizeof(alloc_size));
                    p += sizeof(alloc_size);
                }
                if (p + sizeof(clone_id) <= end) {
                    memcpy(&clone_id, p, sizeof(clone_id));
                    p += sizeof(clone_id);
                }
                if (p + sizeof(ext_flags) <= end) {
                    memcpy(&ext_flags, p, sizeof(ext_flags));
                    p += sizeof(ext_flags);
                }

                dir_files++;
                if ((int64_t)mod_ts.tv_sec > dir_mtime) dir_mtime = (int64_t)mod_ts.tv_sec;
                if ((int64_t)acc_ts.tv_sec > dir_atime) dir_atime = (int64_t)acc_ts.tv_sec;

                uint64_t bytes = (alloc_size > 0) ? (uint64_t)alloc_size : 0ULL;
                bool has_clone = ((ret.forkattr & ATTR_CMNEXT_CLONEID) != 0) &&
                                 ((ret.forkattr & ATTR_CMNEXT_EXT_FLAGS) != 0) &&
                                 ((ext_flags & SISO_EF_SHARES_ALL_BLOCKS) != 0) &&
                                 (clone_id != 0);
                if (has_clone) {
                    if (seen64_first(&w->clones, clone_id)) {
                        dir_bytes += bytes;
                    }
                } else if (link_count < 2 || seen64_first(&w->links, file_id)) {
                    dir_bytes += bytes;
                }
            } else if (obj_type == (fsobj_type_t)VDIR) {
                /* Skip APFS firmlink directories to avoid double-walking bridged volumes. */
                if ((ret.commonattr & ATTR_CMN_FLAGS) && (bsd_flags & SF_FIRMLINK)) {
                    off += entry_len;
                    continue;
                }
                if (name_ref.attr_dataoffset >= 0 &&
                    name_ref.attr_length > 0 &&
                    (size_t)name_ref.attr_dataoffset + (size_t)name_ref.attr_length <= (size_t)(end - name_ref_pos)) {
                    const char *raw_name = (const char *)(name_ref_pos + name_ref.attr_dataoffset);
                    size_t nlen = strnlen(raw_name, (size_t)name_ref.attr_length);
                    if (nlen == 0 || (nlen == 1 && raw_name[0] == '.') ||
                        (nlen == 2 && raw_name[0] == '.' && raw_name[1] == '.')) {
                        off += entry_len;
                        continue;
                    }
                    char name_buf[NAME_MAX + 1];
                    if (nlen > (size_t)NAME_MAX) nlen = (size_t)NAME_MAX;
                    memcpy(name_buf, raw_name, nlen);
                    name_buf[nlen] = '\0';

                    char *child_path = path_join_alloc(task->path, name_buf);
                    if (!child_path) {
                        off += entry_len;
                        continue;
                    }
                    if (apple_is_tcc_skipped(w, child_path)) {
                        walker_add_unread(w, child_path);
                        free(child_path);
                        off += entry_len;
                        continue;
                    }

                    if (*nchildren_out == *cap_out) {
                        size_t ncap = *cap_out ? (*cap_out * 2) : 32;
                        walk_task_t *nc = realloc(*children_out, ncap * sizeof(*nc));
                        if (!nc) {
                            free(child_path);
                            off += entry_len;
                            continue;
                        }
                        *children_out = nc;
                        *cap_out = ncap;
                    }
                    (*children_out)[*nchildren_out].path = child_path;
                    (*children_out)[*nchildren_out].region_id = cur_rid;
                    (*children_out)[*nchildren_out].depth = task->depth + 1;
                    (*nchildren_out)++;
                }
            }

            off += entry_len;
        }
    }

    close(dfd);
    walker_merge_region(w, cur_rid, dir_bytes, dir_files, dir_mtime, dir_atime);
}
#endif

static void *walk_worker_main(void *arg) {
    walker_t *w = (walker_t *)arg;
    walk_task_t *children = NULL;
    size_t children_cap = 0;

#if defined(__APPLE__)
    uint8_t *bulk_buf = malloc(APPLE_BULK_BUF_SIZE);
    if (!bulk_buf) return NULL;
#endif

    for (;;) {
        pthread_mutex_lock(&w->queue_mu);
        while (w->queue_len == 0) {
            if (w->active_workers == 0) {
                pthread_mutex_unlock(&w->queue_mu);
                goto done;
            }
            pthread_cond_wait(&w->queue_cv, &w->queue_mu);
        }
        walk_task_t task = w->queue[--w->queue_len];
        w->active_workers++;
        pthread_mutex_unlock(&w->queue_mu);

        size_t nchildren = 0;
#if defined(__linux__)
        walk_dir_linux(w, &task, &children, &nchildren, &children_cap);
#elif defined(__APPLE__)
        walk_dir_apple(w, &task, bulk_buf, &children, &nchildren, &children_cap);
#endif
        free(task.path);
        walker_push_batch_and_finish(w, children, nchildren, true);
    }

done:
#if defined(__APPLE__)
    free(bulk_buf);
#endif
    free(children);
    return NULL;
}

typedef struct {
    const region_t *regions;
    uint32_t        id;
} region_sort_item_t;

static int cmp_region_deepest_first(const void *a, const void *b) {
    const region_sort_item_t *ra = (const region_sort_item_t *)a;
    const region_sort_item_t *rb = (const region_sort_item_t *)b;
    const region_t *xa = &ra->regions[ra->id];
    const region_t *xb = &rb->regions[rb->id];
    if (xa->depth != xb->depth) return (xb->depth > xa->depth) ? 1 : -1;
    if (xa->path && xb->path) return strcmp(xa->path, xb->path);
    return 0;
}

static int cmp_region_bytes_desc(const void *a, const void *b) {
    const region_sort_item_t *ra = (const region_sort_item_t *)a;
    const region_sort_item_t *rb = (const region_sort_item_t *)b;
    const region_t *xa = &ra->regions[ra->id];
    const region_t *xb = &rb->regions[rb->id];
    if (xa->bytes != xb->bytes) return (xb->bytes > xa->bytes) ? 1 : -1;
    if (xa->path && xb->path) return strcmp(xa->path, xb->path);
    return 0;
}

static int cmp_cstr_ptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static int cmd_walk(int argc, char **argv) {
    uint64_t t0 = monotonic_ns();

    const char *raw_root = NULL;
    int depth = 6;
    uint64_t least = 64ULL * 1024ULL * 1024ULL;
    bool same_btrfs_fs = false;
    int threads = 4;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--depth") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v) || v > 64) {
                fprintf(stderr, "invalid --depth\n");
                return 2;
            }
            depth = (int)v;
        } else if (strcmp(argv[i], "--least") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &least)) {
                fprintf(stderr, "invalid --least\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--same-btrfs-fs") == 0) {
            same_btrfs_fs = true;
        } else if (strcmp(argv[i], "--no-same-btrfs-fs") == 0) {
            same_btrfs_fs = false;
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v) || v < 1 || v > 32) {
                fprintf(stderr, "invalid --threads\n");
                return 2;
            }
            threads = (int)v;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "unknown walk option: %s\n", argv[i]);
            return 2;
        } else if (!raw_root) {
            raw_root = argv[i];
        } else {
            fprintf(stderr, "unexpected argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (!raw_root) {
        fprintf(stderr, "usage: siso-disk-native walk <root> [--depth N] [--least BYTES] [--same-btrfs-fs] [--threads N]\n");
        return 2;
    }

#if defined(__APPLE__)
    (void)setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
                         IOPOL_SCOPE_PROCESS,
                         IOPOL_MATERIALIZE_DATALESS_FILES_OFF);
    (void)setiopolicy_np(IOPOL_TYPE_VFS_ATIME_UPDATES,
                         IOPOL_SCOPE_PROCESS,
                         IOPOL_ATIME_UPDATES_OFF);
#endif

    char *root = resolve_realpath_or_dup(raw_root);
    if (!root) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }

    int root_fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) {
        fprintf(stderr, "cannot open root %s: %s\n", root, strerror(errno));
        free(root);
        return 1;
    }

    struct stat root_st;
    if (fstat(root_fd, &root_st) != 0) {
        fprintf(stderr, "fstat root failed: %s\n", strerror(errno));
        close(root_fd);
        free(root);
        return 1;
    }

    struct statvfs sv;
    uint64_t df_total = 0, df_free = 0, df_used = 0;
    if (fstatvfs(root_fd, &sv) == 0) {
        uint64_t frsize = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
        df_total = (uint64_t)sv.f_blocks * frsize;
        df_free = (uint64_t)sv.f_bavail * frsize;
        df_used = (sv.f_blocks >= sv.f_bfree)
                      ? (uint64_t)(sv.f_blocks - sv.f_bfree) * frsize
                      : 0ULL;
    }

    walker_t w;
    memset(&w, 0, sizeof(w));
    w.root = root;
    w.max_depth = depth;
    w.least_bytes = least;
    w.same_btrfs_fs = same_btrfs_fs;
    w.num_threads = threads;
    w.root_dev = (uint64_t)root_st.st_dev;

    pthread_mutex_init(&w.regions_mu, NULL);
    pthread_mutex_init(&w.unread_mu, NULL);
    pthread_mutex_init(&w.queue_mu, NULL);
    pthread_cond_init(&w.queue_cv, NULL);

    btrfs_info_t btrfs_info;
    memset(&btrfs_info, 0, sizeof(btrfs_info));

#if defined(__linux__)
    pthread_mutex_init(&w.dev_mu, NULL);
    seen128_init(&w.links);

    struct statfs root_sfs;
    if (fstatfs(root_fd, &root_sfs) == 0 && (uint64_t)root_sfs.f_type == BTRFS_SUPER_MAGIC) {
        w.root_is_btrfs = true;
        struct siso_btrfs_fs_info_args fi;
        memset(&fi, 0, sizeof(fi));
        if (ioctl(root_fd, SISO_BTRFS_IOC_FS_INFO, &fi) == 0) {
            w.has_root_fsid = true;
            memcpy(w.root_fsid, fi.fsid, 16);
            char uuid_str[37];
            format_uuid(fi.fsid, uuid_str);
            (void)probe_btrfs_uuid(uuid_str, &btrfs_info);
        }
        if (w.same_btrfs_fs && !w.has_root_fsid) {
            linux_load_btrfs_mountinfo(&w);
        }
    }
    if (!btrfs_info.valid) {
        btrfs_info_t *all = NULL;
        size_t n = scan_all_btrfs(&all);
        if (n > 0) {
            btrfs_info = all[0];
        }
        free(all);
    }
#elif defined(__APPLE__)
    seen64_init(&w.links);
    seen64_init(&w.clones);
    apple_init_tcc_skips(&w);
#endif

    close(root_fd);

    /* Seed root region + root walk task. */
    uint32_t root_rid = walker_add_region(&w, w.root, -1, 0);
    walk_task_t init_task = { .path = xstrdup(w.root), .region_id = root_rid, .depth = 0 };
    if (init_task.path) {
        walker_push_batch_and_finish(&w, &init_task, 1, false);
    }

    if (w.num_threads <= 1) {
        walk_worker_main(&w);
    } else {
        pthread_t *tids = calloc((size_t)w.num_threads, sizeof(pthread_t));
        if (!tids) {
            walk_worker_main(&w);
        } else {
            int spawned = 0;
            for (int i = 0; i < w.num_threads; i++) {
                if (pthread_create(&tids[spawned], NULL, walk_worker_main, &w) == 0) {
                    spawned++;
                }
            }
            if (spawned == 0) {
                walk_worker_main(&w);
            } else {
                for (int i = 0; i < spawned; i++) {
                    pthread_join(tids[i], NULL);
                }
            }
            free(tids);
        }
    }

    /* Fold regions smaller than --least deepest-first into their parent region (sight.py:fold). */
    region_sort_item_t *order = calloc(w.regions_len, sizeof(*order));
    if (order && w.regions_len > 0) {
        for (size_t i = 0; i < w.regions_len; i++) {
            order[i].regions = w.regions;
            order[i].id = (uint32_t)i;
        }
        qsort(order, w.regions_len, sizeof(*order), cmp_region_deepest_first);

        for (size_t i = 0; i < w.regions_len; i++) {
            region_t *r = &w.regions[order[i].id];
            if (!r->active || r->parent_id < 0) continue;
            if (r->bytes < w.least_bytes) {
                int32_t pid = r->parent_id;
                while (pid >= 0 && !w.regions[pid].active) {
                    pid = w.regions[pid].parent_id;
                }
                if (pid >= 0) {
                    region_t *p = &w.regions[pid];
                    p->bytes += r->bytes;
                    p->files += r->files;
                    if (r->mtime > p->mtime) p->mtime = r->mtime;
                    if (r->atime > p->atime) p->atime = r->atime;
                    r->active = false;
                }
            }
        }
    }

    uint64_t total_bytes = 0;
    uint64_t total_files = 0;
    size_t active_n = 0;
    if (order) {
        for (size_t i = 0; i < w.regions_len; i++) {
            if (w.regions[i].active) {
                total_bytes += w.regions[i].bytes;
                total_files += w.regions[i].files;
                order[active_n].regions = w.regions;
                order[active_n].id = (uint32_t)i;
                active_n++;
            }
        }
        if (active_n > 1) {
            qsort(order, active_n, sizeof(*order), cmp_region_bytes_desc);
        }
    }

    if (w.unread_len > 1) {
        qsort(w.unread, w.unread_len, sizeof(char *), cmp_cstr_ptr);
    }

    leaked_loop_list_t loops;
    scan_leaked_loops(&loops);

    uint64_t ms = elapsed_ms_since(t0);

    FILE *out = stdout;
    fputs("{\"root\":", out);
    json_write_str(out, w.root);
    fprintf(out, ",\"total_bytes\":%" PRIu64 ",\"total_files\":%" PRIu64 ",\"elapsed_ms\":%" PRIu64,
            total_bytes, total_files, ms);
    fprintf(out, ",\"df\":{\"total_bytes\":%" PRIu64 ",\"free_bytes\":%" PRIu64 ",\"used_bytes\":%" PRIu64 "}",
            df_total, df_free, df_used);
    fputs(",\"regions\":[", out);
    for (size_t i = 0; i < active_n; i++) {
        const region_t *r = &w.regions[order[i].id];
        if (i > 0) fputc(',', out);
        fputs("{\"path\":", out);
        json_write_str(out, r->path);
        fprintf(out, ",\"bytes\":%" PRIu64 ",\"files\":%" PRIu64 ",\"mtime\":%" PRId64 ",\"atime\":%" PRId64 "}",
                r->bytes, r->files, r->mtime, r->atime);
    }
    fputs("],\"unread\":[", out);
    for (size_t i = 0; i < w.unread_len; i++) {
        if (i > 0) fputc(',', out);
        json_write_str(out, w.unread[i]);
    }
    fputs("],\"btrfs\":", out);
    write_btrfs_info_json(out, &btrfs_info);
    fputs(",\"leaked_loops\":", out);
    write_leaked_loops_json(out, &loops);
    fputs("}\n", out);

    leaked_loop_list_free(&loops);
    free(order);
    for (size_t i = 0; i < w.regions_len; i++) free(w.regions[i].path);
    free(w.regions);
    for (size_t i = 0; i < w.unread_len; i++) free(w.unread[i]);
    free(w.unread);
    free(w.queue);
#if defined(__linux__)
    free(w.dev_cache);
    seen128_destroy(&w.links);
    pthread_mutex_destroy(&w.dev_mu);
#elif defined(__APPLE__)
    for (size_t i = 0; i < w.skip_len; i++) free(w.skip_paths[i]);
    free(w.skip_paths);
    seen64_destroy(&w.links);
    seen64_destroy(&w.clones);
#endif
    pthread_mutex_destroy(&w.regions_mu);
    pthread_mutex_destroy(&w.unread_mu);
    pthread_mutex_destroy(&w.queue_mu);
    pthread_cond_destroy(&w.queue_cv);
    free(root);
    return 0;
}

/* =========================================================================
 * Subcommand 3: git-probe (zero-subprocess repository & worktree prober)
 * ========================================================================= */

typedef struct {
    char    *common_dir;
    char    *remote_url;
    char    *gc_auto;
    char    *maintenance_auto;
    char    *packed_refs;
    size_t   packed_refs_len;
    uint64_t pack_count;
    uint64_t pack_bytes;
    uint64_t tmp_pack_count;
    uint64_t tmp_pack_bytes;
} git_common_cache_t;

typedef struct {
    char    *path;
    char    *git_dir;
    char    *common_dir;
    bool     is_worktree;
    bool     detached;
    char    *branch;
    char    *head_ref;
    char     head_sha[68];
    char    *remote_url;
    char     remote_head_sha[68];
    bool     head_pushed_hint;
    char    *gc_auto;
    char    *maintenance_auto;
    int64_t  index_mtime;
    uint64_t pack_count;
    uint64_t pack_bytes;
    uint64_t tmp_pack_count;
    uint64_t tmp_pack_bytes;
} git_repo_info_t;

typedef struct {
    git_common_cache_t *commons;
    size_t              commons_len;
    size_t              commons_cap;
    git_repo_info_t    *repos;
    size_t              repos_len;
    size_t              repos_cap;
    int                 max_depth;
} git_prober_t;

static void trim_inplace(char *s) {
    char *start = s;
    while (*start && isspace((unsigned char)*start)) start++;
    if (start != s) memmove(s, start, strlen(start) + 1);
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) {
        s[--n] = '\0';
    }
}

static bool is_hex_sha(const char *s) {
    size_t n = strlen(s);
    if (n != 40 && n != 64) return false;
    for (size_t i = 0; i < n; i++) {
        if (!isxdigit((unsigned char)s[i])) return false;
    }
    return true;
}

static char *read_file_alloc_bounded(const char *path, size_t max_bytes, size_t *out_len) {
    *out_len = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    if (sz > max_bytes) sz = max_bytes;
    char *buf = malloc(sz + 1);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t got = 0;
    while (got < sz) {
        ssize_t n = read(fd, buf + got, sz - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return NULL;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    buf[got] = '\0';
    *out_len = got;
    return buf;
}

static void parse_git_config(const char *config_path,
                             char **remote_url_out,
                             char **gc_auto_out,
                             char **maint_auto_out) {
    size_t len = 0;
    char *data = read_file_alloc_bounded(config_path, 512 * 1024, &len);
    if (!data) return;

    enum { SEC_OTHER = 0, SEC_REMOTE_ORIGIN, SEC_GC, SEC_MAINTENANCE } sec = SEC_OTHER;

    char *p = data;
    while (*p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        char *line = p;
        p = nl ? (nl + 1) : (p + strlen(p));

        while (*line && isspace((unsigned char)*line)) line++;
        if (*line == '\0' || *line == '#' || *line == ';') continue;

        if (*line == '[') {
            char *close_br = strchr(line + 1, ']');
            if (!close_br) {
                sec = SEC_OTHER;
                continue;
            }
            *close_br = '\0';
            char *hdr = line + 1;
            trim_inplace(hdr);

            /* Parse section and optional "subsection". */
            char *quote1 = strchr(hdr, '"');
            if (quote1) {
                char *quote2 = strrchr(quote1 + 1, '"');
                *quote1 = '\0';
                trim_inplace(hdr);
                if (quote2 && quote2 > quote1 + 1) {
                    *quote2 = '\0';
                    const char *sub = quote1 + 1;
                    if (strcasecmp(hdr, "remote") == 0 && strcmp(sub, "origin") == 0) {
                        sec = SEC_REMOTE_ORIGIN;
                    } else {
                        sec = SEC_OTHER;
                    }
                } else {
                    sec = SEC_OTHER;
                }
            } else {
                if (strcasecmp(hdr, "gc") == 0) {
                    sec = SEC_GC;
                } else if (strcasecmp(hdr, "maintenance") == 0) {
                    sec = SEC_MAINTENANCE;
                } else {
                    sec = SEC_OTHER;
                }
            }
            continue;
        }

        if (sec == SEC_OTHER) continue;

        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        trim_inplace(key);

        /* Strip inline unquoted comments (# or ;) from value. */
        bool in_q = false;
        for (char *c = val; *c; c++) {
            if (*c == '"' && (c == val || c[-1] != '\\')) {
                in_q = !in_q;
            } else if (!in_q && (*c == '#' || *c == ';')) {
                *c = '\0';
                break;
            }
        }
        trim_inplace(val);
        size_t vl = strlen(val);
        if (vl >= 2 && val[0] == '"' && val[vl - 1] == '"') {
            val[vl - 1] = '\0';
            val++;
        }

        if (sec == SEC_REMOTE_ORIGIN && strcasecmp(key, "url") == 0) {
            free(*remote_url_out);
            *remote_url_out = xstrdup(val);
        } else if (sec == SEC_GC && strcasecmp(key, "auto") == 0) {
            free(*gc_auto_out);
            *gc_auto_out = xstrdup(val);
        } else if (sec == SEC_MAINTENANCE && strcasecmp(key, "auto") == 0) {
            free(*maint_auto_out);
            *maint_auto_out = xstrdup(val);
        }
    }

    free(data);
}

static bool has_suffix(const char *s, const char *suf) {
    size_t ls = strlen(s);
    size_t lsu = strlen(suf);
    return ls >= lsu && strcmp(s + ls - lsu, suf) == 0;
}

static git_common_cache_t *git_get_common(git_prober_t *gp, const char *common_dir) {
    for (size_t i = 0; i < gp->commons_len; i++) {
        if (strcmp(gp->commons[i].common_dir, common_dir) == 0) {
            return &gp->commons[i];
        }
    }
    if (gp->commons_len == gp->commons_cap) {
        size_t ncap = gp->commons_cap ? gp->commons_cap * 2 : 16;
        git_common_cache_t *nc = realloc(gp->commons, ncap * sizeof(*nc));
        if (!nc) return NULL;
        gp->commons = nc;
        gp->commons_cap = ncap;
    }

    git_common_cache_t *c = &gp->commons[gp->commons_len++];
    memset(c, 0, sizeof(*c));
    c->common_dir = xstrdup(common_dir);

    char pbuf[PATH_MAX];
    if (path_join_buf(pbuf, sizeof(pbuf), common_dir, "config")) {
        parse_git_config(pbuf, &c->remote_url, &c->gc_auto, &c->maintenance_auto);
    }
    if (path_join_buf(pbuf, sizeof(pbuf), common_dir, "packed-refs")) {
        c->packed_refs = read_file_alloc_bounded(pbuf, 16 * 1024 * 1024, &c->packed_refs_len);
    }
    if (path_join_buf(pbuf, sizeof(pbuf), common_dir, "objects/pack")) {
        int pfd = open(pbuf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (pfd >= 0) {
            DIR *dp = fdopendir(pfd);
            if (dp) {
                struct dirent *ent;
                while ((ent = readdir(dp)) != NULL) {
                    const char *n = ent->d_name;
                    if (n[0] == '.') continue;
                    bool is_pack = has_suffix(n, ".pack");
                    bool is_tmp = (strncmp(n, "tmp_pack_", 9) == 0 ||
                                   strncmp(n, "tmp_idx_", 8) == 0 ||
                                   strncmp(n, "tmp_obj_", 8) == 0);
                    if (!is_pack && !is_tmp) continue;

                    struct stat st;
                    uint64_t fsize = 0;
                    if (fstatat(pfd, n, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
                        fsize = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
                    }
                    if (is_pack) {
                        c->pack_count++;
                        c->pack_bytes += fsize;
                    }
                    if (is_tmp) {
                        c->tmp_pack_count++;
                        c->tmp_pack_bytes += fsize;
                    }
                }
                closedir(dp);
            } else {
                close(pfd);
            }
        }
    }
    return c;
}

static bool lookup_packed_ref(const git_common_cache_t *c, const char *refname, char out_sha[68]) {
    if (!c || !c->packed_refs || !refname || refname[0] == '\0') return false;
    size_t rlen = strlen(refname);
    const char *p = c->packed_refs;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        while (llen > 0 && (p[llen - 1] == '\r' || p[llen - 1] == ' ')) llen--;
        if (llen > 41 && p[0] != '#' && p[0] != '^') {
            const char *sp = memchr(p, ' ', llen);
            if (sp) {
                size_t sha_len = (size_t)(sp - p);
                const char *rstart = sp + 1;
                size_t cur_rlen = llen - sha_len - 1;
                if ((sha_len == 40 || sha_len == 64) &&
                    cur_rlen == rlen &&
                    memcmp(rstart, refname, rlen) == 0) {
                    memcpy(out_sha, p, sha_len);
                    out_sha[sha_len] = '\0';
                    return is_hex_sha(out_sha);
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return false;
}

static bool resolve_git_ref(const char *git_dir, const git_common_cache_t *c,
                            const char *refname, char out_sha[68], int depth) {
    out_sha[0] = '\0';
    if (!refname || refname[0] == '\0' || depth > 4) return false;

    char pbuf[PATH_MAX];
    char buf[256];
    const char *bases[2] = { git_dir, c ? c->common_dir : NULL };
    for (int b = 0; b < 2; b++) {
        if (!bases[b]) continue;
        if (b == 1 && strcmp(bases[0], bases[1]) == 0) continue;
        if (!path_join_buf(pbuf, sizeof(pbuf), bases[b], refname)) continue;
        if (read_file_small(pbuf, buf, sizeof(buf)) > 0) {
            char *nl = strchr(buf, '\n');
            if (nl) *nl = '\0';
            trim_inplace(buf);
            if (strncmp(buf, "ref:", 4) == 0) {
                char *next_ref = buf + 4;
                while (*next_ref && isspace((unsigned char)*next_ref)) next_ref++;
                return resolve_git_ref(git_dir, c, next_ref, out_sha, depth + 1);
            }
            if (is_hex_sha(buf)) {
                copy_str_bounded(out_sha, 68, buf);
                return true;
            }
        }
    }
    return lookup_packed_ref(c, refname, out_sha);
}

static void probe_single_git_repo(git_prober_t *gp, const char *repo_path, const struct stat *dotgit_st) {
    char dotgit[PATH_MAX];
    if (!path_join_buf(dotgit, sizeof(dotgit), repo_path, ".git")) return;

    char *git_dir = NULL;
    char *common_dir = NULL;
    bool is_worktree = false;

    if (S_ISDIR(dotgit_st->st_mode)) {
        git_dir = resolve_realpath_or_dup(dotgit);
        common_dir = xstrdup(git_dir);
        is_worktree = false;
    } else if (S_ISREG(dotgit_st->st_mode)) {
        char buf[PATH_MAX + 64];
        if (read_file_small(dotgit, buf, sizeof(buf)) <= 0) return;
        char *nl = strchr(buf, '\n');
        if (nl) *nl = '\0';
        trim_inplace(buf);
        if (strncmp(buf, "gitdir:", 7) != 0) return;
        char *target = buf + 7;
        while (*target && isspace((unsigned char)*target)) target++;
        if (target[0] == '\0') return;

        if (target[0] == '/') {
            git_dir = resolve_realpath_or_dup(target);
        } else {
            char joined[PATH_MAX];
            if (!path_join_buf(joined, sizeof(joined), repo_path, target)) return;
            git_dir = resolve_realpath_or_dup(joined);
        }
        if (!git_dir) return;

        char cd_file[PATH_MAX];
        char cd_buf[PATH_MAX];
        bool has_commondir = false;
        if (path_join_buf(cd_file, sizeof(cd_file), git_dir, "commondir") &&
            read_file_small(cd_file, cd_buf, sizeof(cd_buf)) > 0) {
            char *cnl = strchr(cd_buf, '\n');
            if (cnl) *cnl = '\0';
            trim_inplace(cd_buf);
            if (cd_buf[0] == '/') {
                common_dir = resolve_realpath_or_dup(cd_buf);
            } else if (cd_buf[0] != '\0') {
                char joined[PATH_MAX];
                if (path_join_buf(joined, sizeof(joined), git_dir, cd_buf)) {
                    common_dir = resolve_realpath_or_dup(joined);
                }
            }
            has_commondir = (common_dir != NULL);
        }
        if (!common_dir) {
            common_dir = xstrdup(git_dir);
        }
        is_worktree = has_commondir || (strstr(git_dir, "/modules/") == NULL);
    } else {
        return;
    }

    if (!git_dir || !common_dir) {
        free(git_dir);
        free(common_dir);
        return;
    }

    git_common_cache_t *c = git_get_common(gp, common_dir);

    if (gp->repos_len == gp->repos_cap) {
        size_t ncap = gp->repos_cap ? gp->repos_cap * 2 : 32;
        git_repo_info_t *nr = realloc(gp->repos, ncap * sizeof(*nr));
        if (!nr) {
            free(git_dir);
            free(common_dir);
            return;
        }
        gp->repos = nr;
        gp->repos_cap = ncap;
    }

    git_repo_info_t *r = &gp->repos[gp->repos_len++];
    memset(r, 0, sizeof(*r));
    r->path = xstrdup(repo_path);
    r->git_dir = git_dir;
    r->common_dir = common_dir;
    r->is_worktree = is_worktree;

    char head_path[PATH_MAX];
    char head_buf[512];
    if (path_join_buf(head_path, sizeof(head_path), git_dir, "HEAD") &&
        read_file_small(head_path, head_buf, sizeof(head_buf)) > 0) {
        char *nl = strchr(head_buf, '\n');
        if (nl) *nl = '\0';
        trim_inplace(head_buf);
        if (strncmp(head_buf, "ref:", 4) == 0) {
            char *ref = head_buf + 4;
            while (*ref && isspace((unsigned char)*ref)) ref++;
            r->head_ref = xstrdup(ref);
            if (strncmp(ref, "refs/heads/", 11) == 0) {
                r->branch = xstrdup(ref + 11);
            } else {
                r->branch = xstrdup(ref);
            }
            r->detached = false;
            (void)resolve_git_ref(git_dir, c, ref, r->head_sha, 0);
        } else if (is_hex_sha(head_buf)) {
            r->detached = true;
            copy_str_bounded(r->head_sha, sizeof(r->head_sha), head_buf);
        }
    }

    if (c) {
        if (c->remote_url) r->remote_url = xstrdup(c->remote_url);
        if (c->gc_auto) r->gc_auto = xstrdup(c->gc_auto);
        if (c->maintenance_auto) r->maintenance_auto = xstrdup(c->maintenance_auto);
        r->pack_count = c->pack_count;
        r->pack_bytes = c->pack_bytes;
        r->tmp_pack_count = c->tmp_pack_count;
        r->tmp_pack_bytes = c->tmp_pack_bytes;
    }

    if (!r->detached && r->branch && r->branch[0] != '\0') {
        char rem_ref[PATH_MAX];
        if (path_join_buf(rem_ref, sizeof(rem_ref), "refs/remotes/origin", r->branch)) {
            (void)resolve_git_ref(git_dir, c, rem_ref, r->remote_head_sha, 0);
        }
        if (r->head_sha[0] != '\0' && r->remote_head_sha[0] != '\0' &&
            strcmp(r->head_sha, r->remote_head_sha) == 0) {
            r->head_pushed_hint = true;
        }
    }

    char idx_path[PATH_MAX];
    struct stat ist;
    if (path_join_buf(idx_path, sizeof(idx_path), git_dir, "index") &&
        lstat(idx_path, &ist) == 0) {
        r->index_mtime = (int64_t)ist.st_mtime;
    }
}

static bool git_probe_skip_dir_name(const char *name) {
    return strcmp(name, ".git") == 0 ||
           strcmp(name, "node_modules") == 0 ||
           strcmp(name, ".next") == 0 ||
           strcmp(name, "dist") == 0 ||
           strcmp(name, "target") == 0 ||
           strcmp(name, "__pycache__") == 0 ||
           strcmp(name, ".venv") == 0;
}

static void git_probe_walk(git_prober_t *gp, const char *dir, int depth) {
    int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    if (depth > 0) flags |= O_NOFOLLOW;
    int dfd = open(dir, flags);
    if (dfd < 0) return;

    struct stat gst;
    if (fstatat(dfd, ".git", &gst, AT_SYMLINK_NOFOLLOW) == 0 &&
        (S_ISDIR(gst.st_mode) || S_ISREG(gst.st_mode))) {
        close(dfd);
        probe_single_git_repo(gp, dir, &gst);
        return;
    }

    if (depth >= gp->max_depth) {
        close(dfd);
        return;
    }

    DIR *dp = fdopendir(dfd);
    if (!dp) {
        close(dfd);
        return;
    }

    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        const char *name = ent->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
            continue;
        }
        if (git_probe_skip_dir_name(name)) continue;

        bool is_dir = false;
#ifdef DT_DIR
        if (ent->d_type == DT_DIR) {
            is_dir = true;
        } else if (ent->d_type != DT_UNKNOWN) {
            continue;
        } else
#endif
        {
            struct stat st;
            if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode)) {
                is_dir = true;
            }
        }
        if (!is_dir) continue;

        char *child = path_join_alloc(dir, name);
        if (!child) continue;
        git_probe_walk(gp, child, depth + 1);
        free(child);
    }

    closedir(dp);
}

static int cmd_git_probe(int argc, char **argv) {
    int max_depth = 3;
    const char **roots = calloc((size_t)(argc > 0 ? argc : 1), sizeof(char *));
    if (!roots) return 1;
    size_t nroots = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--max-depth") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v) || v > 32) {
                fprintf(stderr, "invalid --max-depth\n");
                free(roots);
                return 2;
            }
            max_depth = (int)v;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "unknown git-probe option: %s\n", argv[i]);
            free(roots);
            return 2;
        } else {
            roots[nroots++] = argv[i];
        }
    }

    git_prober_t gp;
    memset(&gp, 0, sizeof(gp));
    gp.max_depth = max_depth;

    for (size_t i = 0; i < nroots; i++) {
        char *resolved = resolve_realpath_or_dup(roots[i]);
        if (resolved) {
            git_probe_walk(&gp, resolved, 0);
            free(resolved);
        }
    }

    FILE *out = stdout;
    fputc('[', out);
    for (size_t i = 0; i < gp.repos_len; i++) {
        const git_repo_info_t *r = &gp.repos[i];
        if (i > 0) fputc(',', out);
        fputs("{\"path\":", out);
        json_write_str(out, r->path);
        fputs(",\"git_dir\":", out);
        json_write_str(out, r->git_dir);
        fputs(",\"common_dir\":", out);
        json_write_str(out, r->common_dir);
        fprintf(out, ",\"is_worktree\":%s,\"detached\":%s",
                r->is_worktree ? "true" : "false",
                r->detached ? "true" : "false");
        fputs(",\"branch\":", out);
        json_write_str(out, r->branch ? r->branch : "");
        fputs(",\"head_ref\":", out);
        json_write_str(out, r->head_ref ? r->head_ref : "");
        fputs(",\"head_sha\":", out);
        json_write_str(out, r->head_sha);
        fputs(",\"remote_url\":", out);
        json_write_str(out, r->remote_url ? r->remote_url : "");
        fputs(",\"remote_head_sha\":", out);
        json_write_str(out, r->remote_head_sha);
        fprintf(out, ",\"head_pushed_hint\":%s", r->head_pushed_hint ? "true" : "false");
        fputs(",\"gc_auto\":", out);
        json_write_str_or_null(out, r->gc_auto);
        fputs(",\"maintenance_auto\":", out);
        json_write_str_or_null(out, r->maintenance_auto);
        fprintf(out,
                ",\"index_mtime\":%" PRId64
                ",\"pack_count\":%" PRIu64
                ",\"pack_bytes\":%" PRIu64
                ",\"tmp_pack_count\":%" PRIu64
                ",\"tmp_pack_bytes\":%" PRIu64 "}",
                r->index_mtime, r->pack_count, r->pack_bytes,
                r->tmp_pack_count, r->tmp_pack_bytes);
    }
    fputs("]\n", out);

    for (size_t i = 0; i < gp.repos_len; i++) {
        free(gp.repos[i].path);
        free(gp.repos[i].git_dir);
        free(gp.repos[i].common_dir);
        free(gp.repos[i].branch);
        free(gp.repos[i].head_ref);
        free(gp.repos[i].remote_url);
        free(gp.repos[i].gc_auto);
        free(gp.repos[i].maintenance_auto);
    }
    free(gp.repos);
    for (size_t i = 0; i < gp.commons_len; i++) {
        free(gp.commons[i].common_dir);
        free(gp.commons[i].remote_url);
        free(gp.commons[i].gc_auto);
        free(gp.commons[i].maintenance_auto);
        free(gp.commons[i].packed_refs);
    }
    free(gp.commons);
    free(roots);
    return 0;
}

/* =========================================================================
 * Subcommand 4: sqlite-probe (lock-free 100-byte header pread)
 * ========================================================================= */

static int cmd_sqlite_probe(int argc, char **argv) {
    static const uint8_t SQLITE_MAGIC[16] = "SQLite format 3";
    FILE *out = stdout;
    fputc('[', out);

    for (int i = 0; i < argc; i++) {
        const char *path = argv[i];
        bool valid_sqlite = false;
        uint64_t size_bytes = 0;
        uint64_t wal_bytes = 0;
        uint32_t page_size = 0;
        uint32_t page_count = 0;
        uint32_t freelist_pages = 0;
        uint64_t freelist_bytes = 0;
        double reclaim_pct = 0.0;

        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
                size_bytes = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
                uint8_t hdr[100];
                size_t got = 0;
                while (got < sizeof(hdr)) {
                    ssize_t n = pread(fd, hdr + got, sizeof(hdr) - got, (off_t)got);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        break;
                    }
                    if (n == 0) break;
                    got += (size_t)n;
                }
                if (got == sizeof(hdr) && memcmp(hdr, SQLITE_MAGIC, 16) == 0) {
                    valid_sqlite = true;
                    uint32_t raw_ps = ((uint32_t)hdr[16] << 8) | (uint32_t)hdr[17];
                    page_size = (raw_ps == 1U) ? 65536U : raw_ps;
                    page_count = ((uint32_t)hdr[28] << 24) |
                                 ((uint32_t)hdr[29] << 16) |
                                 ((uint32_t)hdr[30] << 8) |
                                 (uint32_t)hdr[31];
                    if (page_count == 0 && page_size >= 512 && size_bytes >= page_size) {
                        page_count = (uint32_t)(size_bytes / page_size);
                    }
                    freelist_pages = ((uint32_t)hdr[36] << 24) |
                                     ((uint32_t)hdr[37] << 16) |
                                     ((uint32_t)hdr[38] << 8) |
                                     (uint32_t)hdr[39];
                    freelist_bytes = (uint64_t)freelist_pages * (uint64_t)page_size;
                    if (size_bytes > 0) {
                        reclaim_pct = ((double)freelist_bytes * 100.0) / (double)size_bytes;
                        if (reclaim_pct > 100.0) reclaim_pct = 100.0;
                    }
                }
            }
            close(fd);
        }

        size_t plen = strlen(path);
        char *wal_path = malloc(plen + 5);
        if (wal_path) {
            memcpy(wal_path, path, plen);
            memcpy(wal_path + plen, "-wal", 5);
            struct stat wst;
            if (stat(wal_path, &wst) == 0 && S_ISREG(wst.st_mode) && wst.st_size > 0) {
                wal_bytes = (uint64_t)wst.st_size;
            }
            free(wal_path);
        }

        if (i > 0) fputc(',', out);
        fputs("{\"path\":", out);
        json_write_str(out, path);
        fprintf(out,
                ",\"valid_sqlite\":%s"
                ",\"size_bytes\":%" PRIu64
                ",\"wal_bytes\":%" PRIu64
                ",\"page_size\":%u"
                ",\"page_count\":%u"
                ",\"freelist_pages\":%u"
                ",\"freelist_bytes\":%" PRIu64
                ",\"reclaim_pct\":",
                valid_sqlite ? "true" : "false",
                size_bytes, wal_bytes, page_size, page_count,
                freelist_pages, freelist_bytes);
        json_write_double(out, reclaim_pct);
        fputc('}', out);
    }

    fputs("]\n", out);
    return 0;
}

/* =========================================================================
 * Subcommand 5: fast-audit (<50ms single-pass host health probe)
 * ========================================================================= */

typedef struct {
    char     prefix[64];
    uint64_t count;
    uint64_t older_than_12h;
} tmp_prefix_t;

typedef struct {
    char         *path;
    uint64_t      total_entries;
    uint64_t      older_than_12h;
    tmp_prefix_t *groups;
    size_t        groups_len;
    size_t        groups_cap;
} tmp_dir_summary_t;

static bool is_uuid_like(const char *s) {
    /* 8-4-4-4-12 hex prefix check */
    if (strlen(s) < 36) return false;
    if (s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-') return false;
    for (int i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) continue;
        if (!isxdigit((unsigned char)s[i])) return false;
    }
    return true;
}

static bool is_known_short_ext(const char *ext) {
    size_t n = strlen(ext);
    if (n == 0 || n > 5) return false;
    for (size_t i = 0; i < n; i++) {
        if (!islower((unsigned char)ext[i]) && !isdigit((unsigned char)ext[i])) return false;
    }
    /* Single-word lowercase extensions like txt, log, zip, png, json, sh, py, db, diff, patch */
    return true;
}

static void extract_tmp_prefix(const char *name, char out[64]) {
    if (is_uuid_like(name)) {
        const char *dot = strrchr(name + 36, '.');
        if (dot && is_known_short_ext(dot + 1)) {
            snprintf(out, 64, "<uuid>%.16s", dot);
        } else {
            copy_str_bounded(out, 64, "<uuid>");
        }
        return;
    }

    /* Check for mktemp-style "<stem>.<random>" (e.g. box-run.X8a9kL, tmp.abc123). */
    const char *dot = strchr(name + (name[0] == '.' ? 1 : 0), '.');
    if (dot && dot > name && (size_t)(dot - name) <= 32) {
        const char *after = dot + 1;
        size_t alen = strlen(after);
        bool has_more_dots = (strchr(after, '.') != NULL);
        if (!has_more_dots && alen >= 6 && !is_known_short_ext(after)) {
            size_t plen = (size_t)(dot - name) + 1;
            if (plen >= 64) plen = 63;
            memcpy(out, name, plen);
            out[plen] = '\0';
            return;
        }
    }

    /* Otherwise take up to and including the first '-' or '_' (e.g. ae-, agy-, ad_). */
    const char *p = name + (name[0] == '.' ? 1 : 0);
    while (*p && *p != '-' && *p != '_') p++;
    if ((*p == '-' || *p == '_') && p > name) {
        size_t plen = (size_t)(p - name) + 1;
        if (plen >= 64) plen = 63;
        memcpy(out, name, plen);
        out[plen] = '\0';
        return;
    }

    /* Files with plain short extension like foo.txt -> *.txt */
    if (dot && is_known_short_ext(dot + 1)) {
        snprintf(out, 64, "*%.16s", dot);
        return;
    }

    copy_str_bounded(out, 64, "<other>");
}

static int cmp_tmp_prefix_desc(const void *a, const void *b) {
    const tmp_prefix_t *pa = (const tmp_prefix_t *)a;
    const tmp_prefix_t *pb = (const tmp_prefix_t *)b;
    if (pa->count != pb->count) return (pb->count > pa->count) ? 1 : -1;
    return strcmp(pa->prefix, pb->prefix);
}

static void scan_tmp_dir(const char *path, int64_t cutoff_epoch, tmp_dir_summary_t *out) {
    memset(out, 0, sizeof(*out));
    out->path = xstrdup(path);

    int dfd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return;
    DIR *dp = fdopendir(dfd);
    if (!dp) {
        close(dfd);
        return;
    }

    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        const char *name = ent->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
            continue;
        }
        out->total_entries++;
        bool old = false;
        struct stat st;
        if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if ((int64_t)st.st_mtime < cutoff_epoch) {
                old = true;
                out->older_than_12h++;
            }
        }

        char pref[64];
        extract_tmp_prefix(name, pref);

        bool found = false;
        for (size_t i = 0; i < out->groups_len; i++) {
            if (strcmp(out->groups[i].prefix, pref) == 0) {
                out->groups[i].count++;
                if (old) out->groups[i].older_than_12h++;
                found = true;
                break;
            }
        }
        if (!found) {
            if (out->groups_len == out->groups_cap) {
                size_t ncap = out->groups_cap ? out->groups_cap * 2 : 32;
                tmp_prefix_t *ng = realloc(out->groups, ncap * sizeof(*ng));
                if (!ng) continue;
                out->groups = ng;
                out->groups_cap = ncap;
            }
            copy_str_bounded(out->groups[out->groups_len].prefix, sizeof(out->groups[out->groups_len].prefix), pref);
            out->groups[out->groups_len].count = 1;
            out->groups[out->groups_len].older_than_12h = old ? 1 : 0;
            out->groups_len++;
        }
    }
    closedir(dp);

    if (out->groups_len > 1) {
        qsort(out->groups, out->groups_len, sizeof(tmp_prefix_t), cmp_tmp_prefix_desc);
    }
}

static void write_df_entry_json(FILE *f, const char *path) {
    struct statvfs sv;
    uint64_t total = 0, free_b = 0, used = 0, files_total = 0, files_free = 0;
    if (statvfs(path, &sv) == 0) {
        uint64_t frsize = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
        total = (uint64_t)sv.f_blocks * frsize;
        free_b = (uint64_t)sv.f_bavail * frsize;
        used = (sv.f_blocks >= sv.f_bfree)
                   ? (uint64_t)(sv.f_blocks - sv.f_bfree) * frsize
                   : 0ULL;
        files_total = (uint64_t)sv.f_files;
        files_free = sv.f_favail ? (uint64_t)sv.f_favail : (uint64_t)sv.f_ffree;
    }
    fputs("{\"path\":", f);
    json_write_str(f, path);
    fprintf(f,
            ",\"total_bytes\":%" PRIu64
            ",\"free_bytes\":%" PRIu64
            ",\"used_bytes\":%" PRIu64
            ",\"files_total\":%" PRIu64
            ",\"files_free\":%" PRIu64 "}",
            total, free_b, used, files_total, files_free);
}

typedef struct {
    char    *path;
    uint64_t logical_bytes;
    uint64_t allocated_bytes;
    uint64_t sparse_gap_bytes;
} vm_disk_t;

typedef struct {
    vm_disk_t *items;
    size_t     len;
    size_t     cap;
} vm_disk_list_t;

static bool is_vm_disk_name(const char *name) {
    /* Lima names instance disk images "disk", "diffdisk", or "basedisk" without an extension. */
    if (strcmp(name, "disk") == 0 || strcmp(name, "diffdisk") == 0 || strcmp(name, "basedisk") == 0) {
        return true;
    }
    size_t n = strlen(name);
    if (n > 4 && strcasecmp(name + n - 4, ".img") == 0) return true;
    if (n > 4 && strcasecmp(name + n - 4, ".raw") == 0) return true;
    if (n > 6 && strcasecmp(name + n - 6, ".qcow2") == 0) return true;
    return false;
}

static void scan_vm_disks_walk(const char *dir, int depth, int max_depth, vm_disk_list_t *out) {
    int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    if (depth > 0) flags |= O_NOFOLLOW;
    int dfd = open(dir, flags);
    if (dfd < 0) return;

    DIR *dp = fdopendir(dfd);
    if (!dp) {
        close(dfd);
        return;
    }

    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        const char *name = ent->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
            continue;
        }
        struct stat st;
        if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;

        if (S_ISDIR(st.st_mode)) {
            if (depth < max_depth) {
                char *child = path_join_alloc(dir, name);
                if (child) {
                    scan_vm_disks_walk(child, depth + 1, max_depth, out);
                    free(child);
                }
            }
        } else if (S_ISREG(st.st_mode) && is_vm_disk_name(name)) {
            char *fpath = path_join_alloc(dir, name);
            if (!fpath) continue;
            uint64_t logical = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
            uint64_t allocated = (st.st_blocks > 0) ? ((uint64_t)st.st_blocks * 512ULL) : 0ULL;
            uint64_t gap = (logical > allocated) ? (logical - allocated) : 0ULL;

            if (out->len == out->cap) {
                size_t ncap = out->cap ? out->cap * 2 : 8;
                vm_disk_t *ni = realloc(out->items, ncap * sizeof(*ni));
                if (!ni) {
                    free(fpath);
                    continue;
                }
                out->items = ni;
                out->cap = ncap;
            }
            out->items[out->len].path = fpath;
            out->items[out->len].logical_bytes = logical;
            out->items[out->len].allocated_bytes = allocated;
            out->items[out->len].sparse_gap_bytes = gap;
            out->len++;
        }
    }

    closedir(dp);
}

static void write_tmpfs_json(FILE *out) {
    fputc('[', out);
#if defined(__linux__)
    FILE *fp = fopen("/proc/mounts", "r");
    if (fp) {
        char line[4096];
        size_t emitted = 0;
        while (fgets(line, sizeof(line), fp)) {
            char *save = NULL;
            char *dev = strtok_r(line, " \t\r\n", &save);
            char *mp_raw = strtok_r(NULL, " \t\r\n", &save);
            char *fstype = strtok_r(NULL, " \t\r\n", &save);
            (void)dev;
            if (!mp_raw || !fstype || strcmp(fstype, "tmpfs") != 0) continue;

            char mp[PATH_MAX];
            unescape_mount_path(mp_raw, mp, sizeof(mp));

            struct statvfs sv;
            if (statvfs(mp, &sv) != 0) continue;
            uint64_t frsize = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
            uint64_t total = (uint64_t)sv.f_blocks * frsize;
            uint64_t avail = (uint64_t)sv.f_bavail * frsize;
            uint64_t used = (sv.f_blocks >= sv.f_bfree)
                                ? (uint64_t)(sv.f_blocks - sv.f_bfree) * frsize
                                : 0ULL;
            double used_pct = (total > 0) ? ((double)used * 100.0 / (double)total) : 0.0;

            if (emitted > 0) fputc(',', out);
            fputs("{\"mount\":", out);
            json_write_str(out, mp);
            fprintf(out,
                    ",\"total_bytes\":%" PRIu64
                    ",\"used_bytes\":%" PRIu64
                    ",\"avail_bytes\":%" PRIu64
                    ",\"used_pct\":",
                    total, used, avail);
            json_write_double(out, used_pct);
            fputc('}', out);
            emitted++;
        }
        fclose(fp);
    }
#endif
    fputc(']', out);
}

static void write_pnpm_stores_json(FILE *out, const char *home) {
    static const char *const REL_STORES[] = {
        "Library/pnpm/store",
        ".local/share/pnpm/store",
        ".pnpm-store",
    };

    fputc('[', out);
    size_t emitted = 0;
    for (size_t i = 0; i < sizeof(REL_STORES) / sizeof(REL_STORES[0]); i++) {
        char spath[PATH_MAX];
        if (!path_join_buf(spath, sizeof(spath), home, REL_STORES[i])) continue;

        int dfd = open(spath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd < 0) continue;
        DIR *dp = fdopendir(dfd);
        if (!dp) {
            close(dfd);
            continue;
        }

        char **vers = NULL;
        size_t vlen = 0, vcap = 0;
        struct dirent *ent;
        while ((ent = readdir(dp)) != NULL) {
            const char *name = ent->d_name;
            if (name[0] == '.') continue;
            struct stat st;
            if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode)) {
                continue;
            }
            if (vlen == vcap) {
                size_t ncap = vcap ? vcap * 2 : 8;
                char **nv = realloc(vers, ncap * sizeof(*nv));
                if (!nv) break;
                vers = nv;
                vcap = ncap;
            }
            char *copy = xstrdup(name);
            if (copy) vers[vlen++] = copy;
        }
        closedir(dp);

        if (vlen > 1) {
            qsort(vers, vlen, sizeof(char *), cmp_cstr_ptr);
        }

        if (emitted > 0) fputc(',', out);
        fputs("{\"path\":", out);
        json_write_str(out, spath);
        fputs(",\"versions\":[", out);
        for (size_t j = 0; j < vlen; j++) {
            if (j > 0) fputc(',', out);
            json_write_str(out, vers[j]);
            free(vers[j]);
        }
        free(vers);
        fprintf(out, "],\"version_count\":%" PRIu64 ",\"duplicate_versions\":%s}",
                (uint64_t)vlen, vlen > 1 ? "true" : "false");
        emitted++;
    }
    fputc(']', out);
}

static bool path_list_contains(char **list, size_t len, const char *p) {
    for (size_t i = 0; i < len; i++) {
        if (strcmp(list[i], p) == 0) return true;
    }
    return false;
}

static int cmd_fast_audit(int argc, char **argv) {
    uint64_t t0 = monotonic_ns();

    const char *home_env = getenv("HOME");
    char *home = resolve_realpath_or_dup((home_env && home_env[0]) ? home_env : "/");
    if (!home) return 1;

    /* Scan tmp directories (deduplicated via realpath). */
    int64_t cutoff = (int64_t)time(NULL) - (12LL * 3600LL);
    char *tmp_candidates[3];
    size_t n_tmp_cand = 0;
    const char *raw_tmps[3] = { "/tmp",
#if defined(__APPLE__)
                                "/private/tmp",
#else
                                NULL,
#endif
                                NULL };
    char home_tmp[PATH_MAX];
    if (path_join_buf(home_tmp, sizeof(home_tmp), home, "tmp")) {
        raw_tmps[2] = home_tmp;
    }
    for (int i = 0; i < 3; i++) {
        if (!raw_tmps[i]) continue;
        struct stat st;
        if (stat(raw_tmps[i], &st) != 0 || !S_ISDIR(st.st_mode)) continue;
        char *rp = resolve_realpath_or_dup(raw_tmps[i]);
        if (!rp) continue;
        if (!path_list_contains(tmp_candidates, n_tmp_cand, rp)) {
            tmp_candidates[n_tmp_cand++] = rp;
        } else {
            free(rp);
        }
    }

    tmp_dir_summary_t tmp_summaries[3];
    for (size_t i = 0; i < n_tmp_cand; i++) {
        scan_tmp_dir(tmp_candidates[i], cutoff, &tmp_summaries[i]);
    }

    /* Scan VM disk roots: ~/.lima, ~/.colima, and <root>/_data/lima (depth <= 4). */
    size_t max_vm_roots = 2 + (size_t)(argc > 0 ? argc : 0);
    char **vm_roots = calloc(max_vm_roots, sizeof(char *));
    size_t n_vm_roots = 0;

    if (vm_roots) {
        const char *home_vm_rels[2] = { ".lima", ".colima" };
        for (int i = 0; i < 2; i++) {
            char p[PATH_MAX];
            struct stat st;
            if (path_join_buf(p, sizeof(p), home, home_vm_rels[i]) &&
                stat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
                char *rp = resolve_realpath_or_dup(p);
                if (rp) {
                    if (!path_list_contains(vm_roots, n_vm_roots, rp)) {
                        vm_roots[n_vm_roots++] = rp;
                    } else {
                        free(rp);
                    }
                }
            }
        }
        for (int i = 0; i < argc; i++) {
            char p[PATH_MAX];
            struct stat st;
            if (path_join_buf(p, sizeof(p), argv[i], "_data/lima") &&
                stat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
                char *rp = resolve_realpath_or_dup(p);
                if (rp) {
                    if (!path_list_contains(vm_roots, n_vm_roots, rp)) {
                        vm_roots[n_vm_roots++] = rp;
                    } else {
                        free(rp);
                    }
                }
            }
        }
    }

    vm_disk_list_t vm_disks;
    memset(&vm_disks, 0, sizeof(vm_disks));
    for (size_t i = 0; i < n_vm_roots; i++) {
        scan_vm_disks_walk(vm_roots[i], 0, 4, &vm_disks);
    }

    leaked_loop_list_t loops;
    scan_leaked_loops(&loops);

#if defined(__linux__)
    btrfs_info_t *btrfs_arr = NULL;
    size_t n_btrfs = scan_all_btrfs(&btrfs_arr);
#endif

    uint64_t ms = elapsed_ms_since(t0);

    FILE *out = stdout;
    fprintf(out, "{\"elapsed_ms\":%" PRIu64 ",\"os\":", ms);
    json_write_str(out, SISO_OS_NAME);
    fputs(",\"arch\":", out);
    json_write_str(out, SISO_ARCH_NAME);

    fputs(",\"df\":{\"root\":", out);
    write_df_entry_json(out, "/");
    fputs(",\"home\":", out);
    write_df_entry_json(out, home);
    fputc('}', out);

    fputs(",\"tmpfs\":", out);
    write_tmpfs_json(out);

    fputs(",\"leaked_loops\":", out);
    write_leaked_loops_json(out, &loops);

    fputs(",\"btrfs\":[", out);
#if defined(__linux__)
    for (size_t i = 0; i < n_btrfs; i++) {
        if (i > 0) fputc(',', out);
        write_btrfs_info_json(out, &btrfs_arr[i]);
    }
    free(btrfs_arr);
#endif
    fputc(']', out);

    fputs(",\"pnpm_stores\":", out);
    write_pnpm_stores_json(out, home);

    fputs(",\"tmp_summary\":[", out);
    for (size_t i = 0; i < n_tmp_cand; i++) {
        if (i > 0) fputc(',', out);
        const tmp_dir_summary_t *s = &tmp_summaries[i];
        fputs("{\"path\":", out);
        json_write_str(out, s->path);
        fprintf(out, ",\"total_entries\":%" PRIu64 ",\"older_than_12h\":%" PRIu64 ",\"top_prefixes\":[",
                s->total_entries, s->older_than_12h);
        size_t top_n = s->groups_len < 10 ? s->groups_len : 10;
        for (size_t j = 0; j < top_n; j++) {
            if (j > 0) fputc(',', out);
            fputs("{\"prefix\":", out);
            json_write_str(out, s->groups[j].prefix);
            fprintf(out, ",\"count\":%" PRIu64 ",\"older_than_12h\":%" PRIu64 "}",
                    s->groups[j].count, s->groups[j].older_than_12h);
        }
        fputs("]}", out);
    }
    fputc(']', out);

    fputs(",\"vm_disks\":[", out);
    for (size_t i = 0; i < vm_disks.len; i++) {
        if (i > 0) fputc(',', out);
        fputs("{\"path\":", out);
        json_write_str(out, vm_disks.items[i].path);
        fprintf(out,
                ",\"logical_bytes\":%" PRIu64
                ",\"allocated_bytes\":%" PRIu64
                ",\"sparse_gap_bytes\":%" PRIu64 "}",
                vm_disks.items[i].logical_bytes,
                vm_disks.items[i].allocated_bytes,
                vm_disks.items[i].sparse_gap_bytes);
    }
    fputs("]}\n", out);

    leaked_loop_list_free(&loops);
    for (size_t i = 0; i < vm_disks.len; i++) free(vm_disks.items[i].path);
    free(vm_disks.items);
    for (size_t i = 0; i < n_vm_roots; i++) free(vm_roots[i]);
    free(vm_roots);
    for (size_t i = 0; i < n_tmp_cand; i++) {
        free(tmp_summaries[i].path);
        free(tmp_summaries[i].groups);
        free(tmp_candidates[i]);
    }
    free(home);
    return 0;
}

/* =========================================================================
 * Entry point
 * ========================================================================= */

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: siso-disk-native version|walk|git-probe|sqlite-probe|fast-audit [...]\n");
        return 2;
    }
    if (strcmp(argv[1], "version") == 0) {
        return cmd_version();
    }
    if (strcmp(argv[1], "walk") == 0) {
        return cmd_walk(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "git-probe") == 0) {
        return cmd_git_probe(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "sqlite-probe") == 0) {
        return cmd_sqlite_probe(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "fast-audit") == 0) {
        return cmd_fast_audit(argc - 2, argv + 2);
    }
    fprintf(stderr, "unknown subcommand: %s\n", argv[1]);
    return 2;
}
