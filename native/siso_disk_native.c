/*
 * siso_disk_native.c - Fast, zero-dependency, read-only C11 disk telemetry engine (v5).
 *
 * MIT License. Standard POSIX / Linux / macOS system headers only.
 *
 * Subcommands:
 *   version
 *   capacity [--path <dir>] [--cpu-sample-ms N] [--claims-dir <dir>] [--tmpfs <p1> ...]
 *   live-procs [--uid CURRENT|ALL] [--include-fds] [--include-maps] [--map-prefix P ...]
 *              [--include-argv] [--include-unlinked] [--include-browsers]
 *              [--exclude-self-pid PID] [--budget-ms 2500]
 *   tmp-scan --root <dir> [--entries-stdin] [--regen <name> ...] [--allow-pg-sock]
 *            [--strict-orphan] [--check-pid-markers] [--threads 4] [--budget-ms 2500]
 *            [--max-files-per-entry 50000] [--max-loose-files 4000]
 *   fingerprint --path / [--watch <p> ...] [--worktree-root <d> ...] [--root <d> ...]
 *               [--sacred <d> ...] [--threads 4] [--budget-ms 1500]
 *   git-scan [--max-depth N] [--threads 4] [--budget-ms 2500] [--skip-dir <name> ...]
 *            [--include-bare] [--include-loose-count] [--include-activity] <root1> [root2 ...]
 *   git-probe <root1> [root2 ...] [--max-depth N] [--threads N] [--budget-ms N]
 *   walk <root> [--depth N] [--least BYTES] [--same-btrfs-fs] [--threads N]
 *        [--budget-ms N] [--named <path> ...] [--stop-below-free BYTES] [--mem-limit-mib N]
 *   region-sizes [--budget-per-region-ms 450] [--total-budget-ms 8000] [--threads 4] <dir1> ...
 *   sqlite-probe <path1> [path2 ...]
 *   fast-audit [--budget-ms 1500] [root1 ...]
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
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#  include <sched.h>
#  include <sys/ioctl.h>
#  include <sys/sysmacros.h>
#  include <sys/vfs.h>
#elif defined(__APPLE__)
#  include <libproc.h>
#  include <mach/mach.h>
#  include <mach/mach_host.h>
#  include <mach/processor_info.h>
#  include <mach/vm_statistics.h>
#  include <sys/attr.h>
#  include <sys/mount.h>
#  include <sys/param.h>
#  include <sys/proc_info.h>
#  include <sys/sysctl.h>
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

#  ifndef TMPFS_MAGIC
#    define TMPFS_MAGIC 0x01021994U
#  endif

/* Exact kernel ABI for FS_IOC_FIEMAP without external headers. */
#  define SISO_FIEMAP_PAGE_SIZE 64U
#  define SISO_FIEMAP_MAX_PAGES 256U
#  define SISO_FIEMAP_LAST 0x1U
#  define SISO_FIEMAP_SHARED 0x2000U
struct siso_fiemap_extent {
    uint64_t fe_logical;
    uint64_t fe_physical;
    uint64_t fe_length;
    uint64_t fe_reserved64[2];
    uint32_t fe_flags;
    uint32_t fe_reserved[3];
};

struct siso_fiemap_req {
    uint64_t fm_start;
    uint64_t fm_length;
    uint32_t fm_flags;
    uint32_t fm_mapped_extents;
    uint32_t fm_extent_count;
    uint32_t fm_reserved;
    struct siso_fiemap_extent ext[SISO_FIEMAP_PAGE_SIZE];
};

_Static_assert(sizeof(struct siso_fiemap_extent) == 56,
               "fiemap_extent ABI struct must be 56 bytes");
_Static_assert(sizeof(struct siso_fiemap_req) == 32 + 56 * SISO_FIEMAP_PAGE_SIZE,
               "fiemap_req ABI needs a 32-byte header followed by extents");

#  define SISO_FS_IOC_FIEMAP 0xC020660BUL
#  define SISO_FIEMAP_UNMAPPABLE (0x2U | 0x4U | 0x200U)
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

/* Shared CLOCK_MONOTONIC hard deadline helper so no walk or scan can hang past --budget-ms. */
typedef struct {
    uint64_t deadline_ns;
    _Atomic int expired;
} deadline_t;

static inline void deadline_init_ms(deadline_t *dl, uint64_t budget_ms) {
    if (budget_ms == 0) {
        dl->deadline_ns = 0;
    } else {
        dl->deadline_ns = monotonic_ns() + budget_ms * 1000000ULL;
    }
    atomic_store_explicit(&dl->expired, 0, memory_order_relaxed);
}

static inline void deadline_init_abs(deadline_t *dl, uint64_t abs_ns) {
    dl->deadline_ns = abs_ns;
    atomic_store_explicit(&dl->expired, 0, memory_order_relaxed);
}

static inline bool deadline_expired(deadline_t *dl) {
    if (!dl || dl->deadline_ns == 0) return false;
    if (atomic_load_explicit(&dl->expired, memory_order_relaxed) != 0) return true;
    if (monotonic_ns() >= dl->deadline_ns) {
        atomic_store_explicit(&dl->expired, 1, memory_order_relaxed);
        return true;
    }
    return false;
}

static inline bool deadline_tick(deadline_t *dl, uint32_t *iter) {
    if (!dl || dl->deadline_ns == 0) return false;
    if (atomic_load_explicit(&dl->expired, memory_order_relaxed) != 0) return true;
    if (((*iter)++ & 63U) == 0U) {
        if (monotonic_ns() >= dl->deadline_ns) {
            atomic_store_explicit(&dl->expired, 1, memory_order_relaxed);
            return true;
        }
    }
    return false;
}

static void sleep_ms_exact(uint64_t ms) {
    if (ms == 0) return;
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000ULL);
    req.tv_nsec = (long)((ms % 1000ULL) * 1000000ULL);
    struct timespec rem;
    while (nanosleep(&req, &rem) != 0 && errno == EINTR) {
        req = rem;
    }
}

static inline int64_t stat_mtime_ns(const struct stat *st) {
#if defined(__APPLE__)
    return (int64_t)st->st_mtimespec.tv_sec * 1000000000LL + (int64_t)st->st_mtimespec.tv_nsec;
#else
    return (int64_t)st->st_mtim.tv_sec * 1000000000LL + (int64_t)st->st_mtim.tv_nsec;
#endif
}

static inline double stat_mtime_sec(const struct stat *st) {
#if defined(__APPLE__)
    return (double)st->st_mtimespec.tv_sec + (double)st->st_mtimespec.tv_nsec * 1e-9;
#else
    return (double)st->st_mtim.tv_sec + (double)st->st_mtim.tv_nsec * 1e-9;
#endif
}

static inline uint64_t process_rss_bytes(void) {
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0) return 0;
#if defined(__APPLE__)
    return (ru.ru_maxrss > 0) ? (uint64_t)ru.ru_maxrss : 0ULL;
#else
    return (ru.ru_maxrss > 0) ? ((uint64_t)ru.ru_maxrss * 1024ULL) : 0ULL;
#endif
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

static void json_write_double_prec(FILE *f, double v, int prec) {
    if (!isfinite(v)) {
        fputs("0.0", f);
    } else {
        fprintf(f, "%.*f", prec, v);
    }
}

static void json_write_u64_or_null(FILE *f, bool valid, uint64_t v) {
    if (!valid) {
        fputs("null", f);
    } else {
        fprintf(f, "%" PRIu64, v);
    }
}

static void json_write_i64_or_null(FILE *f, bool valid, int64_t v) {
    if (!valid) {
        fputs("null", f);
    } else {
        fprintf(f, "%" PRId64, v);
    }
}

static void json_write_double_or_null(FILE *f, bool valid, double v, int prec) {
    if (!valid || !isfinite(v)) {
        fputs("null", f);
    } else {
        fprintf(f, "%.*f", prec, v);
    }
}

/* =========================================================================
 * Fast open-addressed string hash set (FNV-1a + splitmix64)
 * ========================================================================= */

static inline uint64_t fnv1a_str(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        h ^= (uint64_t)(*p++);
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

typedef struct {
    char    **keys;
    uint64_t *hashes;
    size_t    cap;
    size_t    len;
    size_t    max_cap;
} strset_t;

static void strset_init(strset_t *s, size_t max_cap) {
    memset(s, 0, sizeof(*s));
    s->max_cap = max_cap ? max_cap : (1ULL << 20);
}

static void strset_destroy(strset_t *s) {
    for (size_t i = 0; i < s->cap; i++) {
        free(s->keys[i]);
    }
    free(s->keys);
    free(s->hashes);
    memset(s, 0, sizeof(*s));
}

static bool strset_grow(strset_t *s) {
    size_t ncap = (s->cap == 0) ? 64 : (s->cap * 2);
    if (ncap > s->max_cap) return false;
    char **nk = calloc(ncap, sizeof(char *));
    uint64_t *nh = calloc(ncap, sizeof(uint64_t));
    if (!nk || !nh) {
        free(nk);
        free(nh);
        return false;
    }
    size_t mask = ncap - 1;
    for (size_t i = 0; i < s->cap; i++) {
        if (!s->keys[i]) continue;
        size_t idx = (size_t)s->hashes[i] & mask;
        while (nk[idx] != NULL) {
            idx = (idx + 1) & mask;
        }
        nk[idx] = s->keys[i];
        nh[idx] = s->hashes[i];
    }
    free(s->keys);
    free(s->hashes);
    s->keys = nk;
    s->hashes = nh;
    s->cap = ncap;
    return true;
}

static bool strset_contains(const strset_t *s, const char *str) {
    if (!s || s->len == 0 || !str) return false;
    uint64_t h = fnv1a_str(str);
    size_t mask = s->cap - 1;
    size_t idx = (size_t)h & mask;
    while (s->keys[idx] != NULL) {
        if (s->hashes[idx] == h && strcmp(s->keys[idx], str) == 0) {
            return true;
        }
        idx = (idx + 1) & mask;
    }
    return false;
}

/* Returns true if inserted (new), false if already present or out of capacity. */
static bool strset_insert(strset_t *s, const char *str) {
    if (!str) return false;
    if (s->cap == 0 || (s->len + 1) * 10 >= s->cap * 6) {
        if (!strset_grow(s) && s->cap == 0) return false;
    }
    uint64_t h = fnv1a_str(str);
    size_t mask = s->cap - 1;
    size_t idx = (size_t)h & mask;
    while (s->keys[idx] != NULL) {
        if (s->hashes[idx] == h && strcmp(s->keys[idx], str) == 0) {
            return false;
        }
        idx = (idx + 1) & mask;
    }
    if (s->len + 1 >= s->cap) return false;
    char *copy = xstrdup(str);
    if (!copy) return false;
    s->keys[idx] = copy;
    s->hashes[idx] = h;
    s->len++;
    return true;
}

static int cmp_cstr_ptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static void json_write_strset_sorted(FILE *f, const strset_t *s) {
    fputc('[', f);
    if (s && s->len > 0) {
        const char **arr = malloc(s->len * sizeof(char *));
        if (arr) {
            size_t n = 0;
            for (size_t i = 0; i < s->cap; i++) {
                if (s->keys[i]) arr[n++] = s->keys[i];
            }
            if (n > 1) qsort(arr, n, sizeof(char *), cmp_cstr_ptr);
            for (size_t i = 0; i < n; i++) {
                if (i > 0) fputc(',', f);
                json_write_str(f, arr[i]);
            }
            free(arr);
        }
    }
    fputc(']', f);
}

/* =========================================================================
 * Shared domain helpers: git temp names & sensitive filename parity
 * ========================================================================= */

static bool str_ends_with_ci(const char *s, size_t slen, const char *suf) {
    size_t lsu = strlen(suf);
    if (slen < lsu) return false;
    return strncasecmp(s + slen - lsu, suf, lsu) == 0;
}

static bool str_starts_with_ci(const char *s, const char *pref) {
    return strncasecmp(s, pref, strlen(pref)) == 0;
}

/* Parity with disk_os/reapers.py:git_temp_name */
static bool is_git_temp_name(const char *name, bool in_pack_dir) {
    if (!name || !name[0]) return false;
    if (strncmp(name, "tmp_pack_", 9) == 0 ||
        strncmp(name, "tmp_idx_", 8) == 0 ||
        strncmp(name, "tmp_rev_", 8) == 0 ||
        strncmp(name, "tmp_mtimes_", 11) == 0 ||
        strncmp(name, "tmp_obj_", 8) == 0) {
        return true;
    }
    if (!in_pack_dir || strncmp(name, ".tmp-", 5) != 0) return false;
    const char *p = name + 5;
    if (!isdigit((unsigned char)*p)) return false;
    while (isdigit((unsigned char)*p)) p++;
    if (strncmp(p, "-pack-", 6) != 0) return false;
    p += 6;
    size_t hex_len = 0;
    while (isxdigit((unsigned char)p[hex_len]) && !isupper((unsigned char)p[hex_len])) {
        hex_len++;
    }
    if (hex_len < 40 || hex_len > 64) return false;
    const char *ext = p + hex_len;
    return strcmp(ext, ".pack") == 0 ||
           strcmp(ext, ".idx") == 0 ||
           strcmp(ext, ".rev") == 0 ||
           strcmp(ext, ".bitmap") == 0 ||
           strcmp(ext, ".mtimes") == 0 ||
           strcmp(ext, ".promisor") == 0 ||
           strcmp(ext, ".keep") == 0;
}

/* Parity with disk_os/scanner.py:_is_sensitive_ignored & disk_os/tmpwatch.py:is_sensitive_filename */
static bool is_template_suffix(const char *base, size_t len) {
    return str_ends_with_ci(base, len, ".example") ||
           str_ends_with_ci(base, len, ".sample") ||
           str_ends_with_ci(base, len, ".template") ||
           str_ends_with_ci(base, len, ".schema");
}

static bool is_sensitive_ignored_name(const char *name) {
    if (!name || !name[0]) return false;
    const char *slash = strrchr(name, '/');
    const char *base = slash ? (slash + 1) : name;
    size_t len = strlen(base);
    if (len == 0) return false;
    if (is_template_suffix(base, len)) return false;

    static const char *const EXACT_NAMES[] = {
        ".envrc", ".dev.vars", ".npmrc", ".netrc",
        "id_rsa", "id_ed25519", "credentials.json",
    };
    for (size_t i = 0; i < sizeof(EXACT_NAMES) / sizeof(EXACT_NAMES[0]); i++) {
        if (strcasecmp(base, EXACT_NAMES[i]) == 0) return true;
    }
    if (str_starts_with_ci(base, ".env.") || str_starts_with_ci(base, ".dev.vars.")) {
        return true;
    }
    static const char *const SUFFIXES[] = {
        ".env", ".sqlite", ".sqlite3", ".db", ".duckdb",
        ".pem", ".key", ".p12", ".jks", ".kdbx", ".tfstate",
    };
    for (size_t i = 0; i < sizeof(SUFFIXES) / sizeof(SUFFIXES[0]); i++) {
        if (str_ends_with_ci(base, len, SUFFIXES[i])) return true;
    }
    return false;
}

static bool is_sensitive_filename_strict(const char *name) {
    if (is_sensitive_ignored_name(name)) return true;
    if (!name || !name[0]) return false;
    const char *slash = strrchr(name, '/');
    const char *base = slash ? (slash + 1) : name;
    size_t len = strlen(base);
    if (len == 0 || is_template_suffix(base, len)) return false;
    if (str_starts_with_ci(base, ".env")) return true;
    static const char *const EXTRA_SUFFIXES[] = {
        ".sqlite-wal", ".sqlite-shm", ".sqlite-journal",
        ".sqlite3-wal", ".sqlite3-shm", ".sqlite3-journal",
        ".db-wal", ".db-shm", ".db-journal",
    };
    for (size_t i = 0; i < sizeof(EXTRA_SUFFIXES) / sizeof(EXTRA_SUFFIXES[0]); i++) {
        if (str_ends_with_ci(base, len, EXTRA_SUFFIXES[i])) return true;
    }
    return false;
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
    bool     is_named;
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

    deadline_t dl;
    strset_t   named_set;
    uint64_t   stop_below_free;
    uint64_t   mem_limit_bytes;
    _Atomic uint64_t last_guard_ns;
    _Atomic int space_fell;
    _Atomic int mem_exceeded;
    _Atomic int truncated;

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

static bool walker_should_stop(walker_t *w) {
    if (atomic_load_explicit(&w->dl.expired, memory_order_relaxed) != 0) {
        atomic_store_explicit(&w->truncated, 1, memory_order_relaxed);
        return true;
    }
    if (deadline_expired(&w->dl)) {
        atomic_store_explicit(&w->truncated, 1, memory_order_relaxed);
        return true;
    }
    if (w->stop_below_free > 0 || w->mem_limit_bytes > 0) {
        uint64_t now = monotonic_ns();
        uint64_t prev = atomic_load_explicit(&w->last_guard_ns, memory_order_relaxed);
        if (now >= prev + 250000000ULL &&
            atomic_compare_exchange_strong_explicit(&w->last_guard_ns, &prev, now,
                                                    memory_order_relaxed, memory_order_relaxed)) {
            if (w->stop_below_free > 0) {
                struct statvfs sv;
                if (statvfs(w->root, &sv) == 0) {
                    uint64_t frsize = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
                    uint64_t free_b = (uint64_t)sv.f_bavail * frsize;
                    if (free_b < w->stop_below_free) {
                        atomic_store_explicit(&w->space_fell, 1, memory_order_relaxed);
                        atomic_store_explicit(&w->truncated, 1, memory_order_relaxed);
                        atomic_store_explicit(&w->dl.expired, 1, memory_order_relaxed);
                        return true;
                    }
                }
            }
            if (w->mem_limit_bytes > 0 && process_rss_bytes() > w->mem_limit_bytes) {
                atomic_store_explicit(&w->mem_exceeded, 1, memory_order_relaxed);
                atomic_store_explicit(&w->truncated, 1, memory_order_relaxed);
                atomic_store_explicit(&w->dl.expired, 1, memory_order_relaxed);
                return true;
            }
        }
    }
    return false;
}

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

static uint32_t walker_add_region(walker_t *w, const char *path, int32_t parent_id, int depth, bool is_named) {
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
    r->is_named = is_named;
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
    bool stopped = (atomic_load_explicit(&w->dl.expired, memory_order_relaxed) != 0);
    if (nbatch > 0 && stopped) {
        for (size_t i = 0; i < nbatch; i++) {
            free(batch[i].path);
        }
        nbatch = 0;
    }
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
    if (stopped || nbatch > 1 || (w->queue_len == 0 && w->active_workers == 0)) {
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

    bool is_named = (task->depth > 0 && w->named_set.len > 0 &&
                     strset_contains(&w->named_set, task->path));
    uint32_t cur_rid = ((task->depth > 0 && task->depth <= w->max_depth) || is_named)
                           ? walker_add_region(w, task->path, (int32_t)task->region_id, task->depth, is_named)
                           : task->region_id;

    uint64_t dir_bytes = 0;
    uint64_t dir_files = 0;
    int64_t  dir_mtime = 0;
    int64_t  dir_atime = 0;
    uint32_t iter = 0;

    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        if (deadline_tick(&w->dl, &iter)) {
            atomic_store_explicit(&w->truncated, 1, memory_order_relaxed);
            break;
        }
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

static void apple_build_tcc_skips(char ***paths_out, size_t *len_out) {
    *paths_out = NULL;
    *len_out = 0;
    const char *home_env = getenv("HOME");
    if (!home_env || home_env[0] == '\0') return;
    char *real_home = resolve_realpath_or_dup(home_env);
    if (!real_home) return;

    size_t n = sizeof(MACOS_TCC_DIRS) / sizeof(MACOS_TCC_DIRS[0]);
    bool has_data_alias = (strncmp(real_home, "/Users/", 7) == 0);
    size_t total = n * (has_data_alias ? 2 : 1);
    char **skips = calloc(total, sizeof(char *));
    if (!skips) {
        free(real_home);
        return;
    }
    size_t idx = 0;
    for (size_t i = 0; i < n; i++) {
        char *p = path_join_alloc(real_home, MACOS_TCC_DIRS[i]);
        if (p) skips[idx++] = p;
        if (has_data_alias) {
            char data_home[PATH_MAX];
            if (path_join_buf(data_home, sizeof(data_home), "/System/Volumes/Data", real_home)) {
                char *dp = path_join_alloc(data_home, MACOS_TCC_DIRS[i]);
                if (dp) skips[idx++] = dp;
            }
        }
    }
    *paths_out = skips;
    *len_out = idx;
    free(real_home);
}

static bool apple_tcc_list_matches(char *const *skips, size_t len, const char *path) {
    for (size_t i = 0; i < len; i++) {
        if (strcmp(skips[i], path) == 0) return true;
    }
    return false;
}

static void apple_init_tcc_skips(walker_t *w) {
    apple_build_tcc_skips(&w->skip_paths, &w->skip_len);
}

static bool apple_is_tcc_skipped(const walker_t *w, const char *path) {
    return apple_tcc_list_matches(w->skip_paths, w->skip_len, path);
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

    bool is_named = (task->depth > 0 && w->named_set.len > 0 &&
                     strset_contains(&w->named_set, task->path));
    uint32_t cur_rid = ((task->depth > 0 && task->depth <= w->max_depth) || is_named)
                           ? walker_add_region(w, task->path, (int32_t)task->region_id, task->depth, is_named)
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
    uint32_t iter = 0;

    for (;;) {
        if (deadline_expired(&w->dl)) {
            atomic_store_explicit(&w->truncated, 1, memory_order_relaxed);
            break;
        }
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
            if (deadline_tick(&w->dl, &iter)) {
                atomic_store_explicit(&w->truncated, 1, memory_order_relaxed);
                break;
            }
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
        if (walker_should_stop(w)) {
            free(task.path);
            while (w->queue_len > 0) {
                free(w->queue[--w->queue_len].path);
            }
            if (w->active_workers == 0) {
                pthread_cond_broadcast(&w->queue_cv);
            }
            pthread_mutex_unlock(&w->queue_mu);
            goto done;
        }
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

static int cmd_walk(int argc, char **argv) {
    uint64_t t0 = monotonic_ns();

    const char *raw_root = NULL;
    int depth = 6;
    uint64_t least = 64ULL * 1024ULL * 1024ULL;
    bool same_btrfs_fs = false;
    int threads = 4;
    uint64_t budget_ms = 0;
    uint64_t stop_below_free = 0;
    uint64_t mem_limit_mib = 0;
    strset_t named_set;
    strset_init(&named_set, 1ULL << 16);

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--depth") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v) || v > 64) {
                fprintf(stderr, "invalid --depth\n");
                strset_destroy(&named_set);
                return 2;
            }
            depth = (int)v;
        } else if (strcmp(argv[i], "--least") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &least)) {
                fprintf(stderr, "invalid --least\n");
                strset_destroy(&named_set);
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
                strset_destroy(&named_set);
                return 2;
            }
            threads = (int)v;
        } else if (strcmp(argv[i], "--budget-ms") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &budget_ms)) {
                fprintf(stderr, "invalid --budget-ms\n");
                strset_destroy(&named_set);
                return 2;
            }
        } else if (strcmp(argv[i], "--named") == 0 && i + 1 < argc) {
            char *rp = resolve_realpath_or_dup(argv[++i]);
            if (rp) {
                strset_insert(&named_set, rp);
                free(rp);
            }
        } else if (strcmp(argv[i], "--stop-below-free") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &stop_below_free)) {
                fprintf(stderr, "invalid --stop-below-free\n");
                strset_destroy(&named_set);
                return 2;
            }
        } else if (strcmp(argv[i], "--mem-limit-mib") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &mem_limit_mib)) {
                fprintf(stderr, "invalid --mem-limit-mib\n");
                strset_destroy(&named_set);
                return 2;
            }
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "unknown walk option: %s\n", argv[i]);
            strset_destroy(&named_set);
            return 2;
        } else if (!raw_root) {
            raw_root = argv[i];
        } else {
            fprintf(stderr, "unexpected argument: %s\n", argv[i]);
            strset_destroy(&named_set);
            return 2;
        }
    }

    if (!raw_root) {
        fprintf(stderr, "usage: siso-disk-native walk <root> [--depth N] [--least BYTES] [--same-btrfs-fs] [--threads N] [--budget-ms N] [--named PATH] [--stop-below-free BYTES] [--mem-limit-mib N]\n");
        strset_destroy(&named_set);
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
        strset_destroy(&named_set);
        return 1;
    }

    int root_fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) {
        fprintf(stderr, "cannot open root %s: %s\n", root, strerror(errno));
        free(root);
        strset_destroy(&named_set);
        return 1;
    }

    struct stat root_st;
    if (fstat(root_fd, &root_st) != 0) {
        fprintf(stderr, "fstat root failed: %s\n", strerror(errno));
        close(root_fd);
        free(root);
        strset_destroy(&named_set);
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
    deadline_init_ms(&w.dl, budget_ms);
    w.named_set = named_set;
    w.stop_below_free = stop_below_free;
    w.mem_limit_bytes = mem_limit_mib * 1024ULL * 1024ULL;
    atomic_store_explicit(&w.last_guard_ns, 0, memory_order_relaxed);
    atomic_store_explicit(&w.space_fell, 0, memory_order_relaxed);
    atomic_store_explicit(&w.mem_exceeded, 0, memory_order_relaxed);
    atomic_store_explicit(&w.truncated, 0, memory_order_relaxed);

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

    /* Immediate pre-check for --stop-below-free before starting walk. */
    if (w.stop_below_free > 0 && df_free < w.stop_below_free) {
        atomic_store_explicit(&w.space_fell, 1, memory_order_relaxed);
        atomic_store_explicit(&w.truncated, 1, memory_order_relaxed);
        atomic_store_explicit(&w.dl.expired, 1, memory_order_relaxed);
    }

    /* Seed root region + root walk task. */
    uint32_t root_rid = walker_add_region(&w, w.root, -1, 0, true);
    if (atomic_load_explicit(&w.dl.expired, memory_order_relaxed) == 0) {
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
    }

    /* Fold regions smaller than --least deepest-first into their parent region (preserving --named). */
    region_sort_item_t *order = calloc(w.regions_len, sizeof(*order));
    if (order && w.regions_len > 0) {
        for (size_t i = 0; i < w.regions_len; i++) {
            order[i].regions = w.regions;
            order[i].id = (uint32_t)i;
        }
        qsort(order, w.regions_len, sizeof(*order), cmp_region_deepest_first);

        for (size_t i = 0; i < w.regions_len; i++) {
            region_t *r = &w.regions[order[i].id];
            if (!r->active || r->parent_id < 0 || r->is_named) continue;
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
    bool is_trunc = (atomic_load_explicit(&w.truncated, memory_order_relaxed) != 0);
    bool is_space_fell = (atomic_load_explicit(&w.space_fell, memory_order_relaxed) != 0);
    bool is_mem_exceeded = (atomic_load_explicit(&w.mem_exceeded, memory_order_relaxed) != 0);

    FILE *out = stdout;
    fputs("{\"root\":", out);
    json_write_str(out, w.root);
    fprintf(out,
            ",\"total_bytes\":%" PRIu64
            ",\"total_physical_bytes\":%" PRIu64
            ",\"total_files\":%" PRIu64
            ",\"elapsed_ms\":%" PRIu64
            ",\"truncated\":%s"
            ",\"space_fell\":%s"
            ",\"mem_limit_exceeded\":%s",
            total_bytes, total_bytes, total_files, ms,
            is_trunc ? "true" : "false",
            is_space_fell ? "true" : "false",
            is_mem_exceeded ? "true" : "false");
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
    strset_destroy(&w.named_set);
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
    return is_space_fell ? 28 : 0;
}

/* =========================================================================
 * Subcommand 3: git-scan & git-probe (parallel zero-subprocess repo prober)
 * ========================================================================= */

typedef struct {
    char    *common_dir;
    pthread_mutex_t init_mu;
    bool     initialized;
    char    *remote_url;
    char    *gc_auto;
    char    *maintenance_auto;
    char    *packed_refs;
    size_t   packed_refs_len;
    strset_t remote_oids;
    uint64_t pack_count;
    uint64_t pack_bytes;
    uint64_t tmp_pack_count;
    uint64_t tmp_pack_bytes;
    bool     has_loose_count;
    uint64_t loose_object_count;
} git_common_cache_t;

typedef struct {
    char    *path;
    char    *git_dir;
    char    *common_dir;
    bool     is_worktree;
    bool     is_bare;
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
    bool     has_loose_count;
    uint64_t loose_object_count;
    bool     has_activity;
    int64_t  activity_mtime_ns;
    char     activity_source[32];
} git_repo_info_t;

typedef struct {
    char *path;
    int   depth;
} git_task_t;

typedef struct {
    git_common_cache_t **commons;
    size_t               commons_len;
    size_t               commons_cap;
    pthread_mutex_t      commons_mu;

    git_repo_info_t     *repos;
    size_t               repos_len;
    size_t               repos_cap;
    pthread_mutex_t      repos_mu;

    git_task_t          *queue;
    size_t               queue_len;
    size_t               queue_cap;
    size_t               active_workers;
    pthread_mutex_t      queue_mu;
    pthread_cond_t       queue_cv;

    seen128_t            visited_dirs;
    strset_t             extra_skips;
    deadline_t           dl;
    _Atomic int          truncated;

    int                  max_depth;
    int                  num_threads;
    bool                 include_bare;
    bool                 include_loose_count;
    bool                 include_activity;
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

static void str_to_lower_bounded(const char *in, char *out, size_t out_sz) {
    if (out_sz == 0) return;
    size_t i = 0;
    for (; in[i] && i + 1 < out_sz; i++) {
        out[i] = (char)tolower((unsigned char)in[i]);
    }
    out[i] = '\0';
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

static void collect_loose_remote_oids(const char *dir, int depth, strset_t *oids,
                                      deadline_t *dl, uint32_t *iter) {
    if (depth > 16 || deadline_expired(dl)) return;
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return;
    DIR *dp = fdopendir(dfd);
    if (!dp) {
        close(dfd);
        return;
    }
    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        if (deadline_tick(dl, iter)) break;
        const char *n = ent->d_name;
        if (n[0] == '.' && (n[1] == '\0' || (n[1] == '.' && n[2] == '\0'))) continue;
        struct stat st;
        if (fstatat(dfd, n, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            char *sub = path_join_alloc(dir, n);
            if (sub) {
                collect_loose_remote_oids(sub, depth + 1, oids, dl, iter);
                free(sub);
            }
        } else if (S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= 512) {
            int rfd = openat(dfd, n, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (rfd >= 0) {
                char buf[128];
                ssize_t nr = read(rfd, buf, sizeof(buf) - 1);
                close(rfd);
                if (nr > 0) {
                    buf[nr] = '\0';
                    char *nl = strchr(buf, '\n');
                    if (nl) *nl = '\0';
                    trim_inplace(buf);
                    if (is_hex_sha(buf)) {
                        char low[68];
                        str_to_lower_bounded(buf, low, sizeof(low));
                        strset_insert(oids, low);
                    }
                }
            }
        }
    }
    closedir(dp);
}

static void collect_packed_remote_oids(const char *packed_refs, strset_t *oids) {
    if (!packed_refs) return;
    const char *p = packed_refs;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        while (llen > 0 && (p[llen - 1] == '\r' || p[llen - 1] == ' ')) llen--;
        if (llen > 54 && p[0] != '#' && p[0] != '^') {
            const char *sp = memchr(p, ' ', llen);
            if (sp) {
                size_t sha_len = (size_t)(sp - p);
                const char *rstart = sp + 1;
                size_t cur_rlen = llen - sha_len - 1;
                if ((sha_len == 40 || sha_len == 64) &&
                    cur_rlen > 13 &&
                    memcmp(rstart, "refs/remotes/", 13) == 0) {
                    char sha[68];
                    memcpy(sha, p, sha_len);
                    sha[sha_len] = '\0';
                    if (is_hex_sha(sha)) {
                        char low[68];
                        str_to_lower_bounded(sha, low, sizeof(low));
                        strset_insert(oids, low);
                    }
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
}

static uint64_t count_loose_objects(const char *common_dir, deadline_t *dl, bool *truncated_out) {
    char obj_dir[PATH_MAX];
    if (!path_join_buf(obj_dir, sizeof(obj_dir), common_dir, "objects")) return 0;
    int ofd = open(obj_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (ofd < 0) return 0;
    DIR *odp = fdopendir(ofd);
    if (!odp) {
        close(ofd);
        return 0;
    }
    uint64_t total = 0;
    uint32_t iter = 0;
    struct dirent *ent;
    while ((ent = readdir(odp)) != NULL) {
        if (deadline_tick(dl, &iter)) {
            if (truncated_out) *truncated_out = true;
            break;
        }
        const char *n = ent->d_name;
        if (strlen(n) != 2 || !isxdigit((unsigned char)n[0]) || !isxdigit((unsigned char)n[1])) {
            continue;
        }
        int sfd = openat(ofd, n, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (sfd < 0) continue;
        DIR *sdp = fdopendir(sfd);
        if (!sdp) {
            close(sfd);
            continue;
        }
        struct dirent *sent;
        while ((sent = readdir(sdp)) != NULL) {
            if (deadline_tick(dl, &iter)) {
                if (truncated_out) *truncated_out = true;
                break;
            }
            const char *sn = sent->d_name;
            if (sn[0] == '.' && (sn[1] == '\0' || (sn[1] == '.' && sn[2] == '\0'))) continue;
            total++;
        }
        closedir(sdp);
    }
    closedir(odp);
    return total;
}

static git_common_cache_t *git_get_common(git_prober_t *gp, const char *common_dir) {
    git_common_cache_t *c = NULL;
    pthread_mutex_lock(&gp->commons_mu);
    for (size_t i = 0; i < gp->commons_len; i++) {
        if (strcmp(gp->commons[i]->common_dir, common_dir) == 0) {
            c = gp->commons[i];
            break;
        }
    }
    if (!c) {
        if (gp->commons_len == gp->commons_cap) {
            size_t ncap = gp->commons_cap ? gp->commons_cap * 2 : 16;
            git_common_cache_t **nc = realloc(gp->commons, ncap * sizeof(*nc));
            if (!nc) {
                pthread_mutex_unlock(&gp->commons_mu);
                return NULL;
            }
            gp->commons = nc;
            gp->commons_cap = ncap;
        }
        c = calloc(1, sizeof(*c));
        if (!c) {
            pthread_mutex_unlock(&gp->commons_mu);
            return NULL;
        }
        c->common_dir = xstrdup(common_dir);
        pthread_mutex_init(&c->init_mu, NULL);
        strset_init(&c->remote_oids, 1ULL << 18);
        gp->commons[gp->commons_len++] = c;
    }
    pthread_mutex_unlock(&gp->commons_mu);

    pthread_mutex_lock(&c->init_mu);
    if (!c->initialized) {
        char pbuf[PATH_MAX];
        if (path_join_buf(pbuf, sizeof(pbuf), common_dir, "config")) {
            parse_git_config(pbuf, &c->remote_url, &c->gc_auto, &c->maintenance_auto);
        }
        if (path_join_buf(pbuf, sizeof(pbuf), common_dir, "packed-refs")) {
            c->packed_refs = read_file_alloc_bounded(pbuf, 16 * 1024 * 1024, &c->packed_refs_len);
            collect_packed_remote_oids(c->packed_refs, &c->remote_oids);
        }
        if (path_join_buf(pbuf, sizeof(pbuf), common_dir, "refs/remotes")) {
            uint32_t iter = 0;
            collect_loose_remote_oids(pbuf, 0, &c->remote_oids, &gp->dl, &iter);
        }
        if (path_join_buf(pbuf, sizeof(pbuf), common_dir, "objects/pack")) {
            int pfd = open(pbuf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (pfd >= 0) {
                DIR *dp = fdopendir(pfd);
                if (dp) {
                    struct dirent *ent;
                    while ((ent = readdir(dp)) != NULL) {
                        const char *n = ent->d_name;
                        if (n[0] == '.' && (n[1] == '\0' || (n[1] == '.' && n[2] == '\0'))) continue;
                        bool is_tmp = is_git_temp_name(n, true);
                        bool is_pack = !is_tmp && has_suffix(n, ".pack");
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
        if (gp->include_loose_count) {
            bool trunc = false;
            c->loose_object_count = count_loose_objects(common_dir, &gp->dl, &trunc);
            c->has_loose_count = true;
            if (trunc) atomic_store_explicit(&gp->truncated, 1, memory_order_relaxed);
        }
        c->initialized = true;
    }
    pthread_mutex_unlock(&c->init_mu);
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

static bool ref_rel_is_safe(const char *ref_rel) {
    if (!ref_rel || strncmp(ref_rel, "refs/", 5) != 0) return false;
    const char *p = ref_rel;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (len == 2 && p[0] == '.' && p[1] == '.') return false;
        if (!slash) break;
        p = slash + 1;
    }
    return true;
}

/* INV-26 worktree-scoped activity mtime (NEVER reads shared packed-refs/FETCH_HEAD/ORIG_HEAD). */
static void compute_worktree_activity(const char *repo_path, const char *git_dir,
                                      const char *common_dir, const char *head_ref,
                                      int64_t *mtime_ns_out, char source_out[32]) {
    int64_t newest = 0;
    copy_str_bounded(source_out, 32, "worktree-root");

    struct stat st;
    if (lstat(repo_path, &st) == 0) {
        newest = stat_mtime_ns(&st);
    }

    char pbuf[PATH_MAX];
    if (path_join_buf(pbuf, sizeof(pbuf), git_dir, "index") && lstat(pbuf, &st) == 0) {
        int64_t m = stat_mtime_ns(&st);
        if (m > newest) { newest = m; copy_str_bounded(source_out, 32, "index"); }
    }
    if (path_join_buf(pbuf, sizeof(pbuf), git_dir, "HEAD") && lstat(pbuf, &st) == 0) {
        int64_t m = stat_mtime_ns(&st);
        if (m > newest) { newest = m; copy_str_bounded(source_out, 32, "head-file"); }
    }
    if (path_join_buf(pbuf, sizeof(pbuf), git_dir, "logs/HEAD") && lstat(pbuf, &st) == 0) {
        int64_t m = stat_mtime_ns(&st);
        if (m > newest) { newest = m; copy_str_bounded(source_out, 32, "reflog-head"); }
    }
    if (head_ref && ref_rel_is_safe(head_ref)) {
        char log_rel[PATH_MAX];
        if (path_join_buf(log_rel, sizeof(log_rel), "logs", head_ref) &&
            path_join_buf(pbuf, sizeof(pbuf), common_dir, log_rel) &&
            lstat(pbuf, &st) == 0) {
            int64_t m = stat_mtime_ns(&st);
            if (m > newest) { newest = m; copy_str_bounded(source_out, 32, "reflog-branch"); }
        }
        if (path_join_buf(pbuf, sizeof(pbuf), common_dir, head_ref) &&
            lstat(pbuf, &st) == 0) {
            int64_t m = stat_mtime_ns(&st);
            if (m > newest) { newest = m; copy_str_bounded(source_out, 32, "loose-ref"); }
        }
    }
    *mtime_ns_out = newest;
}

static bool is_bare_git_dir_fd(int dfd, const char *dir_path) {
    const char *slash = strrchr(dir_path, '/');
    const char *base = slash ? (slash + 1) : dir_path;
    if (strcmp(base, ".git") == 0) return false;

    struct stat st;
    if (fstatat(dfd, "HEAD", &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode)) return false;
    if (fstatat(dfd, "config", &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode)) return false;
    if (fstatat(dfd, "objects", &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode)) return false;
    if (fstatat(dfd, "refs", &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode)) return false;

    int cfd = openat(dfd, "config", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (cfd < 0) return false;
    char buf[8192];
    ssize_t n = read(cfd, buf, sizeof(buf) - 1);
    close(cfd);
    if (n <= 0) return false;
    buf[n] = '\0';

    char *p = buf;
    while (*p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        char *line = p;
        p = nl ? (nl + 1) : (p + strlen(p));
        trim_inplace(line);
        if (strncasecmp(line, "bare", 4) == 0) {
            char *q = line + 4;
            while (*q && isspace((unsigned char)*q)) q++;
            if (*q == '=') {
                q++;
                while (*q && isspace((unsigned char)*q)) q++;
                if (strncasecmp(q, "true", 4) == 0) {
                    char after = q[4];
                    if (after == '\0' || isspace((unsigned char)after) || after == '#' || after == ';') {
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

static void probe_single_git_repo(git_prober_t *gp, const char *repo_path,
                                  const struct stat *dotgit_st, bool is_bare) {
    char *git_dir = NULL;
    char *common_dir = NULL;
    bool is_worktree = false;

    if (is_bare) {
        git_dir = resolve_realpath_or_dup(repo_path);
        common_dir = xstrdup(git_dir);
        is_worktree = false;
    } else {
        char dotgit[PATH_MAX];
        if (!path_join_buf(dotgit, sizeof(dotgit), repo_path, ".git")) return;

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
    }

    if (!git_dir || !common_dir) {
        free(git_dir);
        free(common_dir);
        return;
    }

    git_common_cache_t *c = git_get_common(gp, common_dir);

    git_repo_info_t info;
    memset(&info, 0, sizeof(info));
    info.path = xstrdup(repo_path);
    info.git_dir = git_dir;
    info.common_dir = common_dir;
    info.is_worktree = is_worktree;
    info.is_bare = is_bare;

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
            info.head_ref = xstrdup(ref);
            if (strncmp(ref, "refs/heads/", 11) == 0) {
                info.branch = xstrdup(ref + 11);
            } else {
                info.branch = xstrdup(ref);
            }
            info.detached = false;
            (void)resolve_git_ref(git_dir, c, ref, info.head_sha, 0);
        } else if (is_hex_sha(head_buf)) {
            info.detached = true;
            copy_str_bounded(info.head_sha, sizeof(info.head_sha), head_buf);
        }
    }

    if (c) {
        if (c->remote_url) info.remote_url = xstrdup(c->remote_url);
        if (c->gc_auto) info.gc_auto = xstrdup(c->gc_auto);
        if (c->maintenance_auto) info.maintenance_auto = xstrdup(c->maintenance_auto);
        info.pack_count = c->pack_count;
        info.pack_bytes = c->pack_bytes;
        info.tmp_pack_count = c->tmp_pack_count;
        info.tmp_pack_bytes = c->tmp_pack_bytes;
        info.has_loose_count = c->has_loose_count;
        info.loose_object_count = c->loose_object_count;
    }

    if (!info.detached && info.branch && info.branch[0] != '\0') {
        char rem_ref[PATH_MAX];
        if (path_join_buf(rem_ref, sizeof(rem_ref), "refs/remotes/origin", info.branch)) {
            (void)resolve_git_ref(git_dir, c, rem_ref, info.remote_head_sha, 0);
        }
    }
    if (info.head_sha[0] != '\0') {
        if (info.remote_head_sha[0] != '\0' &&
            strcasecmp(info.head_sha, info.remote_head_sha) == 0) {
            info.head_pushed_hint = true;
        } else if (c) {
            char low[68];
            str_to_lower_bounded(info.head_sha, low, sizeof(low));
            if (strset_contains(&c->remote_oids, low)) {
                info.head_pushed_hint = true;
            }
        }
    }

    char idx_path[PATH_MAX];
    struct stat ist;
    if (path_join_buf(idx_path, sizeof(idx_path), git_dir, "index") &&
        lstat(idx_path, &ist) == 0) {
        info.index_mtime = (int64_t)ist.st_mtime;
    }

    if (gp->include_activity) {
        compute_worktree_activity(repo_path, git_dir, common_dir, info.head_ref,
                                  &info.activity_mtime_ns, info.activity_source);
        info.has_activity = true;
    }

    pthread_mutex_lock(&gp->repos_mu);
    if (gp->repos_len == gp->repos_cap) {
        size_t ncap = gp->repos_cap ? gp->repos_cap * 2 : 32;
        git_repo_info_t *nr = realloc(gp->repos, ncap * sizeof(*nr));
        if (!nr) {
            pthread_mutex_unlock(&gp->repos_mu);
            free(info.path);
            free(info.git_dir);
            free(info.common_dir);
            free(info.branch);
            free(info.head_ref);
            free(info.remote_url);
            free(info.gc_auto);
            free(info.maintenance_auto);
            return;
        }
        gp->repos = nr;
        gp->repos_cap = ncap;
    }
    gp->repos[gp->repos_len++] = info;
    pthread_mutex_unlock(&gp->repos_mu);
}

static bool git_scan_skip_dir_name(const git_prober_t *gp, const char *name) {
    static const char *const DEFAULT_SKIPS[] = {
        ".git", "node_modules", ".next", "dist", "target", "__pycache__", ".venv",
        ".cache", ".local", ".pnpm-store", ".npm", ".bun", ".cargo", ".rustup",
        ".yarn", ".Trash", "Library", "Caches", ".claude", ".codex", "agent-tmp",
        "go-build", ".siso-quarantine", "tmp", ".tmp",
    };
    for (size_t i = 0; i < sizeof(DEFAULT_SKIPS) / sizeof(DEFAULT_SKIPS[0]); i++) {
        if (strcmp(name, DEFAULT_SKIPS[i]) == 0) return true;
    }
    if (gp->extra_skips.len > 0 && strset_contains(&gp->extra_skips, name)) return true;
    return false;
}

static void git_push_batch_and_finish(git_prober_t *gp, git_task_t *batch, size_t nbatch, bool dec_active) {
    pthread_mutex_lock(&gp->queue_mu);
    bool stopped = (atomic_load_explicit(&gp->dl.expired, memory_order_relaxed) != 0);
    if (nbatch > 0 && stopped) {
        for (size_t i = 0; i < nbatch; i++) free(batch[i].path);
        nbatch = 0;
    }
    if (nbatch > 0) {
        if (gp->queue_len + nbatch > gp->queue_cap) {
            size_t ncap = gp->queue_cap ? gp->queue_cap * 2 : 128;
            while (ncap < gp->queue_len + nbatch) ncap *= 2;
            git_task_t *nq = realloc(gp->queue, ncap * sizeof(*nq));
            if (nq) {
                gp->queue = nq;
                gp->queue_cap = ncap;
            }
        }
        if (gp->queue_len + nbatch <= gp->queue_cap) {
            for (size_t i = nbatch; i > 0; i--) {
                gp->queue[gp->queue_len++] = batch[i - 1];
            }
        } else {
            for (size_t i = 0; i < nbatch; i++) free(batch[i].path);
        }
    }
    if (dec_active && gp->active_workers > 0) {
        gp->active_workers--;
    }
    if (stopped || nbatch > 1 || (gp->queue_len == 0 && gp->active_workers == 0)) {
        pthread_cond_broadcast(&gp->queue_cv);
    } else if (nbatch == 1) {
        pthread_cond_signal(&gp->queue_cv);
    }
    pthread_mutex_unlock(&gp->queue_mu);
}

static void git_scan_one_dir(git_prober_t *gp, const git_task_t *task,
                             git_task_t **children_out, size_t *nchildren_out, size_t *cap_out) {
    int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    if (task->depth > 0) flags |= O_NOFOLLOW;
    int dfd = open(task->path, flags);
    if (dfd < 0) return;

    struct stat dst;
    if (fstat(dfd, &dst) != 0 ||
        !seen128_first(&gp->visited_dirs, (uint64_t)dst.st_dev, (uint64_t)dst.st_ino)) {
        close(dfd);
        return;
    }

    struct stat gst;
    if (fstatat(dfd, ".git", &gst, AT_SYMLINK_NOFOLLOW) == 0 &&
        (S_ISDIR(gst.st_mode) || S_ISREG(gst.st_mode))) {
        close(dfd);
        probe_single_git_repo(gp, task->path, &gst, false);
        return;
    }

    if (gp->include_bare && is_bare_git_dir_fd(dfd, task->path)) {
        close(dfd);
        probe_single_git_repo(gp, task->path, NULL, true);
        return;
    }

    if (task->depth >= gp->max_depth) {
        close(dfd);
        return;
    }

    DIR *dp = fdopendir(dfd);
    if (!dp) {
        close(dfd);
        return;
    }

    uint32_t iter = 0;
    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        if (deadline_tick(&gp->dl, &iter)) {
            atomic_store_explicit(&gp->truncated, 1, memory_order_relaxed);
            break;
        }
        const char *name = ent->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
            continue;
        }
        if (git_scan_skip_dir_name(gp, name)) continue;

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

        char *child = path_join_alloc(task->path, name);
        if (!child) continue;
        if (*nchildren_out == *cap_out) {
            size_t ncap = *cap_out ? (*cap_out * 2) : 32;
            git_task_t *nc = realloc(*children_out, ncap * sizeof(*nc));
            if (!nc) {
                free(child);
                continue;
            }
            *children_out = nc;
            *cap_out = ncap;
        }
        (*children_out)[*nchildren_out].path = child;
        (*children_out)[*nchildren_out].depth = task->depth + 1;
        (*nchildren_out)++;
    }

    closedir(dp);
}

static void *git_scan_worker_main(void *arg) {
    git_prober_t *gp = (git_prober_t *)arg;
    git_task_t *children = NULL;
    size_t children_cap = 0;

    for (;;) {
        pthread_mutex_lock(&gp->queue_mu);
        while (gp->queue_len == 0) {
            if (gp->active_workers == 0) {
                pthread_mutex_unlock(&gp->queue_mu);
                goto done;
            }
            pthread_cond_wait(&gp->queue_cv, &gp->queue_mu);
        }
        git_task_t task = gp->queue[--gp->queue_len];
        if (deadline_expired(&gp->dl)) {
            atomic_store_explicit(&gp->truncated, 1, memory_order_relaxed);
            free(task.path);
            while (gp->queue_len > 0) free(gp->queue[--gp->queue_len].path);
            if (gp->active_workers == 0) pthread_cond_broadcast(&gp->queue_cv);
            pthread_mutex_unlock(&gp->queue_mu);
            goto done;
        }
        gp->active_workers++;
        pthread_mutex_unlock(&gp->queue_mu);

        size_t nchildren = 0;
        git_scan_one_dir(gp, &task, &children, &nchildren, &children_cap);
        free(task.path);
        git_push_batch_and_finish(gp, children, nchildren, true);
    }

done:
    free(children);
    return NULL;
}

static int cmp_path_len_asc(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    size_t la = strlen(sa);
    size_t lb = strlen(sb);
    if (la != lb) return (la < lb) ? -1 : 1;
    return strcmp(sa, sb);
}

static int cmp_git_repo_path(const void *a, const void *b) {
    const git_repo_info_t *ra = (const git_repo_info_t *)a;
    const git_repo_info_t *rb = (const git_repo_info_t *)b;
    return strcmp(ra->path ? ra->path : "", rb->path ? rb->path : "");
}

/* Ancestor-deduplicate resolved roots: returns count kept in roots[]. */
static size_t dedup_ancestor_roots(char **roots, size_t nroots) {
    if (nroots <= 1) return nroots;
    qsort(roots, nroots, sizeof(char *), cmp_path_len_asc);
    size_t kept = 0;
    for (size_t i = 0; i < nroots; i++) {
        bool covered = false;
        for (size_t j = 0; j < kept; j++) {
            size_t plen = strlen(roots[j]);
            if (strcmp(roots[i], roots[j]) == 0 ||
                (strncmp(roots[i], roots[j], plen) == 0 &&
                 (roots[j][plen - 1] == '/' || roots[i][plen] == '/'))) {
                covered = true;
                break;
            }
        }
        if (covered) {
            free(roots[i]);
        } else {
            roots[kept++] = roots[i];
        }
    }
    return kept;
}

static void write_git_repo_json(FILE *out, const git_repo_info_t *r, bool v5_fields) {
    fputs("{\"path\":", out);
    json_write_str(out, r->path);
    fputs(",\"git_dir\":", out);
    json_write_str(out, r->git_dir);
    fputs(",\"common_dir\":", out);
    json_write_str(out, r->common_dir);
    fprintf(out, ",\"is_worktree\":%s", r->is_worktree ? "true" : "false");
    if (v5_fields) {
        fprintf(out, ",\"is_bare\":%s", r->is_bare ? "true" : "false");
    }
    fprintf(out, ",\"detached\":%s", r->detached ? "true" : "false");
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
            ",\"tmp_pack_bytes\":%" PRIu64,
            r->index_mtime, r->pack_count, r->pack_bytes,
            r->tmp_pack_count, r->tmp_pack_bytes);
    if (v5_fields) {
        fputs(",\"loose_object_count\":", out);
        json_write_u64_or_null(out, r->has_loose_count, r->loose_object_count);
        fputs(",\"activity_mtime_ns\":", out);
        json_write_i64_or_null(out, r->has_activity, r->activity_mtime_ns);
        fputs(",\"activity_source\":", out);
        json_write_str_or_null(out, r->has_activity ? r->activity_source : NULL);
    }
    fputc('}', out);
}

static int run_git_scan_common(int argc, char **argv, bool wrap_object) {
    uint64_t t0 = monotonic_ns();
    int max_depth = 3;
    int threads = 4;
    uint64_t budget_ms = 2500;
    bool include_bare = false;
    bool include_loose_count = false;
    bool include_activity = false;
    strset_t extra_skips;
    strset_init(&extra_skips, 1024);

    char **roots = calloc((size_t)(argc > 0 ? argc : 1), sizeof(char *));
    if (!roots) {
        strset_destroy(&extra_skips);
        return 1;
    }
    size_t nroots = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--max-depth") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v) || v > 32) {
                fprintf(stderr, "invalid --max-depth\n");
                goto bad_arg;
            }
            max_depth = (int)v;
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v) || v < 1 || v > 32) {
                fprintf(stderr, "invalid --threads\n");
                goto bad_arg;
            }
            threads = (int)v;
        } else if (strcmp(argv[i], "--budget-ms") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &budget_ms)) {
                fprintf(stderr, "invalid --budget-ms\n");
                goto bad_arg;
            }
        } else if (strcmp(argv[i], "--skip-dir") == 0 && i + 1 < argc) {
            strset_insert(&extra_skips, argv[++i]);
        } else if (strcmp(argv[i], "--include-bare") == 0) {
            include_bare = true;
        } else if (strcmp(argv[i], "--include-loose-count") == 0) {
            include_loose_count = true;
        } else if (strcmp(argv[i], "--include-activity") == 0) {
            include_activity = true;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "unknown git option: %s\n", argv[i]);
            goto bad_arg;
        } else {
            char *rp = resolve_realpath_or_dup(argv[i]);
            if (rp) roots[nroots++] = rp;
        }
    }

    nroots = dedup_ancestor_roots(roots, nroots);

    git_prober_t gp;
    memset(&gp, 0, sizeof(gp));
    gp.max_depth = max_depth;
    gp.num_threads = threads;
    gp.include_bare = include_bare;
    gp.include_loose_count = include_loose_count;
    gp.include_activity = include_activity;
    gp.extra_skips = extra_skips;
    deadline_init_ms(&gp.dl, budget_ms);
    atomic_store_explicit(&gp.truncated, 0, memory_order_relaxed);
    seen128_init(&gp.visited_dirs);
    pthread_mutex_init(&gp.commons_mu, NULL);
    pthread_mutex_init(&gp.repos_mu, NULL);
    pthread_mutex_init(&gp.queue_mu, NULL);
    pthread_cond_init(&gp.queue_cv, NULL);

    if (nroots > 0) {
        git_task_t *init_tasks = calloc(nroots, sizeof(*init_tasks));
        size_t ninit = 0;
        if (init_tasks) {
            for (size_t i = 0; i < nroots; i++) {
                init_tasks[ninit].path = roots[i];
                init_tasks[ninit].depth = 0;
                roots[i] = NULL;
                ninit++;
            }
            git_push_batch_and_finish(&gp, init_tasks, ninit, false);
            free(init_tasks);
        }

        if (gp.num_threads <= 1) {
            git_scan_worker_main(&gp);
        } else {
            pthread_t *tids = calloc((size_t)gp.num_threads, sizeof(pthread_t));
            if (!tids) {
                git_scan_worker_main(&gp);
            } else {
                int spawned = 0;
                for (int i = 0; i < gp.num_threads; i++) {
                    if (pthread_create(&tids[spawned], NULL, git_scan_worker_main, &gp) == 0) {
                        spawned++;
                    }
                }
                if (spawned == 0) {
                    git_scan_worker_main(&gp);
                } else {
                    for (int i = 0; i < spawned; i++) pthread_join(tids[i], NULL);
                }
                free(tids);
            }
        }
    }

    if (gp.repos_len > 1) {
        qsort(gp.repos, gp.repos_len, sizeof(git_repo_info_t), cmp_git_repo_path);
    }

    FILE *out = stdout;
    if (wrap_object) {
        uint64_t ms = elapsed_ms_since(t0);
        bool trunc = (atomic_load_explicit(&gp.truncated, memory_order_relaxed) != 0);
        fprintf(out, "{\"elapsed_ms\":%" PRIu64 ",\"truncated\":%s,\"repos\":[",
                ms, trunc ? "true" : "false");
    } else {
        fputc('[', out);
    }
    for (size_t i = 0; i < gp.repos_len; i++) {
        if (i > 0) fputc(',', out);
        write_git_repo_json(out, &gp.repos[i], wrap_object);
    }
    if (wrap_object) {
        fputs("]}\n", out);
    } else {
        fputs("]\n", out);
    }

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
        free(gp.commons[i]->common_dir);
        free(gp.commons[i]->remote_url);
        free(gp.commons[i]->gc_auto);
        free(gp.commons[i]->maintenance_auto);
        free(gp.commons[i]->packed_refs);
        strset_destroy(&gp.commons[i]->remote_oids);
        pthread_mutex_destroy(&gp.commons[i]->init_mu);
        free(gp.commons[i]);
    }
    free(gp.commons);
    free(gp.queue);
    seen128_destroy(&gp.visited_dirs);
    strset_destroy(&gp.extra_skips);
    pthread_mutex_destroy(&gp.commons_mu);
    pthread_mutex_destroy(&gp.repos_mu);
    pthread_mutex_destroy(&gp.queue_mu);
    pthread_cond_destroy(&gp.queue_cv);
    for (size_t i = 0; i < nroots; i++) free(roots[i]);
    free(roots);
    return 0;

bad_arg:
    for (size_t i = 0; i < nroots; i++) free(roots[i]);
    free(roots);
    strset_destroy(&extra_skips);
    return 2;
}

static int cmd_git_probe(int argc, char **argv) {
    return run_git_scan_common(argc, argv, false);
}

static int cmd_git_scan(int argc, char **argv) {
    return run_git_scan_common(argc, argv, true);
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
 * Subcommand 5: capacity (single-shot disk, RAM, swap, cgroup, CPU, tmpfs, claims)
 * ========================================================================= */

typedef struct {
    char key[48];
    char msg[192];
} probe_err_t;

typedef struct {
    probe_err_t items[16];
    size_t len;
} probe_err_list_t;

static void probe_err_add(probe_err_list_t *list, const char *key, const char *msg) {
    if (!list || list->len >= 16) return;
    for (size_t i = 0; i < list->len; i++) {
        if (strcmp(list->items[i].key, key) == 0) return;
    }
    copy_str_bounded(list->items[list->len].key, sizeof(list->items[list->len].key), key);
    copy_str_bounded(list->items[list->len].msg, sizeof(list->items[list->len].msg), msg);
    list->len++;
}

typedef struct {
    bool     has_mem_total;
    uint64_t mem_total_bytes;
    bool     has_mem_avail;
    uint64_t mem_avail_bytes;
    bool     has_host_total;
    uint64_t host_mem_total_bytes;
    bool     has_host_avail;
    uint64_t host_mem_avail_bytes;
    bool     has_cg_limit;
    uint64_t cgroup_limit_bytes;
    bool     has_cg_headroom;
    uint64_t cgroup_headroom_bytes;
    bool     has_shared_mem;
    uint64_t shared_mem_total_bytes;
    uint64_t shared_mem_avail_bytes;
    bool     has_swap_total;
    uint64_t swap_total_bytes;
    bool     has_swap_used;
    uint64_t swap_used_bytes;
    bool     has_swap_on_disk;
    uint64_t swap_on_disk_bytes;
    bool     has_zram_orig;
    uint64_t zram_orig_bytes;
    bool     has_zram_compr;
    uint64_t zram_compr_bytes;
    bool     has_psi_mem;
    double   psi_mem_avg10;
    bool     has_psi_io;
    double   psi_io_avg10;
    bool     has_memorystatus;
    uint64_t memorystatus_level;
    bool     has_pressure_level;
    uint64_t pressure_level;
    char     mem_source[48];
    char     status[16];
    probe_err_list_t errors;
} cap_memory_t;

typedef struct {
    bool   sampled;
    uint64_t sample_ms;
    bool   has_cores_total;
    double cores_total;
    bool   has_cores_idle;
    double cores_idle;
    bool   has_fast_cores;
    double fast_cores;
    bool   has_fast_idle;
    double fast_idle;
    bool   has_slow_cores;
    double slow_cores;
    bool   has_slow_idle;
    double slow_idle;
    bool   has_load_1m;
    double load_1m;
    char   error[192];
} cap_cpu_t;

typedef struct {
    bool     present;
    uint64_t batches;
    uint64_t jobs;
    uint64_t disk_bytes;
    uint64_t ram_bytes;
    uint64_t floor_bytes;
    uint64_t millicores;
    char     error[192];
} cap_claims_t;

typedef struct {
    char     path[PATH_MAX];
    char     fstype[32];
    uint64_t total_bytes;
    uint64_t used_bytes;
    uint64_t avail_bytes;
    double   used_pct;
    bool     has_inodes_pct;
    double   inodes_used_pct;
} cap_tmpfs_entry_t;

static inline uint64_t read_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
}

static bool probe_swap_summary(uint64_t *total_out, uint64_t *used_out, double *pct_out) {
    *total_out = 0;
    *used_out = 0;
    *pct_out = 0.0;
#if defined(__linux__)
    FILE *fp = fopen("/proc/meminfo", "r");
    if (!fp) return false;
    uint64_t total = 0, free_b = 0;
    bool got_total = false, got_free = false;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long val = 0;
        if (sscanf(line, "SwapTotal: %llu kB", &val) == 1) {
            total = (uint64_t)val * 1024ULL;
            got_total = true;
        } else if (sscanf(line, "SwapFree: %llu kB", &val) == 1) {
            free_b = (uint64_t)val * 1024ULL;
            got_free = true;
        }
    }
    fclose(fp);
    if (!got_total) return false;
    uint64_t used = (got_free && free_b <= total) ? (total - free_b) : 0ULL;
    *total_out = total;
    *used_out = used;
    *pct_out = (total > 0) ? ((double)used * 100.0 / (double)total) : 0.0;
    return true;
#elif defined(__APPLE__)
    struct xsw_usage xsw;
    memset(&xsw, 0, sizeof(xsw));
    size_t sz = sizeof(xsw);
    if (sysctlbyname("vm.swapusage", &xsw, &sz, NULL, 0) != 0) return false;
    *total_out = (uint64_t)xsw.xsu_total;
    *used_out = (uint64_t)xsw.xsu_used;
    *pct_out = (xsw.xsu_total > 0) ? ((double)xsw.xsu_used * 100.0 / (double)xsw.xsu_total) : 0.0;
    return true;
#else
    return false;
#endif
}

#if defined(__linux__)
static bool linux_cgroup_v2_path(char out_path[PATH_MAX], bool *has_v2_out) {
    *has_v2_out = false;
    struct stat st;
    bool v2_mounted = (stat("/sys/fs/cgroup/cgroup.controllers", &st) == 0);
    char buf[4096];
    ssize_t n = read_file_small("/proc/self/cgroup", buf, sizeof(buf));
    if (n <= 0) {
        if (v2_mounted) return false;
        return true;
    }
    char *p = buf;
    while (*p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        if (strncmp(p, "0::", 3) == 0) {
            char *rel = p + 3;
            trim_inplace(rel);
            if (rel[0] != '/') return false;
            /* Reject any ".." segment. */
            const char *q = rel;
            while (*q) {
                const char *sl = strchr(q, '/');
                size_t len = sl ? (size_t)(sl - q) : strlen(q);
                if (len == 2 && q[0] == '.' && q[1] == '.') return false;
                if (!sl) break;
                q = sl + 1;
            }
            if (strcmp(rel, "/") == 0) {
                copy_str_bounded(out_path, PATH_MAX, "/sys/fs/cgroup");
            } else {
                if (!path_join_buf(out_path, PATH_MAX, "/sys/fs/cgroup", rel + 1)) return false;
            }
            *has_v2_out = true;
            return true;
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (v2_mounted) return false;
    return true;
}

static bool linux_cgroup_read_setting(const char *group_dir, const char *name,
                                      char *buf, size_t cap, bool *is_max_out) {
    *is_max_out = false;
    char pbuf[PATH_MAX];
    if (!path_join_buf(pbuf, sizeof(pbuf), group_dir, name)) return false;
    int fd = open(pbuf, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            struct stat st;
            if (stat(group_dir, &st) == 0 && S_ISDIR(st.st_mode)) {
                *is_max_out = true;
                return true;
            }
        }
        return false;
    }
    size_t got = 0;
    while (got + 1 < cap) {
        ssize_t n = read(fd, buf + got, cap - 1 - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    buf[got] = '\0';
    trim_inplace(buf);
    if (strcmp(buf, "max") == 0) *is_max_out = true;
    return true;
}

static bool linux_cgroup_stat_field(const char *group_dir, const char *stat_file,
                                    const char *field, uint64_t *val_out) {
    *val_out = 0;
    char pbuf[PATH_MAX];
    if (!path_join_buf(pbuf, sizeof(pbuf), group_dir, stat_file)) return false;
    FILE *fp = fopen(pbuf, "r");
    if (!fp) return false;
    size_t flen = strlen(field);
    char line[256];
    bool found = false;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, field, flen) == 0 && line[flen] == ' ') {
            char *vstr = line + flen + 1;
            trim_inplace(vstr);
            if (parse_u64_arg(vstr, val_out)) {
                found = true;
                break;
            }
        }
    }
    fclose(fp);
    return found;
}

static void probe_linux_memory(cap_memory_t *m) {
    FILE *fp = fopen("/proc/meminfo", "r");
    uint64_t swap_free = 0;
    bool has_swap_free = false;
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            unsigned long long v = 0;
            if (sscanf(line, "MemTotal: %llu kB", &v) == 1 && v > 0) {
                m->has_host_total = true;
                m->host_mem_total_bytes = (uint64_t)v * 1024ULL;
            } else if (sscanf(line, "MemAvailable: %llu kB", &v) == 1) {
                m->has_host_avail = true;
                m->host_mem_avail_bytes = (uint64_t)v * 1024ULL;
            } else if (sscanf(line, "SwapTotal: %llu kB", &v) == 1) {
                m->has_swap_total = true;
                m->swap_total_bytes = (uint64_t)v * 1024ULL;
            } else if (sscanf(line, "SwapFree: %llu kB", &v) == 1) {
                has_swap_free = true;
                swap_free = (uint64_t)v * 1024ULL;
            }
        }
        fclose(fp);
    } else {
        probe_err_add(&m->errors, "meminfo", strerror(errno));
    }

    if (!m->has_host_total || (m->has_host_avail && m->host_mem_avail_bytes > m->host_mem_total_bytes)) {
        m->has_host_avail = false;
    }
    if (m->has_swap_total && has_swap_free && swap_free <= m->swap_total_bytes) {
        m->has_swap_used = true;
        m->swap_used_bytes = m->swap_total_bytes - swap_free;
    }

    /* Cgroup v2 memory limits (walk innermost to root). */
    char cg_cur[PATH_MAX];
    bool has_v2 = false;
    bool cg_ok = linux_cgroup_v2_path(cg_cur, &has_v2);
    if (!cg_ok) {
        probe_err_add(&m->errors, "cgroup", "unresolved cgroup v2 membership");
    } else if (has_v2) {
        char walk[PATH_MAX];
        copy_str_bounded(walk, sizeof(walk), cg_cur);
        for (int guard = 0; guard < 64; guard++) {
            char max_buf[64];
            bool is_max = false;
            if (!linux_cgroup_read_setting(walk, "memory.max", max_buf, sizeof(max_buf), &is_max)) {
                cg_ok = false;
                probe_err_add(&m->errors, "cgroup", "unreadable memory.max");
                break;
            }
            if (!is_max) {
                uint64_t limit = 0, current = 0;
                char cur_buf[64];
                bool cur_max = false;
                if (!parse_u64_arg(max_buf, &limit) ||
                    !linux_cgroup_read_setting(walk, "memory.current", cur_buf, sizeof(cur_buf), &cur_max) ||
                    !parse_u64_arg(cur_buf, &current)) {
                    cg_ok = false;
                    probe_err_add(&m->errors, "cgroup", "incomplete cgroup memory counters");
                    break;
                }
                uint64_t inactive_file = 0;
                (void)linux_cgroup_stat_field(walk, "memory.stat", "inactive_file", &inactive_file);
                uint64_t spare = 0;
                if (current >= limit) {
                    uint64_t over = current - limit;
                    spare = (inactive_file > over) ? (inactive_file - over) : 0ULL;
                } else {
                    uint64_t diff = limit - current;
                    spare = (inactive_file > limit - diff) ? limit : (diff + inactive_file);
                }
                if (spare > limit) spare = limit;

                if (!m->has_cg_limit || limit < m->cgroup_limit_bytes) {
                    m->has_cg_limit = true;
                    m->cgroup_limit_bytes = limit;
                }
                if (!m->has_cg_headroom || spare < m->cgroup_headroom_bytes) {
                    m->has_cg_headroom = true;
                    m->cgroup_headroom_bytes = spare;
                }
                /* Outermost limited group wins for shared_mem_* (loop runs innermost -> root). */
                m->has_shared_mem = true;
                m->shared_mem_total_bytes = limit;
                m->shared_mem_avail_bytes = spare;
            }
            if (strcmp(walk, "/sys/fs/cgroup") == 0) break;
            char *sl = strrchr(walk, '/');
            if (!sl || sl <= walk) break;
            *sl = '\0';
            if (strlen(walk) < strlen("/sys/fs/cgroup")) break;
        }
    }

    if (m->has_host_total) {
        m->has_mem_total = true;
        m->mem_total_bytes = (m->has_cg_limit && m->cgroup_limit_bytes < m->host_mem_total_bytes)
                                 ? m->cgroup_limit_bytes
                                 : m->host_mem_total_bytes;
    }
    if (cg_ok && m->has_host_avail) {
        m->has_mem_avail = true;
        m->mem_avail_bytes = (m->has_cg_headroom && m->cgroup_headroom_bytes < m->host_mem_avail_bytes)
                                 ? m->cgroup_headroom_bytes
                                 : m->host_mem_avail_bytes;
        copy_str_bounded(m->mem_source, sizeof(m->mem_source),
                         m->has_cg_limit ? "memavailable_cgroup_v2" : "memavailable");
    }

    /* zram0 mm_stat */
    char zbuf[256];
    if (read_file_small("/sys/block/zram0/mm_stat", zbuf, sizeof(zbuf)) > 0) {
        unsigned long long zorig = 0, zcompr = 0;
        int matched = sscanf(zbuf, "%llu %llu", &zorig, &zcompr);
        if (matched >= 1) {
            m->has_zram_orig = true;
            m->zram_orig_bytes = (uint64_t)zorig;
        }
        if (matched >= 2) {
            m->has_zram_compr = true;
            m->zram_compr_bytes = (uint64_t)zcompr;
        }
    }

    /* /proc/swaps (disk-backed swap excluding /dev/zramN) */
    FILE *sfp = fopen("/proc/swaps", "r");
    if (sfp) {
        char line[512];
        if (fgets(line, sizeof(line), sfp)) {
            char c0[32], c1[32], c2[32], c3[32];
            if (sscanf(line, "%31s %31s %31s %31s", c0, c1, c2, c3) == 4 &&
                strcmp(c0, "Filename") == 0 && strcmp(c1, "Type") == 0 &&
                strcmp(c2, "Size") == 0 && strcmp(c3, "Used") == 0) {
                uint64_t disk_swap = 0;
                bool ok = true;
                while (fgets(line, sizeof(line), sfp)) {
                    char dev[256], typ[64];
                    unsigned long long sz_kb = 0, used_kb = 0;
                    if (sscanf(line, "%255s %63s %llu %llu", dev, typ, &sz_kb, &used_kb) != 4) {
                        ok = false;
                        break;
                    }
                    bool is_zram = (strncmp(dev, "/dev/zram", 9) == 0 && isdigit((unsigned char)dev[9]));
                    if (is_zram) {
                        for (const char *q = dev + 9; *q; q++) {
                            if (!isdigit((unsigned char)*q)) { is_zram = false; break; }
                        }
                    }
                    if (!is_zram) {
                        disk_swap += (uint64_t)used_kb * 1024ULL;
                    }
                }
                if (ok) {
                    m->has_swap_on_disk = true;
                    m->swap_on_disk_bytes = disk_swap;
                }
            }
        }
        fclose(sfp);
    }

    /* PSI memory & io avg10 */
    const char *psi_paths[2] = { "/proc/pressure/memory", "/proc/pressure/io" };
    for (int i = 0; i < 2; i++) {
        char pbuf[512];
        if (read_file_small(psi_paths[i], pbuf, sizeof(pbuf)) > 0) {
            const char *some = strstr(pbuf, "some ");
            if (some) {
                const char *a10 = strstr(some, "avg10=");
                if (a10) {
                    double val = 0.0;
                    if (sscanf(a10 + 6, "%lf", &val) == 1 && isfinite(val) && val >= 0.0 && val <= 100.0) {
                        if (i == 0) { m->has_psi_mem = true; m->psi_mem_avg10 = val; }
                        else { m->has_psi_io = true; m->psi_io_avg10 = val; }
                    }
                }
            }
        }
    }
}

typedef struct {
    uint64_t idle;
    uint64_t total;
} cpu_tick_row_t;

static size_t linux_read_cpu_ticks(cpu_tick_row_t *rows, size_t max_rows) {
    cpu_set_t aff;
    CPU_ZERO(&aff);
    bool has_aff = (sched_getaffinity(0, sizeof(aff), &aff) == 0);

    FILE *fp = fopen("/proc/stat", "r");
    if (!fp) return 0;
    size_t n = 0;
    char line[512];
    while (fgets(line, sizeof(line), fp) && n < max_rows) {
        if (strncmp(line, "cpu", 3) != 0 || !isdigit((unsigned char)line[3])) continue;
        char *end = NULL;
        unsigned long cid = strtoul(line + 3, &end, 10);
        if (!end || *end != ' ') continue;
        if (has_aff && cid < CPU_SETSIZE && !CPU_ISSET((int)cid, &aff)) continue;
        unsigned long long v[8] = {0};
        int got = sscanf(end + 1, "%llu %llu %llu %llu %llu %llu %llu %llu",
                         &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]);
        if (got < 4) continue;
        uint64_t idle = (uint64_t)v[3] + (got >= 5 ? (uint64_t)v[4] : 0ULL);
        uint64_t total = 0;
        for (int i = 0; i < got && i < 8; i++) total += (uint64_t)v[i];
        rows[n].idle = idle;
        rows[n].total = total;
        n++;
    }
    fclose(fp);
    return n;
}

typedef struct {
    double   quota_cores;
    uint64_t usage_usec;
} cg_cpu_limit_t;

static size_t linux_read_cgroup_cpu(cg_cpu_limit_t *out, size_t max_out, bool *ok_out) {
    *ok_out = true;
    char cg_cur[PATH_MAX];
    bool has_v2 = false;
    if (!linux_cgroup_v2_path(cg_cur, &has_v2)) {
        *ok_out = false;
        return 0;
    }
    if (!has_v2) return 0;
    size_t n = 0;
    char walk[PATH_MAX];
    copy_str_bounded(walk, sizeof(walk), cg_cur);
    for (int guard = 0; guard < 64 && n < max_out; guard++) {
        char buf[128];
        bool is_max = false;
        if (!linux_cgroup_read_setting(walk, "cpu.max", buf, sizeof(buf), &is_max)) {
            *ok_out = false;
            return 0;
        }
        if (!is_max && strncmp(buf, "max ", 4) != 0 && strcmp(buf, "max") != 0) {
            unsigned long long quota = 0, period = 0;
            uint64_t used = 0;
            if (sscanf(buf, "%llu %llu", &quota, &period) != 2 || period == 0 ||
                !linux_cgroup_stat_field(walk, "cpu.stat", "usage_usec", &used)) {
                *ok_out = false;
                return 0;
            }
            out[n].quota_cores = (double)quota / (double)period;
            out[n].usage_usec = used;
            n++;
        }
        if (strcmp(walk, "/sys/fs/cgroup") == 0) break;
        char *sl = strrchr(walk, '/');
        if (!sl || sl <= walk) break;
        *sl = '\0';
        if (strlen(walk) < strlen("/sys/fs/cgroup")) break;
    }
    return n;
}

static void probe_linux_cpu(uint64_t sample_ms, cap_cpu_t *c) {
    c->sample_ms = sample_ms;
    double lavg[1];
    if (getloadavg(lavg, 1) == 1) {
        c->has_load_1m = true;
        c->load_1m = lavg[0];
    }

    cpu_tick_row_t before[1024];
    cg_cpu_limit_t cg_before[16];
    bool cg_ok = true;
    size_t n_cg = linux_read_cgroup_cpu(cg_before, 16, &cg_ok);
    if (!cg_ok) {
        copy_str_bounded(c->error, sizeof(c->error), "incomplete cgroup cpu counters");
        return;
    }
    size_t nb = linux_read_cpu_ticks(before, 1024);
    if (nb == 0) {
        copy_str_bounded(c->error, sizeof(c->error), "no processor counters");
        return;
    }

    if (sample_ms == 0) {
        int64_t total_milli = (int64_t)nb * 1000LL;
        for (size_t i = 0; i < n_cg; i++) {
            int64_t qm = (int64_t)(cg_before[i].quota_cores * 1000.0);
            if (qm < total_milli) total_milli = qm;
        }
        c->has_cores_total = true;
        c->cores_total = (double)total_milli / 1000.0;
        c->sampled = false;
        return;
    }

    uint64_t t0 = monotonic_ns();
    sleep_ms_exact(sample_ms);
    cpu_tick_row_t after[1024];
    size_t na = linux_read_cpu_ticks(after, 1024);
    uint64_t t1 = monotonic_ns();
    double elapsed_s = (t1 > t0) ? ((double)(t1 - t0) * 1e-9) : ((double)sample_ms * 1e-3);
    if (elapsed_s <= 0.0) elapsed_s = 0.001;

    if (na != nb) {
        copy_str_bounded(c->error, sizeof(c->error), "processor count changed");
        return;
    }

    int64_t idle_milli = 0;
    bool any_moved = false;
    for (size_t i = 0; i < nb; i++) {
        uint64_t di = (after[i].idle >= before[i].idle) ? (after[i].idle - before[i].idle) : 0ULL;
        uint64_t dt = (after[i].total >= before[i].total) ? (after[i].total - before[i].total) : 0ULL;
        if (dt > 0) {
            any_moved = true;
            idle_milli += (int64_t)((di * 1000ULL) / dt);
        }
    }
    if (!any_moved) {
        copy_str_bounded(c->error, sizeof(c->error), "processor counters did not move");
        return;
    }

    int64_t total_milli = (int64_t)nb * 1000LL;
    if (n_cg > 0) {
        cg_cpu_limit_t cg_after[16];
        bool cg_ok2 = true;
        size_t n_cg2 = linux_read_cgroup_cpu(cg_after, 16, &cg_ok2);
        if (!cg_ok2 || n_cg2 != n_cg) {
            copy_str_bounded(c->error, sizeof(c->error), "cgroup quota changed");
            return;
        }
        for (size_t i = 0; i < n_cg; i++) {
            int64_t qm = (int64_t)(cg_before[i].quota_cores * 1000.0);
            if (qm < total_milli) total_milli = qm;
            uint64_t du = (cg_after[i].usage_usec >= cg_before[i].usage_usec)
                              ? (cg_after[i].usage_usec - cg_before[i].usage_usec)
                              : 0ULL;
            double spare_cores = cg_before[i].quota_cores - ((double)du * 1e-6) / elapsed_s;
            int64_t spare_milli = (spare_cores > 0.0) ? (int64_t)(spare_cores * 1000.0) : 0;
            if (spare_milli < idle_milli) idle_milli = spare_milli;
        }
    }
    if (idle_milli > total_milli) idle_milli = total_milli;
    c->sampled = true;
    c->has_cores_total = true;
    c->cores_total = (double)total_milli / 1000.0;
    c->has_cores_idle = true;
    c->cores_idle = (double)idle_milli / 1000.0;
}

static size_t probe_linux_tmpfs_entries(const char *const *paths, size_t npaths,
                                        cap_tmpfs_entry_t *out, size_t max_out) {
    uint64_t seen_devs[64];
    size_t n_seen = 0;
    size_t n = 0;

    if (npaths > 0) {
        for (size_t i = 0; i < npaths && n < max_out; i++) {
            struct stat st;
            if (stat(paths[i], &st) != 0) continue;
            bool dup = false;
            for (size_t j = 0; j < n_seen; j++) {
                if (seen_devs[j] == (uint64_t)st.st_dev) { dup = true; break; }
            }
            if (dup) continue;
            struct statfs sfs;
            if (statfs(paths[i], &sfs) != 0 || (uint64_t)sfs.f_type != TMPFS_MAGIC) continue;
            struct statvfs sv;
            if (statvfs(paths[i], &sv) != 0) continue;
            if (n_seen < 64) seen_devs[n_seen++] = (uint64_t)st.st_dev;

            uint64_t frsize = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
            uint64_t total = (uint64_t)sv.f_blocks * frsize;
            uint64_t avail = (uint64_t)sv.f_bavail * frsize;
            uint64_t used = (sv.f_blocks >= sv.f_bfree)
                                ? (uint64_t)(sv.f_blocks - sv.f_bfree) * frsize
                                : 0ULL;
            cap_tmpfs_entry_t *e = &out[n++];
            memset(e, 0, sizeof(*e));
            copy_str_bounded(e->path, sizeof(e->path), paths[i]);
            copy_str_bounded(e->fstype, sizeof(e->fstype), "tmpfs");
            e->total_bytes = total;
            e->used_bytes = used;
            e->avail_bytes = avail;
            e->used_pct = (total > 0) ? ((double)used * 100.0 / (double)total) : 0.0;
            if (sv.f_files > 0) {
                e->has_inodes_pct = true;
                uint64_t in_used = (sv.f_files >= sv.f_ffree) ? (uint64_t)(sv.f_files - sv.f_ffree) : 0ULL;
                e->inodes_used_pct = (double)in_used * 100.0 / (double)sv.f_files;
            }
        }
        return n;
    }

    FILE *fp = fopen("/proc/mounts", "r");
    if (!fp) return 0;
    char line[4096];
    while (fgets(line, sizeof(line), fp) && n < max_out) {
        char *save = NULL;
        char *dev = strtok_r(line, " \t\r\n", &save);
        char *mp_raw = strtok_r(NULL, " \t\r\n", &save);
        char *fstype = strtok_r(NULL, " \t\r\n", &save);
        (void)dev;
        if (!mp_raw || !fstype || strcmp(fstype, "tmpfs") != 0) continue;
        char mp[PATH_MAX];
        unescape_mount_path(mp_raw, mp, sizeof(mp));
        struct stat st;
        if (stat(mp, &st) != 0) continue;
        bool dup = false;
        for (size_t j = 0; j < n_seen; j++) {
            if (seen_devs[j] == (uint64_t)st.st_dev) { dup = true; break; }
        }
        if (dup) continue;
        struct statvfs sv;
        if (statvfs(mp, &sv) != 0) continue;
        if (n_seen < 64) seen_devs[n_seen++] = (uint64_t)st.st_dev;

        uint64_t frsize = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
        uint64_t total = (uint64_t)sv.f_blocks * frsize;
        uint64_t avail = (uint64_t)sv.f_bavail * frsize;
        uint64_t used = (sv.f_blocks >= sv.f_bfree)
                            ? (uint64_t)(sv.f_blocks - sv.f_bfree) * frsize
                            : 0ULL;
        cap_tmpfs_entry_t *e = &out[n++];
        memset(e, 0, sizeof(*e));
        copy_str_bounded(e->path, sizeof(e->path), mp);
        copy_str_bounded(e->fstype, sizeof(e->fstype), "tmpfs");
        e->total_bytes = total;
        e->used_bytes = used;
        e->avail_bytes = avail;
        e->used_pct = (total > 0) ? ((double)used * 100.0 / (double)total) : 0.0;
        if (sv.f_files > 0) {
            e->has_inodes_pct = true;
            uint64_t in_used = (sv.f_files >= sv.f_ffree) ? (uint64_t)(sv.f_files - sv.f_ffree) : 0ULL;
            e->inodes_used_pct = (double)in_used * 100.0 / (double)sv.f_files;
        }
    }
    fclose(fp);
    return n;
}
#endif

#if defined(__APPLE__)
static void probe_darwin_memory(cap_memory_t *m) {
    uint64_t memsize = 0;
    size_t sz = sizeof(memsize);
    if (sysctlbyname("hw.memsize", &memsize, &sz, NULL, 0) == 0 && memsize > 0) {
        m->has_mem_total = true;
        m->mem_total_bytes = memsize;
    } else {
        probe_err_add(&m->errors, "sysctl", "missing or invalid hw.memsize");
    }

    int pagesize = 0;
    sz = sizeof(pagesize);
    if (sysctlbyname("hw.pagesize", &pagesize, &sz, NULL, 0) != 0 || pagesize <= 0) {
        pagesize = (int)getpagesize();
    }

    int ms_level = -1;
    sz = sizeof(ms_level);
    if (sysctlbyname("kern.memorystatus_level", &ms_level, &sz, NULL, 0) == 0 &&
        ms_level >= 0 && ms_level <= 100) {
        m->has_memorystatus = true;
        m->memorystatus_level = (uint64_t)ms_level;
    }

    int p_level = 0;
    sz = sizeof(p_level);
    if (sysctlbyname("kern.memorystatus_vm_pressure_level", &p_level, &sz, NULL, 0) == 0 &&
        (p_level == 1 || p_level == 2 || p_level == 4)) {
        m->has_pressure_level = true;
        m->pressure_level = (uint64_t)p_level;
    }

    mach_port_t host = mach_host_self();
    vm_statistics64_data_t vmstat;
    memset(&vmstat, 0, sizeof(vmstat));
    mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
    if (host_statistics64(host, HOST_VM_INFO64, (host_info64_t)&vmstat, &count) == KERN_SUCCESS &&
        m->has_mem_total &&
        (pagesize == 4096 || pagesize == 8192 || pagesize == 16384 || pagesize == 65536)) {
        uint64_t avail = ((uint64_t)vmstat.free_count + (uint64_t)vmstat.inactive_count) * (uint64_t)pagesize;
        if (avail <= m->mem_total_bytes) {
            m->has_mem_avail = true;
            m->mem_avail_bytes = avail;
            copy_str_bounded(m->mem_source, sizeof(m->mem_source), "vm_stat_free_inactive");
        }
    } else {
        probe_err_add(&m->errors, "vm_stat", "host_statistics64 failed");
    }
    mach_port_deallocate(mach_task_self(), host);

    struct xsw_usage xsw;
    memset(&xsw, 0, sizeof(xsw));
    sz = sizeof(xsw);
    if (sysctlbyname("vm.swapusage", &xsw, &sz, NULL, 0) == 0) {
        m->has_swap_total = true;
        m->swap_total_bytes = (uint64_t)xsw.xsu_total;
        m->has_swap_used = true;
        m->swap_used_bytes = (uint64_t)xsw.xsu_used;
    } else {
        probe_err_add(&m->errors, "sysctl", "missing or invalid vm.swapusage");
    }

    int vfd = open("/System/Volumes/VM", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (vfd >= 0) {
        DIR *dp = fdopendir(vfd);
        if (dp) {
            uint64_t total_swapfile = 0;
            struct dirent *ent;
            while ((ent = readdir(dp)) != NULL) {
                if (strncmp(ent->d_name, "swapfile", 8) != 0) continue;
                struct stat st;
                if (fstatat(vfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
                    total_swapfile += (st.st_blocks > 0) ? ((uint64_t)st.st_blocks * 512ULL) : 0ULL;
                }
            }
            closedir(dp);
            m->has_swap_on_disk = true;
            m->swap_on_disk_bytes = total_swapfile;
        } else {
            close(vfd);
            probe_err_add(&m->errors, "swapfiles", strerror(errno));
        }
    } else {
        probe_err_add(&m->errors, "swapfiles", strerror(errno));
    }
}

typedef struct {
    uint32_t states[4];
} darwin_cpu_ticks_t;

static size_t darwin_read_cpu_ticks(darwin_cpu_ticks_t *rows, size_t max_rows) {
    mach_port_t host = mach_host_self();
    natural_t ncpu = 0;
    processor_info_array_t info = NULL;
    mach_msg_type_number_t info_cnt = 0;
    kern_return_t kr = host_processor_info(host, PROCESSOR_CPU_LOAD_INFO, &ncpu, &info, &info_cnt);
    mach_port_deallocate(mach_task_self(), host);
    if (kr != KERN_SUCCESS || !info) return 0;
    size_t n = (size_t)ncpu;
    if (n > max_rows) n = max_rows;
    if ((size_t)info_cnt < n * CPU_STATE_MAX) {
        vm_deallocate(mach_task_self(), (vm_address_t)info, (vm_size_t)info_cnt * sizeof(integer_t));
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        rows[i].states[0] = (uint32_t)info[i * CPU_STATE_MAX + CPU_STATE_USER];
        rows[i].states[1] = (uint32_t)info[i * CPU_STATE_MAX + CPU_STATE_SYSTEM];
        rows[i].states[2] = (uint32_t)info[i * CPU_STATE_MAX + CPU_STATE_IDLE];
        rows[i].states[3] = (uint32_t)info[i * CPU_STATE_MAX + CPU_STATE_NICE];
    }
    vm_deallocate(mach_task_self(), (vm_address_t)info, (vm_size_t)info_cnt * sizeof(integer_t));
    return n;
}

static void probe_darwin_cpu(uint64_t sample_ms, cap_cpu_t *c) {
    c->sample_ms = sample_ms;
    double lavg[1];
    if (getloadavg(lavg, 1) == 1) {
        c->has_load_1m = true;
        c->load_1m = lavg[0];
    }

    int fast_n = 0, slow_n = 0;
    size_t sz = sizeof(int);
    bool has_levels = (sysctlbyname("hw.perflevel0.logicalcpu", &fast_n, &sz, NULL, 0) == 0 &&
                       fast_n > 0 &&
                       (sz = sizeof(int), sysctlbyname("hw.perflevel1.logicalcpu", &slow_n, &sz, NULL, 0) == 0) &&
                       slow_n > 0);

    darwin_cpu_ticks_t before[512];
    size_t nb = darwin_read_cpu_ticks(before, 512);
    if (nb == 0) {
        copy_str_bounded(c->error, sizeof(c->error), "host_processor_info failed");
        return;
    }

    if (has_levels && (size_t)(fast_n + slow_n) == nb) {
        c->has_fast_cores = true;
        c->fast_cores = (double)fast_n;
        c->has_slow_cores = true;
        c->slow_cores = (double)slow_n;
    }

    if (sample_ms == 0) {
        c->has_cores_total = true;
        c->cores_total = (double)nb;
        c->sampled = false;
        return;
    }

    sleep_ms_exact(sample_ms);
    darwin_cpu_ticks_t after[512];
    size_t na = darwin_read_cpu_ticks(after, 512);
    if (na != nb) {
        copy_str_bounded(c->error, sizeof(c->error), "processor count changed");
        return;
    }

    uint64_t shares[512];
    uint64_t total_idle_milli = 0;
    bool any_moved = false;
    for (size_t i = 0; i < nb; i++) {
        uint64_t d0 = (uint64_t)(uint32_t)(after[i].states[0] - before[i].states[0]);
        uint64_t d1 = (uint64_t)(uint32_t)(after[i].states[1] - before[i].states[1]);
        uint64_t d2 = (uint64_t)(uint32_t)(after[i].states[2] - before[i].states[2]);
        uint64_t d3 = (uint64_t)(uint32_t)(after[i].states[3] - before[i].states[3]);
        uint64_t dt = d0 + d1 + d2 + d3;
        if (dt > 0) {
            any_moved = true;
            shares[i] = (d2 * 1000ULL) / dt;
        } else {
            shares[i] = 0;
        }
        total_idle_milli += shares[i];
    }
    if (!any_moved) {
        copy_str_bounded(c->error, sizeof(c->error), "processor counters did not move");
        return;
    }

    c->sampled = true;
    c->has_cores_total = true;
    c->cores_total = (double)nb;
    c->has_cores_idle = true;
    c->cores_idle = (double)total_idle_milli / 1000.0;

    if (has_levels && (size_t)(fast_n + slow_n) == nb) {
        /* Apple Silicon numbers slow (efficiency) cores first, then fast (performance) cores. */
        uint64_t slow_milli = 0, fast_milli = 0;
        for (int i = 0; i < slow_n; i++) slow_milli += shares[i];
        for (int i = slow_n; i < slow_n + fast_n; i++) fast_milli += shares[i];
        c->has_slow_idle = true;
        c->slow_idle = (double)slow_milli / 1000.0;
        c->has_fast_idle = true;
        c->fast_idle = (double)fast_milli / 1000.0;
    }
}
#endif

static bool claims_check_fd(int fd, bool is_dir, uid_t euid) {
    struct stat st;
    if (fstat(fd, &st) != 0) return false;
    bool ok_type = is_dir ? S_ISDIR(st.st_mode) : (S_ISREG(st.st_mode) && st.st_nlink == 1);
    return ok_type && st.st_uid == euid && (st.st_mode & 0077) == 0;
}

static bool claims_reusable_fd(int fd) {
    struct stat st;
    if (fstat(fd, &st) != 0) return false;
    if (st.st_size == 0) return true;
    if (st.st_size != 36) return false;
    uint8_t magic[4];
    ssize_t n = pread(fd, magic, 4, 0);
    return n == 4 && memcmp(magic, "DSK1", 4) == 0;
}

/* Read-only flock(LOCK_SH|LOCK_NB) parser matching disk_os/claims.py 36-byte DSK1 (!4sQQQQ) wire format. */
static void probe_claims_dir(const char *claims_dir, cap_claims_t *out) {
    memset(out, 0, sizeof(*out));
    if (!claims_dir || !claims_dir[0]) return;

    uid_t euid = geteuid();
    int root_fd = open(claims_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (root_fd < 0) {
        if (errno == ENOENT) {
            out->present = false;
            return;
        }
        copy_str_bounded(out->error, sizeof(out->error), strerror(errno));
        return;
    }
    if (!claims_check_fd(root_fd, true, euid)) {
        close(root_fd);
        copy_str_bounded(out->error, sizeof(out->error), "unsafe claim storage");
        return;
    }

    /* Acquire shared admission lock with up to 1.0s retry (5ms interval). */
    uint64_t lock_end = monotonic_ns() + 1000000000ULL;
    bool locked = false;
    for (;;) {
        if (flock(root_fd, LOCK_SH | LOCK_NB) == 0) {
            locked = true;
            break;
        }
        if (errno != EWOULDBLOCK && errno != EAGAIN) {
            copy_str_bounded(out->error, sizeof(out->error), strerror(errno));
            close(root_fd);
            return;
        }
        if (monotonic_ns() >= lock_end) {
            copy_str_bounded(out->error, sizeof(out->error), "claims lock busy");
            close(root_fd);
            return;
        }
        sleep_ms_exact(5);
    }
    (void)locked;

    /* Re-open "." inside root_fd for Btrfs snapshot consistency. */
    int now_fd = openat(root_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (now_fd < 0) {
        copy_str_bounded(out->error, sizeof(out->error), strerror(errno));
        close(root_fd);
        return;
    }
    DIR *dp = fdopendir(now_fd);
    if (!dp) {
        copy_str_bounded(out->error, sizeof(out->error), strerror(errno));
        close(now_fd);
        close(root_fd);
        return;
    }

    bool present_slots[128];
    memset(present_slots, 0, sizeof(present_slots));
    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        const char *name = ent->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) continue;
        uint64_t slot = 0;
        char canon[16];
        if (!parse_u64_arg(name, &slot) || slot >= 128) {
            copy_str_bounded(out->error, sizeof(out->error), "unexpected claim entry");
            closedir(dp);
            close(root_fd);
            return;
        }
        snprintf(canon, sizeof(canon), "%" PRIu64, slot);
        if (strcmp(canon, name) != 0) {
            copy_str_bounded(out->error, sizeof(out->error), "unexpected claim entry");
            closedir(dp);
            close(root_fd);
            return;
        }
        present_slots[slot] = true;
    }
    closedir(dp);

    uint64_t busy_cnt = 0;
    uint64_t damaged_cnt = 0;
    for (int i = 0; i < 128; i++) {
        if (!present_slots[i]) continue;
        char sname[16];
        snprintf(sname, sizeof(sname), "%d", i);
        int sfd = openat(root_fd, sname, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (sfd < 0) {
            copy_str_bounded(out->error, sizeof(out->error), strerror(errno));
            close(root_fd);
            return;
        }
        if (!claims_check_fd(sfd, false, euid)) {
            close(sfd);
            copy_str_bounded(out->error, sizeof(out->error), "unsafe claim storage");
            close(root_fd);
            return;
        }
        if (flock(sfd, LOCK_SH | LOCK_NB) == 0) {
            /* Unlocked slot = stale/inactive. */
            if (!claims_reusable_fd(sfd)) damaged_cnt++;
            close(sfd);
            continue;
        }
        if (errno != EWOULDBLOCK && errno != EAGAIN) {
            copy_str_bounded(out->error, sizeof(out->error), strerror(errno));
            close(sfd);
            close(root_fd);
            return;
        }

        /* Active claim: read exact 36-byte DSK1 record. */
        uint8_t raw[37];
        ssize_t nr = read(sfd, raw, sizeof(raw));
        struct stat sst;
        bool got_st = (fstat(sfd, &sst) == 0);
        close(sfd);
        if (nr != 36 || !got_st) {
            copy_str_bounded(out->error, sizeof(out->error), "incomplete live claim");
            close(root_fd);
            return;
        }
        if (memcmp(raw, "DSK1", 4) != 0) {
            copy_str_bounded(out->error, sizeof(out->error), "invalid live claim");
            close(root_fd);
            return;
        }
        uint64_t count = read_be64(raw + 4);
        uint64_t space = read_be64(raw + 12);
        uint64_t memory = read_be64(raw + 20);
        uint64_t reserve = read_be64(raw + 28);
        uint64_t max_i64 = (1ULL << 63);
        if (count < 1 || count > 65536 || space == 0 || memory == 0 ||
            space >= max_i64 || memory >= max_i64 || reserve >= max_i64) {
            copy_str_bounded(out->error, sizeof(out->error), "invalid live claim");
            close(root_fd);
            return;
        }
        busy_cnt++;
        out->jobs += count;
        out->disk_bytes += space;
        out->ram_bytes += memory;
        if (reserve > out->floor_bytes) out->floor_bytes = reserve;
        int64_t stamp = stat_mtime_ns(&sst) / 1000000000LL;
        if (stamp > 0 && stamp < 1000000000LL) {
            out->millicores += (uint64_t)stamp;
        }
    }

    close(root_fd);
    if (busy_cnt + damaged_cnt >= 128 && damaged_cnt > 0) {
        copy_str_bounded(out->error, sizeof(out->error), "no intact claim slots");
        return;
    }
    out->present = true;
    out->batches = busy_cnt;
}

static int cmd_capacity(int argc, char **argv) {
    uint64_t t0 = monotonic_ns();
    const char *path = ".";
    uint64_t cpu_sample_ms = 0;
    const char *claims_dir = NULL;
    const char *tmpfs_paths[64];
    size_t n_tmpfs_paths = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--path") == 0 && i + 1 < argc) {
            path = argv[++i];
        } else if (strcmp(argv[i], "--cpu-sample-ms") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &cpu_sample_ms) || cpu_sample_ms > 10000) {
                fprintf(stderr, "invalid --cpu-sample-ms\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--claims-dir") == 0 && i + 1 < argc) {
            claims_dir = argv[++i];
        } else if (strcmp(argv[i], "--tmpfs") == 0 && i + 1 < argc) {
            while (i + 1 < argc && argv[i + 1][0] != '-') {
                if (n_tmpfs_paths < 64) {
                    tmpfs_paths[n_tmpfs_paths++] = argv[++i];
                } else {
                    ++i;
                }
            }
        } else {
            fprintf(stderr, "unknown capacity option: %s\n", argv[i]);
            return 2;
        }
    }

    /* Disk stat + statvfs */
    bool has_disk_dev = false, has_disk_sv = false, disk_ro = false;
    uint64_t disk_dev = 0, disk_total = 0, disk_free = 0, disk_used = 0;
    struct stat dst;
    if (stat(path, &dst) == 0) {
        has_disk_dev = true;
        disk_dev = (uint64_t)dst.st_dev;
    }
    struct statvfs sv;
    if (statvfs(path, &sv) == 0) {
        uint64_t frsize = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
        if (frsize > 0) {
            has_disk_sv = true;
            disk_ro = ((sv.f_flag & ST_RDONLY) != 0);
            disk_total = (uint64_t)sv.f_blocks * frsize;
            disk_free = (uint64_t)sv.f_bavail * frsize;
            disk_used = (sv.f_blocks >= sv.f_bfree)
                            ? (uint64_t)(sv.f_blocks - sv.f_bfree) * frsize
                            : 0ULL;
        }
    }

    cap_memory_t mem;
    memset(&mem, 0, sizeof(mem));
    copy_str_bounded(mem.status, sizeof(mem.status), "unavailable");

    cap_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));

    cap_tmpfs_entry_t tmpfs_entries[64];
    size_t n_tmpfs = 0;

#if defined(__linux__)
    probe_linux_memory(&mem);
    probe_linux_cpu(cpu_sample_ms, &cpu);
    n_tmpfs = probe_linux_tmpfs_entries(tmpfs_paths, n_tmpfs_paths, tmpfs_entries, 64);
#elif defined(__APPLE__)
    (void)tmpfs_paths;
    (void)n_tmpfs_paths;
    probe_darwin_memory(&mem);
    probe_darwin_cpu(cpu_sample_ms, &cpu);
#endif

    int core_present = (mem.has_mem_total ? 1 : 0) + (mem.has_mem_avail ? 1 : 0) +
                       (mem.has_swap_total ? 1 : 0) + (mem.has_swap_used ? 1 : 0) +
                       (mem.has_swap_on_disk ? 1 : 0);
    if (core_present == 5) {
        copy_str_bounded(mem.status, sizeof(mem.status), "ok");
    } else if (core_present > 0) {
        copy_str_bounded(mem.status, sizeof(mem.status), "partial");
    }

    cap_claims_t claims;
    memset(&claims, 0, sizeof(claims));
    if (claims_dir) {
        probe_claims_dir(claims_dir, &claims);
    }

    uint64_t ms = elapsed_ms_since(t0);
    FILE *out = stdout;
    fprintf(out, "{\"elapsed_ms\":%" PRIu64 ",\"os\":", ms);
    json_write_str(out, SISO_OS_NAME);

    /* disk */
    fputs(",\"disk\":{\"path\":", out);
    json_write_str(out, path);
    fputs(",\"dev\":", out);
    json_write_u64_or_null(out, has_disk_dev, disk_dev);
    fprintf(out, ",\"read_only\":%s,\"total_bytes\":", disk_ro ? "true" : "false");
    json_write_u64_or_null(out, has_disk_sv, disk_total);
    fputs(",\"free_bytes\":", out);
    json_write_u64_or_null(out, has_disk_sv, disk_free);
    fputs(",\"used_bytes\":", out);
    json_write_u64_or_null(out, has_disk_sv, disk_used);
    fputc('}', out);

    /* memory */
    bool has_avail_pct = (mem.has_mem_avail && mem.has_mem_total && mem.mem_total_bytes > 0);
    double avail_pct = has_avail_pct
                           ? ((double)((mem.mem_avail_bytes * 1000ULL) / mem.mem_total_bytes) / 10.0)
                           : 0.0;
    fputs(",\"memory\":{\"status\":", out);
    json_write_str(out, mem.status);
    fputs(",\"mem_source\":", out);
    json_write_str_or_null(out, mem.mem_source[0] ? mem.mem_source : NULL);
    fputs(",\"mem_total_bytes\":", out);
    json_write_u64_or_null(out, mem.has_mem_total, mem.mem_total_bytes);
    fputs(",\"mem_avail_bytes\":", out);
    json_write_u64_or_null(out, mem.has_mem_avail, mem.mem_avail_bytes);
    fputs(",\"avail_pct\":", out);
    json_write_double_or_null(out, has_avail_pct, avail_pct, 1);
    fputs(",\"host_mem_total_bytes\":", out);
    json_write_u64_or_null(out, mem.has_host_total, mem.host_mem_total_bytes);
    fputs(",\"host_mem_avail_bytes\":", out);
    json_write_u64_or_null(out, mem.has_host_avail, mem.host_mem_avail_bytes);
    if (mem.has_shared_mem) {
        fprintf(out, ",\"shared_mem_total_bytes\":%" PRIu64 ",\"shared_mem_avail_bytes\":%" PRIu64,
                mem.shared_mem_total_bytes, mem.shared_mem_avail_bytes);
    }
    fputs(",\"cgroup_limit_bytes\":", out);
    json_write_u64_or_null(out, mem.has_cg_limit, mem.cgroup_limit_bytes);
    fputs(",\"cgroup_headroom_bytes\":", out);
    json_write_u64_or_null(out, mem.has_cg_headroom, mem.cgroup_headroom_bytes);
    fputs(",\"swap_total_bytes\":", out);
    json_write_u64_or_null(out, mem.has_swap_total, mem.swap_total_bytes);
    fputs(",\"swap_used_bytes\":", out);
    json_write_u64_or_null(out, mem.has_swap_used, mem.swap_used_bytes);
    fputs(",\"swap_on_disk_bytes\":", out);
    json_write_u64_or_null(out, mem.has_swap_on_disk, mem.swap_on_disk_bytes);
    fputs(",\"zram_orig_bytes\":", out);
    json_write_u64_or_null(out, mem.has_zram_orig, mem.zram_orig_bytes);
    fputs(",\"zram_compr_bytes\":", out);
    json_write_u64_or_null(out, mem.has_zram_compr, mem.zram_compr_bytes);
    fputs(",\"psi_mem_avg10\":", out);
    json_write_double_or_null(out, mem.has_psi_mem, mem.psi_mem_avg10, 2);
    fputs(",\"psi_io_avg10\":", out);
    json_write_double_or_null(out, mem.has_psi_io, mem.psi_io_avg10, 2);
    fputs(",\"memorystatus_level\":", out);
    json_write_u64_or_null(out, mem.has_memorystatus, mem.memorystatus_level);
    fputs(",\"pressure_level\":", out);
    json_write_u64_or_null(out, mem.has_pressure_level, mem.pressure_level);
    fputs(",\"probe_errors\":{", out);
    for (size_t i = 0; i < mem.errors.len; i++) {
        if (i > 0) fputc(',', out);
        json_write_str(out, mem.errors.items[i].key);
        fputc(':', out);
        json_write_str(out, mem.errors.items[i].msg);
    }
    fputs("}}", out);

    /* cpu */
    const char *cpu_status = (cpu.sampled && cpu.has_cores_total && cpu.has_cores_idle && !cpu.error[0])
                                 ? "ok"
                                 : "unknown";
    fprintf(out, ",\"cpu\":{\"status\":\"%s\",\"sampled\":%s,\"sample_ms\":%" PRIu64 ",\"cores_total\":",
            cpu_status, cpu.sampled ? "true" : "false", cpu.sample_ms);
    json_write_double_or_null(out, cpu.has_cores_total, cpu.cores_total, 3);
    fputs(",\"cores_idle\":", out);
    json_write_double_or_null(out, cpu.has_cores_idle, cpu.cores_idle, 3);
    fputs(",\"fast_cores\":", out);
    json_write_double_or_null(out, cpu.has_fast_cores, cpu.fast_cores, 3);
    fputs(",\"fast_idle\":", out);
    json_write_double_or_null(out, cpu.has_fast_idle, cpu.fast_idle, 3);
    fputs(",\"slow_cores\":", out);
    json_write_double_or_null(out, cpu.has_slow_cores, cpu.slow_cores, 3);
    fputs(",\"slow_idle\":", out);
    json_write_double_or_null(out, cpu.has_slow_idle, cpu.slow_idle, 3);
    fputs(",\"load_1m\":", out);
    json_write_double_or_null(out, cpu.has_load_1m, cpu.load_1m, 2);
    fputs(",\"error\":", out);
    json_write_str_or_null(out, cpu.error[0] ? cpu.error : NULL);
    fputc('}', out);

    /* tmpfs */
    fputs(",\"tmpfs\":[", out);
    for (size_t i = 0; i < n_tmpfs; i++) {
        const cap_tmpfs_entry_t *e = &tmpfs_entries[i];
        if (i > 0) fputc(',', out);
        fputs("{\"path\":", out);
        json_write_str(out, e->path);
        fputs(",\"mount\":", out);
        json_write_str(out, e->path);
        fputs(",\"fstype\":", out);
        json_write_str(out, e->fstype);
        fprintf(out, ",\"total_bytes\":%" PRIu64 ",\"used_bytes\":%" PRIu64 ",\"avail_bytes\":%" PRIu64 ",\"used_pct\":",
                e->total_bytes, e->used_bytes, e->avail_bytes);
        json_write_double_prec(out, e->used_pct, 1);
        fputs(",\"inodes_used_pct\":", out);
        json_write_double_or_null(out, e->has_inodes_pct, e->inodes_used_pct, 1);
        fputc('}', out);
    }
    fputc(']', out);

    /* claims */
    fprintf(out,
            ",\"claims\":{\"present\":%s,\"batches\":%" PRIu64 ",\"jobs\":%" PRIu64
            ",\"disk_bytes\":%" PRIu64 ",\"ram_bytes\":%" PRIu64
            ",\"floor_bytes\":%" PRIu64 ",\"millicores\":%" PRIu64 ",\"error\":",
            claims.present ? "true" : "false",
            claims.batches, claims.jobs, claims.disk_bytes,
            claims.ram_bytes, claims.floor_bytes, claims.millicores);
    json_write_str_or_null(out, claims.error[0] ? claims.error : NULL);
    fputs("}}\n", out);
    return 0;
}

/* =========================================================================
 * Subcommand 6: live-procs (native /proc & libproc process/fd/map/argv/unlinked scan)
 * ========================================================================= */

typedef struct {
    int                uid_mode; /* 0 = auto, 1 = CURRENT, 2 = ALL */
    bool               collect_paths;
    bool               include_fds;
    bool               include_maps;
    const char *const *map_prefixes;
    size_t             n_map_prefixes;
    bool               include_argv;
    bool               include_unlinked;
    bool               include_browsers;
    pid_t              exclude_self_pid;
    uint64_t           budget_ms;
} live_procs_opts_t;

typedef struct {
    uint64_t dev;
    uint64_t ino;
    uint64_t size_bytes;
    uint64_t alloc_bytes;
    pid_t    pid;
    char     comm[64];
    char    *path;
} unlinked_file_t;

typedef struct {
    size_t  *slots; /* 1-based index into items[] */
    size_t   cap;
    unlinked_file_t *items;
    size_t   len;
    size_t   items_cap;
} unlinked_map_t;

typedef struct {
    bool           ok;
    bool           truncated;
    uint64_t       pids_scanned;
    strset_t       paths;
    strset_t       mapped_paths;
    unlinked_map_t unlinked;
    double        *browser_starts;
    size_t         browser_starts_len;
    size_t         browser_starts_cap;
    bool           browser_running;
    char         **errors;
    size_t         errors_len;
    size_t         errors_cap;
} live_procs_result_t;

static void live_procs_add_error(live_procs_result_t *r, const char *msg) {
    if (r->errors_len == r->errors_cap) {
        size_t ncap = r->errors_cap ? r->errors_cap * 2 : 8;
        char **ne = realloc(r->errors, ncap * sizeof(*ne));
        if (!ne) return;
        r->errors = ne;
        r->errors_cap = ncap;
    }
    char *copy = xstrdup(msg);
    if (copy) r->errors[r->errors_len++] = copy;
}

static void live_procs_add_browser_start(live_procs_result_t *r, double ts) {
    r->browser_running = true;
    if (!isfinite(ts) || ts <= 0.0) return;
    if (r->browser_starts_len == r->browser_starts_cap) {
        size_t ncap = r->browser_starts_cap ? r->browser_starts_cap * 2 : 16;
        double *nb = realloc(r->browser_starts, ncap * sizeof(*nb));
        if (!nb) return;
        r->browser_starts = nb;
        r->browser_starts_cap = ncap;
    }
    r->browser_starts[r->browser_starts_len++] = ts;
}

static bool unlinked_map_grow(unlinked_map_t *m) {
    size_t ncap = m->cap ? m->cap * 2 : 64;
    if (ncap > (1ULL << 18)) return false;
    size_t *ns = calloc(ncap, sizeof(size_t));
    if (!ns) return false;
    size_t mask = ncap - 1;
    for (size_t i = 0; i < m->len; i++) {
        size_t idx = (size_t)hash_dev_ino(m->items[i].dev, m->items[i].ino) & mask;
        while (ns[idx] != 0) idx = (idx + 1) & mask;
        ns[idx] = i + 1;
    }
    free(m->slots);
    m->slots = ns;
    m->cap = ncap;
    return true;
}

static void unlinked_map_add(unlinked_map_t *m, uint64_t dev, uint64_t ino,
                             uint64_t size_bytes, uint64_t alloc_bytes,
                             pid_t pid, const char *comm, const char *path) {
    if (m->cap == 0 || (m->len + 1) * 10 >= m->cap * 6) {
        if (!unlinked_map_grow(m) && m->cap == 0) return;
    }
    size_t mask = m->cap - 1;
    size_t idx = (size_t)hash_dev_ino(dev, ino) & mask;
    while (m->slots[idx] != 0) {
        unlinked_file_t *e = &m->items[m->slots[idx] - 1];
        if (e->dev == dev && e->ino == ino) {
            if (size_bytes > e->size_bytes) e->size_bytes = size_bytes;
            if (alloc_bytes > e->alloc_bytes) e->alloc_bytes = alloc_bytes;
            return;
        }
        idx = (idx + 1) & mask;
    }
    if (m->len == m->items_cap) {
        size_t ncap = m->items_cap ? m->items_cap * 2 : 32;
        unlinked_file_t *ni = realloc(m->items, ncap * sizeof(*ni));
        if (!ni) return;
        m->items = ni;
        m->items_cap = ncap;
    }
    if (m->len + 1 >= m->cap) return;
    unlinked_file_t *e = &m->items[m->len];
    memset(e, 0, sizeof(*e));
    e->dev = dev;
    e->ino = ino;
    e->size_bytes = size_bytes;
    e->alloc_bytes = alloc_bytes;
    e->pid = pid;
    copy_str_bounded(e->comm, sizeof(e->comm), comm ? comm : "");
    e->path = xstrdup(path ? path : "");
    m->len++;
    m->slots[idx] = m->len;
}

static void live_procs_result_init(live_procs_result_t *r) {
    memset(r, 0, sizeof(*r));
    r->ok = true;
    strset_init(&r->paths, 1ULL << 19);
    strset_init(&r->mapped_paths, 1ULL << 18);
}

static void live_procs_result_free(live_procs_result_t *r) {
    strset_destroy(&r->paths);
    strset_destroy(&r->mapped_paths);
    for (size_t i = 0; i < r->unlinked.len; i++) free(r->unlinked.items[i].path);
    free(r->unlinked.items);
    free(r->unlinked.slots);
    free(r->browser_starts);
    for (size_t i = 0; i < r->errors_len; i++) free(r->errors[i]);
    free(r->errors);
    memset(r, 0, sizeof(*r));
}

static bool matches_any_prefix(const char *path, const char *const *prefixes, size_t n) {
    for (size_t i = 0; i < n; i++) {
        size_t plen = strlen(prefixes[i]);
        if (plen > 0 && strncmp(path, prefixes[i], plen) == 0) return true;
    }
    return false;
}

static bool is_abs_path_char(unsigned char c) {
    return isalnum(c) || c == '.' || c == '_' || c == '@' || c == '+' ||
           c == '/' || c == '%' || c == '~' || c == '-';
}

static void extract_argv_paths_from_token(const char *tok, const char *home_prefix,
                                          const char *const *extra_prefixes, size_t n_extra,
                                          strset_t *out) {
    if (!tok || !tok[0]) return;
    const char *p = tok;
    while (*p) {
        if (*p != '/') {
            p++;
            continue;
        }
        const char *start = p;
        while (*p && is_abs_path_char((unsigned char)*p)) p++;
        size_t len = (size_t)(p - start);
        while (len > 0 && (start[len - 1] == '"' || start[len - 1] == '\'' ||
                           start[len - 1] == ',' || start[len - 1] == ';' ||
                           start[len - 1] == ')' || start[len - 1] == '>')) {
            len--;
        }
        if (len <= 4 || len >= PATH_MAX) continue;
        char cand[PATH_MAX];
        memcpy(cand, start, len);
        cand[len] = '\0';

        bool keep = false;
        if (home_prefix && home_prefix[0] && strncmp(cand, home_prefix, strlen(home_prefix)) == 0) {
            keep = true;
        } else if (strncmp(cand, "/Users/", 7) == 0 ||
                   strncmp(cand, "/tmp/", 5) == 0 ||
                   strncmp(cand, "/private/tmp/", 13) == 0 ||
                   strncmp(cand, "/var/tmp/", 9) == 0) {
            keep = true;
        } else if (n_extra > 0 && matches_any_prefix(cand, extra_prefixes, n_extra)) {
            keep = true;
        }
        if (keep) {
            strset_insert(out, cand);
        }
    }
}

typedef struct {
    pid_t pids[64];
    size_t len;
} pid_list_t;

static bool pid_list_contains(const pid_list_t *list, pid_t pid) {
    for (size_t i = 0; i < list->len; i++) {
        if (list->pids[i] == pid) return true;
    }
    return false;
}

static void pid_list_add(pid_list_t *list, pid_t pid) {
    if (pid <= 0 || list->len >= 64 || pid_list_contains(list, pid)) return;
    list->pids[list->len++] = pid;
}

#if defined(__linux__)
static bool linux_is_browser_comm(const char *comm) {
    static const char *const COMMS[] = {
        "chrome", "chromium", "chromium-browse", "brave", "msedge",
        "vivaldi-bin", "opera", "thorium", "firefox", "zen", "zen-bin",
    };
    for (size_t i = 0; i < sizeof(COMMS) / sizeof(COMMS[0]); i++) {
        if (strcmp(comm, COMMS[i]) == 0) return true;
    }
    return false;
}

static uint64_t linux_read_btime(void) {
    FILE *fp = fopen("/proc/stat", "r");
    if (!fp) return 0;
    uint64_t btime = 0;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long v = 0;
        if (sscanf(line, "btime %llu", &v) == 1) {
            btime = (uint64_t)v;
            break;
        }
    }
    fclose(fp);
    return btime;
}

static bool linux_read_stat_ppid_start(int pfd, pid_t *ppid_out, uint64_t *starttime_out) {
    *ppid_out = 0;
    *starttime_out = 0;
    int sfd = openat(pfd, "stat", O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return false;
    char buf[1024];
    ssize_t n = read(sfd, buf, sizeof(buf) - 1);
    close(sfd);
    if (n <= 0) return false;
    buf[n] = '\0';
    char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ') return false;
    char *p = rp + 2;
    /* Tokens after ") ": 0=state, 1=ppid, ..., 19=starttime (field 22). */
    int idx = 0;
    while (*p) {
        while (*p == ' ') p++;
        if (!*p) break;
        char *start = p;
        while (*p && *p != ' ' && *p != '\n') p++;
        if (idx == 1) {
            *ppid_out = (pid_t)strtol(start, NULL, 10);
        } else if (idx == 19) {
            *starttime_out = (uint64_t)strtoull(start, NULL, 10);
            return true;
        }
        idx++;
    }
    return false;
}

static bool linux_cmdline_mentions_siso_disk(pid_t pid) {
    char pbuf[64];
    snprintf(pbuf, sizeof(pbuf), "/proc/%ld/cmdline", (long)pid);
    int fd = open(pbuf, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[8192];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    for (ssize_t i = 0; i < n; i++) {
        if (buf[i] == '\0') buf[i] = ' ';
    }
    buf[n] = '\0';
    return strstr(buf, "siso-disk") != NULL || strstr(buf, "siso_disk") != NULL;
}

static void linux_build_exclude_chain(pid_t start_pid, pid_list_t *argv_excl) {
    pid_t cur = start_pid;
    bool first = true;
    for (int depth = 0; depth < 32 && cur > 1; depth++) {
        if (first || linux_cmdline_mentions_siso_disk(cur)) {
            pid_list_add(argv_excl, cur);
        }
        first = false;
        char pbuf[64];
        snprintf(pbuf, sizeof(pbuf), "/proc/%ld", (long)cur);
        int pfd = open(pbuf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (pfd < 0) break;
        pid_t ppid = 0;
        uint64_t st_dummy = 0;
        bool ok = linux_read_stat_ppid_start(pfd, &ppid, &st_dummy);
        close(pfd);
        if (!ok || ppid <= 1 || ppid == cur) break;
        cur = ppid;
    }
}

static void live_procs_collect_linux(const live_procs_opts_t *opts, live_procs_result_t *res) {
    deadline_t dl;
    deadline_init_ms(&dl, opts->budget_ms);

    int proc_fd = open("/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (proc_fd < 0) {
        res->ok = false;
        live_procs_add_error(res, "proc:open-failed");
        return;
    }
    DIR *proc_dp = fdopendir(proc_fd);
    if (!proc_dp) {
        close(proc_fd);
        res->ok = false;
        live_procs_add_error(res, "proc:fdopendir-failed");
        return;
    }

    pid_t self_pid = getpid();
    uid_t my_uid = geteuid();
    bool filter_uid = (opts->uid_mode == 1); /* auto on Linux = ALL */
    pid_list_t argv_excl;
    memset(&argv_excl, 0, sizeof(argv_excl));
    pid_list_add(&argv_excl, self_pid);
    if (opts->exclude_self_pid > 0) {
        linux_build_exclude_chain(opts->exclude_self_pid, &argv_excl);
    }

    char home_prefix[PATH_MAX] = "";
    const char *home_env = getenv("HOME");
    if (home_env && home_env[0] == '/') {
        size_t hl = strlen(home_env);
        while (hl > 1 && home_env[hl - 1] == '/') hl--;
        if (hl + 2 < sizeof(home_prefix)) {
            memcpy(home_prefix, home_env, hl);
            home_prefix[hl] = '/';
            home_prefix[hl + 1] = '\0';
        }
    }

    uint64_t btime = opts->include_browsers ? linux_read_btime() : 0;
    long clk_tck = sysconf(_SC_CLK_TCK);
    if (clk_tck <= 0) clk_tck = 100;

    uint32_t iter = 0;
    struct dirent *ent;
    while ((ent = readdir(proc_dp)) != NULL) {
        if (deadline_tick(&dl, &iter)) {
            res->truncated = true;
            break;
        }
        const char *name = ent->d_name;
        if (!isdigit((unsigned char)name[0])) continue;
        bool all_digits = true;
        for (const char *q = name; *q; q++) {
            if (!isdigit((unsigned char)*q)) { all_digits = false; break; }
        }
        if (!all_digits) continue;
        pid_t pid = (pid_t)strtol(name, NULL, 10);
        if (pid <= 0 || pid == self_pid || (opts->exclude_self_pid > 0 && pid == opts->exclude_self_pid)) {
            continue;
        }

        int pfd = openat(proc_fd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (pfd < 0) continue;

        if (filter_uid) {
            struct stat pst;
            if (fstat(pfd, &pst) != 0 || pst.st_uid != my_uid) {
                close(pfd);
                continue;
            }
        }
        res->pids_scanned++;

        char comm[64] = "";
        if (opts->include_browsers || opts->include_unlinked) {
            int cfd = openat(pfd, "comm", O_RDONLY | O_CLOEXEC);
            if (cfd >= 0) {
                ssize_t cn = read(cfd, comm, sizeof(comm) - 1);
                close(cfd);
                if (cn > 0) {
                    comm[cn] = '\0';
                    trim_inplace(comm);
                }
            }
        }

        if (opts->include_browsers && comm[0] && linux_is_browser_comm(comm)) {
            pid_t ppid_dummy = 0;
            uint64_t start_ticks = 0;
            double start_ts = 0.0;
            if (btime > 0 && linux_read_stat_ppid_start(pfd, &ppid_dummy, &start_ticks)) {
                start_ts = (double)btime + (double)start_ticks / (double)clk_tck;
            }
            live_procs_add_browser_start(res, start_ts);
        }

        /* cwd, exe, root */
        if (opts->collect_paths) {
            static const char *const LINKS[3] = { "cwd", "exe", "root" };
            char lbuf[PATH_MAX];
            for (int li = 0; li < 3; li++) {
                ssize_t ln = readlinkat(pfd, LINKS[li], lbuf, sizeof(lbuf) - 1);
                if (ln > 0) {
                    lbuf[ln] = '\0';
                    static const char del_suf[] = " (deleted)";
                    size_t dlen = sizeof(del_suf) - 1;
                    if ((size_t)ln > dlen && strcmp(lbuf + (size_t)ln - dlen, del_suf) == 0) {
                        lbuf[(size_t)ln - dlen] = '\0';
                    }
                    if (lbuf[0] == '/' && strcmp(lbuf, "/") != 0) {
                        strset_insert(&res->paths, lbuf);
                    }
                }
            }
        }

        /* fd entries and (deleted) open_unlinked */
        if (opts->include_fds || opts->include_unlinked) {
            int fdfd = openat(pfd, "fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (fdfd >= 0) {
                DIR *fddp = fdopendir(fdfd);
                if (fddp) {
                    struct dirent *fent;
                    char lbuf[PATH_MAX];
                    while ((fent = readdir(fddp)) != NULL) {
                        if (deadline_tick(&dl, &iter)) {
                            res->truncated = true;
                            break;
                        }
                        if (fent->d_name[0] == '.') continue;
                        ssize_t ln = readlinkat(fdfd, fent->d_name, lbuf, sizeof(lbuf) - 1);
                        if (ln <= 0 || lbuf[0] != '/') continue;
                        lbuf[ln] = '\0';

                        static const char del_suf[] = " (deleted)";
                        size_t dlen = sizeof(del_suf) - 1;
                        bool is_del = ((size_t)ln > dlen &&
                                       strcmp(lbuf + (size_t)ln - dlen, del_suf) == 0);
                        if (is_del) {
                            lbuf[(size_t)ln - dlen] = '\0';
                            if (opts->include_unlinked) {
                                struct stat fst;
                                if (fstatat(fdfd, fent->d_name, &fst, 0) == 0 &&
                                    S_ISREG(fst.st_mode) && fst.st_nlink == 0) {
                                    uint64_t sb = (fst.st_size > 0) ? (uint64_t)fst.st_size : 0ULL;
                                    uint64_t ab = (fst.st_blocks > 0) ? ((uint64_t)fst.st_blocks * 512ULL) : 0ULL;
                                    unlinked_map_add(&res->unlinked, (uint64_t)fst.st_dev, (uint64_t)fst.st_ino,
                                                     sb, ab, pid, comm, lbuf);
                                }
                            }
                        }
                        if (opts->include_fds && lbuf[0] == '/' && strcmp(lbuf, "/") != 0) {
                            strset_insert(&res->paths, lbuf);
                        }
                    }
                    closedir(fddp);
                } else {
                    close(fdfd);
                }
            }
        }

        /* maps */
        if (opts->include_maps && !res->truncated) {
            int mfd = openat(pfd, "maps", O_RDONLY | O_CLOEXEC);
            if (mfd >= 0) {
                FILE *mfp = fdopen(mfd, "r");
                if (mfp) {
                    char mline[PATH_MAX + 128];
                    while (fgets(mline, sizeof(mline), mfp)) {
                        if (deadline_tick(&dl, &iter)) {
                            res->truncated = true;
                            break;
                        }
                        /* 5 whitespace-separated fields precede the pathname. */
                        char *q = mline;
                        int fields = 0;
                        while (*q && fields < 5) {
                            while (*q && isspace((unsigned char)*q)) q++;
                            if (!*q) break;
                            fields++;
                            while (*q && !isspace((unsigned char)*q)) q++;
                        }
                        while (*q && isspace((unsigned char)*q)) q++;
                        if (*q != '/') continue;
                        trim_inplace(q);
                        size_t qlen = strlen(q);
                        static const char del_suf[] = " (deleted)";
                        size_t dlen = sizeof(del_suf) - 1;
                        if (qlen > dlen && strcmp(q + qlen - dlen, del_suf) == 0) {
                            q[qlen - dlen] = '\0';
                        }
                        if (opts->n_map_prefixes == 0 ||
                            matches_any_prefix(q, opts->map_prefixes, opts->n_map_prefixes)) {
                            strset_insert(&res->mapped_paths, q);
                        }
                    }
                    fclose(mfp);
                } else {
                    close(mfd);
                }
            }
        }

        /* cmdline (argv) */
        if (opts->include_argv && !res->truncated && !pid_list_contains(&argv_excl, pid)) {
            int afd = openat(pfd, "cmdline", O_RDONLY | O_CLOEXEC);
            if (afd >= 0) {
                char abuf[65536];
                ssize_t an = read(afd, abuf, sizeof(abuf) - 1);
                close(afd);
                if (an > 0) {
                    abuf[an] = '\0';
                    ssize_t off = 0;
                    while (off < an) {
                        const char *tok = abuf + off;
                        size_t tlen = strlen(tok);
                        if (tlen > 0) {
                            extract_argv_paths_from_token(tok, home_prefix,
                                                          opts->map_prefixes, opts->n_map_prefixes,
                                                          &res->paths);
                        }
                        off += (ssize_t)tlen + 1;
                    }
                }
            }
        }

        close(pfd);
        if (res->truncated) break;
    }

    closedir(proc_dp);
    if (res->pids_scanned == 0 && !res->truncated) {
        res->ok = false;
        live_procs_add_error(res, "proc:empty");
    }
}
#endif

#if defined(__APPLE__)
#ifndef PROC_PIDREGIONPATHINFO2
#define PROC_PIDREGIONPATHINFO2 22
#endif
static bool darwin_is_sys_skip(const char *p) {
    return strncmp(p, "/System/", 8) == 0 ||
           strncmp(p, "/usr/", 5) == 0 ||
           strncmp(p, "/bin/", 5) == 0 ||
           strncmp(p, "/sbin/", 6) == 0 ||
           strncmp(p, "/Library/Frameworks/", 20) == 0;
}

static bool darwin_is_browser_exe(const char *exe) {
    if (!exe || !strstr(exe, ".app/Contents/MacOS/")) return false;
    if (strstr(exe, "Helper") != NULL || strstr(exe, "crashpad") != NULL) return false;
    static const char *const BROWSERS[] = {
        "Google Chrome", "Chromium", "Arc", "Brave Browser",
        "Safari", "Firefox", "Zen", "Brave", "Chrome", "Edge",
    };
    for (size_t i = 0; i < sizeof(BROWSERS) / sizeof(BROWSERS[0]); i++) {
        if (strstr(exe, BROWSERS[i]) != NULL) return true;
    }
    return false;
}

static bool darwin_procargs_mentions_siso_disk(pid_t pid, char *argbuf, size_t argbuf_cap) {
    int mib[3] = { CTL_KERN, KERN_PROCARGS2, pid };
    size_t sz = argbuf_cap;
    if (sysctl(mib, 3, argbuf, &sz, NULL, 0) != 0 || sz < sizeof(int)) return false;
    int nargs = 0;
    memcpy(&nargs, argbuf, sizeof(nargs));
    const char *p = argbuf + sizeof(int);
    const char *end = argbuf + sz;
    while (p < end && *p != '\0') p++;
    while (p < end && *p == '\0') p++;
    for (int i = 0; i < nargs && p < end; i++) {
        size_t l = strnlen(p, (size_t)(end - p));
        if (strstr(p, "siso-disk") != NULL || strstr(p, "siso_disk") != NULL) return true;
        p += l + 1;
    }
    return false;
}

static void darwin_build_exclude_chain(pid_t start_pid, pid_list_t *argv_excl,
                                       char *argbuf, size_t argbuf_cap) {
    pid_t cur = start_pid;
    bool first = true;
    for (int depth = 0; depth < 32 && cur > 1; depth++) {
        if (first || darwin_procargs_mentions_siso_disk(cur, argbuf, argbuf_cap)) {
            pid_list_add(argv_excl, cur);
        }
        first = false;
        struct proc_bsdinfo bsd;
        if (proc_pidinfo(cur, PROC_PIDTBSDINFO, 0, &bsd, (int)sizeof(bsd)) != (int)sizeof(bsd)) {
            break;
        }
        pid_t ppid = (pid_t)bsd.pbi_ppid;
        if (ppid <= 1 || ppid == cur) break;
        cur = ppid;
    }
}

static void live_procs_collect_darwin(const live_procs_opts_t *opts, live_procs_result_t *res) {
    deadline_t dl;
    deadline_init_ms(&dl, opts->budget_ms);

    int est = proc_listallpids(NULL, 0);
    if (est <= 0) {
        res->ok = false;
        live_procs_add_error(res, "proc_listallpids:failed");
        return;
    }
    size_t pid_cap = (size_t)est * 2 + 64;
    pid_t *pids = calloc(pid_cap, sizeof(pid_t));
    if (!pids) {
        res->ok = false;
        live_procs_add_error(res, "oom");
        return;
    }
    int npids = proc_listallpids(pids, (int)(pid_cap * sizeof(pid_t)));
    if (npids <= 0) {
        free(pids);
        res->ok = false;
        live_procs_add_error(res, "proc_listallpids:empty");
        return;
    }

    size_t argbuf_cap = 65536;
    char *argbuf = (opts->include_argv || opts->exclude_self_pid > 0) ? malloc(argbuf_cap) : NULL;
    size_t fdbuf_cap = 4096 * sizeof(struct proc_fdinfo);
    struct proc_fdinfo *fdbuf = (opts->include_fds || opts->include_unlinked) ? malloc(fdbuf_cap) : NULL;

    pid_t self_pid = getpid();
    uid_t my_uid = getuid();
    bool filter_uid = (opts->uid_mode != 2); /* auto on Darwin = CURRENT */

    pid_list_t argv_excl;
    memset(&argv_excl, 0, sizeof(argv_excl));
    pid_list_add(&argv_excl, self_pid);
    if (opts->exclude_self_pid > 0 && argbuf) {
        darwin_build_exclude_chain(opts->exclude_self_pid, &argv_excl, argbuf, argbuf_cap);
    }

    char home_prefix[PATH_MAX] = "";
    const char *home_env = getenv("HOME");
    if (home_env && home_env[0] == '/') {
        size_t hl = strlen(home_env);
        while (hl > 1 && home_env[hl - 1] == '/') hl--;
        if (hl + 2 < sizeof(home_prefix)) {
            memcpy(home_prefix, home_env, hl);
            home_prefix[hl] = '/';
            home_prefix[hl + 1] = '\0';
        }
    }

    uint32_t iter = 0;
    for (int i = 0; i < npids; i++) {
        if (deadline_tick(&dl, &iter)) {
            res->truncated = true;
            break;
        }
        pid_t pid = pids[i];
        if (pid <= 0 || pid == self_pid || (opts->exclude_self_pid > 0 && pid == opts->exclude_self_pid)) {
            continue;
        }

        struct proc_bsdinfo bsd;
        if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, (int)sizeof(bsd)) != (int)sizeof(bsd)) {
            continue;
        }
        if (filter_uid && bsd.pbi_uid != my_uid) continue;
        res->pids_scanned++;

        const char *comm = bsd.pbi_name[0] ? bsd.pbi_name : bsd.pbi_comm;

        if (opts->collect_paths) {
            struct proc_vnodepathinfo vpi;
            if (proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &vpi, (int)sizeof(vpi)) == (int)sizeof(vpi)) {
                const char *cwd = vpi.pvi_cdir.vip_path;
                if (cwd[0] == '/' && strcmp(cwd, "/") != 0) {
                    strset_insert(&res->paths, cwd);
                }
            }
        }

        if (opts->collect_paths || opts->include_browsers) {
            char exepath[PROC_PIDPATHINFO_MAXSIZE];
            if (proc_pidpath(pid, exepath, sizeof(exepath)) > 0) {
                if (opts->collect_paths && exepath[0] == '/' &&
                    (!darwin_is_sys_skip(exepath) ||
                     (opts->n_map_prefixes > 0 &&
                      matches_any_prefix(exepath, opts->map_prefixes, opts->n_map_prefixes)))) {
                    strset_insert(&res->paths, exepath);
                }
                if (opts->include_browsers && darwin_is_browser_exe(exepath)) {
                    double start_ts = (double)bsd.pbi_start_tvsec + (double)bsd.pbi_start_tvusec * 1e-6;
                    live_procs_add_browser_start(res, start_ts);
                }
            }
        }

        /* Open FDs & unlinked vnodes */
        if ((opts->include_fds || opts->include_unlinked) && fdbuf) {
            int req_sz = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
            if (req_sz > 0) {
                size_t cap_limit = 65536 * sizeof(struct proc_fdinfo);
                size_t want = (size_t)req_sz;
                if (want > cap_limit) want = cap_limit;
                if (want > fdbuf_cap) {
                    struct proc_fdinfo *nf = realloc(fdbuf, want);
                    if (nf) {
                        fdbuf = nf;
                        fdbuf_cap = want;
                    } else {
                        want = fdbuf_cap;
                    }
                }
                int got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fdbuf, (int)want);
                int nfds = (got > 0) ? (got / (int)sizeof(struct proc_fdinfo)) : 0;
                for (int fi = 0; fi < nfds; fi++) {
                    if (deadline_tick(&dl, &iter)) {
                        res->truncated = true;
                        break;
                    }
                    if (fdbuf[fi].proc_fdtype != PROX_FDTYPE_VNODE) continue;
                    struct vnode_fdinfowithpath vfip;
                    if (proc_pidfdinfo(pid, fdbuf[fi].proc_fd, PROC_PIDFDVNODEPATHINFO,
                                       &vfip, (int)sizeof(vfip)) != (int)sizeof(vfip)) {
                        continue;
                    }
                    const char *vp = vfip.pvip.vip_path;
                    const struct vinfo_stat *vst = &vfip.pvip.vip_vi.vi_stat;
                    if (opts->include_unlinked && S_ISREG(vst->vst_mode) && vst->vst_nlink == 0) {
                        uint64_t sb = (vst->vst_size > 0) ? (uint64_t)vst->vst_size : 0ULL;
                        uint64_t ab = (vst->vst_blocks > 0) ? ((uint64_t)vst->vst_blocks * 512ULL) : 0ULL;
                        unlinked_map_add(&res->unlinked, (uint64_t)vst->vst_dev, (uint64_t)vst->vst_ino,
                                         sb, ab, pid, comm, vp);
                    }
                    if (opts->include_fds && vp[0] == '/' && strcmp(vp, "/") != 0) {
                        bool pref_hit = (opts->n_map_prefixes > 0 &&
                                         matches_any_prefix(vp, opts->map_prefixes, opts->n_map_prefixes));
                        if (pref_hit || !darwin_is_sys_skip(vp)) {
                            strset_insert(&res->paths, vp);
                        }
                    }
                }
            }
        }

        /* Memory-mapped files via PROC_PIDREGIONPATHINFO2 (vnode-backed regions only, matching lsof -d txt) */
        if (opts->include_maps && !res->truncated) {
            uint64_t addr = 0;
            for (int rstep = 0; rstep < 4096; rstep++) {
                if (deadline_tick(&dl, &iter)) {
                    res->truncated = true;
                    break;
                }
                struct proc_regionwithpathinfo rpi;
                memset(&rpi, 0, sizeof(rpi));
                int rv = proc_pidinfo(pid, PROC_PIDREGIONPATHINFO2, addr, &rpi, (int)sizeof(rpi));
                if (rv != (int)sizeof(rpi)) break;
                const char *mp = rpi.prp_vip.vip_path;
                if (mp[0] == '/') {
                    if (opts->n_map_prefixes > 0) {
                        if (matches_any_prefix(mp, opts->map_prefixes, opts->n_map_prefixes)) {
                            strset_insert(&res->mapped_paths, mp);
                        }
                    } else if (!darwin_is_sys_skip(mp)) {
                        strset_insert(&res->mapped_paths, mp);
                    }
                }
                if (rpi.prp_prinfo.pri_size == 0) break;
                uint64_t next = rpi.prp_prinfo.pri_address + rpi.prp_prinfo.pri_size;
                if (next <= addr) break;
                addr = next;
            }
        }

        /* Argv paths via KERN_PROCARGS2 */
        if (opts->include_argv && !res->truncated && argbuf && !pid_list_contains(&argv_excl, pid)) {
            int mib[3] = { CTL_KERN, KERN_PROCARGS2, pid };
            size_t sz = argbuf_cap;
            if (sysctl(mib, 3, argbuf, &sz, NULL, 0) == 0 && sz >= sizeof(int)) {
                int nargs = 0;
                memcpy(&nargs, argbuf, sizeof(nargs));
                const char *p = argbuf + sizeof(int);
                const char *end = argbuf + sz;
                while (p < end && *p != '\0') p++;
                while (p < end && *p == '\0') p++;
                for (int ai = 0; ai < nargs && p < end; ai++) {
                    size_t l = strnlen(p, (size_t)(end - p));
                    if (l > 0) {
                        extract_argv_paths_from_token(p, home_prefix,
                                                      opts->map_prefixes, opts->n_map_prefixes,
                                                      &res->paths);
                    }
                    p += l + 1;
                }
            }
        }

        if (res->truncated) break;
    }

    free(fdbuf);
    free(argbuf);
    free(pids);
}
#endif

static void live_procs_collect(const live_procs_opts_t *opts, live_procs_result_t *res) {
    live_procs_result_init(res);
#if defined(__linux__)
    live_procs_collect_linux(opts, res);
#elif defined(__APPLE__)
    live_procs_collect_darwin(opts, res);
#else
    (void)opts;
    res->ok = false;
    live_procs_add_error(res, "unsupported-os");
#endif
}

static int cmd_live_procs(int argc, char **argv) {
    uint64_t t0 = monotonic_ns();
    live_procs_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.collect_paths = true;
    opts.budget_ms = 2500;

    const char *map_prefixes[64];
    size_t n_map_prefixes = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--uid") == 0 && i + 1 < argc) {
            const char *u = argv[++i];
            if (strcasecmp(u, "CURRENT") == 0) opts.uid_mode = 1;
            else if (strcasecmp(u, "ALL") == 0) opts.uid_mode = 2;
            else {
                fprintf(stderr, "invalid --uid (expected CURRENT or ALL)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--include-fds") == 0) {
            opts.include_fds = true;
        } else if (strcmp(argv[i], "--include-maps") == 0) {
            opts.include_maps = true;
        } else if (strcmp(argv[i], "--map-prefix") == 0 && i + 1 < argc) {
            while (i + 1 < argc && argv[i + 1][0] != '-') {
                if (n_map_prefixes < 64) map_prefixes[n_map_prefixes++] = argv[++i];
                else ++i;
            }
        } else if (strcmp(argv[i], "--include-argv") == 0) {
            opts.include_argv = true;
        } else if (strcmp(argv[i], "--include-unlinked") == 0) {
            opts.include_unlinked = true;
        } else if (strcmp(argv[i], "--include-browsers") == 0) {
            opts.include_browsers = true;
        } else if (strcmp(argv[i], "--exclude-self-pid") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v)) {
                fprintf(stderr, "invalid --exclude-self-pid\n");
                return 2;
            }
            opts.exclude_self_pid = (pid_t)v;
        } else if (strcmp(argv[i], "--budget-ms") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &opts.budget_ms)) {
                fprintf(stderr, "invalid --budget-ms\n");
                return 2;
            }
        } else {
            fprintf(stderr, "unknown live-procs option: %s\n", argv[i]);
            return 2;
        }
    }
    opts.map_prefixes = map_prefixes;
    opts.n_map_prefixes = n_map_prefixes;

    live_procs_result_t res;
    live_procs_collect(&opts, &res);

    uint64_t ms = elapsed_ms_since(t0);
    FILE *out = stdout;
    fprintf(out, "{\"ok\":%s,\"truncated\":%s,\"elapsed_ms\":%" PRIu64 ",\"pids_scanned\":%" PRIu64 ",\"paths\":",
            res.ok ? "true" : "false",
            res.truncated ? "true" : "false",
            ms, res.pids_scanned);
    json_write_strset_sorted(out, &res.paths);
    fputs(",\"mapped_paths\":", out);
    json_write_strset_sorted(out, &res.mapped_paths);
    fputs(",\"open_unlinked\":[", out);
    for (size_t i = 0; i < res.unlinked.len; i++) {
        const unlinked_file_t *u = &res.unlinked.items[i];
        if (i > 0) fputc(',', out);
        fprintf(out, "{\"dev\":%" PRIu64 ",\"ino\":%" PRIu64 ",\"size_bytes\":%" PRIu64
                     ",\"alloc_bytes\":%" PRIu64 ",\"pid\":%ld,\"comm\":",
                u->dev, u->ino, u->size_bytes, u->alloc_bytes, (long)u->pid);
        json_write_str(out, u->comm);
        fputs(",\"path\":", out);
        json_write_str(out, u->path);
        fputc('}', out);
    }
    fputs("],\"browser_starts\":[", out);
    for (size_t i = 0; i < res.browser_starts_len; i++) {
        if (i > 0) fputc(',', out);
        json_write_double_prec(out, res.browser_starts[i], 3);
    }
    fprintf(out, "],\"browser_running\":%s,\"errors\":[", res.browser_running ? "true" : "false");
    for (size_t i = 0; i < res.errors_len; i++) {
        if (i > 0) fputc(',', out);
        json_write_str(out, res.errors[i]);
    }
    fputs("]}\n", out);

    live_procs_result_free(&res);
    return 0;
}

/* =========================================================================
 * Subcommand 7: tmp-scan (parallel bounded tmpwatch entry inspector)
 * ========================================================================= */

typedef struct {
    char    *name;
    char    *path;
    uint64_t dev;
    uint64_t ino;
    uint64_t uid;
    bool     is_dir;
    double   mtime;
    char    *hold;
    uint64_t bytes;
    uint64_t alloc_bytes;
    uint64_t files;
    double   newest_mtime;
    char   **repos;
    size_t   repos_len;
    size_t   repos_cap;
    char   **loose_files;
    size_t   loose_files_len;
    size_t   loose_files_cap;
    bool     loose_files_capped;
    bool     live_pid_marker;
} tmp_entry_res_t;

typedef struct {
    const char      *root;
    int              root_fd;
    uint64_t         root_dev;
    strset_t         regen;
    bool             allow_pg_sock;
    bool             strict_orphan;
    bool             check_pid_markers;
    uint64_t         max_files_per_entry;
    uint64_t         max_loose_files;
    deadline_t       dl;
    _Atomic int      truncated;
    _Atomic size_t   next_idx;
    tmp_entry_res_t *entries;
    size_t           entries_len;
} tmp_scanner_t;

static void tmp_res_add_str(char ***arr, size_t *len, size_t *cap, const char *s) {
    if (*len == *cap) {
        size_t ncap = *cap ? (*cap * 2) : 16;
        char **na = realloc(*arr, ncap * sizeof(*na));
        if (!na) return;
        *arr = na;
        *cap = ncap;
    }
    char *copy = xstrdup(s);
    if (copy) (*arr)[(*len)++] = copy;
}

static bool tmp_pid_marker_alive(int dfd, const char *marker_name) {
    int fd = openat(dfd, marker_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return true; /* fail closed */
    char buf[128];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n < 0) return true;
    buf[n] = '\0';
    char *nl = strchr(buf, '\n');
    if (nl) *nl = '\0';
    trim_inplace(buf);
    uint64_t pid_u = 0;
    if (!parse_u64_arg(buf, &pid_u) || pid_u == 0 || pid_u > (uint64_t)INT_MAX) {
        return false;
    }
    if (kill((pid_t)pid_u, 0) == 0) return true;
    return errno != ESRCH;
}

typedef struct {
    char    *path;
    uint64_t expected_dev;
    uint64_t expected_ino;
    bool     in_regen;
    bool     under_repo;
} tmp_dir_frame_t;

static void tmp_inspect_one_entry(tmp_scanner_t *ts, tmp_entry_res_t *r) {
    if (deadline_expired(&ts->dl)) {
        atomic_store_explicit(&ts->truncated, 1, memory_order_relaxed);
        r->hold = xstrdup("budget-exceeded");
        return;
    }

    struct stat st;
    if (fstatat(ts->root_fd, r->name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        r->hold = xstrdup("unreadable");
        return;
    }
    r->dev = (uint64_t)st.st_dev;
    r->ino = (uint64_t)st.st_ino;
    r->uid = (uint64_t)st.st_uid;
    r->is_dir = S_ISDIR(st.st_mode);
    r->mtime = stat_mtime_sec(&st);
    r->newest_mtime = r->mtime;

    if (S_ISSOCK(st.st_mode) || S_ISFIFO(st.st_mode)) {
        r->hold = xstrdup("socket-or-fifo");
        return;
    }
    if (r->dev != ts->root_dev) {
        r->hold = xstrdup("nested-mount");
        return;
    }

    if (!r->is_dir) {
        if (!(S_ISREG(st.st_mode) || S_ISLNK(st.st_mode))) {
            r->hold = xstrdup("special-file");
            return;
        }
        bool sens = ts->strict_orphan ? is_sensitive_filename_strict(r->name)
                                      : is_sensitive_ignored_name(r->name);
        if (sens) {
            char hbuf[NAME_MAX + 32];
            snprintf(hbuf, sizeof(hbuf), "sensitive-file:%s", r->name);
            r->hold = xstrdup(hbuf);
            return;
        }
        r->bytes = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
        r->alloc_bytes = (st.st_blocks > 0) ? ((uint64_t)st.st_blocks * 512ULL) : 0ULL;
        if (S_ISREG(st.st_mode)) {
            r->files = 1;
            if (ts->max_loose_files > 0) {
                tmp_res_add_str(&r->loose_files, &r->loose_files_len, &r->loose_files_cap, r->path);
            } else {
                r->loose_files_capped = true;
            }
        }
        return;
    }

    /* Directory walk with 1 open FD at a time + (dev, ino) verification + O_NOFOLLOW. */
    tmp_dir_frame_t *stack = malloc(32 * sizeof(*stack));
    if (!stack) {
        r->hold = xstrdup("unreadable");
        return;
    }
    size_t sp = 0, scap = 32;
    stack[sp].path = xstrdup(r->path);
    stack[sp].expected_dev = r->dev;
    stack[sp].expected_ino = r->ino;
    stack[sp].in_regen = false;
    stack[sp].under_repo = false;
    sp++;

    uint64_t visited_entries = 0;
    uint32_t iter = 0;
    bool hold_set = false;

    while (sp > 0 && !hold_set) {
        tmp_dir_frame_t cur = stack[--sp];
        if (deadline_expired(&ts->dl)) {
            atomic_store_explicit(&ts->truncated, 1, memory_order_relaxed);
            r->hold = xstrdup("budget-exceeded");
            hold_set = true;
            free(cur.path);
            break;
        }

        int dfd = open(cur.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dfd < 0) {
            r->hold = xstrdup("unreadable-descendant");
            hold_set = true;
            free(cur.path);
            break;
        }
        struct stat dst;
        if (fstat(dfd, &dst) != 0 ||
            (uint64_t)dst.st_dev != cur.expected_dev ||
            (uint64_t)dst.st_ino != cur.expected_ino) {
            close(dfd);
            r->hold = xstrdup("unreadable-descendant");
            hold_set = true;
            free(cur.path);
            break;
        }
        if ((uint64_t)dst.st_dev != ts->root_dev) {
            close(dfd);
            r->hold = xstrdup("nested-mount");
            hold_set = true;
            free(cur.path);
            break;
        }

        /* Up-front check for .git so under_repo is exact before reading files in cur.path. */
        bool under_repo = cur.under_repo;
        struct stat gst;
        if ((ts->strict_orphan || !cur.in_regen) &&
            fstatat(dfd, ".git", &gst, AT_SYMLINK_NOFOLLOW) == 0 &&
            (S_ISDIR(gst.st_mode) || S_ISREG(gst.st_mode))) {
            tmp_res_add_str(&r->repos, &r->repos_len, &r->repos_cap, cur.path);
            under_repo = true;
        }

        DIR *dp = fdopendir(dfd);
        if (!dp) {
            close(dfd);
            r->hold = xstrdup("unreadable-descendant");
            hold_set = true;
            free(cur.path);
            break;
        }

        struct dirent *ent;
        while ((ent = readdir(dp)) != NULL) {
            if (deadline_tick(&ts->dl, &iter)) {
                atomic_store_explicit(&ts->truncated, 1, memory_order_relaxed);
                r->hold = xstrdup("budget-exceeded");
                hold_set = true;
                break;
            }
            const char *name = ent->d_name;
            if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
                continue;
            }
            if (++visited_entries > ts->max_files_per_entry) {
                r->hold = xstrdup("walk-cap-exceeded");
                hold_set = true;
                break;
            }

            struct stat est;
            if (fstatat(dfd, name, &est, AT_SYMLINK_NOFOLLOW) != 0) {
                r->hold = xstrdup("unreadable-descendant");
                hold_set = true;
                break;
            }
            mode_t mode = est.st_mode;
            if (S_ISSOCK(mode) || S_ISFIFO(mode)) {
                if (ts->allow_pg_sock && S_ISSOCK(mode) && strncmp(name, ".s.PGSQL.", 9) == 0) {
                    continue;
                }
                r->hold = xstrdup("contains-socket-or-fifo");
                hold_set = true;
                break;
            }
            if ((uint64_t)est.st_dev != ts->root_dev) {
                r->hold = xstrdup("nested-mount");
                hold_set = true;
                break;
            }
            double em = stat_mtime_sec(&est);
            if (em > r->newest_mtime) r->newest_mtime = em;

            if (S_ISDIR(mode)) {
                char *child_path = path_join_alloc(cur.path, name);
                if (!child_path) continue;
                if (sp == scap) {
                    size_t ncap = scap * 2;
                    tmp_dir_frame_t *ns = realloc(stack, ncap * sizeof(*ns));
                    if (!ns) {
                        free(child_path);
                        r->hold = xstrdup("unreadable-descendant");
                        hold_set = true;
                        break;
                    }
                    stack = ns;
                    scap = ncap;
                }
                stack[sp].path = child_path;
                stack[sp].expected_dev = (uint64_t)est.st_dev;
                stack[sp].expected_ino = (uint64_t)est.st_ino;
                stack[sp].in_regen = cur.in_regen || strset_contains(&ts->regen, name);
                stack[sp].under_repo = under_repo;
                sp++;
                continue;
            }

            if (!(S_ISREG(mode) || S_ISLNK(mode))) {
                r->hold = xstrdup("contains-special-file");
                hold_set = true;
                break;
            }

            if (ts->check_pid_markers && S_ISREG(mode) &&
                (strcmp(name, "owner.pid") == 0 || strcmp(name, "postmaster.pid") == 0)) {
                if (tmp_pid_marker_alive(dfd, name)) {
                    r->live_pid_marker = true;
                    r->hold = xstrdup("live-owner-or-pg");
                    hold_set = true;
                    break;
                }
            }

            if (ts->strict_orphan) {
                if (is_sensitive_filename_strict(name)) {
                    char hbuf[NAME_MAX + 32];
                    snprintf(hbuf, sizeof(hbuf), "sensitive-file:%s", name);
                    r->hold = xstrdup(hbuf);
                    hold_set = true;
                    break;
                }
            } else if (!cur.in_regen && !ts->allow_pg_sock && is_sensitive_ignored_name(name)) {
                char hbuf[NAME_MAX + 32];
                snprintf(hbuf, sizeof(hbuf), "sensitive-file:%s", name);
                r->hold = xstrdup(hbuf);
                hold_set = true;
                break;
            }

            r->bytes += (est.st_size > 0) ? (uint64_t)est.st_size : 0ULL;
            r->alloc_bytes += (est.st_blocks > 0) ? ((uint64_t)est.st_blocks * 512ULL) : 0ULL;
            r->files++;

            if (S_ISREG(mode) && !cur.in_regen && !under_repo && !strset_contains(&ts->regen, name)) {
                if (r->loose_files_len < ts->max_loose_files) {
                    char *fpath = path_join_alloc(cur.path, name);
                    if (fpath) {
                        tmp_res_add_str(&r->loose_files, &r->loose_files_len, &r->loose_files_cap, fpath);
                        free(fpath);
                    }
                } else {
                    r->loose_files_capped = true;
                }
            }
        }

        closedir(dp);
        free(cur.path);
    }

    while (sp > 0) free(stack[--sp].path);
    free(stack);
}

static void *tmp_scan_worker_main(void *arg) {
    tmp_scanner_t *ts = (tmp_scanner_t *)arg;
    for (;;) {
        size_t idx = atomic_fetch_add_explicit(&ts->next_idx, 1, memory_order_relaxed);
        if (idx >= ts->entries_len) break;
        tmp_inspect_one_entry(ts, &ts->entries[idx]);
    }
    return NULL;
}

static int cmd_tmp_scan(int argc, char **argv) {
    uint64_t t0 = monotonic_ns();
    const char *raw_root = NULL;
    bool entries_stdin = false;
    bool allow_pg_sock = false;
    bool strict_orphan = false;
    bool check_pid_markers = false;
    int threads = 4;
    uint64_t budget_ms = 2500;
    uint64_t max_files_per_entry = 50000;
    uint64_t max_loose_files = 4000;
    strset_t regen;
    strset_init(&regen, 1024);

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            raw_root = argv[++i];
        } else if (strcmp(argv[i], "--entries-stdin") == 0) {
            entries_stdin = true;
        } else if (strcmp(argv[i], "--regen") == 0 && i + 1 < argc) {
            while (i + 1 < argc && argv[i + 1][0] != '-') {
                strset_insert(&regen, argv[++i]);
            }
        } else if (strcmp(argv[i], "--allow-pg-sock") == 0) {
            allow_pg_sock = true;
        } else if (strcmp(argv[i], "--strict-orphan") == 0) {
            strict_orphan = true;
        } else if (strcmp(argv[i], "--check-pid-markers") == 0) {
            check_pid_markers = true;
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v) || v < 1 || v > 32) {
                fprintf(stderr, "invalid --threads\n");
                strset_destroy(&regen);
                return 2;
            }
            threads = (int)v;
        } else if (strcmp(argv[i], "--budget-ms") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &budget_ms)) {
                fprintf(stderr, "invalid --budget-ms\n");
                strset_destroy(&regen);
                return 2;
            }
        } else if (strcmp(argv[i], "--max-files-per-entry") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &max_files_per_entry)) {
                fprintf(stderr, "invalid --max-files-per-entry\n");
                strset_destroy(&regen);
                return 2;
            }
        } else if (strcmp(argv[i], "--max-loose-files") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &max_loose_files)) {
                fprintf(stderr, "invalid --max-loose-files\n");
                strset_destroy(&regen);
                return 2;
            }
        } else {
            fprintf(stderr, "unknown tmp-scan option: %s\n", argv[i]);
            strset_destroy(&regen);
            return 2;
        }
    }

    if (!raw_root) {
        fprintf(stderr, "usage: siso-disk-native tmp-scan --root <dir> [...]\n");
        strset_destroy(&regen);
        return 2;
    }

    char *root = resolve_realpath_or_dup(raw_root);
    if (!root) {
        strset_destroy(&regen);
        return 1;
    }

    int root_fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) {
        fprintf(stderr, "cannot open tmp-scan root %s: %s\n", root, strerror(errno));
        free(root);
        strset_destroy(&regen);
        return 1;
    }
    struct stat root_st;
    if (fstat(root_fd, &root_st) != 0) {
        close(root_fd);
        free(root);
        strset_destroy(&regen);
        return 1;
    }

    char **names = NULL;
    size_t n_names = 0, cap_names = 0;

    if (entries_stdin) {
        char line[NAME_MAX + 64];
        while (fgets(line, sizeof(line), stdin)) {
            size_t l = strlen(line);
            while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
            if (l == 0 || strchr(line, '/') != NULL) continue;
            if (strcmp(line, ".") == 0 || strcmp(line, "..") == 0) continue;
            tmp_res_add_str(&names, &n_names, &cap_names, line);
        }
    } else {
        uid_t my_uid = geteuid();
        int list_fd = openat(root_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (list_fd >= 0) {
            DIR *dp = fdopendir(list_fd);
            if (dp) {
                struct dirent *ent;
                while ((ent = readdir(dp)) != NULL) {
                    const char *name = ent->d_name;
                    if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
                        continue;
                    }
                    struct stat st;
                    if (fstatat(root_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
                    if (st.st_uid != my_uid) continue;
                    tmp_res_add_str(&names, &n_names, &cap_names, name);
                }
                closedir(dp);
            } else {
                close(list_fd);
            }
        }
        if (n_names > 1) qsort(names, n_names, sizeof(char *), cmp_cstr_ptr);
    }

    tmp_entry_res_t *entries = calloc(n_names ? n_names : 1, sizeof(*entries));
    if (!entries) {
        for (size_t i = 0; i < n_names; i++) free(names[i]);
        free(names);
        close(root_fd);
        free(root);
        strset_destroy(&regen);
        return 1;
    }
    for (size_t i = 0; i < n_names; i++) {
        entries[i].name = names[i];
        entries[i].path = path_join_alloc(root, names[i]);
    }
    free(names);

    tmp_scanner_t ts;
    memset(&ts, 0, sizeof(ts));
    ts.root = root;
    ts.root_fd = root_fd;
    ts.root_dev = (uint64_t)root_st.st_dev;
    ts.regen = regen;
    ts.allow_pg_sock = allow_pg_sock;
    ts.strict_orphan = strict_orphan;
    ts.check_pid_markers = check_pid_markers;
    ts.max_files_per_entry = max_files_per_entry;
    ts.max_loose_files = max_loose_files;
    deadline_init_ms(&ts.dl, budget_ms);
    atomic_store_explicit(&ts.truncated, 0, memory_order_relaxed);
    atomic_store_explicit(&ts.next_idx, 0, memory_order_relaxed);
    ts.entries = entries;
    ts.entries_len = n_names;

    if (n_names > 0) {
        int nthreads = (int)n_names < threads ? (int)n_names : threads;
        if (nthreads <= 1) {
            tmp_scan_worker_main(&ts);
        } else {
            pthread_t *tids = calloc((size_t)nthreads, sizeof(pthread_t));
            if (!tids) {
                tmp_scan_worker_main(&ts);
            } else {
                int spawned = 0;
                for (int i = 0; i < nthreads; i++) {
                    if (pthread_create(&tids[spawned], NULL, tmp_scan_worker_main, &ts) == 0) {
                        spawned++;
                    }
                }
                if (spawned == 0) tmp_scan_worker_main(&ts);
                else for (int i = 0; i < spawned; i++) pthread_join(tids[i], NULL);
                free(tids);
            }
        }
    }

    uint64_t ms = elapsed_ms_since(t0);
    bool trunc = (atomic_load_explicit(&ts.truncated, memory_order_relaxed) != 0);

    FILE *out = stdout;
    fputs("{\"root\":", out);
    json_write_str(out, root);
    fprintf(out, ",\"root_dev\":%" PRIu64 ",\"elapsed_ms\":%" PRIu64 ",\"truncated\":%s,\"entries\":[",
            ts.root_dev, ms, trunc ? "true" : "false");
    for (size_t i = 0; i < n_names; i++) {
        const tmp_entry_res_t *e = &entries[i];
        if (i > 0) fputc(',', out);
        fputs("{\"name\":", out);
        json_write_str(out, e->name);
        fputs(",\"path\":", out);
        json_write_str(out, e->path);
        fprintf(out,
                ",\"dev\":%" PRIu64 ",\"ino\":%" PRIu64 ",\"uid\":%" PRIu64
                ",\"is_dir\":%s,\"mtime\":",
                e->dev, e->ino, e->uid, e->is_dir ? "true" : "false");
        json_write_double_prec(out, e->mtime, 3);
        fputs(",\"hold\":", out);
        json_write_str_or_null(out, e->hold);
        fprintf(out, ",\"bytes\":%" PRIu64 ",\"alloc_bytes\":%" PRIu64 ",\"files\":%" PRIu64
                     ",\"newest_mtime\":",
                e->bytes, e->alloc_bytes, e->files);
        json_write_double_prec(out, e->newest_mtime, 3);
        fputs(",\"repos\":[", out);
        for (size_t j = 0; j < e->repos_len; j++) {
            if (j > 0) fputc(',', out);
            json_write_str(out, e->repos[j]);
        }
        fputs("],\"loose_files\":[", out);
        for (size_t j = 0; j < e->loose_files_len; j++) {
            if (j > 0) fputc(',', out);
            json_write_str(out, e->loose_files[j]);
        }
        fprintf(out, "],\"loose_files_capped\":%s,\"live_pid_marker\":%s}",
                e->loose_files_capped ? "true" : "false",
                e->live_pid_marker ? "true" : "false");
    }
    fputs("]}\n", out);

    for (size_t i = 0; i < n_names; i++) {
        free(entries[i].name);
        free(entries[i].path);
        free(entries[i].hold);
        for (size_t j = 0; j < entries[i].repos_len; j++) free(entries[i].repos[j]);
        free(entries[i].repos);
        for (size_t j = 0; j < entries[i].loose_files_len; j++) free(entries[i].loose_files[j]);
        free(entries[i].loose_files);
    }
    free(entries);
    close(root_fd);
    free(root);
    strset_destroy(&ts.regen);
    return 0;
}

/* =========================================================================
 * Subcommand 8: region-sizes (parallel bounded directory sizing)
 * ========================================================================= */

typedef struct {
    char *path;
} size_frame_t;

static void bounded_dir_bytes_files(const char *root_path, deadline_t *dl,
#if defined(__APPLE__)
                                    char *const *tcc_skips, size_t tcc_len,
#endif
                                    uint64_t *bytes_out, uint64_t *files_out, bool *trunc_out) {
    *bytes_out = 0;
    *files_out = 0;
    *trunc_out = false;
    if (deadline_expired(dl)) {
        *trunc_out = true;
        return;
    }

    struct stat rst;
    if (lstat(root_path, &rst) != 0) return;
    if (!S_ISDIR(rst.st_mode)) {
        *bytes_out = (rst.st_blocks > 0) ? ((uint64_t)rst.st_blocks * 512ULL) : 0ULL;
        *files_out = 1;
        return;
    }
    uint64_t root_dev = (uint64_t)rst.st_dev;

    size_frame_t *stack = malloc(64 * sizeof(*stack));
    if (!stack) return;
    size_t sp = 0, scap = 64;
    stack[sp++].path = xstrdup(root_path);

#if defined(__APPLE__)
    uint8_t *bulk_buf = malloc(APPLE_BULK_BUF_SIZE);
    struct attrlist alist;
    memset(&alist, 0, sizeof(alist));
    alist.bitmapcount = ATTR_BIT_MAP_COUNT;
    alist.commonattr = ATTR_CMN_RETURNED_ATTRS |
                       ATTR_CMN_NAME |
                       ATTR_CMN_OBJTYPE |
                       ATTR_CMN_FLAGS;
    alist.fileattr = ATTR_FILE_ALLOCSIZE;
    uint64_t bulk_opts = (uint64_t)FSOPT_PACK_INVAL_ATTRS;
#endif

    uint32_t iter = 0;
    while (sp > 0) {
        char *cur = stack[--sp].path;
        if (!cur) continue;
        if (deadline_expired(dl)) {
            *trunc_out = true;
            free(cur);
            break;
        }

        int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
        if (strcmp(cur, root_path) != 0) flags |= O_NOFOLLOW;
        int dfd = open(cur, flags);
        if (dfd < 0) {
            free(cur);
            continue;
        }
        struct stat dst;
        if (fstat(dfd, &dst) != 0 || (uint64_t)dst.st_dev != root_dev) {
            close(dfd);
            free(cur);
            continue;
        }

#if defined(__APPLE__)
        if (bulk_buf) {
            bool bulk_ok = false;
            for (;;) {
                if (deadline_expired(dl)) {
                    *trunc_out = true;
                    break;
                }
                int count = getattrlistbulk(dfd, &alist, bulk_buf, APPLE_BULK_BUF_SIZE, bulk_opts);
                if (count < 0) break;
                bulk_ok = true;
                if (count == 0) break;
                size_t off = 0;
                for (int i = 0; i < count; i++) {
                    if (deadline_tick(dl, &iter)) {
                        *trunc_out = true;
                        break;
                    }
                    if (off + sizeof(uint32_t) > APPLE_BULK_BUF_SIZE) break;
                    uint32_t elen = 0;
                    memcpy(&elen, bulk_buf + off, sizeof(elen));
                    if (elen < sizeof(uint32_t) || off + elen > APPLE_BULK_BUF_SIZE) break;

                    const uint8_t *p = bulk_buf + off + sizeof(uint32_t);
                    const uint8_t *end = bulk_buf + off + elen;

                    attribute_set_t ret;
                    if (p + sizeof(ret) > end) { off += elen; continue; }
                    memcpy(&ret, p, sizeof(ret));
                    p += sizeof(ret);

                    const uint8_t *name_pos = p;
                    attrreference_t name_ref;
                    if (p + sizeof(name_ref) > end) { off += elen; continue; }
                    memcpy(&name_ref, p, sizeof(name_ref));
                    p += sizeof(name_ref);

                    fsobj_type_t obj_type = 0;
                    if (p + sizeof(obj_type) > end) { off += elen; continue; }
                    memcpy(&obj_type, p, sizeof(obj_type));
                    p += sizeof(obj_type);

                    uint32_t bsd_flags = 0;
                    if (p + sizeof(bsd_flags) > end) { off += elen; continue; }
                    memcpy(&bsd_flags, p, sizeof(bsd_flags));
                    p += sizeof(bsd_flags);

                    if (obj_type == (fsobj_type_t)VREG) {
                        off_t alloc_sz = 0;
                        if (p + sizeof(alloc_sz) <= end) {
                            memcpy(&alloc_sz, p, sizeof(alloc_sz));
                        }
                        if (alloc_sz > 0) *bytes_out += (uint64_t)alloc_sz;
                        (*files_out)++;
                    } else if (obj_type == (fsobj_type_t)VDIR) {
                        if ((ret.commonattr & ATTR_CMN_FLAGS) && (bsd_flags & SF_FIRMLINK)) {
                            off += elen;
                            continue;
                        }
                        if (name_ref.attr_dataoffset >= 0 && name_ref.attr_length > 0 &&
                            (size_t)name_ref.attr_dataoffset + (size_t)name_ref.attr_length <= (size_t)(end - name_pos)) {
                            const char *rn = (const char *)(name_pos + name_ref.attr_dataoffset);
                            size_t nlen = strnlen(rn, (size_t)name_ref.attr_length);
                            if (nlen == 0 || (nlen == 1 && rn[0] == '.') ||
                                (nlen == 2 && rn[0] == '.' && rn[1] == '.')) {
                                off += elen;
                                continue;
                            }
                            char nbuf[NAME_MAX + 1];
                            if (nlen > (size_t)NAME_MAX) nlen = (size_t)NAME_MAX;
                            memcpy(nbuf, rn, nlen);
                            nbuf[nlen] = '\0';
                            char *cp = path_join_alloc(cur, nbuf);
                            if (cp) {
                                if (tcc_skips && apple_tcc_list_matches(tcc_skips, tcc_len, cp)) {
                                    free(cp);
                                } else {
                                    if (sp == scap) {
                                        size_t ncap = scap * 2;
                                        size_frame_t *ns = realloc(stack, ncap * sizeof(*ns));
                                        if (ns) { stack = ns; scap = ncap; }
                                        else { free(cp); cp = NULL; }
                                    }
                                    if (cp) stack[sp++].path = cp;
                                }
                            }
                        }
                    } else {
                        (*files_out)++;
                    }
                    off += elen;
                }
                if (*trunc_out) break;
            }
            if (bulk_ok || *trunc_out) {
                close(dfd);
                free(cur);
                continue;
            }
            (void)lseek(dfd, 0, SEEK_SET);
        }
#endif

        DIR *dp = fdopendir(dfd);
        if (!dp) {
            close(dfd);
            free(cur);
            continue;
        }
        struct dirent *ent;
        while ((ent = readdir(dp)) != NULL) {
            if (deadline_tick(dl, &iter)) {
                *trunc_out = true;
                break;
            }
            const char *name = ent->d_name;
            if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
                continue;
            }
            struct stat est;
            if (fstatat(dfd, name, &est, AT_SYMLINK_NOFOLLOW) != 0) continue;
            if (S_ISDIR(est.st_mode)) {
                if ((uint64_t)est.st_dev != root_dev) continue;
                char *cp = path_join_alloc(cur, name);
                if (!cp) continue;
#if defined(__APPLE__)
                if (tcc_skips && apple_tcc_list_matches(tcc_skips, tcc_len, cp)) {
                    free(cp);
                    continue;
                }
#endif
                if (sp == scap) {
                    size_t ncap = scap * 2;
                    size_frame_t *ns = realloc(stack, ncap * sizeof(*ns));
                    if (!ns) { free(cp); continue; }
                    stack = ns;
                    scap = ncap;
                }
                stack[sp++].path = cp;
            } else {
                *bytes_out += (est.st_blocks > 0) ? ((uint64_t)est.st_blocks * 512ULL) : 0ULL;
                (*files_out)++;
            }
        }
        closedir(dp);
        free(cur);
    }

#if defined(__APPLE__)
    free(bulk_buf);
#endif
    while (sp > 0) free(stack[--sp].path);
    free(stack);
}

typedef struct {
    const char *path;
    uint64_t    bytes;
    uint64_t    files;
    bool        truncated;
} region_size_res_t;

typedef struct {
    region_size_res_t *items;
    size_t             len;
    uint64_t           per_region_ms;
    deadline_t         total_dl;
    _Atomic size_t     next_idx;
    _Atomic int        any_truncated;
#if defined(__APPLE__)
    char             **tcc_skips;
    size_t             tcc_len;
#endif
} region_sizer_t;

static void *region_size_worker_main(void *arg) {
    region_sizer_t *rs = (region_sizer_t *)arg;
    for (;;) {
        size_t idx = atomic_fetch_add_explicit(&rs->next_idx, 1, memory_order_relaxed);
        if (idx >= rs->len) break;
        region_size_res_t *item = &rs->items[idx];
        if (deadline_expired(&rs->total_dl)) {
            item->truncated = true;
            atomic_store_explicit(&rs->any_truncated, 1, memory_order_relaxed);
            continue;
        }
        uint64_t now = monotonic_ns();
        uint64_t local_end = (rs->per_region_ms > 0) ? (now + rs->per_region_ms * 1000000ULL) : 0ULL;
        if (rs->total_dl.deadline_ns > 0 && (local_end == 0 || rs->total_dl.deadline_ns < local_end)) {
            local_end = rs->total_dl.deadline_ns;
        }
        deadline_t local_dl;
        deadline_init_abs(&local_dl, local_end);
        bounded_dir_bytes_files(item->path, &local_dl,
#if defined(__APPLE__)
                                rs->tcc_skips, rs->tcc_len,
#endif
                                &item->bytes, &item->files, &item->truncated);
        if (item->truncated) {
            atomic_store_explicit(&rs->any_truncated, 1, memory_order_relaxed);
        }
    }
    return NULL;
}

static int cmd_region_sizes(int argc, char **argv) {
    uint64_t t0 = monotonic_ns();
    uint64_t per_region_ms = 450;
    uint64_t total_budget_ms = 8000;
    int threads = 4;

    const char **paths = calloc((size_t)(argc > 0 ? argc : 1), sizeof(char *));
    if (!paths) return 1;
    size_t npaths = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--budget-per-region-ms") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &per_region_ms)) {
                fprintf(stderr, "invalid --budget-per-region-ms\n");
                free(paths);
                return 2;
            }
        } else if (strcmp(argv[i], "--total-budget-ms") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &total_budget_ms)) {
                fprintf(stderr, "invalid --total-budget-ms\n");
                free(paths);
                return 2;
            }
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v) || v < 1 || v > 32) {
                fprintf(stderr, "invalid --threads\n");
                free(paths);
                return 2;
            }
            threads = (int)v;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "unknown region-sizes option: %s\n", argv[i]);
            free(paths);
            return 2;
        } else {
            paths[npaths++] = argv[i];
        }
    }

#if defined(__APPLE__)
    (void)setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
                         IOPOL_SCOPE_PROCESS,
                         IOPOL_MATERIALIZE_DATALESS_FILES_OFF);
    (void)setiopolicy_np(IOPOL_TYPE_VFS_ATIME_UPDATES,
                         IOPOL_SCOPE_PROCESS,
                         IOPOL_ATIME_UPDATES_OFF);
#endif

    region_size_res_t *items = calloc(npaths ? npaths : 1, sizeof(*items));
    if (!items) {
        free(paths);
        return 1;
    }
    for (size_t i = 0; i < npaths; i++) {
        items[i].path = paths[i];
    }

    region_sizer_t rs;
    memset(&rs, 0, sizeof(rs));
    rs.items = items;
    rs.len = npaths;
    rs.per_region_ms = per_region_ms;
    deadline_init_ms(&rs.total_dl, total_budget_ms);
    atomic_store_explicit(&rs.next_idx, 0, memory_order_relaxed);
    atomic_store_explicit(&rs.any_truncated, 0, memory_order_relaxed);
#if defined(__APPLE__)
    apple_build_tcc_skips(&rs.tcc_skips, &rs.tcc_len);
#endif

    if (npaths > 0) {
        int nthreads = (int)npaths < threads ? (int)npaths : threads;
        if (nthreads <= 1) {
            region_size_worker_main(&rs);
        } else {
            pthread_t *tids = calloc((size_t)nthreads, sizeof(pthread_t));
            if (!tids) {
                region_size_worker_main(&rs);
            } else {
                int spawned = 0;
                for (int i = 0; i < nthreads; i++) {
                    if (pthread_create(&tids[spawned], NULL, region_size_worker_main, &rs) == 0) {
                        spawned++;
                    }
                }
                if (spawned == 0) region_size_worker_main(&rs);
                else for (int i = 0; i < spawned; i++) pthread_join(tids[i], NULL);
                free(tids);
            }
        }
    }

    uint64_t ms = elapsed_ms_since(t0);
    bool trunc = (atomic_load_explicit(&rs.any_truncated, memory_order_relaxed) != 0);

    FILE *out = stdout;
    fprintf(out, "{\"elapsed_ms\":%" PRIu64 ",\"truncated\":%s,\"regions\":[",
            ms, trunc ? "true" : "false");
    for (size_t i = 0; i < npaths; i++) {
        if (i > 0) fputc(',', out);
        fputs("{\"path\":", out);
        json_write_str(out, items[i].path);
        fprintf(out, ",\"bytes\":%" PRIu64 ",\"files\":%" PRIu64 ",\"truncated\":%s}",
                items[i].bytes, items[i].files, items[i].truncated ? "true" : "false");
    }
    fputs("]}\n", out);

#if defined(__APPLE__)
    for (size_t i = 0; i < rs.tcc_len; i++) free(rs.tcc_skips[i]);
    free(rs.tcc_skips);
#endif
    free(items);
    free(paths);
    return 0;
}

/* =========================================================================
 * Subcommand 9: fingerprint (parallel bounded growth attribution counters)
 * ========================================================================= */

typedef struct {
    char *path;
    bool  in_worktree;
} fp_task_t;

typedef struct {
    uint64_t target_dev;
    char   **wt_roots;
    size_t   wt_roots_len;
    char   **sacred;
    size_t   sacred_len;
#if defined(__APPLE__)
    char   **tcc_skips;
    size_t   tcc_len;
#endif
    seen128_t        seen_inodes;
    seen64_t         seen_extents;
#if defined(__linux__)
    seen128_t        seen_ranges;
#endif
    deadline_t       dl;
    _Atomic int      walk_incomplete;
    _Atomic uint64_t files_seen;
    _Atomic uint64_t c_sqlite;
    _Atomic uint64_t c_git_tmp_pack;
    _Atomic uint64_t c_worktrees;
    _Atomic uint64_t c_clones;
    _Atomic uint64_t c_logs;
    _Atomic uint64_t c_swapfiles;

    fp_task_t       *queue;
    size_t           queue_len;
    size_t           queue_cap;
    size_t           active_workers;
    pthread_mutex_t  queue_mu;
    pthread_cond_t   queue_cv;
} fp_ctx_t;

static bool fp_path_under_list(const char *path, char *const *list, size_t len) {
    for (size_t i = 0; i < len; i++) {
        size_t l = strlen(list[i]);
        if (l == 0) continue;
        if (strcmp(path, list[i]) == 0 ||
            (strncmp(path, list[i], l) == 0 && (list[i][l - 1] == '/' || path[l] == '/'))) {
            return true;
        }
    }
    return false;
}

static bool fp_is_sqlite_name(const char *name) {
    const char *p = name;
    while ((p = strchr(p, '.')) != NULL) {
        if (strncmp(p, ".sqlite3", 8) == 0) {
            char c = p[8];
            if (c == '\0' || c == '-' || c == '.') return true;
        } else if (strncmp(p, ".sqlite", 7) == 0) {
            char c = p[7];
            if (c == '\0' || c == '-' || c == '.') return true;
        } else if (strncmp(p, ".db", 3) == 0) {
            char c = p[3];
            if (c == '\0' || c == '-' || c == '.') return true;
        }
        p++;
    }
    return false;
}

static bool fp_is_log_name(const char *name) {
    const char *p = name;
    while ((p = strchr(p, '.')) != NULL) {
        if (strncmp(p, ".log", 4) == 0 && (p[4] == '\0' || p[4] == '.')) {
            return true;
        }
        p++;
    }
    return false;
}

#if defined(__linux__)
/* Count only repeated shared ranges on the target device. A shared prefix
 * says nothing about the private tail of a partially rewritten reflink. */
static uint64_t linux_fiemap_duplicates(fp_ctx_t *ctx, int dfd, const char *name, uint64_t allocated) {
    int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 0;
    uint64_t start = 0, duplicates = 0, remaining = allocated;
    for (unsigned page = 0; page < SISO_FIEMAP_MAX_PAGES && !deadline_expired(&ctx->dl); page++) {
        struct siso_fiemap_req req = {0};
        req.fm_start = start;
        req.fm_length = UINT64_MAX - start;
        req.fm_extent_count = SISO_FIEMAP_PAGE_SIZE;
        if (ioctl(fd, SISO_FS_IOC_FIEMAP, &req) != 0 || !req.fm_mapped_extents ||
            req.fm_mapped_extents > SISO_FIEMAP_PAGE_SIZE) break;
        for (uint32_t i = 0; i < req.fm_mapped_extents; i++) {
            const struct siso_fiemap_extent *e = &req.ext[i];
            if (!e->fe_length || e->fe_logical < start || e->fe_length > UINT64_MAX - e->fe_logical)
                goto done;
            start = e->fe_logical + e->fe_length;
            if ((e->fe_flags & SISO_FIEMAP_SHARED) && !(e->fe_flags & SISO_FIEMAP_UNMAPPABLE) &&
                e->fe_physical && e->fe_length <= remaining) {
                if (!seen128_first(&ctx->seen_ranges, e->fe_physical, e->fe_length))
                    duplicates += e->fe_length;
                remaining -= e->fe_length;
            }
            if (e->fe_flags & SISO_FIEMAP_LAST) goto done;
        }
    }
done:
    close(fd);
    return duplicates;
}
#endif

static void fp_account_file(fp_ctx_t *ctx, int dfd, const char *name,
                            bool parent_is_pack, bool in_worktree,
                            uint64_t dev, uint64_t ino, uint64_t alloc_bytes,
                            bool has_clone_id, uint64_t clone_id) {
    if (dev != ctx->target_dev) return;
    if (!seen128_first(&ctx->seen_inodes, dev, ino)) return;
    atomic_fetch_add_explicit(&ctx->files_seen, 1, memory_order_relaxed);

    if (fp_is_sqlite_name(name)) {
        atomic_fetch_add_explicit(&ctx->c_sqlite, alloc_bytes, memory_order_relaxed);
        return;
    }
    if (is_git_temp_name(name, parent_is_pack)) {
        atomic_fetch_add_explicit(&ctx->c_git_tmp_pack, alloc_bytes, memory_order_relaxed);
        return;
    }
    if (fp_is_log_name(name)) {
        atomic_fetch_add_explicit(&ctx->c_logs, alloc_bytes, memory_order_relaxed);
        return;
    }
#if defined(__linux__)
    if (strncmp(name, "swapfile", 8) == 0) {
        atomic_fetch_add_explicit(&ctx->c_swapfiles, alloc_bytes, memory_order_relaxed);
        return;
    }
#endif

    if (has_clone_id && clone_id != 0) {
        if (!seen64_first(&ctx->seen_extents, clone_id)) {
            atomic_fetch_add_explicit(&ctx->c_clones, alloc_bytes, memory_order_relaxed);
            return;
        }
    }
#if defined(__linux__)
    else if (dfd >= 0 && alloc_bytes >= (1024ULL * 1024ULL)) {
        uint64_t shared = linux_fiemap_duplicates(ctx, dfd, name, alloc_bytes);
        atomic_fetch_add_explicit(&ctx->c_clones, shared, memory_order_relaxed);
        alloc_bytes -= shared;
    }
#else
    (void)dfd;
#endif

    if (in_worktree) {
        atomic_fetch_add_explicit(&ctx->c_worktrees, alloc_bytes, memory_order_relaxed);
    }
}

static void fp_push_batch_and_finish(fp_ctx_t *ctx, fp_task_t *batch, size_t nbatch, bool dec_active) {
    pthread_mutex_lock(&ctx->queue_mu);
    bool stopped = (atomic_load_explicit(&ctx->dl.expired, memory_order_relaxed) != 0);
    if (nbatch > 0 && stopped) {
        for (size_t i = 0; i < nbatch; i++) free(batch[i].path);
        nbatch = 0;
    }
    if (nbatch > 0) {
        if (ctx->queue_len + nbatch > ctx->queue_cap) {
            size_t ncap = ctx->queue_cap ? ctx->queue_cap * 2 : 128;
            while (ncap < ctx->queue_len + nbatch) ncap *= 2;
            fp_task_t *nq = realloc(ctx->queue, ncap * sizeof(*nq));
            if (nq) {
                ctx->queue = nq;
                ctx->queue_cap = ncap;
            }
        }
        if (ctx->queue_len + nbatch <= ctx->queue_cap) {
            for (size_t i = nbatch; i > 0; i--) {
                ctx->queue[ctx->queue_len++] = batch[i - 1];
            }
        } else {
            for (size_t i = 0; i < nbatch; i++) free(batch[i].path);
        }
    }
    if (dec_active && ctx->active_workers > 0) {
        ctx->active_workers--;
    }
    if (stopped || nbatch > 1 || (ctx->queue_len == 0 && ctx->active_workers == 0)) {
        pthread_cond_broadcast(&ctx->queue_cv);
    } else if (nbatch == 1) {
        pthread_cond_signal(&ctx->queue_cv);
    }
    pthread_mutex_unlock(&ctx->queue_mu);
}

static void fp_walk_one_dir(fp_ctx_t *ctx, const fp_task_t *task,
#if defined(__APPLE__)
                            uint8_t *bulk_buf,
#endif
                            fp_task_t **children_out, size_t *nchildren_out, size_t *cap_out) {
    if (fp_path_under_list(task->path, ctx->sacred, ctx->sacred_len)) return;
#if defined(__APPLE__)
    if (apple_tcc_list_matches(ctx->tcc_skips, ctx->tcc_len, task->path)) return;
#endif

    int dfd = open(task->path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        if (errno == EACCES || errno == EPERM) {
            atomic_store_explicit(&ctx->walk_incomplete, 1, memory_order_relaxed);
        }
        return;
    }
    struct stat dst;
    if (fstat(dfd, &dst) != 0 || (uint64_t)dst.st_dev != ctx->target_dev) {
        close(dfd);
        return;
    }

    const char *sl = strrchr(task->path, '/');
    const char *dir_base = sl ? (sl + 1) : task->path;
    bool parent_is_pack = (strcmp(dir_base, "pack") == 0);
    bool in_wt = task->in_worktree || fp_path_under_list(task->path, ctx->wt_roots, ctx->wt_roots_len);

    uint32_t iter = 0;

#if defined(__APPLE__)
    if (bulk_buf) {
        struct attrlist alist;
        memset(&alist, 0, sizeof(alist));
        alist.bitmapcount = ATTR_BIT_MAP_COUNT;
        alist.commonattr = ATTR_CMN_RETURNED_ATTRS |
                           ATTR_CMN_NAME |
                           ATTR_CMN_OBJTYPE |
                           ATTR_CMN_FLAGS |
                           ATTR_CMN_FILEID;
        alist.fileattr = ATTR_FILE_ALLOCSIZE;
        alist.forkattr = ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS;
        uint64_t opts = (uint64_t)(FSOPT_ATTR_CMN_EXTENDED | FSOPT_PACK_INVAL_ATTRS);

        bool bulk_ok = false;
        for (;;) {
            if (deadline_expired(&ctx->dl)) {
                atomic_store_explicit(&ctx->walk_incomplete, 1, memory_order_relaxed);
                break;
            }
            int count = getattrlistbulk(dfd, &alist, bulk_buf, APPLE_BULK_BUF_SIZE, opts);
            if (count < 0) break;
            bulk_ok = true;
            if (count == 0) break;
            size_t off = 0;
            for (int i = 0; i < count; i++) {
                if (deadline_tick(&ctx->dl, &iter)) {
                    atomic_store_explicit(&ctx->walk_incomplete, 1, memory_order_relaxed);
                    break;
                }
                if (off + sizeof(uint32_t) > APPLE_BULK_BUF_SIZE) break;
                uint32_t elen = 0;
                memcpy(&elen, bulk_buf + off, sizeof(elen));
                if (elen < sizeof(uint32_t) || off + elen > APPLE_BULK_BUF_SIZE) break;

                const uint8_t *p = bulk_buf + off + sizeof(uint32_t);
                const uint8_t *end = bulk_buf + off + elen;

                attribute_set_t ret;
                if (p + sizeof(ret) > end) { off += elen; continue; }
                memcpy(&ret, p, sizeof(ret));
                p += sizeof(ret);

                const uint8_t *name_pos = p;
                attrreference_t name_ref;
                if (p + sizeof(name_ref) > end) { off += elen; continue; }
                memcpy(&name_ref, p, sizeof(name_ref));
                p += sizeof(name_ref);

                fsobj_type_t obj_type = 0;
                if (p + sizeof(obj_type) > end) { off += elen; continue; }
                memcpy(&obj_type, p, sizeof(obj_type));
                p += sizeof(obj_type);

                uint32_t bsd_flags = 0;
                if (p + sizeof(bsd_flags) > end) { off += elen; continue; }
                memcpy(&bsd_flags, p, sizeof(bsd_flags));
                p += sizeof(bsd_flags);

                uint64_t file_id = 0;
                if (p + sizeof(file_id) > end) { off += elen; continue; }
                memcpy(&file_id, p, sizeof(file_id));
                p += sizeof(file_id);

                char nbuf[NAME_MAX + 1];
                nbuf[0] = '\0';
                if (name_ref.attr_dataoffset >= 0 && name_ref.attr_length > 0 &&
                    (size_t)name_ref.attr_dataoffset + (size_t)name_ref.attr_length <= (size_t)(end - name_pos)) {
                    const char *rn = (const char *)(name_pos + name_ref.attr_dataoffset);
                    size_t nlen = strnlen(rn, (size_t)name_ref.attr_length);
                    if (nlen > (size_t)NAME_MAX) nlen = (size_t)NAME_MAX;
                    memcpy(nbuf, rn, nlen);
                    nbuf[nlen] = '\0';
                }
                if (nbuf[0] == '\0' || (nbuf[0] == '.' && (nbuf[1] == '\0' || (nbuf[1] == '.' && nbuf[2] == '\0')))) {
                    off += elen;
                    continue;
                }

                if (obj_type == (fsobj_type_t)VREG) {
                    off_t alloc_sz = 0;
                    uint64_t clone_id = 0;
                    uint64_t ext_flags = 0;
                    if (p + sizeof(alloc_sz) <= end) { memcpy(&alloc_sz, p, sizeof(alloc_sz)); p += sizeof(alloc_sz); }
                    if (p + sizeof(clone_id) <= end) { memcpy(&clone_id, p, sizeof(clone_id)); p += sizeof(clone_id); }
                    if (p + sizeof(ext_flags) <= end) { memcpy(&ext_flags, p, sizeof(ext_flags)); p += sizeof(ext_flags); }
                    bool has_clone = ((ret.forkattr & ATTR_CMNEXT_CLONEID) != 0) &&
                                     ((ret.forkattr & ATTR_CMNEXT_EXT_FLAGS) != 0) &&
                                     ((ext_flags & SISO_EF_SHARES_ALL_BLOCKS) != 0) &&
                                     (clone_id != 0);
                    uint64_t ab = (alloc_sz > 0) ? (uint64_t)alloc_sz : 0ULL;
                    fp_account_file(ctx, -1, nbuf, parent_is_pack, in_wt,
                                    ctx->target_dev, file_id, ab, has_clone, clone_id);
                } else if (obj_type == (fsobj_type_t)VDIR) {
                    if ((ret.commonattr & ATTR_CMN_FLAGS) && (bsd_flags & SF_FIRMLINK)) {
                        off += elen;
                        continue;
                    }
                    char *cp = path_join_alloc(task->path, nbuf);
                    if (cp) {
                        if (*nchildren_out == *cap_out) {
                            size_t ncap = *cap_out ? (*cap_out * 2) : 32;
                            fp_task_t *nc = realloc(*children_out, ncap * sizeof(*nc));
                            if (nc) { *children_out = nc; *cap_out = ncap; }
                            else { free(cp); cp = NULL; }
                        }
                        if (cp) {
                            (*children_out)[*nchildren_out].path = cp;
                            (*children_out)[*nchildren_out].in_worktree = in_wt;
                            (*nchildren_out)++;
                        }
                    }
                }
                off += elen;
            }
            if (deadline_expired(&ctx->dl)) break;
        }
        if (bulk_ok || deadline_expired(&ctx->dl)) {
            close(dfd);
            return;
        }
        (void)lseek(dfd, 0, SEEK_SET);
    }
#endif

    DIR *dp = fdopendir(dfd);
    if (!dp) {
        close(dfd);
        return;
    }
    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        if (deadline_tick(&ctx->dl, &iter)) {
            atomic_store_explicit(&ctx->walk_incomplete, 1, memory_order_relaxed);
            break;
        }
        const char *name = ent->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) continue;
        struct stat est;
        if (fstatat(dfd, name, &est, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (S_ISDIR(est.st_mode)) {
            if ((uint64_t)est.st_dev != ctx->target_dev) continue;
            char *cp = path_join_alloc(task->path, name);
            if (!cp) continue;
            if (*nchildren_out == *cap_out) {
                size_t ncap = *cap_out ? (*cap_out * 2) : 32;
                fp_task_t *nc = realloc(*children_out, ncap * sizeof(*nc));
                if (!nc) { free(cp); continue; }
                *children_out = nc;
                *cap_out = ncap;
            }
            (*children_out)[*nchildren_out].path = cp;
            (*children_out)[*nchildren_out].in_worktree = in_wt;
            (*nchildren_out)++;
        } else if (S_ISREG(est.st_mode)) {
            uint64_t ab = (est.st_blocks > 0) ? ((uint64_t)est.st_blocks * 512ULL) : 0ULL;
            fp_account_file(ctx, dfd, name, parent_is_pack, in_wt,
                            (uint64_t)est.st_dev, (uint64_t)est.st_ino, ab, false, 0);
        }
    }
    closedir(dp);
}

static void *fp_worker_main(void *arg) {
    fp_ctx_t *ctx = (fp_ctx_t *)arg;
    fp_task_t *children = NULL;
    size_t children_cap = 0;
#if defined(__APPLE__)
    uint8_t *bulk_buf = malloc(APPLE_BULK_BUF_SIZE);
#endif

    for (;;) {
        pthread_mutex_lock(&ctx->queue_mu);
        while (ctx->queue_len == 0) {
            if (ctx->active_workers == 0) {
                pthread_mutex_unlock(&ctx->queue_mu);
                goto done;
            }
            pthread_cond_wait(&ctx->queue_cv, &ctx->queue_mu);
        }
        fp_task_t task = ctx->queue[--ctx->queue_len];
        if (deadline_expired(&ctx->dl)) {
            atomic_store_explicit(&ctx->walk_incomplete, 1, memory_order_relaxed);
            free(task.path);
            while (ctx->queue_len > 0) free(ctx->queue[--ctx->queue_len].path);
            if (ctx->active_workers == 0) pthread_cond_broadcast(&ctx->queue_cv);
            pthread_mutex_unlock(&ctx->queue_mu);
            goto done;
        }
        ctx->active_workers++;
        pthread_mutex_unlock(&ctx->queue_mu);

        size_t nchildren = 0;
        fp_walk_one_dir(ctx, &task,
#if defined(__APPLE__)
                        bulk_buf,
#endif
                        &children, &nchildren, &children_cap);
        free(task.path);
        fp_push_batch_and_finish(ctx, children, nchildren, true);
    }

done:
#if defined(__APPLE__)
    free(bulk_buf);
#endif
    free(children);
    return NULL;
}

static void fp_scan_watch(fp_ctx_t *ctx, const char *watch_path) {
    char *copy = xstrdup(watch_path);
    if (!copy) return;
    size_t len = strlen(copy);
    while (len > 1 && copy[len - 1] == '/') copy[--len] = '\0';
    char *sl = strrchr(copy, '/');
    const char *dir = sl ? (sl == copy ? "/" : copy) : ".";
    const char *base = sl ? (sl + 1) : copy;
    if (sl && sl != copy) *sl = '\0';
    size_t blen = strlen(base);
    if (blen == 0) {
        free(copy);
        return;
    }
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        DIR *dp = fdopendir(dfd);
        if (dp) {
            struct dirent *ent;
            while ((ent = readdir(dp)) != NULL) {
                const char *n = ent->d_name;
                if (strncmp(n, base, blen) != 0) continue;
                char next = n[blen];
                if (next != '\0' && next != '.' && next != '-') continue;
                struct stat st;
                if (fstatat(dfd, n, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode)) continue;
                uint64_t ab = (st.st_blocks > 0) ? ((uint64_t)st.st_blocks * 512ULL) : 0ULL;
                fp_account_file(ctx, dfd, n, false, false,
                                (uint64_t)st.st_dev, (uint64_t)st.st_ino, ab, false, 0);
            }
            closedir(dp);
        } else {
            close(dfd);
        }
    }
    free(copy);
}

static int cmd_fingerprint(int argc, char **argv) {
    uint64_t t0 = monotonic_ns();
    const char *path = "/";
    int threads = 4;
    uint64_t budget_ms = 1500;

    char **watches = NULL;   size_t n_watches = 0, cap_watches = 0;
    char **wt_roots = NULL;  size_t n_wt = 0, cap_wt = 0;
    char **roots = NULL;     size_t n_roots = 0, cap_roots = 0;
    char **sacred = NULL;    size_t n_sacred = 0, cap_sacred = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--path") == 0 && i + 1 < argc) {
            path = argv[++i];
        } else if (strcmp(argv[i], "--watch") == 0 && i + 1 < argc) {
            while (i + 1 < argc && argv[i + 1][0] != '-') {
                tmp_res_add_str(&watches, &n_watches, &cap_watches, argv[++i]);
            }
        } else if (strcmp(argv[i], "--worktree-root") == 0 && i + 1 < argc) {
            while (i + 1 < argc && argv[i + 1][0] != '-') {
                char *rp = resolve_realpath_or_dup(argv[++i]);
                if (rp) {
                    tmp_res_add_str(&wt_roots, &n_wt, &cap_wt, rp);
                    tmp_res_add_str(&roots, &n_roots, &cap_roots, rp);
                    free(rp);
                }
            }
        } else if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            while (i + 1 < argc && argv[i + 1][0] != '-') {
                char *rp = resolve_realpath_or_dup(argv[++i]);
                if (rp) {
                    tmp_res_add_str(&roots, &n_roots, &cap_roots, rp);
                    free(rp);
                }
            }
        } else if (strcmp(argv[i], "--sacred") == 0 && i + 1 < argc) {
            while (i + 1 < argc && argv[i + 1][0] != '-') {
                char *rp = resolve_realpath_or_dup(argv[++i]);
                if (rp) {
                    tmp_res_add_str(&sacred, &n_sacred, &cap_sacred, rp);
                    free(rp);
                }
            }
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v) || v < 1 || v > 32) {
                fprintf(stderr, "invalid --threads\n");
                return 2;
            }
            threads = (int)v;
        } else if (strcmp(argv[i], "--budget-ms") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &budget_ms)) {
                fprintf(stderr, "invalid --budget-ms\n");
                return 2;
            }
        } else {
            fprintf(stderr, "unknown fingerprint option: %s\n", argv[i]);
            return 2;
        }
    }

#if defined(__APPLE__)
    (void)setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
                         IOPOL_SCOPE_PROCESS,
                         IOPOL_MATERIALIZE_DATALESS_FILES_OFF);
    (void)setiopolicy_np(IOPOL_TYPE_VFS_ATIME_UPDATES,
                         IOPOL_SCOPE_PROCESS,
                         IOPOL_ATIME_UPDATES_OFF);
#endif

    char **errors = NULL;
    size_t n_errors = 0, cap_errors = 0;

    struct stat pst;
    uint64_t target_dev = 0;
    if (stat(path, &pst) == 0) {
        target_dev = (uint64_t)pst.st_dev;
    } else {
        tmp_res_add_str(&errors, &n_errors, &cap_errors, "stat:failed");
    }

    struct statvfs sv;
    uint64_t free_bytes = 0;
    if (statvfs(path, &sv) == 0) {
        uint64_t frsize = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
        free_bytes = (uint64_t)sv.f_bavail * frsize;
    } else {
        tmp_res_add_str(&errors, &n_errors, &cap_errors, "statvfs:failed");
    }

    /* 1. open_unlinked via internal live-procs unlinked scan */
    bool has_open_unlinked = false;
    uint64_t open_unlinked_bytes = 0;
    {
        live_procs_opts_t lopts;
        memset(&lopts, 0, sizeof(lopts));
        lopts.uid_mode = 0;
        lopts.collect_paths = false;
        lopts.include_unlinked = true;
        uint64_t lp_budget = budget_ms / 3;
        if (lp_budget > 400) lp_budget = 400;
        if (lp_budget < 50 && budget_ms > 0) lp_budget = budget_ms;
        lopts.budget_ms = lp_budget;

        live_procs_result_t lres;
        live_procs_collect(&lopts, &lres);
        if (lres.ok) {
            has_open_unlinked = true;
            for (size_t i = 0; i < lres.unlinked.len; i++) {
                const unlinked_file_t *u = &lres.unlinked.items[i];
                if (u->dev == target_dev) {
                    open_unlinked_bytes += (u->alloc_bytes > 0) ? u->alloc_bytes : u->size_bytes;
                }
            }
        } else {
            tmp_res_add_str(&errors, &n_errors, &cap_errors, "open_unlinked:probe-failed");
        }
        live_procs_result_free(&lres);
    }

    /* 2. swapfiles (Darwin VM dir; Linux counted in walk) */
    bool has_swapfiles = true;
    uint64_t darwin_swapfiles = 0;
#if defined(__APPLE__)
    {
        int vfd = open("/System/Volumes/VM", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (vfd >= 0) {
            DIR *dp = fdopendir(vfd);
            if (dp) {
                struct dirent *ent;
                while ((ent = readdir(dp)) != NULL) {
                    if (strncmp(ent->d_name, "swapfile", 8) != 0) continue;
                    struct stat st;
                    if (fstatat(vfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
                        darwin_swapfiles += (st.st_blocks > 0) ? ((uint64_t)st.st_blocks * 512ULL) : 0ULL;
                    }
                }
                closedir(dp);
            } else {
                close(vfd);
                has_swapfiles = false;
                tmp_res_add_str(&errors, &n_errors, &cap_errors, "swapfiles:unreadable");
            }
        } else {
            has_swapfiles = false;
            tmp_res_add_str(&errors, &n_errors, &cap_errors, "swapfiles:unreadable");
        }
    }
#endif

    /* 3. Watches + parallel bounded walk across roots */
    n_roots = dedup_ancestor_roots(roots, n_roots);

    fp_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.target_dev = target_dev;
    ctx.wt_roots = wt_roots;
    ctx.wt_roots_len = n_wt;
    ctx.sacred = sacred;
    ctx.sacred_len = n_sacred;
#if defined(__APPLE__)
    apple_build_tcc_skips(&ctx.tcc_skips, &ctx.tcc_len);
#endif
    seen128_init(&ctx.seen_inodes);
    seen64_init(&ctx.seen_extents);
#if defined(__linux__)
    seen128_init(&ctx.seen_ranges);
#endif
    uint64_t spent_ms = elapsed_ms_since(t0);
    uint64_t rem_ms = (budget_ms == 0) ? 0 : ((budget_ms > spent_ms) ? (budget_ms - spent_ms) : 1);
    deadline_init_ms(&ctx.dl, rem_ms);
    atomic_store_explicit(&ctx.walk_incomplete, 0, memory_order_relaxed);
    atomic_store_explicit(&ctx.files_seen, 0, memory_order_relaxed);
    atomic_store_explicit(&ctx.c_sqlite, 0, memory_order_relaxed);
    atomic_store_explicit(&ctx.c_git_tmp_pack, 0, memory_order_relaxed);
    atomic_store_explicit(&ctx.c_worktrees, 0, memory_order_relaxed);
    atomic_store_explicit(&ctx.c_clones, 0, memory_order_relaxed);
    atomic_store_explicit(&ctx.c_logs, 0, memory_order_relaxed);
    atomic_store_explicit(&ctx.c_swapfiles, darwin_swapfiles, memory_order_relaxed);
    pthread_mutex_init(&ctx.queue_mu, NULL);
    pthread_cond_init(&ctx.queue_cv, NULL);

    for (size_t i = 0; i < n_watches; i++) {
        fp_scan_watch(&ctx, watches[i]);
    }

    if (n_roots > 0) {
        fp_task_t *init_tasks = calloc(n_roots, sizeof(*init_tasks));
        size_t ninit = 0;
        if (init_tasks) {
            for (size_t i = 0; i < n_roots; i++) {
                struct stat rst;
                if (lstat(roots[i], &rst) == 0 && S_ISDIR(rst.st_mode)) {
                    init_tasks[ninit].path = xstrdup(roots[i]);
                    init_tasks[ninit].in_worktree = fp_path_under_list(roots[i], wt_roots, n_wt);
                    if (init_tasks[ninit].path) ninit++;
                }
            }
            fp_push_batch_and_finish(&ctx, init_tasks, ninit, false);
            free(init_tasks);
        }

        if (threads <= 1) {
            fp_worker_main(&ctx);
        } else {
            pthread_t *tids = calloc((size_t)threads, sizeof(pthread_t));
            if (!tids) {
                fp_worker_main(&ctx);
            } else {
                int spawned = 0;
                for (int i = 0; i < threads; i++) {
                    if (pthread_create(&tids[spawned], NULL, fp_worker_main, &ctx) == 0) spawned++;
                }
                if (spawned == 0) fp_worker_main(&ctx);
                else for (int i = 0; i < spawned; i++) pthread_join(tids[i], NULL);
                free(tids);
            }
        }
    }

    uint64_t ms = elapsed_ms_since(t0);
    bool walk_inc = (atomic_load_explicit(&ctx.walk_incomplete, memory_order_relaxed) != 0);

    FILE *out = stdout;
    fprintf(out,
            "{\"elapsed_ms\":%" PRIu64 ",\"dev\":%" PRIu64 ",\"free_bytes\":%" PRIu64
            ",\"walk_incomplete\":%s,\"files_seen\":%" PRIu64 ",\"counters\":{\"open_unlinked\":",
            ms, target_dev, free_bytes,
            walk_inc ? "true" : "false",
            (uint64_t)atomic_load_explicit(&ctx.files_seen, memory_order_relaxed));
    json_write_u64_or_null(out, has_open_unlinked, open_unlinked_bytes);
    fputs(",\"swapfiles\":", out);
    json_write_u64_or_null(out, has_swapfiles,
                           (uint64_t)atomic_load_explicit(&ctx.c_swapfiles, memory_order_relaxed));
    fprintf(out,
            ",\"sqlite\":%" PRIu64
            ",\"git_tmp_pack\":%" PRIu64
            ",\"worktrees\":%" PRIu64
            ",\"clones\":%" PRIu64
            ",\"logs\":%" PRIu64 "},\"errors\":[",
            (uint64_t)atomic_load_explicit(&ctx.c_sqlite, memory_order_relaxed),
            (uint64_t)atomic_load_explicit(&ctx.c_git_tmp_pack, memory_order_relaxed),
            (uint64_t)atomic_load_explicit(&ctx.c_worktrees, memory_order_relaxed),
            (uint64_t)atomic_load_explicit(&ctx.c_clones, memory_order_relaxed),
            (uint64_t)atomic_load_explicit(&ctx.c_logs, memory_order_relaxed));
    for (size_t i = 0; i < n_errors; i++) {
        if (i > 0) fputc(',', out);
        json_write_str(out, errors[i]);
    }
    fputs("]}\n", out);

#if defined(__APPLE__)
    for (size_t i = 0; i < ctx.tcc_len; i++) free(ctx.tcc_skips[i]);
    free(ctx.tcc_skips);
#endif
    free(ctx.queue);
    seen128_destroy(&ctx.seen_inodes);
    seen64_destroy(&ctx.seen_extents);
#if defined(__linux__)
    seen128_destroy(&ctx.seen_ranges);
#endif
    pthread_mutex_destroy(&ctx.queue_mu);
    pthread_cond_destroy(&ctx.queue_cv);
    for (size_t i = 0; i < n_watches; i++) free(watches[i]);
    free(watches);
    for (size_t i = 0; i < n_wt; i++) free(wt_roots[i]);
    free(wt_roots);
    for (size_t i = 0; i < n_roots; i++) free(roots[i]);
    free(roots);
    for (size_t i = 0; i < n_sacred; i++) free(sacred[i]);
    free(sacred);
    for (size_t i = 0; i < n_errors; i++) free(errors[i]);
    free(errors);
    return 0;
}

/* =========================================================================
 * Subcommand 10: fast-audit (<50ms single-pass host health probe)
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

static void scan_tmp_dir(const char *path, int64_t cutoff_epoch, deadline_t *dl, tmp_dir_summary_t *out) {
    memset(out, 0, sizeof(*out));
    out->path = xstrdup(path);

    int dfd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return;
    DIR *dp = fdopendir(dfd);
    if (!dp) {
        close(dfd);
        return;
    }

    uint32_t iter = 0;
    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        if (deadline_tick(dl, &iter)) break;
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

static void scan_vm_disks_walk(const char *dir, int depth, int max_depth, deadline_t *dl, vm_disk_list_t *out) {
    if (deadline_expired(dl)) return;
    int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    if (depth > 0) flags |= O_NOFOLLOW;
    int dfd = open(dir, flags);
    if (dfd < 0) return;

    DIR *dp = fdopendir(dfd);
    if (!dp) {
        close(dfd);
        return;
    }

    uint32_t iter = 0;
    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        if (deadline_tick(dl, &iter)) break;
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
                    scan_vm_disks_walk(child, depth + 1, max_depth, dl, out);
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

typedef struct {
    const char        *path;
    int64_t            cutoff;
    deadline_t        *dl;
    tmp_dir_summary_t *out;
} fast_tmp_job_t;

static void *fast_tmp_worker(void *arg) {
    fast_tmp_job_t *j = (fast_tmp_job_t *)arg;
    scan_tmp_dir(j->path, j->cutoff, j->dl, j->out);
    return NULL;
}

typedef struct {
    char    *path;
    char    *root;
    uint64_t bytes;
    bool     live_browser;
} chrome_clone_entry_t;

typedef struct {
    chrome_clone_entry_t *items;
    size_t len;
    size_t cap;
} chrome_clone_list_t;

static void probe_chrome_clones_shallow(deadline_t *dl, chrome_clone_list_t *out) {
    memset(out, 0, sizeof(*out));
    char clone_roots[2][PATH_MAX];
    size_t n_roots = 0;

#if defined(__APPLE__)
    char tmp_dir[PATH_MAX] = "";
    size_t clen = confstr(_CS_DARWIN_USER_TEMP_DIR, tmp_dir, sizeof(tmp_dir));
    if (clen == 0 || clen >= sizeof(tmp_dir) || tmp_dir[0] != '/') {
        const char *te = getenv("TMPDIR");
        if (te && te[0] == '/') copy_str_bounded(tmp_dir, sizeof(tmp_dir), te);
    }
    if (tmp_dir[0] == '/') {
        size_t l = strlen(tmp_dir);
        while (l > 1 && tmp_dir[l - 1] == '/') tmp_dir[--l] = '\0';
        char *sl = strrchr(tmp_dir, '/');
        if (sl && sl > tmp_dir) {
            *sl = '\0';
            if (path_join_buf(clone_roots[n_roots], PATH_MAX, tmp_dir,
                              "X/com.google.Chrome.code_sign_clone")) {
                n_roots++;
            }
        }
    }
    live_procs_result_t bres;
    bool have_browsers = false;
    if (n_roots > 0) {
        struct stat cst;
        if (stat(clone_roots[0], &cst) == 0 && S_ISDIR(cst.st_mode)) {
            live_procs_opts_t bopts;
            memset(&bopts, 0, sizeof(bopts));
            bopts.collect_paths = false;
            bopts.include_browsers = true;
            bopts.budget_ms = 250;
            live_procs_collect(&bopts, &bres);
            have_browsers = true;
        }
    }
#elif defined(__linux__)
    copy_str_bounded(clone_roots[n_roots++], PATH_MAX, "/tmp/com.google.Chrome.code_sign_clone");
    copy_str_bounded(clone_roots[n_roots++], PATH_MAX, "/var/tmp/com.google.Chrome.code_sign_clone");
#endif

    for (size_t ri = 0; ri < n_roots && !deadline_expired(dl); ri++) {
        int dfd = open(clone_roots[ri], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dfd < 0) continue;
        DIR *dp = fdopendir(dfd);
        if (!dp) { close(dfd); continue; }
        struct dirent *ent;
        while ((ent = readdir(dp)) != NULL && !deadline_expired(dl)) {
            const char *name = ent->d_name;
            if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) continue;
            struct stat st;
            if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode)) continue;
            char *epath = path_join_alloc(clone_roots[ri], name);
            if (!epath) continue;

            uint64_t sz = 0, files = 0;
            bool trunc = false;
            bounded_dir_bytes_files(epath, dl,
#if defined(__APPLE__)
                                    NULL, 0,
#endif
                                    &sz, &files, &trunc);

            bool live = false;
#if defined(__APPLE__)
            if (have_browsers) {
                if (!bres.ok) {
                    live = true;
                } else {
                    double born = (st.st_birthtimespec.tv_sec > 0)
                                      ? ((double)st.st_birthtimespec.tv_sec +
                                         (double)st.st_birthtimespec.tv_nsec * 1e-9)
                                      : stat_mtime_sec(&st);
                    for (size_t bi = 0; bi < bres.browser_starts_len; bi++) {
                        double s = bres.browser_starts[bi];
                        if (born >= s - 120.0 && born <= s + 1800.0) {
                            live = true;
                            break;
                        }
                    }
                }
            }
#endif
            if (out->len == out->cap) {
                size_t ncap = out->cap ? out->cap * 2 : 8;
                chrome_clone_entry_t *ni = realloc(out->items, ncap * sizeof(*ni));
                if (!ni) { free(epath); continue; }
                out->items = ni;
                out->cap = ncap;
            }
            out->items[out->len].path = epath;
            out->items[out->len].root = xstrdup(clone_roots[ri]);
            out->items[out->len].bytes = sz;
            out->items[out->len].live_browser = live;
            out->len++;
        }
        closedir(dp);
    }

#if defined(__APPLE__)
    if (have_browsers) live_procs_result_free(&bres);
#endif
}

static int cmd_fast_audit(int argc, char **argv) {
    uint64_t t0 = monotonic_ns();
    uint64_t budget_ms = 1500;
    const char **extra_roots = calloc((size_t)(argc > 0 ? argc : 1), sizeof(char *));
    if (!extra_roots) return 1;
    size_t n_extra = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--budget-ms") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &budget_ms)) {
                fprintf(stderr, "invalid --budget-ms\n");
                free(extra_roots);
                return 2;
            }
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "unknown fast-audit option: %s\n", argv[i]);
            free(extra_roots);
            return 2;
        } else {
            extra_roots[n_extra++] = argv[i];
        }
    }

    deadline_t dl;
    deadline_init_ms(&dl, budget_ms);

    const char *home_env = getenv("HOME");
    char *home = resolve_realpath_or_dup((home_env && home_env[0]) ? home_env : "/");
    if (!home) {
        free(extra_roots);
        return 1;
    }

    /* Scan tmp directories in parallel (deduplicated via realpath). */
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
    memset(tmp_summaries, 0, sizeof(tmp_summaries));
    if (n_tmp_cand == 1) {
        scan_tmp_dir(tmp_candidates[0], cutoff, &dl, &tmp_summaries[0]);
    } else if (n_tmp_cand > 1) {
        pthread_t tids[3];
        fast_tmp_job_t jobs[3];
        bool spawned[3] = { false, false, false };
        for (size_t i = 0; i < n_tmp_cand; i++) {
            jobs[i].path = tmp_candidates[i];
            jobs[i].cutoff = cutoff;
            jobs[i].dl = &dl;
            jobs[i].out = &tmp_summaries[i];
            if (pthread_create(&tids[i], NULL, fast_tmp_worker, &jobs[i]) == 0) {
                spawned[i] = true;
            } else {
                scan_tmp_dir(tmp_candidates[i], cutoff, &dl, &tmp_summaries[i]);
            }
        }
        for (size_t i = 0; i < n_tmp_cand; i++) {
            if (spawned[i]) pthread_join(tids[i], NULL);
        }
    }

    /* Scan VM disk roots: ~/.lima, ~/.colima, and <root>/_data/lima (depth <= 4). */
    size_t max_vm_roots = 2 + n_extra;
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
        for (size_t i = 0; i < n_extra; i++) {
            char p[PATH_MAX];
            struct stat st;
            if (path_join_buf(p, sizeof(p), extra_roots[i], "_data/lima") &&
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
    for (size_t i = 0; i < n_vm_roots && !deadline_expired(&dl); i++) {
        scan_vm_disks_walk(vm_roots[i], 0, 4, &dl, &vm_disks);
    }

    uint64_t swap_total = 0, swap_used = 0;
    double swap_pct = 0.0;
    (void)probe_swap_summary(&swap_total, &swap_used, &swap_pct);

    chrome_clone_list_t chrome_clones;
    probe_chrome_clones_shallow(&dl, &chrome_clones);

    leaked_loop_list_t loops;
    scan_leaked_loops(&loops);

#if defined(__linux__)
    btrfs_info_t *btrfs_arr = NULL;
    size_t n_btrfs = scan_all_btrfs(&btrfs_arr);
#endif

    uint64_t ms = elapsed_ms_since(t0);
    bool trunc = deadline_expired(&dl);

    FILE *out = stdout;
    fprintf(out, "{\"elapsed_ms\":%" PRIu64 ",\"os\":", ms);
    json_write_str(out, SISO_OS_NAME);
    fputs(",\"arch\":", out);
    json_write_str(out, SISO_ARCH_NAME);
    fprintf(out, ",\"truncated\":%s", trunc ? "true" : "false");

    fputs(",\"df\":{\"root\":", out);
    write_df_entry_json(out, "/");
    fputs(",\"home\":", out);
    write_df_entry_json(out, home);
    fputc('}', out);

    fprintf(out, ",\"swap\":{\"total_bytes\":%" PRIu64 ",\"used_bytes\":%" PRIu64 ",\"used_pct\":",
            swap_total, swap_used);
    json_write_double_prec(out, swap_pct, 1);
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
    fputs("],\"chrome_clones\":[", out);
    for (size_t i = 0; i < chrome_clones.len; i++) {
        if (i > 0) fputc(',', out);
        fputs("{\"path\":", out);
        json_write_str(out, chrome_clones.items[i].path);
        fputs(",\"root\":", out);
        json_write_str(out, chrome_clones.items[i].root);
        fprintf(out, ",\"bytes\":%" PRIu64 ",\"live_browser\":%s}",
                chrome_clones.items[i].bytes,
                chrome_clones.items[i].live_browser ? "true" : "false");
    }
    fputs("]}\n", out);

    for (size_t i = 0; i < chrome_clones.len; i++) {
        free(chrome_clones.items[i].path);
        free(chrome_clones.items[i].root);
    }
    free(chrome_clones.items);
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
    free(extra_roots);
    return 0;
}

/* =========================================================================
 * Entry point
 * ========================================================================= */

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr,
                "usage: siso-disk-native version|capacity|live-procs|tmp-scan|fingerprint|"
                "git-scan|git-probe|walk|region-sizes|sqlite-probe|fast-audit [...]\n");
        return 2;
    }
    if (strcmp(argv[1], "version") == 0 || strcmp(argv[1], "--version") == 0) {
        return cmd_version();
    }
    if (strcmp(argv[1], "capacity") == 0) {
        return cmd_capacity(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "live-procs") == 0) {
        return cmd_live_procs(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "tmp-scan") == 0) {
        return cmd_tmp_scan(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "fingerprint") == 0) {
        return cmd_fingerprint(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "git-scan") == 0) {
        return cmd_git_scan(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "git-probe") == 0) {
        return cmd_git_probe(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "walk") == 0) {
        return cmd_walk(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "region-sizes") == 0) {
        return cmd_region_sizes(argc - 2, argv + 2);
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
