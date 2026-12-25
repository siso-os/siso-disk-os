#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif

static long sys_openat2(int dirfd, const char *path, struct open_how *how) {
    return syscall(SYS_openat2, dirfd, path, how, sizeof(*how));
}

static long sys_renameat2(int oldfd, const char *oldp, int newfd, const char *newp, unsigned int flags) {
    return syscall(SYS_renameat2, oldfd, oldp, newfd, newp, flags);
}

static long sys_statx(int dirfd, const char *path, int flags, unsigned int mask, struct statx *stx) {
    return syscall(SYS_statx, dirfd, path, flags, mask, stx);
}

static int parse_u64(const char *s, uint64_t *out) {
    if (!s || !isdigit((unsigned char)s[0])) return -1;
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') return -1;
    *out = (uint64_t)val;
    return 0;
}

static int validate_single_name(const char *name) {
    if (!name || name[0] == '\0') return -1;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return -1;
    if (strchr(name, '/') != NULL) return -1;
    return 0;
}

static int validate_rel_path(const char *rel) {
    if (!rel || rel[0] == '\0' || rel[0] == '/') return -1;
    const char *p = rel;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (len == 0) return -1;
        if ((len == 1 && p[0] == '.') || (len == 2 && p[0] == '.' && p[1] == '.')) return -1;
        if (!slash) break;
        p = slash + 1;
    }
    return 0;
}

static int open_beneath(int parent_fd, const char *rel, uint64_t flags) {
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = flags;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV;
    return (int)sys_openat2(parent_fd, rel, &how);
}

static int cmd_statx(const char *path) {
    struct statx stx;
    memset(&stx, 0, sizeof(stx));
    if (sys_statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS | STATX_BTIME, &stx) != 0) {
        fprintf(stderr, "statx failed: %s\n", strerror(errno));
        return 1;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        fprintf(stderr, "lstat failed: %s\n", strerror(errno));
        return 1;
    }
    int has_btime = (stx.stx_mask & STATX_BTIME) != 0;
    uint64_t ctime_ns = (uint64_t)stx.stx_ctime.tv_sec * 1000000000ULL + (uint64_t)stx.stx_ctime.tv_nsec;
    uint64_t btime_ns = has_btime
        ? ((uint64_t)stx.stx_btime.tv_sec * 1000000000ULL + (uint64_t)stx.stx_btime.tv_nsec)
        : 0ULL;

    printf("{\"dev\":%" PRIu64 ",\"ino\":%" PRIu64 ",\"mode\":%u,\"has_btime\":%s,\"ctime_ns\":\"%" PRIu64 "\",",
           (uint64_t)st.st_dev, (uint64_t)st.st_ino, (unsigned int)st.st_mode,
           has_btime ? "true" : "false", ctime_ns);
    if (has_btime) {
        printf("\"btime_ns\":\"%" PRIu64 "\"}\n", btime_ns);
    } else {
        printf("\"btime_ns\":null}\n");
    }
    return 0;
}

static int cmd_safe_rename(const char *src_parent, const char *src_name,
                           const char *dst_parent, const char *dst_name,
                           uint64_t exp_dev, uint64_t exp_ino) {
    if (validate_single_name(src_name) != 0 || validate_single_name(dst_name) != 0) {
        fprintf(stderr, "invalid child name\n");
        return 2;
    }
    int src_pfd = open(src_parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (src_pfd < 0) {
        fprintf(stderr, "open src_parent failed: %s\n", strerror(errno));
        return 1;
    }
    int dst_pfd = open(dst_parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dst_pfd < 0) {
        close(src_pfd);
        fprintf(stderr, "open dst_parent failed: %s\n", strerror(errno));
        return 1;
    }

    struct stat sp_st, dp_st;
    if (fstat(src_pfd, &sp_st) != 0 || fstat(dst_pfd, &dp_st) != 0) {
        fprintf(stderr, "fstat parents failed: %s\n", strerror(errno));
        close(src_pfd); close(dst_pfd);
        return 1;
    }
    if (sp_st.st_dev != dp_st.st_dev) {
        fprintf(stderr, "cross-device rename refused (EXDEV)\n");
        close(src_pfd); close(dst_pfd);
        return 18;
    }

    int target_fd = open_beneath(src_pfd, src_name, O_RDONLY | O_PATH | O_CLOEXEC);
    if (target_fd < 0) {
        fprintf(stderr, "openat2 src failed: %s\n", strerror(errno));
        close(src_pfd); close(dst_pfd);
        return (errno == ELOOP || errno == EXDEV) ? 2 : 1;
    }
    struct stat t_st;
    if (fstat(target_fd, &t_st) != 0) {
        fprintf(stderr, "fstat target failed: %s\n", strerror(errno));
        close(target_fd); close(src_pfd); close(dst_pfd);
        return 1;
    }
    if ((uint64_t)t_st.st_dev != exp_dev || (uint64_t)t_st.st_ino != exp_ino) {
        fprintf(stderr, "identity mismatch: expected (%" PRIu64 ",%" PRIu64 ") got (%" PRIu64 ",%" PRIu64 ")\n",
                exp_dev, exp_ino, (uint64_t)t_st.st_dev, (uint64_t)t_st.st_ino);
        close(target_fd); close(src_pfd); close(dst_pfd);
        return 3;
    }

    if (sys_renameat2(src_pfd, src_name, dst_pfd, dst_name, RENAME_NOREPLACE) != 0) {
        int err = errno;
        fprintf(stderr, "renameat2 failed: %s\n", strerror(err));
        close(target_fd); close(src_pfd); close(dst_pfd);
        return (err == EEXIST) ? 17 : 1;
    }

    /* Exit code 4 distinguishes uncertain post-move state from pre-move failure. */
    int moved_fd = open_beneath(dst_pfd, dst_name, O_RDONLY | O_PATH | O_CLOEXEC);
    if (moved_fd < 0) {
        fprintf(stderr, "post-rename verify openat2 failed: %s\n", strerror(errno));
        close(target_fd); close(src_pfd); close(dst_pfd);
        return 4;
    }
    struct stat m_st;
    int verify_ok = (fstat(moved_fd, &m_st) == 0 && m_st.st_dev == t_st.st_dev && m_st.st_ino == t_st.st_ino);
    close(moved_fd);
    close(target_fd);

    fsync(src_pfd);
    fsync(dst_pfd);
    close(src_pfd);
    close(dst_pfd);

    if (!verify_ok) {
        fprintf(stderr, "post-rename identity verification failed\n");
        return 4;
    }
    printf("{\"ok\":true,\"dev\":%" PRIu64 ",\"ino\":%" PRIu64 "}\n",
           (uint64_t)t_st.st_dev, (uint64_t)t_st.st_ino);
    return 0;
}

static int rmdir_fd_contents(int dirfd, uint64_t root_dev) {
    /* A read-only folder keeps what is in it until its owner opens it. */
    struct stat own;
    if (fstat(dirfd, &own) == 0 && (own.st_mode & 0700) != 0700) (void)!fchmod(dirfd, (own.st_mode & 07777) | 0700);
    int dupfd = dup(dirfd);
    if (dupfd < 0) return -1;
    DIR *dp = fdopendir(dupfd);
    if (!dp) {
        close(dupfd);
        return -1;
    }
    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        struct stat st;
        if (fstatat(dirfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            closedir(dp);
            return -1;
        }
        if ((uint64_t)st.st_dev != root_dev) {
            errno = EXDEV;
            closedir(dp);
            return -1;
        }
        if (S_ISDIR(st.st_mode)) {
            int subfd = open_beneath(dirfd, ent->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (subfd < 0) {
                closedir(dp);
                return -1;
            }
            int rc = rmdir_fd_contents(subfd, root_dev);
            close(subfd);
            if (rc != 0) {
                closedir(dp);
                return -1;
            }
            if (unlinkat(dirfd, ent->d_name, AT_REMOVEDIR) != 0) {
                closedir(dp);
                return -1;
            }
        } else {
            if (unlinkat(dirfd, ent->d_name, 0) != 0) {
                closedir(dp);
                return -1;
            }
        }
    }
    closedir(dp);
    return 0;
}

static int cmd_safe_rmdir_beneath(const char *anchor_dir, const char *rel_path,
                                  uint64_t exp_dev, uint64_t exp_ino) {
    if (validate_rel_path(rel_path) != 0) {
        fprintf(stderr, "invalid relative path\n");
        return 2;
    }
    int afd = open(anchor_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (afd < 0) {
        fprintf(stderr, "open anchor failed: %s\n", strerror(errno));
        return 1;
    }
    struct stat ast;
    if (fstat(afd, &ast) != 0 || (uint64_t)ast.st_dev != exp_dev) {
        fprintf(stderr, "anchor dev mismatch\n");
        close(afd);
        return 18;
    }

    /* Split rel_path into optional parent rel + leaf name, both anchored at afd via RESOLVE_NO_XDEV. */
    const char *last_slash = strrchr(rel_path, '/');
    int pfd = afd;
    int close_pfd = 0;
    const char *leaf = rel_path;
    if (last_slash) {
        size_t plen = (size_t)(last_slash - rel_path);
        char *prel = malloc(plen + 1);
        if (!prel) {
            close(afd);
            return 1;
        }
        memcpy(prel, rel_path, plen);
        prel[plen] = '\0';
        pfd = open_beneath(afd, prel, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        free(prel);
        if (pfd < 0) {
            fprintf(stderr, "openat2 parent beneath anchor failed: %s\n", strerror(errno));
            close(afd);
            return (errno == ELOOP || errno == EXDEV) ? 2 : 1;
        }
        close_pfd = 1;
        leaf = last_slash + 1;
    }

    int cfd = open_beneath(pfd, leaf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cfd < 0) {
        fprintf(stderr, "openat2 child beneath anchor failed: %s\n", strerror(errno));
        if (close_pfd) close(pfd);
        close(afd);
        return (errno == ELOOP || errno == EXDEV) ? 2 : 1;
    }
    struct stat st;
    if (fstat(cfd, &st) != 0 || (uint64_t)st.st_dev != exp_dev || (uint64_t)st.st_ino != exp_ino) {
        fprintf(stderr, "identity mismatch on rmdir-beneath\n");
        close(cfd);
        if (close_pfd) close(pfd);
        close(afd);
        return 3;
    }
    int rc = rmdir_fd_contents(cfd, exp_dev);
    close(cfd);
    if (rc != 0) {
        fprintf(stderr, "rmdir_fd_contents failed: %s\n", strerror(errno));
        if (close_pfd) close(pfd);
        close(afd);
        return 1;
    }
    if (unlinkat(pfd, leaf, AT_REMOVEDIR) != 0) {
        fprintf(stderr, "unlinkat leaf failed: %s\n", strerror(errno));
        if (close_pfd) close(pfd);
        close(afd);
        return 1;
    }
    fsync(pfd);
    if (close_pfd) close(pfd);
    close(afd);
    printf("{\"ok\":true,\"removed\":true}\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: siso_fs_helper statx|safe-rename|safe-rmdir-tree|safe-rmdir-beneath ...\n");
        return 2;
    }
    if (strcmp(argv[1], "statx") == 0 && argc == 3) {
        return cmd_statx(argv[2]);
    }
    if (strcmp(argv[1], "safe-rename") == 0 && argc == 8) {
        uint64_t exp_dev = 0, exp_ino = 0;
        if (parse_u64(argv[6], &exp_dev) != 0 || parse_u64(argv[7], &exp_ino) != 0) {
            fprintf(stderr, "invalid dev/ino arguments\n");
            return 2;
        }
        return cmd_safe_rename(argv[2], argv[3], argv[4], argv[5], exp_dev, exp_ino);
    }
    if ((strcmp(argv[1], "safe-rmdir-tree") == 0 || strcmp(argv[1], "safe-rmdir-beneath") == 0) && argc == 6) {
        uint64_t exp_dev = 0, exp_ino = 0;
        if (parse_u64(argv[4], &exp_dev) != 0 || parse_u64(argv[5], &exp_ino) != 0) {
            fprintf(stderr, "invalid dev/ino arguments\n");
            return 2;
        }
        return cmd_safe_rmdir_beneath(argv[2], argv[3], exp_dev, exp_ino);
    }
    fprintf(stderr, "invalid arguments\n");
    return 2;
}
