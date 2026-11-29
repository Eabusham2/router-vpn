#ifndef ROUTERVPN_PRIVATE_CAPTURE_FILE_V1_H
#define ROUTERVPN_PRIVATE_CAPTURE_FILE_V1_H
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* A create-only user-selected export, independent of private profile stores. */
typedef struct {
    int directory;
    char *parent, *leaf;
    struct stat original;
} RVPrivateCaptureFile;

static int rv_private_capture_current(RVPrivateCaptureFile *file) {
    struct stat held, named;
    return file != NULL && file->directory >= 0 && fstat(file->directory, &held) == 0 && lstat(file->parent, &named) == 0 &&
        S_ISDIR(held.st_mode) && S_ISDIR(named.st_mode) && held.st_dev == file->original.st_dev && held.st_ino == file->original.st_ino &&
        named.st_dev == held.st_dev && named.st_ino == held.st_ino && held.st_uid == getuid() && !(held.st_mode & 0022);
}

static int rv_private_capture_release(RVPrivateCaptureFile *file) {
    if (file == NULL) return 1;
    int result = file->directory < 0 || close(file->directory) == 0;
    file->directory = -1; free(file->parent); free(file->leaf); file->parent = NULL; file->leaf = NULL;
    return result;
}

static int rv_private_capture_prepare(RVPrivateCaptureFile *file, const char *path) {
    memset(file, 0, sizeof(*file)); file->directory = -1;
    if (path == NULL || path[0] != '/' || strlen(path) > 4096) return 0;
    const char *slash = strrchr(path, '/');
    if (slash == NULL || !slash[1] || strlen(slash + 1) > 255 || !strcmp(slash + 1, ".") || !strcmp(slash + 1, "..")) return 0;
    file->parent = slash == path ? strdup("/") : strndup(path, (size_t)(slash - path));
    file->leaf = strdup(slash + 1);
    if (file->parent == NULL || file->leaf == NULL) goto failure;
    file->directory = open(file->parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (file->directory < 0 || fstat(file->directory, &file->original) != 0 || !rv_private_capture_current(file)) goto failure;
    struct stat present;
    if (fstatat(file->directory, file->leaf, &present, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) goto failure;
    return 1;
failure:
    (void)rv_private_capture_release(file); return 0;
}

/* 0 saved, 1 refused/cleaned, 2 incomplete private temporary may remain,
 * 3 saved but folder durability/close unconfirmed. No destination is replaced. */
static int rv_private_capture_save(RVPrivateCaptureFile *file, const void *data, size_t length, const char *nonce) {
    if (length == 0 || length > 2u * 1024u * 1024u || data == NULL || nonce == NULL || strlen(nonce) != 32 || !rv_private_capture_current(file)) return 1;
    for (const char *p = nonce; *p; p++) if (!(*p >= '0' && *p <= '9') && !(*p >= 'a' && *p <= 'f')) return 1;
    char temporary[80]; (void)snprintf(temporary, sizeof(temporary), ".routervpn-private-capture-%s.tmp", nonce);
    int fd = openat(file->directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return 1;
    struct stat original = {0}, held, named;
    int good = fstat(fd, &original) == 0 && S_ISREG(original.st_mode) && original.st_uid == getuid() &&
        original.st_nlink == 1 && (original.st_mode & 0777) == 0600 && rv_private_capture_current(file);
    size_t offset = 0;
    while (good && offset < length) {
        ssize_t count = write(fd, (const char *)data + offset, length - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) good = 0; else offset += (size_t)count;
    }
    good = good && fsync(fd) == 0 && fstat(fd, &held) == 0 && fstatat(file->directory, temporary, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
        held.st_dev == original.st_dev && held.st_ino == original.st_ino && named.st_dev == original.st_dev && named.st_ino == original.st_ino &&
        held.st_nlink == 1 && held.st_uid == getuid() && (held.st_mode & 0777) == 0600 && held.st_size == (off_t)length && rv_private_capture_current(file);
    if (close(fd) != 0) good = 0;
    if (good) good = syscall(SYS_renameat2, file->directory, temporary, file->directory, file->leaf, 1u /* RENAME_NOREPLACE */) == 0;
    if (!good) {
        int own = original.st_ino != 0 && fstatat(file->directory, temporary, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
            named.st_dev == original.st_dev && named.st_ino == original.st_ino;
        return own && unlinkat(file->directory, temporary, 0) == 0 ? 1 : 2;
    }
    int durable = fsync(file->directory) == 0;
    int closed = rv_private_capture_release(file);
    return durable && closed ? 0 : 3;
}
#endif
