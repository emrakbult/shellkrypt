#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

enum { UNSUPPORTED_FILESYSTEM = -1, UNSUPPORTED_FILE = -2, FILE_CHANGED = -3 };

static int check_filesystem(int fd)
{
    struct statfs fs;
    if (fstatfs(fd, &fs) != 0) {
        return errno;
    }

    switch ((uint32_t)fs.f_type) {
        case 0xEF53:     /* ext */
        case 0x9123683E: /* btrfs */
        case 0xF2F52010: /* f2fs */
        case 0x58465342: /* xfs */
        case 0x01021994: /* tmpfs */
            return 0;
        default:
            return UNSUPPORTED_FILESYSTEM;
    }
}

static void descriptor_path(int fd, char path[64])
{
    snprintf(path, 64, "/proc/self/fd/%d", fd);
}

int shellkrypt_lock_vault_directory(const char *path, char *resolved, int capacity, int *handle)
{
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        return errno;
    }

    int result = check_filesystem(fd);
    if (result == 0 && flock(fd, LOCK_EX | LOCK_NB) != 0) {
        result = errno;
    }

    if (result == 0) {
        char link[64];
        descriptor_path(fd, link);
        ssize_t length = readlink(link, resolved, (size_t)capacity);
        if (length < 0) {
            result = errno;
        } else if (length >= capacity) {
            result = ENAMETOOLONG;
        } else {
            resolved[length] = '\0';
        }
    }

    if (result != 0) {
        close(fd);
        return result;
    }

    *handle = fd;
    return 0;
}

static int is_supported_file(const struct stat *info)
{
    return S_ISREG(info->st_mode) && info->st_nlink == 1;
}

int shellkrypt_identify_vault_file(intptr_t directory, const char *name, int *handle,
                                  uint64_t *device, uint64_t *inode)
{
    /* Closing an O_PATH descriptor does not discard this process's SQLite locks. */
    int fd = openat(directory, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return errno;
    }

    struct stat info;
    int result = fstat(fd, &info) == 0 ? 0 : errno;
    if (result == 0 && !is_supported_file(&info)) {
        result = UNSUPPORTED_FILE;
    }
    if (result == 0) {
        result = check_filesystem(fd);
    }
    if (result != 0) {
        close(fd);
        return result;
    }

    *handle = fd;
    *device = (uint64_t)info.st_dev;
    *inode = (uint64_t)info.st_ino;
    return 0;
}

int shellkrypt_lock_identified_vault(intptr_t identity, int *handle)
{
    char path[64];
    descriptor_path(identity, path);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return errno;
    }

    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int result = errno;
        close(fd);
        return result;
    }

    *handle = fd;
    return 0;
}

int shellkrypt_validate_vault_file(intptr_t directory, const char *name, uint64_t device, uint64_t inode)
{
    struct stat info;
    if (fstatat(directory, name, &info, AT_SYMLINK_NOFOLLOW) != 0) {
        return errno;
    }
    if (!is_supported_file(&info)) {
        return UNSUPPORTED_FILE;
    }

    return (uint64_t)info.st_dev == device && (uint64_t)info.st_ino == inode ? 0 : FILE_CHANGED;
}
