#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sqlite3.h>

#define SHELLKRYPT_HEADER_SIZE INT64_C(4096)

typedef struct {
    sqlite3_file base;
    sqlite3_file *inner;
} ShellKryptFile;

static int shellkrypt_range_fits(sqlite3_int64 offset, int amount)
{
    return amount >= 0 && offset >= 0 &&
        offset <= INT64_MAX - SHELLKRYPT_HEADER_SIZE - amount;
}

static int shellkrypt_close(sqlite3_file *file)
{
    ShellKryptFile *vault_file = (ShellKryptFile *)file;
    sqlite3_file *inner = vault_file->inner;

    int result = SQLITE_OK;
    if (inner->pMethods != NULL) {
        result = inner->pMethods->xClose(inner);
    }
    sqlite3_free(inner);

    vault_file->inner = NULL;
    vault_file->base.pMethods = NULL;
    return result;
}

static int shellkrypt_read(
    sqlite3_file *file,
    void *buffer,
    int amount,
    sqlite3_int64 offset)
{
    ShellKryptFile *vault_file = (ShellKryptFile *)file;

    if (!shellkrypt_range_fits(offset, amount)) {
        return SQLITE_IOERR_READ;
    }

    sqlite3_int64 physical_offset = offset + SHELLKRYPT_HEADER_SIZE;

    return vault_file->inner->pMethods->xRead(
        vault_file->inner, buffer, amount, physical_offset);
}

static int shellkrypt_write(
    sqlite3_file *file,
    const void *buffer,
    int amount,
    sqlite3_int64 offset)
{
    ShellKryptFile *vault_file = (ShellKryptFile *)file;

    if (!shellkrypt_range_fits(offset, amount)) {
        return SQLITE_IOERR_WRITE;
    }

    sqlite3_int64 physical_offset = offset + SHELLKRYPT_HEADER_SIZE;

    return vault_file->inner->pMethods->xWrite(
        vault_file->inner, buffer, amount, physical_offset);
}

static int shellkrypt_truncate(sqlite3_file *file, sqlite3_int64 size)
{
    ShellKryptFile *vault_file = (ShellKryptFile *)file;

    if (!shellkrypt_range_fits(size, 0)) {
        return SQLITE_IOERR_TRUNCATE;
    }

    sqlite3_int64 physical_size = size + SHELLKRYPT_HEADER_SIZE;

    return vault_file->inner->pMethods->xTruncate(vault_file->inner, physical_size);
}

static int shellkrypt_sync(sqlite3_file *file, int flags)
{
    ShellKryptFile *vault_file = (ShellKryptFile *)file;

    return vault_file->inner->pMethods->xSync(vault_file->inner, flags);
}

static int shellkrypt_file_size(sqlite3_file *file, sqlite3_int64 *size)
{
    ShellKryptFile *vault_file = (ShellKryptFile *)file;
    sqlite3_int64 physical_size;

    int result = vault_file->inner->pMethods->xFileSize(
        vault_file->inner, &physical_size);

    if (result != SQLITE_OK) {
        return result;
    }

    if (physical_size < SHELLKRYPT_HEADER_SIZE) {
        return SQLITE_IOERR_FSTAT;
    }

    *size = physical_size - SHELLKRYPT_HEADER_SIZE;
    return SQLITE_OK;
}

static int shellkrypt_lock(sqlite3_file *file, int lock_type)
{
    ShellKryptFile *vault_file = (ShellKryptFile *)file;

    return vault_file->inner->pMethods->xLock(vault_file->inner, lock_type);
}

static int shellkrypt_unlock(sqlite3_file *file, int lock_type)
{
    ShellKryptFile *vault_file = (ShellKryptFile *)file;

    return vault_file->inner->pMethods->xUnlock(vault_file->inner, lock_type);
}

static int shellkrypt_check_reserved_lock(sqlite3_file *file, int *has_lock)
{
    ShellKryptFile *vault_file = (ShellKryptFile *)file;

    return vault_file->inner->pMethods->xCheckReservedLock(vault_file->inner, has_lock);
}

static int shellkrypt_file_control(sqlite3_file *file, int operation, void *argument)
{
    ShellKryptFile *vault_file = (ShellKryptFile *)file;

    switch (operation) {
        case SQLITE_FCNTL_HAS_MOVED:
        case SQLITE_FCNTL_LOCKSTATE:
            return vault_file->inner->pMethods->xFileControl(
                vault_file->inner, operation, argument);
        default:
            return SQLITE_NOTFOUND;
    }
}

static int shellkrypt_sector_size(sqlite3_file *file)
{
    ShellKryptFile *vault_file = (ShellKryptFile *)file;

    return vault_file->inner->pMethods->xSectorSize(vault_file->inner);
}

static int shellkrypt_device_characteristics(sqlite3_file *file)
{
    (void)file;

    /* SQLite should use its conservative rollback-journal behavior. */
    return 0;
}

static const sqlite3_io_methods shellkrypt_io_methods = {
    .iVersion = 1,
    .xClose = shellkrypt_close,
    .xRead = shellkrypt_read,
    .xWrite = shellkrypt_write,
    .xTruncate = shellkrypt_truncate,
    .xSync = shellkrypt_sync,
    .xFileSize = shellkrypt_file_size,
    .xLock = shellkrypt_lock,
    .xUnlock = shellkrypt_unlock,
    .xCheckReservedLock = shellkrypt_check_reserved_lock,
    .xFileControl = shellkrypt_file_control,
    .xSectorSize = shellkrypt_sector_size,
    .xDeviceCharacteristics = shellkrypt_device_characteristics
};

static int shellkrypt_open(
    sqlite3_vfs *vfs,
    sqlite3_filename filename,
    sqlite3_file *file,
    int flags,
    int *out_flags)
{
    sqlite3_vfs *parent = (sqlite3_vfs *)vfs->pAppData;
    file->pMethods = NULL;

    if ((flags & SQLITE_OPEN_MAIN_DB) == 0) {
        return parent->xOpen(parent, filename, file, flags, out_flags);
    }

    if (filename == NULL ||
        (flags & (SQLITE_OPEN_EXCLUSIVE | SQLITE_OPEN_DELETEONCLOSE)) != 0) {
        return SQLITE_CANTOPEN;
    }

    sqlite3_file *inner = sqlite3_malloc(parent->szOsFile);
    if (inner == NULL) {
        return SQLITE_NOMEM;
    }

    memset(inner, 0, (size_t)parent->szOsFile);

    ShellKryptFile *vault_file = (ShellKryptFile *)file;
    vault_file->inner = inner;

    /* The caller creates the file and its public header before SQLite opens it. */
    int result = parent->xOpen(parent, filename, inner,
        flags & ~SQLITE_OPEN_CREATE, out_flags);

    if (result == SQLITE_OK) {
        sqlite3_int64 size;
        result = shellkrypt_file_size(file, &size);
    }

    if (result == SQLITE_OK) {
        char signature[8];
        result = inner->pMethods->xRead(inner, signature, sizeof(signature), 0);

        if (result == SQLITE_OK && memcmp(signature, "SKVAULT1", sizeof(signature)) != 0) {
            result = SQLITE_NOTADB;
        }
    }

    if (result == SQLITE_OK) {
        int sector_size = shellkrypt_sector_size(file);
        if (sector_size <= 0 || SHELLKRYPT_HEADER_SIZE % sector_size != 0) {
            result = SQLITE_CANTOPEN;
        }
    }

    if (result != SQLITE_OK) {
        shellkrypt_close(file);
        return result;
    }

    file->pMethods = &shellkrypt_io_methods;
    return SQLITE_OK;
}

static int shellkrypt_delete(sqlite3_vfs *vfs, const char *filename, int sync_dir)
{
    sqlite3_vfs *parent = vfs->pAppData;
    return parent->xDelete(parent, filename, sync_dir);
}

static int shellkrypt_access(
    sqlite3_vfs *vfs, const char *filename, int flags, int *result)
{
    sqlite3_vfs *parent = vfs->pAppData;
    return parent->xAccess(parent, filename, flags, result);
}

static int shellkrypt_full_pathname(
    sqlite3_vfs *vfs, const char *filename, int size, char *path)
{
    sqlite3_vfs *parent = vfs->pAppData;
    return parent->xFullPathname(parent, filename, size, path);
}

static void *shellkrypt_dl_open(sqlite3_vfs *vfs, const char *filename)
{
    sqlite3_vfs *parent = vfs->pAppData;
    return parent->xDlOpen == NULL ? NULL : parent->xDlOpen(parent, filename);
}

static void shellkrypt_dl_error(sqlite3_vfs *vfs, int size, char *message)
{
    sqlite3_vfs *parent = vfs->pAppData;
    if (parent->xDlError != NULL) {
        parent->xDlError(parent, size, message);
    } else if (size > 0) {
        message[0] = '\0';
    }
}

typedef void (*ShellKryptExtensionSymbol)(void);

static ShellKryptExtensionSymbol shellkrypt_dl_symbol(
    sqlite3_vfs *vfs, void *handle, const char *symbol)
{
    sqlite3_vfs *parent = vfs->pAppData;
    return parent->xDlSym == NULL ? NULL : parent->xDlSym(parent, handle, symbol);
}

static void shellkrypt_dl_close(sqlite3_vfs *vfs, void *handle)
{
    sqlite3_vfs *parent = vfs->pAppData;
    if (parent->xDlClose != NULL) {
        parent->xDlClose(parent, handle);
    }
}

static int shellkrypt_randomness(sqlite3_vfs *vfs, int size, char *output)
{
    sqlite3_vfs *parent = vfs->pAppData;
    return parent->xRandomness(parent, size, output);
}

static int shellkrypt_sleep(sqlite3_vfs *vfs, int microseconds)
{
    sqlite3_vfs *parent = vfs->pAppData;
    return parent->xSleep(parent, microseconds);
}

static int shellkrypt_current_time(sqlite3_vfs *vfs, double *time)
{
    sqlite3_vfs *parent = vfs->pAppData;
    return parent->xCurrentTime(parent, time);
}

static int shellkrypt_get_last_error(sqlite3_vfs *vfs, int size, char *message)
{
    sqlite3_vfs *parent = vfs->pAppData;
    return parent->xGetLastError == NULL ? 0 : parent->xGetLastError(parent, size, message);
}

static sqlite3_vfs shellkrypt_vfs = {
    .iVersion = 1,
    .zName = "shellkrypt",
    .xOpen = shellkrypt_open,
    .xDelete = shellkrypt_delete,
    .xAccess = shellkrypt_access,
    .xFullPathname = shellkrypt_full_pathname,
    .xDlOpen = shellkrypt_dl_open,
    .xDlError = shellkrypt_dl_error,
    .xDlSym = shellkrypt_dl_symbol,
    .xDlClose = shellkrypt_dl_close,
    .xRandomness = shellkrypt_randomness,
    .xSleep = shellkrypt_sleep,
    .xCurrentTime = shellkrypt_current_time,
    .xGetLastError = shellkrypt_get_last_error
};

#if defined(_WIN32)
__declspec(dllexport)
#endif
int shellkrypt_vfs_register(void)
{
    int result = sqlite3_initialize();
    if (result != SQLITE_OK) {
        return result;
    }

    sqlite3_mutex *mutex = sqlite3_mutex_alloc(SQLITE_MUTEX_STATIC_APP1);
    sqlite3_mutex_enter(mutex);

    sqlite3_vfs *existing = sqlite3_vfs_find(shellkrypt_vfs.zName);
    if (existing != NULL) {
        result = existing == &shellkrypt_vfs ? SQLITE_OK : SQLITE_ERROR;
    } else {
        sqlite3_vfs *parent = sqlite3_vfs_find(NULL);
        if (parent == NULL || parent->szOsFile <= 0 || parent->xCurrentTime == NULL) {
            result = SQLITE_ERROR;
        } else {
            shellkrypt_vfs.pAppData = parent;
            shellkrypt_vfs.mxPathname = parent->mxPathname;
            shellkrypt_vfs.szOsFile = parent->szOsFile > (int)sizeof(ShellKryptFile)
                ? parent->szOsFile
                : (int)sizeof(ShellKryptFile);

            result = sqlite3_vfs_register(&shellkrypt_vfs, 0);
        }
    }

    sqlite3_mutex_leave(mutex);
    return result;
}
