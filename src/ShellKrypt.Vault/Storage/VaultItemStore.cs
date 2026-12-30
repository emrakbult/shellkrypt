using ShellKrypt.Vault.Identity;
using SQLitePCL;
using static ShellKrypt.Vault.Storage.SqlCipherRuntime;

namespace ShellKrypt.Vault.Storage;

internal sealed class VaultItemStore
{
    private readonly sqlite3 _database;
    private readonly byte[] _deviceId;

    internal VaultItemStore(sqlite3 database, Guid deviceId)
    {
        _database = database;
        _deviceId = UuidCodec.ToBytes(deviceId);
        if (!UuidCodec.IsVersion4(_deviceId))
        {
            throw new ArgumentException("The device ID must be a valid UUIDv4.", nameof(deviceId));
        }
    }

    internal Guid Add(string type, string title, string payloadSchema, Action<byte[]> insertPayload)
        => Write(() => Insert(type, title, payloadSchema, insertPayload));

    internal T Write<T>(Func<T> operation)
    {
        CheckResult(raw.sqlite3_exec(_database, "BEGIN IMMEDIATE;"), "begin the item write");

        try
        {
            CheckResult(raw.sqlite3_exec(_database, """
                CREATE TABLE IF NOT EXISTS item_lifecycle (
                    item_id BLOB PRIMARY KEY NOT NULL CHECK (typeof(item_id) = 'blob' AND length(item_id) = 16),
                    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'trashed', 'deleted'))
                );
                CREATE TABLE IF NOT EXISTS item_versions (
                    item_id BLOB NOT NULL REFERENCES item_lifecycle(item_id) ON DELETE CASCADE,
                    device_id BLOB NOT NULL CHECK (typeof(device_id) = 'blob' AND length(device_id) = 16),
                    counter INTEGER NOT NULL CHECK (typeof(counter) = 'integer' AND counter > 0),
                    PRIMARY KEY (item_id, device_id)
                );
                """), "initialize the item version tables");

            T result = operation();
            CheckResult(raw.sqlite3_exec(_database, "COMMIT;"), "commit the item write");
            return result;
        }
        catch
        {
            _ = raw.sqlite3_exec(_database, "ROLLBACK;");
            throw;
        }
    }

    internal Guid Insert(string type, string title, string payloadSchema, Action<byte[]> insertPayload)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(title);

        Guid id = Guid.NewGuid();
        byte[] idBytes = UuidCodec.ToBytes(id);
        long timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        CheckResult(raw.sqlite3_exec(_database, """
            CREATE TABLE IF NOT EXISTS items (
                id BLOB PRIMARY KEY NOT NULL
                    CONSTRAINT items_id_length CHECK (length(id) = 16),
                type TEXT NOT NULL
                    CONSTRAINT items_type CHECK (type IN ('login', 'card', 'otp', 'backup_codes', 'note')),
                title TEXT NOT NULL
                    CONSTRAINT items_title_not_empty CHECK (length(title) > 0),
                favorite INTEGER NOT NULL DEFAULT 0
                    CONSTRAINT items_favorite CHECK (favorite IN (0, 1)),
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            """), "initialize the items table");
        CheckResult(raw.sqlite3_exec(_database, payloadSchema), "initialize the item payload table");

        int result = raw.sqlite3_prepare_v2(_database, """
            INSERT INTO items (id, type, title, created_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?4);
            """, out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the item insert");
            CheckResult(raw.sqlite3_bind_blob(statement, 1, idBytes), "bind the item ID");
            BindText(statement, 2, type);
            BindText(statement, 3, title.Trim());
            CheckResult(raw.sqlite3_bind_int64(statement, 4, timestamp), "bind the item timestamp");
            CheckResult(raw.sqlite3_step(statement), "insert the item", raw.SQLITE_DONE);
        }

        insertPayload(idBytes);
        IncrementLocalVersion(idBytes);
        return id;
    }

    internal void RecordLocalUpdate(byte[] idBytes, string type, string title)
    {
        int result = raw.sqlite3_prepare_v2(_database, """
            UPDATE items SET title = ?2, updated_at = ?3 WHERE id = ?1 AND type = ?4;
            """, out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the item update");
            CheckResult(raw.sqlite3_bind_blob(statement, 1, idBytes), "bind the item ID");
            BindText(statement, 2, title);
            long updatedAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            CheckResult(raw.sqlite3_bind_int64(statement, 3, updatedAt), "bind the item update time");
            BindText(statement, 4, type);
            CheckResult(raw.sqlite3_step(statement), "update the item", raw.SQLITE_DONE);
        }

        IncrementLocalVersion(idBytes);
    }

    private void IncrementLocalVersion(byte[] idBytes)
    {
        int result = raw.sqlite3_prepare_v2(_database, """
            INSERT INTO item_lifecycle (item_id) VALUES (?1) ON CONFLICT(item_id) DO NOTHING;
            """, out sqlite3_stmt lifecycle);
        using (lifecycle)
        {
            CheckResult(result, "prepare the item lifecycle write");
            CheckResult(raw.sqlite3_bind_blob(lifecycle, 1, idBytes), "bind the lifecycle item ID");
            CheckResult(raw.sqlite3_step(lifecycle), "write the item lifecycle", raw.SQLITE_DONE);
        }

        result = raw.sqlite3_prepare_v2(_database, """
            INSERT INTO item_versions (item_id, device_id, counter)
            SELECT item_id, ?2, 1 FROM item_lifecycle WHERE item_id = ?1 AND state = 'active'
            ON CONFLICT(item_id, device_id) DO UPDATE SET counter = item_versions.counter + 1;
            """, out sqlite3_stmt version);
        using (version)
        {
            CheckResult(result, "prepare the item version write");
            CheckResult(raw.sqlite3_bind_blob(version, 1, idBytes), "bind the version item ID");
            CheckResult(raw.sqlite3_bind_blob(version, 2, _deviceId), "bind the version device ID");
            CheckResult(raw.sqlite3_step(version), "write the item version", raw.SQLITE_DONE);
            if (raw.sqlite3_changes(_database) != 1)
            {
                throw new InvalidOperationException("Only active items can be edited.");
            }
        }
    }

    internal static bool HasTable(sqlite3 database, string tableName)
    {
        int result = raw.sqlite3_prepare_v2(database, """
            SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1;
            """, out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the item schema query");
            BindText(statement, 1, tableName);
            result = raw.sqlite3_step(statement);
            if (result == raw.SQLITE_DONE)
            {
                return false;
            }

            CheckResult(result, "read the item schema", raw.SQLITE_ROW);
            return true;
        }
    }

    internal static void BindText(sqlite3_stmt statement, int index, string? value)
    {
        int result = value is null
            ? raw.sqlite3_bind_null(statement, index)
            : raw.sqlite3_bind_text(statement, index, value);
        CheckResult(result, "bind an item field");
    }

    internal static string? ReadText(sqlite3_stmt statement, int index)
        => raw.sqlite3_column_text(statement, index).utf8_to_string();

    internal static DateTimeOffset ReadTimestamp(sqlite3_stmt statement, int index)
        => DateTimeOffset.FromUnixTimeMilliseconds(raw.sqlite3_column_int64(statement, index));
}
