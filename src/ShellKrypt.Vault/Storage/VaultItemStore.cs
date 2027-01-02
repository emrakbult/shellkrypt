using ShellKrypt.Vault.Identity;
using SQLitePCL;
using static ShellKrypt.Vault.Storage.SqlCipherRuntime;

namespace ShellKrypt.Vault.Storage;

internal sealed class VaultItemStore
{
    private readonly sqlite3 _database;
    private readonly byte[] _actorId;

    internal VaultItemStore(sqlite3 database, Guid deviceId)
    {
        _database = database;
        _actorId = UuidCodec.ToBytes(deviceId);
        if (!UuidCodec.IsVersion4(_actorId))
        {
            throw new ArgumentException("The device ID must be a valid UUIDv4.", nameof(deviceId));
        }
    }

    internal Guid Add(string type, string title, Action<byte[]> insertPayload)
        => Write(() => Insert(type, title, insertPayload));

    internal T Write<T>(Func<T> operation)
    {
        CheckResult(raw.sqlite3_exec(_database, "BEGIN IMMEDIATE;"), "begin the item write");

        try
        {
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

    internal Guid Insert(string type, string title, Action<byte[]> insertPayload)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(title);

        Guid id = Guid.NewGuid();
        byte[] idBytes = UuidCodec.ToBytes(id);
        long timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        InsertLifecycle(idBytes);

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

    private void InsertLifecycle(byte[] idBytes)
    {
        int result = raw.sqlite3_prepare_v2(_database,
            "INSERT INTO item_lifecycle (item_id) VALUES (?1);", out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the item lifecycle insert");
            CheckResult(raw.sqlite3_bind_blob(statement, 1, idBytes), "bind the lifecycle item ID");
            CheckResult(raw.sqlite3_step(statement), "insert the item lifecycle", raw.SQLITE_DONE);
        }
    }

    private void IncrementLocalVersion(byte[] idBytes)
    {
        int result = raw.sqlite3_prepare_v2(_database, """
            INSERT INTO item_versions (item_id, actor_id, counter)
            SELECT item_id, ?2, 1 FROM item_lifecycle WHERE item_id = ?1 AND state = 'active'
            ON CONFLICT(item_id, actor_id) DO UPDATE SET counter = item_versions.counter + 1;
            """, out sqlite3_stmt version);
        using (version)
        {
            CheckResult(result, "prepare the item version write");
            CheckResult(raw.sqlite3_bind_blob(version, 1, idBytes), "bind the version item ID");
            CheckResult(raw.sqlite3_bind_blob(version, 2, _actorId), "bind the version actor ID");
            CheckResult(raw.sqlite3_step(version), "write the item version", raw.SQLITE_DONE);
            if (raw.sqlite3_changes(_database) != 1)
            {
                throw new InvalidOperationException("Only active items can be edited.");
            }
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
