using ShellKrypt.Vault.Identity;
using SQLitePCL;
using static ShellKrypt.Vault.Storage.SqlCipherRuntime;

namespace ShellKrypt.Vault.Storage;

internal static class VaultDatabaseMetadata
{
    internal static void Insert(sqlite3 database, Guid vaultId, uint schemaVersion)
    {
        int result = raw.sqlite3_prepare_v2(database, """
            INSERT INTO vault_metadata (singleton, vault_id, schema_version) VALUES (1, ?1, ?2);
            """, out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the vault metadata insert");
            CheckResult(raw.sqlite3_bind_blob(statement, 1, UuidCodec.ToBytes(vaultId)), "bind the vault ID");
            CheckResult(raw.sqlite3_bind_int64(statement, 2, schemaVersion), "bind the vault schema version");
            CheckResult(raw.sqlite3_step(statement), "insert the vault metadata", raw.SQLITE_DONE);
        }
    }

    internal static (Guid VaultId, uint SchemaVersion) Read(sqlite3 database)
    {
        int result = raw.sqlite3_prepare_v2(database, """
            SELECT singleton, vault_id, schema_version FROM vault_metadata;
            """, out sqlite3_stmt statement);

        using (statement)
        {
            if (result == raw.SQLITE_ERROR)
            {
                throw new InvalidDataException("The encrypted vault metadata table is missing or malformed.");
            }

            CheckResult(result, "prepare the vault metadata query");

            result = raw.sqlite3_step(statement);
            if (result == raw.SQLITE_DONE)
            {
                throw new InvalidDataException("The encrypted vault metadata row is missing.");
            }

            CheckResult(result, "read the vault metadata", raw.SQLITE_ROW);

            if (raw.sqlite3_column_type(statement, 0) != raw.SQLITE_INTEGER
                || raw.sqlite3_column_int64(statement, 0) != 1)
            {
                throw new InvalidDataException("The encrypted vault metadata row must have singleton ID 1.");
            }

            if (raw.sqlite3_column_type(statement, 1) != raw.SQLITE_BLOB)
            {
                throw new InvalidDataException("The vault ID must be stored as a BLOB.");
            }

            ReadOnlySpan<byte> vaultIdBytes = raw.sqlite3_column_blob(statement, 1);
            if (!UuidCodec.IsVersion4(vaultIdBytes))
            {
                throw new InvalidDataException("The vault ID must be a valid UUIDv4.");
            }

            Guid vaultId = UuidCodec.FromBytes(vaultIdBytes);
            if (raw.sqlite3_column_type(statement, 2) != raw.SQLITE_INTEGER)
            {
                throw new InvalidDataException("The encrypted vault schema version must be an integer.");
            }

            long schemaVersion = raw.sqlite3_column_int64(statement, 2);
            if (schemaVersion is < 1 or > uint.MaxValue)
            {
                throw new InvalidDataException("The encrypted vault schema version is out of range.");
            }

            result = raw.sqlite3_step(statement);
            if (result == raw.SQLITE_ROW)
            {
                throw new InvalidDataException("The database contains more than one vault metadata row.");
            }

            CheckResult(result, "finish reading the vault metadata", raw.SQLITE_DONE);
            return (vaultId, (uint)schemaVersion);
        }
    }
}
