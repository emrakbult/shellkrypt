using ShellKrypt.Vault.Identity;
using SQLitePCL;

namespace ShellKrypt.Vault.Storage;

public static class VaultDatabaseMetadata
{
    public static void Initialize(sqlite3 database, Guid vaultId)
    {
        byte[] vaultIdBytes = UuidCodec.ToBytes(vaultId);

        if (!UuidCodec.IsVersion4(vaultIdBytes))
        {
            throw new ArgumentException(
                "The vault ID must be a valid UUIDv4.", nameof(vaultId));
        }

        CheckResult(raw.sqlite3_exec(database, "BEGIN IMMEDIATE;"),
            "begin vault metadata initialization");

        try
        {
            CheckResult(raw.sqlite3_exec(database, """
                CREATE TABLE vault_metadata (
                    vault_id BLOB PRIMARY KEY NOT NULL
                        CONSTRAINT vault_metadata_id_length CHECK (length(vault_id) = 16)
                );
                """), "create the vault metadata table");

            int result = raw.sqlite3_prepare_v2(
                database,
                "INSERT INTO vault_metadata (vault_id) VALUES (?1);",
                out sqlite3_stmt statement);

            using (statement)
            {
                CheckResult(result, "prepare the vault ID insert");
                CheckResult(raw.sqlite3_bind_blob(statement, 1, vaultIdBytes),
                    "bind the vault ID");
                CheckResult(raw.sqlite3_step(statement), "insert the vault ID",
                    expected: raw.SQLITE_DONE);
            }

            CheckResult(raw.sqlite3_exec(database, "COMMIT;"),
                "commit vault metadata initialization");
        }
        catch
        {
            _ = raw.sqlite3_exec(database, "ROLLBACK;");
            throw;
        }
    }

    public static Guid ReadVaultId(sqlite3 database)
    {
        int result = raw.sqlite3_prepare_v2(
            database, "SELECT vault_id FROM vault_metadata;",
            out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the vault ID query");

            result = raw.sqlite3_step(statement);
            if (result == raw.SQLITE_DONE)
            {
                throw new InvalidDataException("The vault ID is missing.");
            }

            CheckResult(result, "read the vault ID", expected: raw.SQLITE_ROW);

            if (raw.sqlite3_column_type(statement, 0) != raw.SQLITE_BLOB)
            {
                throw new InvalidDataException("The vault ID must be stored as a BLOB.");
            }

            ReadOnlySpan<byte> vaultIdBytes = raw.sqlite3_column_blob(statement, 0);
            if (!UuidCodec.IsVersion4(vaultIdBytes))
            {
                throw new InvalidDataException("The vault ID must be a valid UUIDv4.");
            }

            Guid vaultId = UuidCodec.FromBytes(vaultIdBytes);

            result = raw.sqlite3_step(statement);
            if (result == raw.SQLITE_ROW)
            {
                throw new InvalidDataException("The database contains more than one vault ID.");
            }

            CheckResult(result, "finish reading the vault ID", expected: raw.SQLITE_DONE);
            return vaultId;
        }
    }

    private static void CheckResult(int result, string operation, int expected = raw.SQLITE_OK)
    {
        if (result != expected)
        {
            throw new InvalidOperationException(
                $"Could not {operation}. SQLite result: {result}.");
        }
    }
}