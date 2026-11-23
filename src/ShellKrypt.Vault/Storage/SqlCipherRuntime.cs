using SQLitePCL;
using System.Security.Cryptography;

namespace ShellKrypt.Vault.Storage;

public static class SqlCipherRuntime
{
    private static readonly Lazy<string> Version = new(DetectVersion);

    public static string GetVersion() => Version.Value;

    private static string DetectVersion()
    {
        raw.SetProvider(new SQLite3Provider_sqlcipher());

        int result = raw.sqlite3_open(":memory:", out sqlite3 database);
        using (database)
        {
            if (result != raw.SQLITE_OK)
            {
                throw new InvalidOperationException(
                    $"Could not open SQLCipher. SQLite result: {result}.");
            }

            result = raw.sqlite3_prepare_v2(
                database, "PRAGMA cipher_version;", out sqlite3_stmt statement);

            using (statement)
            {
                if (result != raw.SQLITE_OK)
                {
                    throw new InvalidOperationException(
                        $"Could not prepare the SQLCipher version query. SQLite result: {result}.");
                }

                result = raw.sqlite3_step(statement);

                if (result != raw.SQLITE_ROW)
                {
                    throw new InvalidOperationException(
                        $"SQLCipher did not return a version. SQLite result: {result}.");
                }

                return raw.sqlite3_column_text(statement, 0).utf8_to_string();
            }
        }
    }

    public static sqlite3 OpenDatabase(
        string path,
        ReadOnlySpan<byte> key,
        bool createIfMissing = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        if (key.Length != 32)
        {
            throw new ArgumentException(
                "The SQLCipher key must contain 32 bytes.", nameof(key));
        }

        _ = GetVersion();

        int flags = raw.SQLITE_OPEN_READWRITE;
        if (createIfMissing)
        {
            flags |= raw.SQLITE_OPEN_CREATE;
        }

        int result = raw.sqlite3_open_v2(path, out sqlite3 database, flags, null);

        try
        {
            if (result != raw.SQLITE_OK)
            {
                throw new InvalidOperationException(
                    $"Could not open the SQLCipher database. SQLite result: {result}.");
            }

            Span<byte> keyLiteral = stackalloc byte[67];

            try
            {
                "x'"u8.CopyTo(keyLiteral);
                _ = Convert.TryToHexString(key, keyLiteral[2..^1], out _);
                keyLiteral[^1] = (byte)'\'';

                result = raw.sqlite3_key(database, keyLiteral);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyLiteral);
            }

            if (result != raw.SQLITE_OK)
            {
                throw new InvalidOperationException(
                    $"Could not set the SQLCipher key. SQLite result: {result}.");
            }

            result = raw.sqlite3_exec(database, "SELECT count(*) FROM sqlite_master;");

            if (result != raw.SQLITE_OK)
            {
                throw new InvalidOperationException(
                    $"Could not read the SQLCipher schema. SQLite result: {result}.");
            }

            return database;
        }
        catch
        {
            database?.Dispose();
            throw;
        }
    }
}