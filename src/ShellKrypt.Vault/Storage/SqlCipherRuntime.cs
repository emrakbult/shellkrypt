using SQLitePCL;
using System.Security.Cryptography;
using System.Runtime.InteropServices;

namespace ShellKrypt.Vault.Storage;

internal static class SqlCipherRuntime
{
    [DllImport("shellkrypt_vfs", EntryPoint = "shellkrypt_vfs_register",
        CallingConvention = CallingConvention.Cdecl)]
    private static extern int RegisterVaultVfs();

    private static readonly Lazy<string> Version = new(DetectVersion);

    public static string GetVersion() => Version.Value;

    private static string DetectVersion()
    {
        raw.SetProvider(new SQLite3Provider_sqlcipher());

        const int minimumSqliteVersion = 3_054_001;
        if (raw.sqlite3_libversion_number() < minimumSqliteVersion)
        {
            string sqliteVersion = raw.sqlite3_libversion().utf8_to_string();
            throw new InvalidOperationException(
                $"SQLCipher must include SQLite 3.54.1 or later. Found SQLite {sqliteVersion}.");
        }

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
        bool createIfMissing = false,
        string? vfsName = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        if (key.Length != 32)
        {
            throw new ArgumentException(
                "The SQLCipher key must contain 32 bytes.", nameof(key));
        }

        _ = GetVersion();

        if (vfsName == "shellkrypt")
        {
            int registrationResult = RegisterVaultVfs();

            if (registrationResult != raw.SQLITE_OK)
            {
                throw new InvalidOperationException(
                    $"Could not register the ShellKrypt VFS. SQLite result: {registrationResult}.");
            }
        }

        int flags = raw.SQLITE_OPEN_READWRITE;
        if (createIfMissing)
        {
            flags |= raw.SQLITE_OPEN_CREATE;
        }

        int result = raw.sqlite3_open_v2(path, out sqlite3 database, flags, vfsName);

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

            CheckResult(raw.sqlite3_exec(database, "PRAGMA foreign_keys = ON;"),
                "enable SQLCipher foreign keys");

            return database;
        }
        catch
        {
            database?.Dispose();
            throw;
        }
    }

    internal static void CheckResult(int result, string operation, int expected = raw.SQLITE_OK)
    {
        if (result != expected)
        {
            throw new InvalidOperationException(
                $"Could not {operation}. SQLite result: {result}.");
        }
    }
}
