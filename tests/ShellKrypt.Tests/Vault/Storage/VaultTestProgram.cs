using System.Security.Cryptography;
using ShellKrypt.Vault.Cryptography;
using ShellKrypt.Vault.Format;
using ShellKrypt.Vault.Storage;
using SQLitePCL;

namespace ShellKrypt.Tests.Vault.Storage;

internal static class VaultTestProgram
{
    internal static byte[] Password => "Synthetic vault session test password"u8.ToArray();

    public static async Task<int> Main(string[] args)
    {
        switch (args)
        {
            case ["--vault-probe-sqlite", string path]:
                string key = await Console.In.ReadLineAsync()
                    ?? throw new InvalidOperationException("The SQLite probe needs a synthetic key.");
                await ProbeSqliteWritesAsync(path, key);
                return 0;
            case ["--vault-hold-session", string path]:
                using (VaultFile.Open(path, Password))
                {
                    Console.WriteLine("ready");
                    Console.Out.Flush();
                    await Console.In.ReadLineAsync();
                }
                return 0;
            default:
                return await Xunit.Runner.InProc.SystemConsole.ConsoleRunner.Run(args);
        }
    }

    internal static byte[] DeriveTestDatabaseKey(VaultPublicMetadata metadata)
    {
        byte[] vaultKey = VaultKeyWrapper.UnwrapWithPassword(metadata.WrappedVaultKey, Password, metadata.KdfParameters);
        try
        {
            return VaultKeyDerivation.DeriveSqlCipherKey(vaultKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultKey);
        }
    }

    private static async Task ProbeSqliteWritesAsync(string path, string key)
    {
        // This child deliberately bypasses application ownership to measure the real SQLite lock.
        byte[] sqlCipherKey = Convert.FromHexString(key);
        try
        {
            using sqlite3 database = SqlCipherRuntime.OpenDatabase(path, sqlCipherKey, vfsName: "shellkrypt");
            while (await Console.In.ReadLineAsync() is "probe")
            {
                int result = raw.sqlite3_exec(database, "BEGIN IMMEDIATE;");
                if (result == raw.SQLITE_OK)
                {
                    SqlCipherRuntime.CheckResult(raw.sqlite3_exec(database, "ROLLBACK;"), "release test transaction");
                }
                Console.WriteLine(result);
                Console.Out.Flush();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sqlCipherKey);
        }
    }
}
