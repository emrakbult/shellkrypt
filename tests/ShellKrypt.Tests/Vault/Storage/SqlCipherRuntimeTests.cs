using ShellKrypt.Vault.Storage;
using SQLitePCL;
using Xunit;

namespace ShellKrypt.Tests.Vault.Storage;

public sealed class SqlCipherRuntimeTests
{
    [Fact]
    public void OpenDatabaseReadsSavedValueAfterReopening()
    {
        try
        {
            _ = SqlCipherRuntime.GetVersion();
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher library is required for this test.");
        }

        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.db");
            byte[] key = "0123456789abcdef0123456789abcdef"u8.ToArray();

            using (sqlite3 database = SqlCipherRuntime.OpenDatabase(
                path, key, createIfMissing: true))
            {
                int result = raw.sqlite3_exec(
                    database,
                    "CREATE TABLE probe (value INTEGER); INSERT INTO probe VALUES (42);");

                Assert.Equal(raw.SQLITE_OK, result);
            }

            using (sqlite3 reopened = SqlCipherRuntime.OpenDatabase(path, key))
            {
                int prepareResult = raw.sqlite3_prepare_v2(
                    reopened, "SELECT value FROM probe;", out sqlite3_stmt statement);

                using (statement)
                {
                    Assert.Equal(raw.SQLITE_OK, prepareResult);
                    Assert.Equal(raw.SQLITE_ROW, raw.sqlite3_step(statement));
                    Assert.Equal(42, raw.sqlite3_column_int(statement, 0));
                }
            }

            byte[] wrongKey = key.ToArray();
            wrongKey[0] ^= 1;

            Assert.Throws<InvalidOperationException>(() =>
            {
                using sqlite3 database = SqlCipherRuntime.OpenDatabase(path, wrongKey);
            });
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}