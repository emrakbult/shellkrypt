using ShellKrypt.Vault.Format;
using ShellKrypt.Vault.Identity;
using ShellKrypt.Vault.Storage;
using SQLitePCL;
using Xunit;

namespace ShellKrypt.Tests.Vault.Storage;

public sealed class VaultDatabaseSchemaTests : IDisposable
{
    private const string Item = "X'00112233445546778899AABBCCDDEEFF'";
    private const string MissingItem = "X'00112233445546778899AABBCCDDEE00'";
    private const string Actor = "X'112233445566478899AABBCCDDEEFF00'";
    private const string Secret = "JBSWY3DPEHPK3PXP";
    private static readonly Guid DeviceId = Guid.Parse("11223344-5566-4788-99aa-bbccddeeff00");
    private static readonly byte[] Password = "Test vault password"u8.ToArray();

    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");
    private string PathToVault => Path.Combine(_directory.FullName, "test.skvault");

    [Fact]
    public void NewVaultHasAllTablesAndCrudDoesNotChangeTheSchema()
    {
        using VaultSession session = CreateAndOpen();
        string[] tableNames = session.Use(database =>
        {
            int result = raw.sqlite3_prepare_v2(database, """
                SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name;
                """, out sqlite3_stmt statement);
            using (statement)
            {
                Assert.Equal(raw.SQLITE_OK, result);
                var names = new List<string>();
                while ((result = raw.sqlite3_step(statement)) == raw.SQLITE_ROW)
                {
                    names.Add(raw.sqlite3_column_text(statement, 0).utf8_to_string());
                }

                Assert.Equal(raw.SQLITE_DONE, result);
                return names.ToArray();
            }
        });

        Assert.Equal(["cards", "item_lifecycle", "item_versions", "items", "logins", "otps", "vault_metadata"], tableNames);
        long schemaCookie = ReadInteger(session, "PRAGMA schema_version;");
        var logins = new VaultLoginStore(session);
        var cards = new VaultCardStore(session);
        var otps = new VaultTotpStore(session);
        Guid missingId = Guid.NewGuid();
        Assert.Empty(logins.List());
        Assert.Empty(cards.List());
        Assert.Empty(otps.List());
        Assert.Null(logins.Find(missingId));
        Assert.Null(cards.Find(missingId));
        Assert.Null(otps.Find(missingId));

        Guid loginId = logins.Add(DeviceId, "Login", null, null, null, null);
        Guid cardId = cards.Add(DeviceId, new VaultCardEntry("Card"));
        Guid otpId = otps.Add(DeviceId, new VaultTotpEntry("OTP", Secret));
        logins.Update(DeviceId, loginId, new VaultLoginEntry("Edited login", null, null, null, null));
        cards.Update(DeviceId, cardId, new VaultCardEntry("Edited card"));
        otps.Update(DeviceId, otpId, new VaultTotpEntry("Edited OTP", Secret));

        Assert.Equal("Edited login", logins.Find(loginId)?.Title);
        Assert.Equal("Edited card", cards.Find(cardId)?.Title);
        Assert.Equal("Edited OTP", otps.Find(otpId)?.Title);
        Assert.Equal(schemaCookie, ReadInteger(session, "PRAGMA schema_version;"));
        Assert.Equal(1L, ReadInteger(session, "PRAGMA foreign_keys;"));
        Assert.Equal(0L, ReadInteger(session, "SELECT count(*) FROM pragma_foreign_key_check;"));
    }

    [Theory]
    [InlineData(1u)]
    [InlineData(3u)]
    public void UnsupportedPublicVersionIsRejectedBeforeThePasswordIsChecked(uint version)
    {
        using (CreateAndOpen())
        {
        }

        VaultPublicMetadata original = VaultFile.ReadPublicMetadata(PathToVault);
        byte[] header = VaultHeaderFormat.CreateHeader(new VaultPublicMetadata
        {
            VaultId = original.VaultId,
            SchemaVersion = version,
            Name = original.Name,
            KdfParameters = original.KdfParameters,
            KeyWrapAlgorithm = original.KeyWrapAlgorithm,
            WrappedVaultKey = original.WrappedVaultKey
        });
        Assert.True(header.AsSpan().StartsWith("SKVAULT1"u8));
        using (FileStream stream = File.OpenWrite(PathToVault))
        {
            stream.Write(header);
        }

        byte[] expectedFile = File.ReadAllBytes(PathToVault);
        byte[] wrongPassword = "Wrong test password"u8.ToArray();

        var openError = Assert.Throws<NotSupportedException>(() => OpenAndClose(wrongPassword));
        var changeError = Assert.Throws<NotSupportedException>(() =>
            VaultFile.ChangePassword(PathToVault, wrongPassword, Password));
        Assert.Contains($"Vault schema version {version}", openError.Message);
        Assert.Contains($"Vault schema version {version}", changeError.Message);
        Assert.Equal(expectedFile, File.ReadAllBytes(PathToVault));
        Assert.Equal(PathToVault, Assert.Single(_directory.EnumerateFileSystemInfos()).FullName);
    }

    [Theory]
    [InlineData("UPDATE vault_metadata SET schema_version = 3;", "does not match")]
    [InlineData("DELETE FROM vault_metadata;", "row is missing")]
    [InlineData("DROP TABLE vault_metadata;", "table is missing or malformed")]
    [InlineData("ALTER TABLE vault_metadata DROP COLUMN schema_version;", "table is missing or malformed")]
    [InlineData("""
        DROP TABLE vault_metadata;
        CREATE TABLE vault_metadata (singleton, vault_id, schema_version);
        INSERT INTO vault_metadata VALUES (1, X'00112233445546778899AABBCCDDEEFF', 2.5);
        """, "must be an integer")]
    [InlineData("""
        DROP TABLE vault_metadata;
        CREATE TABLE vault_metadata (singleton, vault_id, schema_version);
        INSERT INTO vault_metadata VALUES (1, X'00112233445546778899AABBCCDDEEFF', 4294967296);
        """, "out of range")]
    [InlineData("""
        DROP TABLE vault_metadata;
        CREATE TABLE vault_metadata (singleton, vault_id, schema_version);
        INSERT INTO vault_metadata VALUES (1, X'00000000000000000000000000000000', 2);
        """, "valid UUIDv4")]
    public void OpenAndPasswordChangeRejectInvalidEncryptedMetadata(string damage, string message)
    {
        using (VaultSession session = CreateAndOpen())
        {
            Assert.Equal(raw.SQLITE_OK, Exec(session, damage));
        }

        byte[] original = File.ReadAllBytes(PathToVault);
        var openError = Assert.Throws<InvalidDataException>(() => OpenAndClose(Password));
        var changeError = Assert.Throws<InvalidDataException>(() =>
            VaultFile.ChangePassword(PathToVault, Password, "New password"u8.ToArray()));
        Assert.Contains(message, openError.Message);
        Assert.Contains(message, changeError.Message);
        Assert.Equal(original, File.ReadAllBytes(PathToVault));
        Assert.Equal(PathToVault, Assert.Single(_directory.EnumerateFileSystemInfos()).FullName);
    }

    [Theory]
    [InlineData("X'00'")]
    [InlineData("X'00112233445556778899AABBCCDDEEFF'")]
    [InlineData("X'00112233445546770899AABBCCDDEEFF'")]
    [InlineData("'0011223344554677'")]
    [InlineData("NULL")]
    public void UuidColumnsRejectInvalidRepresentations(string invalidId)
    {
        using VaultSession session = CreateAndOpen();
        Assert.Equal(raw.SQLITE_OK, Exec(session, $"INSERT INTO item_lifecycle (item_id) VALUES ({Item});"));

        Assert.Equal(raw.SQLITE_CONSTRAINT, Exec(session,
            $"INSERT INTO item_lifecycle (item_id) VALUES ({invalidId});"));
        Assert.Equal(raw.SQLITE_CONSTRAINT, Exec(session,
            $"INSERT INTO item_versions VALUES ({Item}, {invalidId}, 1);"));
        Assert.Equal(raw.SQLITE_CONSTRAINT, Exec(session,
            $"UPDATE vault_metadata SET vault_id = {invalidId};"));
    }

    [Fact]
    public void MetadataRequiresOneValidSingleton()
    {
        using VaultSession session = CreateAndOpen();
        Assert.Equal(raw.SQLITE_CONSTRAINT, Exec(session, $"INSERT INTO vault_metadata VALUES (1, {Item}, 2);"));
        Assert.Equal(raw.SQLITE_CONSTRAINT, Exec(session, $"INSERT INTO vault_metadata VALUES (2, {Item}, 2);"));
        Assert.Equal(raw.SQLITE_CONSTRAINT, Exec(session, "UPDATE vault_metadata SET schema_version = 0;"));
    }

    [Theory]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("1.5")]
    [InlineData("2.0")]
    [InlineData("'2'")]
    [InlineData("NULL")]
    public void ActorCountersRequirePositiveInt64Values(string invalidCounter)
    {
        using VaultSession session = CreateAndOpen();
        Assert.Equal(raw.SQLITE_OK, Exec(session, $"INSERT INTO item_lifecycle (item_id) VALUES ({Item});"));
        Assert.Equal(raw.SQLITE_CONSTRAINT, Exec(session,
            $"INSERT INTO item_versions VALUES ({Item}, {Actor}, {invalidCounter});"));
        Assert.Equal(0L, ReadInteger(session, "SELECT count(*) FROM item_versions;"));
    }

    [Fact]
    public void LifecycleRootPreservesTombstonesAndEnforcesForeignKeys()
    {
        using VaultSession session = CreateAndOpen();
        var cards = new VaultCardStore(session);
        Guid cardId = cards.Add(DeviceId, new VaultCardEntry("Card"));
        string card = $"X'{Convert.ToHexString(UuidCodec.ToBytes(cardId))}'";

        Assert.Equal(raw.SQLITE_CONSTRAINT, Exec(session,
            $"UPDATE item_lifecycle SET state = 'unknown' WHERE item_id = {card};"));
        Assert.Equal(raw.SQLITE_CONSTRAINT, Exec(session,
            $"INSERT INTO item_versions VALUES ({MissingItem}, {Actor}, 1);"));
        Assert.Equal(raw.SQLITE_CONSTRAINT, Exec(session,
            $"INSERT INTO item_versions VALUES ({card}, {Actor}, 2);"));
        Assert.Equal(raw.SQLITE_CONSTRAINT, Exec(session,
            $"INSERT INTO items (id, type, title, created_at, updated_at) VALUES ({MissingItem}, 'card', 'Missing', 0, 0);"));
        Assert.Equal(raw.SQLITE_CONSTRAINT, Exec(session, $"INSERT INTO cards (item_id) VALUES ({MissingItem});"));
        Assert.Equal(raw.SQLITE_CONSTRAINT, Exec(session, $"DELETE FROM item_lifecycle WHERE item_id = {card};"));

        Assert.Equal(raw.SQLITE_OK, Exec(session, $"UPDATE item_lifecycle SET state = 'trashed' WHERE item_id = {card};"));
        Assert.Equal(1L, ReadInteger(session, "SELECT count(*) FROM cards;"));

        Assert.Equal(raw.SQLITE_OK, Exec(session, $"""
            BEGIN IMMEDIATE;
            UPDATE item_lifecycle SET state = 'deleted' WHERE item_id = {card};
            DELETE FROM items WHERE id = {card};
            COMMIT;
            """));
        Assert.Empty(cards.List());
        Assert.Equal(0L, ReadInteger(session, "SELECT count(*) FROM cards;"));
        Assert.Equal(1L, ReadInteger(session, $"SELECT count(*) FROM item_lifecycle WHERE item_id = {card} AND state = 'deleted';"));
        Assert.Equal(1L, ReadInteger(session, $"SELECT counter FROM item_versions WHERE item_id = {card} AND actor_id = {Actor};"));
        Assert.Equal(0L, ReadInteger(session, "SELECT count(*) FROM pragma_foreign_key_check;"));
    }

    [Fact]
    public void CounterOverflowRollsBackUpdateAndNewLinkedOtp()
    {
        using VaultSession session = CreateAndOpen();
        var logins = new VaultLoginStore(session);
        Guid loginId = logins.Add(DeviceId, "Original", null, null, "Original password", null);
        Assert.Equal(raw.SQLITE_OK, Exec(session,
            "UPDATE items SET updated_at = 1; UPDATE item_versions SET counter = 9223372036854775807;"));

        Assert.Throws<InvalidOperationException>(() => logins.Update(DeviceId, loginId,
            new VaultLoginEntry("Edited", null, null, "Updated password", null), Secret));

        VaultLoginEntry login = Assert.IsType<VaultLoginEntry>(logins.Find(loginId));
        Assert.Equal("Original", login.Title);
        Assert.Equal("Original password", login.Password);
        Assert.Null(login.OtpItemId);
        Assert.Empty(new VaultTotpStore(session).List());
        Assert.Equal(1L, ReadInteger(session, "SELECT count(*) FROM item_lifecycle;"));
        Assert.Equal(1L, ReadInteger(session, "SELECT count(*) FROM item_versions;"));
        Assert.Equal(1L, ReadInteger(session, "SELECT updated_at FROM items;"));
        Assert.Equal(long.MaxValue, ReadInteger(session, "SELECT counter FROM item_versions;"));
    }

    [Fact]
    public void SubtypeInsertFailureRollsBackLifecycleItemsAndLinkedOtp()
    {
        using VaultSession session = CreateAndOpen();
        Assert.Equal(raw.SQLITE_OK, Exec(session, """
            CREATE TEMP TRIGGER fail_login BEFORE INSERT ON logins
            BEGIN
                SELECT RAISE(ABORT, 'Test rejected login');
            END;
            """));

        var logins = new VaultLoginStore(session);
        Assert.Throws<InvalidOperationException>(() =>
            logins.Add(DeviceId, "Login", null, null, null, null, totpSecret: Secret));

        Assert.Empty(logins.List());
        Assert.Empty(new VaultTotpStore(session).List());
        Assert.Equal(0L, ReadInteger(session, "SELECT count(*) FROM items;"));
        Assert.Equal(0L, ReadInteger(session, "SELECT count(*) FROM item_lifecycle;"));
        Assert.Equal(0L, ReadInteger(session, "SELECT count(*) FROM item_versions;"));

        Assert.Equal(raw.SQLITE_OK, Exec(session, "DROP TRIGGER fail_login;"));
        logins.Add(DeviceId, "Retry", null, null, null, null, totpSecret: Secret);
        Assert.Single(logins.List());
        Assert.Single(new VaultTotpStore(session).List());
    }

    [Fact]
    public void InitializationFailureRollsBackTableCreation()
    {
        EnsureNativeRuntime();
        using sqlite3 database = SqlCipherRuntime.OpenDatabase(":memory:", new byte[32], createIfMissing: true);

        Assert.Throws<InvalidOperationException>(() => VaultDatabaseSchema.Initialize(database, Guid.Empty));
        Assert.Equal(0L, ReadInteger(database, "SELECT count(*) FROM sqlite_schema;"));

        Guid vaultId = Guid.NewGuid();
        VaultDatabaseSchema.Initialize(database, vaultId);
        Assert.Equal((vaultId, 2u), VaultDatabaseMetadata.Read(database));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void InitializationFailureCleansStagingAndLeavesDestinationUntouched(bool destinationExists)
    {
        VaultPublicMetadata metadata;
        if (destinationExists)
        {
            using VaultSession existing = CreateAndOpen();
            metadata = existing.PublicMetadata;
        }
        else
        {
            using (VaultSession seed = CreateAndOpen())
            {
                metadata = seed.PublicMetadata;
            }
            VaultFile.Delete(PathToVault);
        }

        byte[]? original = destinationExists ? File.ReadAllBytes(PathToVault) : null;
        using (var access = new VaultFileAccess(PathToVault))
        {
            byte[] header = VaultHeaderFormat.CreateHeader(metadata);
            Assert.Throws<InvalidOperationException>(() =>
                VaultFile.WriteNewVaultFile(access, header, new byte[32], Guid.Empty));
        }

        if (original is not null)
        {
            Assert.Equal(original, File.ReadAllBytes(PathToVault));
            Assert.Equal(PathToVault, Assert.Single(_directory.EnumerateFileSystemInfos()).FullName);
            OpenAndClose(Password);
        }
        else
        {
            Assert.Empty(_directory.EnumerateFileSystemInfos());
            using VaultSession retry = CreateAndOpen();
            Assert.Equal(2u, retry.PublicMetadata.SchemaVersion);
        }
    }

    private VaultSession CreateAndOpen()
    {
        EnsureNativeRuntime();
        VaultFile.Create(PathToVault, "Test vault", Password, memoryCostKiB: 1024, iterations: 3, parallelism: 2);
        return VaultFile.Open(PathToVault, Password);
    }

    private void OpenAndClose(byte[] password)
    {
        using VaultSession session = VaultFile.Open(PathToVault, password);
    }

    private static void EnsureNativeRuntime()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid())
        {
            Assert.Skip("The native vault runtime is required.");
        }

        try
        {
            _ = SqlCipherRuntime.GetVersion();
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher library is required.");
        }
    }

    private static int Exec(VaultSession session, string sql)
        => session.Use(database => raw.sqlite3_exec(database, sql));

    private static long ReadInteger(VaultSession session, string sql)
        => session.Use(database => ReadInteger(database, sql));

    private static long ReadInteger(sqlite3 database, string sql)
    {
        int result = raw.sqlite3_prepare_v2(database, sql, out sqlite3_stmt statement);
        using (statement)
        {
            Assert.Equal(raw.SQLITE_OK, result);
            Assert.Equal(raw.SQLITE_ROW, raw.sqlite3_step(statement));
            long value = raw.sqlite3_column_int64(statement, 0);
            Assert.Equal(raw.SQLITE_DONE, raw.sqlite3_step(statement));
            return value;
        }
    }

    public void Dispose() => _directory.Delete(recursive: true);
}
