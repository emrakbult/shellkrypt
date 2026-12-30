using ShellKrypt.Vault.Cryptography;
using ShellKrypt.Vault.Format;
using ShellKrypt.Vault.Storage;
using SQLitePCL;
using Xunit;

namespace ShellKrypt.Tests.Vault.Storage;

public sealed class VaultFileTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void OpenChecksVaultIdsWithCorrectPassword(bool vaultIdsMatch)
    {
        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            Guid vaultId = Guid.NewGuid();
            byte[] password = "ShellKrypt test password"u8.ToArray();
            byte[] vaultKey = "0123456789abcdef0123456789abcdef"u8.ToArray();

            var parameters = new Argon2idParameters
            {
                Salt = "0123456789abcdef"u8.ToArray(),
                MemoryCostKiB = 1024,
                Iterations = 3,
                Parallelism = 2
            };

            var metadata = new VaultPublicMetadata
            {
                VaultId = vaultId,
                SchemaVersion = 1,
                Name = "Test vault",
                KdfParameters = parameters,
                KeyWrapAlgorithm = "AES-256-KWP",
                WrappedVaultKey = VaultKeyWrapper.WrapWithPassword(
                    vaultKey, password, parameters)
            };

            File.WriteAllBytes(path, VaultHeaderFormat.CreateHeader(metadata));

            byte[] sqlCipherKey = VaultKeyDerivation.DeriveSqlCipherKey(vaultKey);
            using (sqlite3 database = SqlCipherRuntime.OpenDatabase(
                path, sqlCipherKey, vfsName: "shellkrypt"))
            {
                Guid databaseVaultId = vaultIdsMatch ? vaultId : Guid.NewGuid();
                VaultDatabaseMetadata.Initialize(database, databaseVaultId);
            }

            if (!vaultIdsMatch)
            {
                Assert.Throws<InvalidDataException>(() =>
                {
                    using sqlite3 unexpected = VaultFile.Open(path, password);
                });

                return;
            }

            using sqlite3 opened = VaultFile.Open(path, password);

            Assert.Equal(vaultId, VaultDatabaseMetadata.ReadVaultId(opened));
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void CreateWritesVaultThatCanBeReopened()
    {
        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            byte[] password = "ShellKrypt test password"u8.ToArray();

            Guid vaultId = VaultFile.Create(
                path, "Test vault", password,
                memoryCostKiB: 1024, iterations: 3, parallelism: 2);

            VaultPublicMetadata metadata =
                VaultHeaderFormat.ReadPublicMetadataFromFile(path);

            Assert.Equal(vaultId, metadata.VaultId);

            using (sqlite3 database = VaultFile.Open(path, password))
            {
                Assert.Equal(vaultId, VaultDatabaseMetadata.ReadVaultId(database));
            }

            Assert.Equal(path, Assert.Single(
                Directory.EnumerateFileSystemEntries(directory.FullName)));
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData(" example.com ", "https://example.com/")]
    [InlineData("http://example.com", "http://example.com")]
    public void LoginCanBeReadAfterReopeningTheVault(string website, string expectedWebsite)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            byte[] masterPassword = "ShellKrypt test password"u8.ToArray();
            VaultFile.Create(path, "Test vault", masterPassword,
                memoryCostKiB: 1024, iterations: 3, parallelism: 2);

            long earliestCreationTime = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            Guid loginId;
            using (sqlite3 database = VaultFile.Open(path, masterPassword))
            {
                var logins = new VaultLoginStore(database);
                Assert.Empty(logins.List());

                loginId = logins.Add("Example's login", website, "user@example.com",
                    " ö' password ", notes: null, username: "example-user");
            }

            using sqlite3 reopened = VaultFile.Open(path, masterPassword);
            var reopenedLogins = new VaultLoginStore(reopened);
            VaultLoginSummary summary = Assert.Single(reopenedLogins.List());
            Assert.Equal(loginId, summary.Id);
            Assert.InRange(summary.CreatedAt.ToUnixTimeMilliseconds(), earliestCreationTime,
                DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            Assert.Equal("Example's login", summary.Title);
            Assert.Equal("user@example.com", summary.Email);
            Assert.Equal("example-user", summary.Username);
            Assert.Equal(summary.Username, summary.AccountName);

            VaultLoginEntry login = Assert.IsType<VaultLoginEntry>(reopenedLogins.Find(summary.Id));
            Assert.Equal(summary.Title, login.Title);
            Assert.Equal(expectedWebsite, login.Url);
            Assert.Equal(summary.Email, login.Email);
            Assert.Equal(summary.Username, login.Username);
            Assert.Equal(" ö' password ", login.Password);
            Assert.Null(login.Notes);
            Assert.Null(login.OtpItemId);
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void LoginUpdatePreservesIdentityAndLinkedOtpAfterReopening()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            byte[] password = "ShellKrypt test password"u8.ToArray();
            VaultFile.Create(path, "Test vault", password, memoryCostKiB: 1024, iterations: 3, parallelism: 2);

            const string totpSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
            DateTimeOffset createdAt = DateTimeOffset.FromUnixTimeMilliseconds(1000);
            Guid loginId;
            Guid otpId;
            using (sqlite3 database = VaultFile.Open(path, password))
            {
                var logins = new VaultLoginStore(database);
                loginId = logins.Add("First login", null, "first@example.com", "first password", null,
                    totpSecret: totpSecret);
                otpId = Assert.Single(new VaultTotpStore(database).List()).Id;
                Assert.Equal(raw.SQLITE_OK, raw.sqlite3_exec(database, """
                    UPDATE items SET created_at = 1000, updated_at = 1000 WHERE type = 'login';
                    CREATE TEMP TRIGGER reject_login_update BEFORE UPDATE ON logins
                    WHEN NEW.username = 'reject'
                    BEGIN SELECT RAISE(ABORT, 'test login update failure'); END;
                    """));

                VaultLoginEntry before = Assert.IsType<VaultLoginEntry>(logins.Find(loginId));
                logins.Update(loginId, before);
                Assert.Equal(createdAt, ReadLoginUpdateTime(database));

                Assert.Throws<InvalidOperationException>(() => logins.Update(loginId,
                    new VaultLoginEntry("Failed edit", null, null, "failed password", null, "reject")));
                Assert.Equal("First login", Assert.Single(logins.List()).Title);
                Assert.Equal(createdAt, ReadLoginUpdateTime(database));

                logins.Update(loginId, new VaultLoginEntry(" Updated login ", "example.com", null,
                    "updated password", "Updated note", "updated-user"));
            }

            using sqlite3 reopened = VaultFile.Open(path, password);
            var reopenedLogins = new VaultLoginStore(reopened);
            VaultLoginSummary summary = Assert.Single(reopenedLogins.List());
            Assert.Equal(loginId, summary.Id);
            Assert.Equal(createdAt, summary.CreatedAt);
            Assert.True(ReadLoginUpdateTime(reopened) > createdAt);

            VaultLoginEntry edited = Assert.IsType<VaultLoginEntry>(reopenedLogins.Find(loginId));
            Assert.Equal("Updated login", edited.Title);
            Assert.Equal("https://example.com/", edited.Url);
            Assert.Equal("updated-user", edited.Username);
            Assert.Null(edited.Email);
            Assert.Equal("updated password", edited.Password);
            Assert.Equal("Updated note", edited.Notes);
            Assert.Equal<Guid?>(otpId, edited.OtpItemId);

            var reopenedOtps = new VaultTotpStore(reopened);
            Assert.Equal(otpId, Assert.Single(reopenedOtps.List()).Id);
            VaultTotpEntry otp = Assert.IsType<VaultTotpEntry>(reopenedOtps.Find(otpId));
            Assert.Equal("First login", otp.Title);
            Assert.Equal(totpSecret, otp.Secret);
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static DateTimeOffset ReadLoginUpdateTime(sqlite3 database)
    {
        int result = raw.sqlite3_prepare_v2(database,
            "SELECT updated_at FROM items WHERE type = 'login';", out sqlite3_stmt statement);
        using (statement)
        {
            Assert.Equal(raw.SQLITE_OK, result);
            Assert.Equal(raw.SQLITE_ROW, raw.sqlite3_step(statement));
            return DateTimeOffset.FromUnixTimeMilliseconds(raw.sqlite3_column_int64(statement, 0));
        }
    }

    [Fact]
    public void LoginSavesSeparateTotpInTheSameTransaction()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            byte[] password = "ShellKrypt test password"u8.ToArray();
            VaultFile.Create(path, "Test vault", password, memoryCostKiB: 1024, iterations: 3, parallelism: 2);

            const string totpSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
            Guid loginId;
            using (sqlite3 database = VaultFile.Open(path, password))
            {
                var logins = new VaultLoginStore(database);
                Assert.Throws<FormatException>(() => logins.Add("Invalid secret", null, null, null, null,
                    totpSecret: "invalid!"));
                loginId = logins.Add("New login", null, null, null, null, username: "new-user", totpSecret: totpSecret);

                Assert.Equal(raw.SQLITE_OK, raw.sqlite3_exec(database, """
                    CREATE TEMP TRIGGER reject_login_insert BEFORE INSERT ON logins
                    BEGIN SELECT RAISE(ABORT, 'test login insert failure'); END;
                    """));
                Assert.Throws<InvalidOperationException>(() => logins.Add("Failed login", null, null, null, null,
                    totpSecret: totpSecret));
            }

            using sqlite3 reopened = VaultFile.Open(path, password);
            var reopenedLogins = new VaultLoginStore(reopened);
            Assert.Equal(loginId, Assert.Single(reopenedLogins.List()).Id);
            VaultLoginEntry login = Assert.IsType<VaultLoginEntry>(reopenedLogins.Find(loginId));
            Guid otpId = Assert.IsType<Guid>(login.OtpItemId);
            Assert.NotEqual(loginId, otpId);

            var reopenedOtps = new VaultTotpStore(reopened);
            Assert.Equal(otpId, Assert.Single(reopenedOtps.List()).Id);
            VaultTotpEntry otp = Assert.IsType<VaultTotpEntry>(reopenedOtps.Find(otpId));
            Assert.Equal("new-user", otp.AccountName);
            Assert.Equal(totpSecret, otp.Secret);
            Assert.Equal(("287082", 1), Totp.Generate(otp.Secret, DateTimeOffset.FromUnixTimeSeconds(59),
                otp.Algorithm, otp.Digits, otp.PeriodSeconds));
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData(9, 2030, "007", "0123")]
    [InlineData(null, null, null, null)]
    [InlineData(9, 2030, "0007", "012345678901")]
    public void CardCanBeReadAfterReopeningVaultWithLogin(
        int? expiryMonth, int? expiryYear, string? securityCode, string? pin)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            byte[] masterPassword = "ShellKrypt test password"u8.ToArray();
            VaultFile.Create(path, "Test vault", masterPassword,
                memoryCostKiB: 1024, iterations: 3, parallelism: 2);

            Guid loginId;
            using (sqlite3 database = VaultFile.Open(path, masterPassword))
            {
                loginId = new VaultLoginStore(database).Add("Example login", null, null, null, null);
            }

            long earliestCreationTime = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            Guid cardId;
            using (sqlite3 database = VaultFile.Open(path, masterPassword))
            {
                var cards = new VaultCardStore(database);
                Assert.Empty(cards.List());
                cardId = cards.Add(new VaultCardEntry("Example card")
                {
                    CardholderName = "Example Holder",
                    CardNumber = "0012 3456 7890 0123",
                    ExpiryMonth = expiryMonth,
                    ExpiryYear = expiryYear,
                    ValidationCode = securityCode,
                    Pin = pin,
                    Notes = "Test card"
                });
            }

            using sqlite3 reopened = VaultFile.Open(path, masterPassword);
            Assert.Equal(loginId, Assert.Single(new VaultLoginStore(reopened).List()).Id);

            var reopenedCards = new VaultCardStore(reopened);
            VaultCardSummary summary = Assert.Single(reopenedCards.List());
            Assert.Equal(cardId, summary.Id);
            Assert.InRange(summary.CreatedAt.ToUnixTimeMilliseconds(), earliestCreationTime,
                DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            Assert.Equal("Example card", summary.Title);
            Assert.Equal("Example Holder", summary.CardholderName);
            Assert.Null(reopenedCards.Find(loginId));

            VaultCardEntry card = Assert.IsType<VaultCardEntry>(reopenedCards.Find(cardId));
            Assert.Equal(summary.Title, card.Title);
            Assert.Equal(summary.CardholderName, card.CardholderName);
            Assert.Equal("0012 3456 7890 0123", card.CardNumber);
            Assert.Equal(expiryMonth, card.ExpiryMonth);
            Assert.Equal(expiryYear, card.ExpiryYear);
            Assert.Equal(securityCode, card.ValidationCode);
            Assert.Equal(pin, card.Pin);
            Assert.Equal("Test card", card.Notes);
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("01", null, null)]
    [InlineData("00000", null, null)]
    [InlineData("12a", null, null)]
    [InlineData(null, "012", null)]
    [InlineData(null, "0123456789012", null)]
    [InlineData(null, "012٣", null)]
    [InlineData(null, null, 0)]
    [InlineData(null, null, -1)]
    public void CardRejectsInvalidDetails(string? securityCode, string? pin, int? expiryYear)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            byte[] masterPassword = "ShellKrypt test password"u8.ToArray();
            VaultFile.Create(path, "Test vault", masterPassword,
                memoryCostKiB: 1024, iterations: 3, parallelism: 2);

            using sqlite3 database = VaultFile.Open(path, masterPassword);
            var cards = new VaultCardStore(database);
            var card = new VaultCardEntry("Example card")
            {
                ValidationCode = securityCode,
                Pin = pin,
                ExpiryYear = expiryYear
            };

            Assert.Throws<FormatException>(() => cards.Add(card));
            Assert.Empty(cards.List());
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void TotpGeneratesCodeWithStoredSettingsAfterReopeningVault()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            byte[] password = "ShellKrypt test password"u8.ToArray();
            VaultFile.Create(path, "Test vault", password, memoryCostKiB: 1024, iterations: 3, parallelism: 2);

            long earliestCreationTime = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            Guid id;
            using (sqlite3 database = VaultFile.Open(path, password))
            {
                var store = new VaultTotpStore(database);
                Assert.Empty(store.List());
                id = store.Add(new VaultTotpEntry("Example account",
                    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA")
                {
                    AccountName = "user@example.com",
                    Algorithm = "SHA256",
                    Digits = 8,
                    PeriodSeconds = 60,
                    Notes = "Test token"
                });
            }

            using sqlite3 reopened = VaultFile.Open(path, password);
            var reopenedStore = new VaultTotpStore(reopened);
            VaultTotpSummary summary = Assert.Single(reopenedStore.List());
            Assert.Equal(id, summary.Id);
            Assert.InRange(summary.CreatedAt.ToUnixTimeMilliseconds(), earliestCreationTime,
                DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            Assert.Equal("Example account", summary.Title);
            Assert.Equal("user@example.com", summary.AccountName);

            VaultTotpEntry entry = Assert.IsType<VaultTotpEntry>(reopenedStore.Find(id));
            Assert.Equal(summary.AccountName, entry.AccountName);
            Assert.Equal("Test token", entry.Notes);
            (string code, int secondsRemaining) = Totp.Generate(entry.Secret,
                DateTimeOffset.FromUnixTimeSeconds(119), entry.Algorithm, entry.Digits, entry.PeriodSeconds);
            Assert.Equal("46119246", code);
            Assert.Equal(1, secondsRemaining);
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void CreateDoesNotOverwriteExistingVault()
    {
        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            byte[] password = "ShellKrypt test password"u8.ToArray();

            VaultFile.Create(
                path, "Original vault", password,
                memoryCostKiB: 1024, iterations: 3, parallelism: 2);

            byte[] originalContents = File.ReadAllBytes(path);

            Assert.Throws<IOException>(() =>
            {
                VaultFile.Create(
                    path, "Second vault", password,
                    memoryCostKiB: 1024, iterations: 3, parallelism: 2);
            });

            Assert.Equal(originalContents, File.ReadAllBytes(path));
            Assert.Equal(path, Assert.Single(
                Directory.EnumerateFileSystemEntries(directory.FullName)));
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
