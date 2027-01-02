using System.Security.Cryptography;
using ShellKrypt.Vault.Cryptography;
using ShellKrypt.Vault.Format;
using ShellKrypt.Vault.Identity;
using ShellKrypt.Vault.Storage;
using SQLitePCL;
using Xunit;

namespace ShellKrypt.Tests.Vault.Storage;

public sealed class VaultFileTests
{
    private static readonly Guid LocalDeviceId = Guid.Parse("00112233-4455-4677-8899-aabbccddeeff");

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
                SchemaVersion = VaultDatabaseSchema.Version,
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
                VaultDatabaseSchema.Initialize(database, databaseVaultId);
            }

            if (!vaultIdsMatch)
            {
                Assert.Throws<InvalidDataException>(() =>
                {
                    using VaultSession unexpected = VaultFile.Open(path, password);
                });

                byte[] original = File.ReadAllBytes(path);
                Assert.Throws<InvalidDataException>(() =>
                    VaultFile.ChangePassword(path, password, "New test password"u8.ToArray()));
                Assert.Equal(original, File.ReadAllBytes(path));
                Assert.Equal(path, Assert.Single(Directory.EnumerateFileSystemEntries(directory.FullName)));
                return;
            }

            using VaultSession opened = VaultFile.Open(path, password);

            Assert.Equal(vaultId, opened.PublicMetadata.VaultId);
        }
        catch (Exception exception) when (exception is DllNotFoundException or PlatformNotSupportedException)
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
                VaultFile.ReadPublicMetadata(path);

            Assert.Equal(vaultId, metadata.VaultId);

            using (VaultSession database = VaultFile.Open(path, password))
            {
                Assert.Equal(vaultId, database.PublicMetadata.VaultId);
                Assert.Equal(2u, database.PublicMetadata.SchemaVersion);
                Assert.Equal((vaultId, 2u), database.Use(VaultDatabaseMetadata.Read));
            }

            Assert.Equal(path, Assert.Single(
                Directory.EnumerateFileSystemEntries(directory.FullName)));
        }
        catch (Exception exception) when (exception is DllNotFoundException or PlatformNotSupportedException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void ChangePasswordRewrapsKeyAndPreservesEncryptedRecords()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            byte[] oldPassword = "Original test password"u8.ToArray();
            byte[] newPassword = "New test password"u8.ToArray();
            Guid vaultId = VaultFile.Create(path, "Test vault", oldPassword,
                memoryCostKiB: 1024, iterations: 3, parallelism: 2, description: "Test description");

            Guid loginId;
            using (VaultSession database = VaultFile.Open(path, oldPassword))
            {
                loginId = new VaultLoginStore(database).Add(LocalDeviceId, "Example", null, null, "Saved password", null);
            }

            byte[] original = File.ReadAllBytes(path);
            VaultPublicMetadata originalMetadata = VaultFile.ReadPublicMetadata(path);
            Assert.ThrowsAny<CryptographicException>(() => VaultFile.ChangePassword(path, newPassword, oldPassword));
            Assert.Equal(original, File.ReadAllBytes(path));

            VaultFile.ChangePassword(path, oldPassword, newPassword);

            byte[] changed = File.ReadAllBytes(path);
            Assert.True(original.AsSpan(VaultHeaderFormat.HeaderSize)
                .SequenceEqual(changed.AsSpan(VaultHeaderFormat.HeaderSize)));

            VaultPublicMetadata metadata = VaultFile.ReadPublicMetadata(path);
            Assert.Equal(vaultId, metadata.VaultId);
            Assert.Equal(originalMetadata.Name, metadata.Name);
            Assert.Equal(originalMetadata.Description, metadata.Description);
            Assert.Equal(originalMetadata.SchemaVersion, metadata.SchemaVersion);
            Assert.Equal(originalMetadata.KdfParameters.MemoryCostKiB, metadata.KdfParameters.MemoryCostKiB);
            Assert.Equal(originalMetadata.KdfParameters.Iterations, metadata.KdfParameters.Iterations);
            Assert.Equal(originalMetadata.KdfParameters.Parallelism, metadata.KdfParameters.Parallelism);
            Assert.False(originalMetadata.KdfParameters.Salt.AsSpan().SequenceEqual(metadata.KdfParameters.Salt));

            Assert.ThrowsAny<CryptographicException>(() =>
            {
                using VaultSession unexpected = VaultFile.Open(path, oldPassword);
            });

            using (VaultSession reopened = VaultFile.Open(path, newPassword))
            {
                VaultLoginEntry login = Assert.IsType<VaultLoginEntry>(new VaultLoginStore(reopened).Find(loginId));
                Assert.Equal("Saved password", login.Password);
                Assert.Equal(2u, reopened.PublicMetadata.SchemaVersion);
                Assert.Equal((vaultId, 2u), reopened.Use(VaultDatabaseMetadata.Read));
                Assert.Equal(1L, ReadItemCounter(reopened, loginId, LocalDeviceId));
            }

            Assert.Equal(path, Assert.Single(Directory.EnumerateFileSystemEntries(directory.FullName)));
        }
        catch (Exception exception) when (exception is DllNotFoundException or PlatformNotSupportedException)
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
            using (VaultSession database = VaultFile.Open(path, masterPassword))
            {
                var logins = new VaultLoginStore(database);
                Assert.Empty(logins.List());

                loginId = logins.Add(LocalDeviceId, "Example's login", website, "user@example.com",
                    " ö' password ", notes: null, username: "example-user");
            }

            using VaultSession reopened = VaultFile.Open(path, masterPassword);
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
        catch (Exception exception) when (exception is DllNotFoundException or PlatformNotSupportedException)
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
            using (VaultSession database = VaultFile.Open(path, password))
            {
                var logins = new VaultLoginStore(database);
                loginId = logins.Add(LocalDeviceId, "First login", null, "first@example.com", "first password", null,
                    totpSecret: totpSecret);
                otpId = Assert.Single(new VaultTotpStore(database).List()).Id;
                Assert.Equal(raw.SQLITE_OK, Exec(database, """
                    UPDATE items SET created_at = 1000, updated_at = 1000 WHERE type = 'login';
                    CREATE TEMP TRIGGER reject_login_update BEFORE UPDATE ON logins
                    WHEN NEW.username = 'reject'
                    BEGIN SELECT RAISE(ABORT, 'test login update failure'); END;
                    """));

                VaultLoginEntry before = Assert.IsType<VaultLoginEntry>(logins.Find(loginId));
                logins.Update(LocalDeviceId, loginId, before);
                Assert.Equal(createdAt, ReadItemUpdateTime(database, loginId));
                Assert.Equal(1L, ReadItemCounter(database, loginId, LocalDeviceId));

                Assert.Throws<InvalidOperationException>(() => logins.Update(LocalDeviceId, loginId,
                    new VaultLoginEntry("Failed edit", null, null, "failed password", null, "reject")));
                Assert.Equal("First login", Assert.Single(logins.List()).Title);
                Assert.Equal(createdAt, ReadItemUpdateTime(database, loginId));
                Assert.Equal(1L, ReadItemCounter(database, loginId, LocalDeviceId));

                logins.Update(LocalDeviceId, loginId, new VaultLoginEntry(" Updated login ", "example.com", null,
                    "updated password", "Updated note", "updated-user"));
            }

            using VaultSession reopened = VaultFile.Open(path, password);
            var reopenedLogins = new VaultLoginStore(reopened);
            VaultLoginSummary summary = Assert.Single(reopenedLogins.List());
            Assert.Equal(loginId, summary.Id);
            Assert.Equal(createdAt, summary.CreatedAt);
            Assert.True(ReadItemUpdateTime(reopened, loginId) > createdAt);
            Assert.Equal(2L, ReadItemCounter(reopened, loginId, LocalDeviceId));
            Assert.Equal(1L, ReadItemCounter(reopened, otpId, LocalDeviceId));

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
        catch (Exception exception) when (exception is DllNotFoundException or PlatformNotSupportedException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static int Exec(VaultSession session, string sql)
        => session.Use(database => raw.sqlite3_exec(database, sql));

    private static DateTimeOffset ReadItemUpdateTime(VaultSession session, Guid id)
        => session.Use(database =>
        {
            int result = raw.sqlite3_prepare_v2(database,
                "SELECT updated_at FROM items WHERE id = ?1;", out sqlite3_stmt statement);
            using (statement)
            {
                Assert.Equal(raw.SQLITE_OK, result);
                Assert.Equal(raw.SQLITE_OK, raw.sqlite3_bind_blob(statement, 1, UuidCodec.ToBytes(id)));
                Assert.Equal(raw.SQLITE_ROW, raw.sqlite3_step(statement));
                return DateTimeOffset.FromUnixTimeMilliseconds(raw.sqlite3_column_int64(statement, 0));
            }
        });

    private static long ReadItemCounter(VaultSession session, Guid itemId, Guid deviceId)
        => session.Use(database =>
        {
            int result = raw.sqlite3_prepare_v2(database, """
                SELECT counter FROM item_versions WHERE item_id = ?1 AND actor_id = ?2;
                """, out sqlite3_stmt statement);
            using (statement)
            {
                Assert.Equal(raw.SQLITE_OK, result);
                Assert.Equal(raw.SQLITE_OK, raw.sqlite3_bind_blob(statement, 1, UuidCodec.ToBytes(itemId)));
                Assert.Equal(raw.SQLITE_OK, raw.sqlite3_bind_blob(statement, 2, UuidCodec.ToBytes(deviceId)));
                result = raw.sqlite3_step(statement);
                if (result == raw.SQLITE_DONE)
                {
                    return 0;
                }

                Assert.Equal(raw.SQLITE_ROW, result);
                return raw.sqlite3_column_int64(statement, 0);
            }
        });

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
            using (VaultSession database = VaultFile.Open(path, password))
            {
                var logins = new VaultLoginStore(database);
                Assert.Throws<FormatException>(() => logins.Add(LocalDeviceId, "Invalid secret", null, null, null, null,
                    totpSecret: "invalid!"));
                loginId = logins.Add(LocalDeviceId, "New login", null, null, null, null,
                    username: "new-user", totpSecret: totpSecret);

                Assert.Equal(raw.SQLITE_OK, Exec(database, """
                    CREATE TEMP TRIGGER reject_login_insert BEFORE INSERT ON logins
                    BEGIN SELECT RAISE(ABORT, 'test login insert failure'); END;
                    """));
                Assert.Throws<InvalidOperationException>(() => logins.Add(LocalDeviceId, "Failed login", null, null, null, null,
                    totpSecret: totpSecret));
            }

            using VaultSession reopened = VaultFile.Open(path, password);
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
        catch (Exception exception) when (exception is DllNotFoundException or PlatformNotSupportedException)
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
            using (VaultSession database = VaultFile.Open(path, masterPassword))
            {
                loginId = new VaultLoginStore(database).Add(LocalDeviceId, "Example login", null, null, null, null);
            }

            long earliestCreationTime = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            Guid cardId;
            using (VaultSession database = VaultFile.Open(path, masterPassword))
            {
                var cards = new VaultCardStore(database);
                Assert.Empty(cards.List());
                cardId = cards.Add(LocalDeviceId, new VaultCardEntry("Example card")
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

            using VaultSession reopened = VaultFile.Open(path, masterPassword);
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
        catch (Exception exception) when (exception is DllNotFoundException or PlatformNotSupportedException)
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

            using VaultSession database = VaultFile.Open(path, masterPassword);
            var cards = new VaultCardStore(database);
            var card = new VaultCardEntry("Example card")
            {
                ValidationCode = securityCode,
                Pin = pin,
                ExpiryYear = expiryYear
            };

            Assert.Throws<FormatException>(() => cards.Add(LocalDeviceId, card));
            Assert.Empty(cards.List());
        }
        catch (Exception exception) when (exception is DllNotFoundException or PlatformNotSupportedException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void CardUpdatePreservesIdentityAndPersistsChangesAfterReopening()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            byte[] password = "ShellKrypt test password"u8.ToArray();
            VaultFile.Create(path, "Test vault", password, memoryCostKiB: 1024, iterations: 3, parallelism: 2);

            DateTimeOffset createdAt = DateTimeOffset.FromUnixTimeMilliseconds(1000);
            Guid cardId;
            using (VaultSession database = VaultFile.Open(path, password))
            {
                var cards = new VaultCardStore(database);
                cardId = cards.Add(LocalDeviceId, new VaultCardEntry("First card") { ExpiryYear = 2030, Pin = "0123" });
                Assert.Equal(raw.SQLITE_OK, Exec(database, """
                    UPDATE items SET created_at = 1000, updated_at = 1000 WHERE type = 'card';
                    CREATE TEMP TRIGGER reject_card_update BEFORE UPDATE ON cards
                    WHEN NEW.notes = 'reject'
                    BEGIN SELECT RAISE(ABORT, 'test card update failure'); END;
                    """));

                cards.Update(LocalDeviceId, cardId, Assert.IsType<VaultCardEntry>(cards.Find(cardId)));
                Assert.Equal(createdAt, ReadItemUpdateTime(database, cardId));
                Assert.Equal(1L, ReadItemCounter(database, cardId, LocalDeviceId));

                Assert.Throws<FormatException>(() => cards.Update(LocalDeviceId, cardId,
                    new VaultCardEntry("Invalid expiry year") { ExpiryYear = 0 }));
                Assert.Throws<InvalidOperationException>(() => cards.Update(LocalDeviceId, cardId,
                    new VaultCardEntry("Failed edit") { Notes = "reject" }));
                Assert.Equal("First card", Assert.Single(cards.List()).Title);
                Assert.Equal(createdAt, ReadItemUpdateTime(database, cardId));
                Assert.Equal(1L, ReadItemCounter(database, cardId, LocalDeviceId));

                Assert.Equal(cardId, cards.Update(LocalDeviceId, cardId, new VaultCardEntry(" Updated card ")
                {
                    CardholderName = "Updated holder",
                    CardNumber = "0012 3456 7890 0123",
                    ExpiryMonth = 9,
                    ExpiryYear = 2032,
                    ValidationCode = "007",
                    Notes = "Updated notes"
                }));
            }

            using VaultSession reopened = VaultFile.Open(path, password);
            var reopenedCards = new VaultCardStore(reopened);
            VaultCardSummary summary = Assert.Single(reopenedCards.List());
            Assert.Equal(cardId, summary.Id);
            Assert.Equal(createdAt, summary.CreatedAt);
            Assert.True(ReadItemUpdateTime(reopened, cardId) > createdAt);
            Assert.Equal(2L, ReadItemCounter(reopened, cardId, LocalDeviceId));

            VaultCardEntry edited = Assert.IsType<VaultCardEntry>(reopenedCards.Find(cardId));
            Assert.Equal("Updated card", edited.Title);
            Assert.Equal("Updated holder", edited.CardholderName);
            Assert.Equal("0012 3456 7890 0123", edited.CardNumber);
            Assert.Equal(9, edited.ExpiryMonth);
            Assert.Equal(2032, edited.ExpiryYear);
            Assert.Equal("007", edited.ValidationCode);
            Assert.Null(edited.Pin);
            Assert.Equal("Updated notes", edited.Notes);
        }
        catch (Exception exception) when (exception is DllNotFoundException or PlatformNotSupportedException)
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
            using (VaultSession database = VaultFile.Open(path, password))
            {
                var store = new VaultTotpStore(database);
                Assert.Empty(store.List());
                id = store.Add(LocalDeviceId, new VaultTotpEntry("Example account",
                    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA")
                {
                    AccountName = "user@example.com",
                    Algorithm = "SHA256",
                    Digits = 8,
                    PeriodSeconds = 60,
                    Notes = "Test token"
                });
            }

            using VaultSession reopened = VaultFile.Open(path, password);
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
        catch (Exception exception) when (exception is DllNotFoundException or PlatformNotSupportedException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void TotpUpdatePreservesLoginLinkAndUsesUpdatedSettings()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            byte[] password = "ShellKrypt test password"u8.ToArray();
            VaultFile.Create(path, "Test vault", password, memoryCostKiB: 1024, iterations: 3, parallelism: 2);

            DateTimeOffset createdAt = DateTimeOffset.FromUnixTimeMilliseconds(1000);
            Guid otherDeviceId = Guid.NewGuid();
            Guid loginId;
            Guid otpId;
            using (VaultSession database = VaultFile.Open(path, password))
            {
                loginId = new VaultLoginStore(database).Add(LocalDeviceId, "Login", null, null, null, null,
                    totpSecret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
                var store = new VaultTotpStore(database);
                otpId = Assert.Single(store.List()).Id;
                Assert.Equal(raw.SQLITE_OK, Exec(database,
                    "UPDATE items SET created_at = 1000, updated_at = 1000 WHERE type = 'otp';"));

                store.Update(otherDeviceId, otpId, Assert.IsType<VaultTotpEntry>(store.Find(otpId)));
                Assert.Equal(createdAt, ReadItemUpdateTime(database, otpId));
                Assert.Equal(0L, ReadItemCounter(database, otpId, otherDeviceId));

                Assert.Throws<FormatException>(() => store.Update(otherDeviceId, otpId, new VaultTotpEntry("Invalid edit", "!")));
                Assert.Equal(createdAt, ReadItemUpdateTime(database, otpId));
                Assert.Equal(0L, ReadItemCounter(database, otpId, otherDeviceId));

                Assert.Equal(otpId, store.Update(otherDeviceId, otpId, new VaultTotpEntry(" Updated OTP ",
                    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA")
                {
                    AccountName = "updated@example.com",
                    Algorithm = "SHA256",
                    Digits = 8,
                    PeriodSeconds = 60,
                    Notes = "Updated notes"
                }));
            }

            using VaultSession reopened = VaultFile.Open(path, password);
            var reopenedOtps = new VaultTotpStore(reopened);
            VaultTotpSummary summary = Assert.Single(reopenedOtps.List());
            Assert.Equal(otpId, summary.Id);
            Assert.Equal(createdAt, summary.CreatedAt);
            Assert.True(ReadItemUpdateTime(reopened, otpId) > createdAt);
            Assert.Equal(1L, ReadItemCounter(reopened, otpId, LocalDeviceId));
            Assert.Equal(1L, ReadItemCounter(reopened, otpId, otherDeviceId));
            Assert.Equal(0L, ReadItemCounter(reopened, loginId, otherDeviceId));
            VaultLoginEntry login = Assert.IsType<VaultLoginEntry>(new VaultLoginStore(reopened).Find(loginId));
            Assert.Equal<Guid?>(otpId, login.OtpItemId);

            VaultTotpEntry edited = Assert.IsType<VaultTotpEntry>(reopenedOtps.Find(otpId));
            Assert.Equal("Updated OTP", edited.Title);
            Assert.Equal("updated@example.com", edited.AccountName);
            Assert.Equal("Updated notes", edited.Notes);
            Assert.Equal(("46119246", 1), Totp.Generate(edited.Secret,
                DateTimeOffset.FromUnixTimeSeconds(119), edited.Algorithm, edited.Digits, edited.PeriodSeconds));
        }
        catch (Exception exception) when (exception is DllNotFoundException or PlatformNotSupportedException)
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
        catch (Exception exception) when (exception is DllNotFoundException or PlatformNotSupportedException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
