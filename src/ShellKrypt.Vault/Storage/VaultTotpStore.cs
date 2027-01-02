using ShellKrypt.Vault.Cryptography;
using ShellKrypt.Vault.Identity;
using SQLitePCL;
using static ShellKrypt.Vault.Storage.SqlCipherRuntime;
using static ShellKrypt.Vault.Storage.VaultItemStore;

namespace ShellKrypt.Vault.Storage;

public sealed class VaultTotpStore(VaultSession session)
{
    private const string CreateOtpsTable = """
        CREATE TABLE IF NOT EXISTS otps (
            item_id BLOB PRIMARY KEY NOT NULL REFERENCES items(id) ON DELETE CASCADE,
            account_name TEXT,
            secret TEXT NOT NULL CONSTRAINT otps_secret_not_empty CHECK (length(secret) > 0),
            otp_type TEXT NOT NULL CONSTRAINT otps_type CHECK (otp_type IN ('totp', 'hotp')),
            algorithm TEXT NOT NULL DEFAULT 'SHA1'
                CONSTRAINT otps_algorithm CHECK (algorithm IN ('SHA1', 'SHA256', 'SHA512')),
            digits INTEGER NOT NULL DEFAULT 6 CONSTRAINT otps_digits_positive CHECK (digits > 0),
            period INTEGER CONSTRAINT otps_period_positive CHECK (period > 0),
            counter INTEGER CONSTRAINT otps_counter_non_negative CHECK (counter >= 0),
            notes TEXT,
            CONSTRAINT otps_mode_fields CHECK (
                (otp_type = 'totp' AND period IS NOT NULL AND counter IS NULL)
                OR (otp_type = 'hotp' AND counter IS NOT NULL AND period IS NULL)
            )
        );
        """;

    public Guid Add(Guid deviceId, VaultTotpEntry entry)
        => session.Use(database =>
        {
            var items = new VaultItemStore(database, deviceId);
            return items.Write(() => Insert(database, items, entry));
        });

    public Guid Update(Guid deviceId, Guid id, VaultTotpEntry entry)
        => session.Use(database => Update(database, deviceId, id, entry));

    private static Guid Update(sqlite3 database, Guid deviceId, Guid id, VaultTotpEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentException.ThrowIfNullOrWhiteSpace(entry.Title);
        Totp.Validate(entry.Secret, entry.Algorithm, entry.Digits, entry.PeriodSeconds);
        string title = entry.Title.Trim();

        var items = new VaultItemStore(database, deviceId);
        return items.Write(() =>
        {
            VaultTotpEntry current = Find(database, id) ?? throw new InvalidOperationException("The OTP no longer exists.");
            bool fieldsChanged = current.AccountName != entry.AccountName || current.Secret != entry.Secret
                || current.Algorithm != entry.Algorithm || current.Digits != entry.Digits
                || current.PeriodSeconds != entry.PeriodSeconds || current.Notes != entry.Notes;
            if (!fieldsChanged && current.Title == title)
            {
                return id;
            }

            byte[] idBytes = UuidCodec.ToBytes(id);
            items.RecordLocalUpdate(idBytes, "otp", title);

            if (fieldsChanged)
            {
                WriteTotpFields(database, """
                    UPDATE otps SET account_name = ?2, secret = ?3, algorithm = ?4,
                                    digits = ?5, period = ?6, notes = ?7
                    WHERE item_id = ?1 AND otp_type = 'totp';
                    """, idBytes, entry);
            }

            return id;
        });
    }

    internal static void EnsureTable(sqlite3 database)
        => CheckResult(raw.sqlite3_exec(database, CreateOtpsTable), "initialize the OTP table");

    internal static Guid Insert(sqlite3 database, VaultItemStore items, VaultTotpEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        Totp.Validate(entry.Secret, entry.Algorithm, entry.Digits, entry.PeriodSeconds);
        return items.Insert("otp", entry.Title, CreateOtpsTable, idBytes =>
            WriteTotpFields(database, """
                INSERT INTO otps (item_id, account_name, secret, otp_type, algorithm, digits, period, notes)
                VALUES (?1, ?2, ?3, 'totp', ?4, ?5, ?6, ?7);
                """, idBytes, entry));
    }

    private static void WriteTotpFields(sqlite3 database, string sql, byte[] idBytes, VaultTotpEntry entry)
    {
        int result = raw.sqlite3_prepare_v2(database, sql, out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the TOTP write");
            CheckResult(raw.sqlite3_bind_blob(statement, 1, idBytes), "bind the TOTP ID");
            BindText(statement, 2, entry.AccountName);
            BindText(statement, 3, entry.Secret);
            BindText(statement, 4, entry.Algorithm);
            CheckResult(raw.sqlite3_bind_int(statement, 5, entry.Digits), "bind the TOTP digits");
            CheckResult(raw.sqlite3_bind_int(statement, 6, entry.PeriodSeconds), "bind the TOTP period");
            BindText(statement, 7, entry.Notes);
            CheckResult(raw.sqlite3_step(statement), "write the TOTP", raw.SQLITE_DONE);
        }
    }

    public IReadOnlyList<VaultTotpSummary> List()
        => session.Use(List);

    private static IReadOnlyList<VaultTotpSummary> List(sqlite3 database)
    {
        if (!HasTable(database, "otps"))
        {
            return [];
        }

        int result = raw.sqlite3_prepare_v2(database, """
            SELECT items.id, items.title, otps.account_name, items.created_at
            FROM items JOIN otps ON items.id = otps.item_id
            WHERE items.type = 'otp' AND otps.otp_type = 'totp'
            ORDER BY items.created_at DESC, items.id DESC;
            """, out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the TOTP list query");
            var entries = new List<VaultTotpSummary>();
            while ((result = raw.sqlite3_step(statement)) == raw.SQLITE_ROW)
            {
                entries.Add(new VaultTotpSummary(
                    UuidCodec.FromBytes(raw.sqlite3_column_blob(statement, 0)),
                    ReadText(statement, 1)!, ReadText(statement, 2))
                {
                    CreatedAt = ReadTimestamp(statement, 3)
                });
            }

            CheckResult(result, "read the TOTP list", raw.SQLITE_DONE);
            return entries;
        }
    }

    public VaultTotpEntry? Find(Guid id)
        => session.Use(database => Find(database, id));

    private static VaultTotpEntry? Find(sqlite3 database, Guid id)
    {
        if (!HasTable(database, "otps"))
        {
            return null;
        }

        int result = raw.sqlite3_prepare_v2(database, """
            SELECT items.title, otps.account_name, otps.secret, otps.algorithm,
                   otps.digits, otps.period, otps.notes
            FROM items JOIN otps ON items.id = otps.item_id
            WHERE items.id = ?1 AND items.type = 'otp' AND otps.otp_type = 'totp';
            """, out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the TOTP query");
            CheckResult(raw.sqlite3_bind_blob(statement, 1, UuidCodec.ToBytes(id)), "bind the TOTP ID");
            result = raw.sqlite3_step(statement);
            if (result == raw.SQLITE_DONE)
            {
                return null;
            }

            CheckResult(result, "read the TOTP", raw.SQLITE_ROW);
            return new VaultTotpEntry(ReadText(statement, 0)!, ReadText(statement, 2)!)
            {
                AccountName = ReadText(statement, 1),
                Algorithm = ReadText(statement, 3)!,
                Digits = raw.sqlite3_column_int(statement, 4),
                PeriodSeconds = raw.sqlite3_column_int(statement, 5),
                Notes = ReadText(statement, 6)
            };
        }
    }
}

public sealed record VaultTotpSummary(Guid Id, string Title, string? AccountName)
{
    public DateTimeOffset CreatedAt { get; internal init; }
}

public sealed class VaultTotpEntry(string title, string secret)
{
    public string Title { get; } = title;
    public string Secret { get; } = secret;
    public string? AccountName { get; init; }
    public string Algorithm { get; init; } = Totp.DefaultAlgorithm;
    public int Digits { get; init; } = Totp.DefaultDigits;
    public int PeriodSeconds { get; init; } = Totp.DefaultPeriodSeconds;
    public string? Notes { get; init; }
}
