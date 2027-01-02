using ShellKrypt.Vault.Identity;
using SQLitePCL;
using static ShellKrypt.Vault.Storage.SqlCipherRuntime;
using static ShellKrypt.Vault.Storage.VaultItemStore;

namespace ShellKrypt.Vault.Storage;

public sealed class VaultLoginStore(VaultSession session)
{
    private const string CreateLoginsTable = """
        CREATE TABLE IF NOT EXISTS logins (
            item_id BLOB PRIMARY KEY NOT NULL REFERENCES items(id) ON DELETE CASCADE,
            url TEXT,
            username TEXT,
            email TEXT,
            password TEXT,
            notes TEXT,
            otp_item_id BLOB REFERENCES otps(item_id) ON DELETE SET NULL
        );
        """;

    public static string? NormalizeWebsite(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string website = text.Trim();
        if (website.Contains("://", StringComparison.Ordinal))
        {
            return website;
        }

        return Uri.TryCreate($"https://{website}", UriKind.Absolute, out Uri? uri) && uri.UserInfo.Length == 0
            ? uri.AbsoluteUri : website;
    }

    public Guid Add(Guid deviceId, string title, string? url, string? email, string? password, string? notes,
        string? username = null, string? totpSecret = null)
        => session.Use(database => Add(database, deviceId, title, url, email, password, notes, username, totpSecret));

    private static Guid Add(sqlite3 database, Guid deviceId, string title, string? url, string? email,
        string? password, string? notes, string? username, string? totpSecret)
    {
        var items = new VaultItemStore(database, deviceId);
        return items.Add("login", title, CreateLoginsTable, idBytes =>
        {
            VaultTotpStore.EnsureTable(database);
            var entry = new VaultLoginEntry(title, url, email, password, notes, username);
            Guid? otpItemId = totpSecret is null ? null : InsertLinkedTotp(database, items, entry, totpSecret);

            WriteLoginFields(database, """
                INSERT INTO logins (item_id, url, email, password, notes, username, otp_item_id)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);
                """, idBytes, entry, NormalizeWebsite(url), otpItemId);
        });
    }

    public Guid Update(Guid deviceId, Guid id, VaultLoginEntry entry, string? totpSecret = null)
        => session.Use(database => Update(database, deviceId, id, entry, totpSecret));

    private static Guid Update(sqlite3 database, Guid deviceId, Guid id, VaultLoginEntry entry, string? totpSecret)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentException.ThrowIfNullOrWhiteSpace(entry.Title);
        string title = entry.Title.Trim();
        string? url = NormalizeWebsite(entry.Url);

        var items = new VaultItemStore(database, deviceId);
        return items.Write(() =>
        {
            VaultLoginEntry current = Find(database, id) ?? throw new InvalidOperationException("The login no longer exists.");
            Guid? otpItemId = current.OtpItemId;
            if (totpSecret is not null)
            {
                if (otpItemId is not null)
                {
                    throw new InvalidOperationException("The login already has a linked OTP.");
                }

                otpItemId = InsertLinkedTotp(database, items, entry, totpSecret);
            }

            bool fieldsChanged = current.Url != url || current.Email != entry.Email
                || current.Password != entry.Password || current.Notes != entry.Notes
                || current.Username != entry.Username || current.OtpItemId != otpItemId;
            if (!fieldsChanged && current.Title == title)
            {
                return id;
            }

            byte[] idBytes = UuidCodec.ToBytes(id);
            items.RecordLocalUpdate(idBytes, "login", title);

            if (fieldsChanged)
            {
                WriteLoginFields(database, """
                    UPDATE logins SET url = ?2, email = ?3, password = ?4, notes = ?5,
                                      username = ?6, otp_item_id = ?7 WHERE item_id = ?1;
                    """, idBytes, entry, url, otpItemId);
            }

            return id;
        });
    }

    private static Guid InsertLinkedTotp(sqlite3 database, VaultItemStore items, VaultLoginEntry entry, string secret)
        => VaultTotpStore.Insert(database, items, new VaultTotpEntry(entry.Title, secret)
        {
            AccountName = string.IsNullOrWhiteSpace(entry.Username) ? entry.Email : entry.Username
        });

    private static void WriteLoginFields(sqlite3 database, string sql, byte[] idBytes, VaultLoginEntry entry,
        string? url, Guid? otpItemId)
    {
        int result = raw.sqlite3_prepare_v2(database, sql, out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the login write");
            CheckResult(raw.sqlite3_bind_blob(statement, 1, idBytes), "bind the login ID");
            BindText(statement, 2, url);
            BindText(statement, 3, entry.Email);
            BindText(statement, 4, entry.Password);
            BindText(statement, 5, entry.Notes);
            BindText(statement, 6, entry.Username);
            int otpResult = otpItemId is { } id
                ? raw.sqlite3_bind_blob(statement, 7, UuidCodec.ToBytes(id))
                : raw.sqlite3_bind_null(statement, 7);
            CheckResult(otpResult, "bind the login OTP ID");
            CheckResult(raw.sqlite3_step(statement), "write the login", raw.SQLITE_DONE);
        }
    }

    public IReadOnlyList<VaultLoginSummary> List()
        => session.Use(List);

    private static IReadOnlyList<VaultLoginSummary> List(sqlite3 database)
    {
        if (!HasTable(database, "logins"))
        {
            return [];
        }

        int result = raw.sqlite3_prepare_v2(database, """
            SELECT items.id, items.title, logins.email, logins.username, items.created_at
            FROM items JOIN logins ON items.id = logins.item_id
            WHERE items.type = 'login'
            ORDER BY items.created_at DESC, items.id DESC;
            """, out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the login list query");

            var logins = new List<VaultLoginSummary>();
            while ((result = raw.sqlite3_step(statement)) == raw.SQLITE_ROW)
            {
                logins.Add(new VaultLoginSummary(
                    UuidCodec.FromBytes(raw.sqlite3_column_blob(statement, 0)),
                    ReadText(statement, 1)!, ReadText(statement, 2), ReadText(statement, 3))
                {
                    CreatedAt = ReadTimestamp(statement, 4)
                });
            }

            CheckResult(result, "read the login list", raw.SQLITE_DONE);
            return logins;
        }
    }

    public VaultLoginEntry? Find(Guid id)
        => session.Use(database => Find(database, id));

    private static VaultLoginEntry? Find(sqlite3 database, Guid id)
    {
        if (!HasTable(database, "logins"))
        {
            return null;
        }

        int result = raw.sqlite3_prepare_v2(database, """
            SELECT items.title, logins.url, logins.email, logins.password, logins.notes,
                   logins.username, logins.otp_item_id
            FROM items JOIN logins ON items.id = logins.item_id
            WHERE items.id = ?1 AND items.type = 'login';
            """, out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the login query");
            CheckResult(raw.sqlite3_bind_blob(statement, 1, UuidCodec.ToBytes(id)), "bind the login ID");
            result = raw.sqlite3_step(statement);
            if (result == raw.SQLITE_DONE)
            {
                return null;
            }

            CheckResult(result, "read the login", raw.SQLITE_ROW);
            Guid? otpItemId = raw.sqlite3_column_type(statement, 6) == raw.SQLITE_NULL
                ? null : UuidCodec.FromBytes(raw.sqlite3_column_blob(statement, 6));
            return new VaultLoginEntry(
                ReadText(statement, 0)!, ReadText(statement, 1), ReadText(statement, 2),
                ReadText(statement, 3), ReadText(statement, 4), ReadText(statement, 5), otpItemId);
        }
    }
}

public sealed record VaultLoginSummary(Guid Id, string Title, string? Email, string? Username = null)
{
    public string? AccountName => string.IsNullOrWhiteSpace(Username) ? Email : Username;
    public DateTimeOffset CreatedAt { get; internal init; }
}

public sealed class VaultLoginEntry(
    string title, string? url, string? email, string? password, string? notes,
    string? username = null, Guid? otpItemId = null)
{
    public string Title { get; } = title;
    public string? Url { get; } = url;
    public string? Username { get; } = username;
    public string? Email { get; } = email;
    public string? Password { get; } = password;
    public string? Notes { get; } = notes;
    public Guid? OtpItemId { get; } = otpItemId;
}
