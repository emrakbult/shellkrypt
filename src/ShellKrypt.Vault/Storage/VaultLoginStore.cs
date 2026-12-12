using ShellKrypt.Vault.Identity;
using SQLitePCL;
using static ShellKrypt.Vault.Storage.SqlCipherRuntime;
using static ShellKrypt.Vault.Storage.VaultItemStore;

namespace ShellKrypt.Vault.Storage;

public sealed class VaultLoginStore(sqlite3 database)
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

    public Guid Add(string title, string? url, string? email, string? password, string? notes,
        string? username = null, string? totpSecret = null)
        => new VaultItemStore(database).Add("login", title, CreateLoginsTable, idBytes =>
        {
            var otpStore = new VaultTotpStore(database);
            otpStore.EnsureTable();

            Guid? otpItemId = null;
            if (totpSecret is not null)
            {
                otpItemId = otpStore.Insert(new VaultTotpEntry(title, totpSecret)
                {
                    AccountName = string.IsNullOrWhiteSpace(username) ? email : username
                });
            }

            int result = raw.sqlite3_prepare_v2(database, """
                INSERT INTO logins (item_id, url, email, password, notes, username, otp_item_id)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);
                """, out sqlite3_stmt statement);

            using (statement)
            {
                CheckResult(result, "prepare the login insert");
                CheckResult(raw.sqlite3_bind_blob(statement, 1, idBytes), "bind the login ID");
                BindText(statement, 2, url);
                BindText(statement, 3, email);
                BindText(statement, 4, password);
                BindText(statement, 5, notes);
                BindText(statement, 6, username);
                int otpResult = otpItemId is { } id
                    ? raw.sqlite3_bind_blob(statement, 7, UuidCodec.ToBytes(id))
                    : raw.sqlite3_bind_null(statement, 7);
                CheckResult(otpResult, "bind the login OTP ID");
                CheckResult(raw.sqlite3_step(statement), "insert the login", raw.SQLITE_DONE);
            }
        });

    public IReadOnlyList<VaultLoginSummary> List()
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
