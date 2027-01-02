using ShellKrypt.Vault.Identity;
using SQLitePCL;
using static ShellKrypt.Vault.Storage.SqlCipherRuntime;
using static ShellKrypt.Vault.Storage.VaultItemStore;

namespace ShellKrypt.Vault.Storage;

public sealed class VaultCardStore(VaultSession session)
{
    private const string CreateCardsTable = """
        CREATE TABLE IF NOT EXISTS cards (
            item_id BLOB PRIMARY KEY NOT NULL REFERENCES items(id) ON DELETE CASCADE,
            cardholder_name TEXT,
            card_number TEXT,
            expiry_month INTEGER CONSTRAINT cards_expiry_month CHECK (expiry_month BETWEEN 1 AND 12),
            expiry_year INTEGER,
            validation_code TEXT,
            pin TEXT,
            notes TEXT
        );
        """;

    public Guid Add(Guid deviceId, VaultCardEntry card)
        => session.Use(database => Add(database, deviceId, card));

    private static Guid Add(sqlite3 database, Guid deviceId, VaultCardEntry card)
    {
        ValidateCard(card);
        return new VaultItemStore(database, deviceId).Add("card", card.Title, CreateCardsTable, idBytes =>
            WriteCardFields(database, """
                INSERT INTO cards (item_id, cardholder_name, card_number, expiry_month, expiry_year,
                                   validation_code, pin, notes)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);
                """, idBytes, card));
    }

    public Guid Update(Guid deviceId, Guid id, VaultCardEntry card)
        => session.Use(database => Update(database, deviceId, id, card));

    private static Guid Update(sqlite3 database, Guid deviceId, Guid id, VaultCardEntry card)
    {
        ValidateCard(card);
        ArgumentException.ThrowIfNullOrWhiteSpace(card.Title);
        string title = card.Title.Trim();

        var items = new VaultItemStore(database, deviceId);
        return items.Write(() =>
        {
            VaultCardEntry current = Find(database, id) ?? throw new InvalidOperationException("The card no longer exists.");
            bool fieldsChanged = current.CardholderName != card.CardholderName || current.CardNumber != card.CardNumber
                || current.ExpiryMonth != card.ExpiryMonth || current.ExpiryYear != card.ExpiryYear
                || current.ValidationCode != card.ValidationCode || current.Pin != card.Pin || current.Notes != card.Notes;
            if (!fieldsChanged && current.Title == title)
            {
                return id;
            }

            byte[] idBytes = UuidCodec.ToBytes(id);
            items.RecordLocalUpdate(idBytes, "card", title);

            if (fieldsChanged)
            {
                WriteCardFields(database, """
                    UPDATE cards SET cardholder_name = ?2, card_number = ?3, expiry_month = ?4, expiry_year = ?5,
                                     validation_code = ?6, pin = ?7, notes = ?8 WHERE item_id = ?1;
                    """, idBytes, card);
            }

            return id;
        });
    }

    private static void ValidateCard(VaultCardEntry card)
    {
        ArgumentNullException.ThrowIfNull(card);
        if (card.ExpiryMonth is < 1 or > 12)
        {
            throw new ArgumentOutOfRangeException(nameof(card), "The expiry month must be between 1 and 12.");
        }

        if (card.ExpiryYear is < 1)
        {
            throw new FormatException("Enter a positive expiry year, or leave it blank.");
        }

        if (card.ValidationCode is { Length: > 0 } securityCode
            && (securityCode.Length is < 3 or > 4 || securityCode.Any(character => !char.IsAsciiDigit(character))))
        {
            throw new FormatException("Enter a security code of 3 or 4 digits, or leave it blank.");
        }

        if (card.Pin is { Length: > 0 } pin
            && (pin.Length is < 4 or > 12 || pin.Any(character => !char.IsAsciiDigit(character))))
        {
            throw new FormatException("Enter a PIN of 4 to 12 digits, or leave it blank.");
        }
    }

    private static void WriteCardFields(sqlite3 database, string sql, byte[] idBytes, VaultCardEntry card)
    {
        int result = raw.sqlite3_prepare_v2(database, sql, out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the card write");
            CheckResult(raw.sqlite3_bind_blob(statement, 1, idBytes), "bind the card ID");
            BindText(statement, 2, card.CardholderName);
            BindText(statement, 3, card.CardNumber);
            BindInteger(statement, 4, card.ExpiryMonth);
            BindInteger(statement, 5, card.ExpiryYear);
            BindText(statement, 6, card.ValidationCode);
            BindText(statement, 7, card.Pin);
            BindText(statement, 8, card.Notes);
            CheckResult(raw.sqlite3_step(statement), "write the card", raw.SQLITE_DONE);
        }
    }

    public IReadOnlyList<VaultCardSummary> List()
        => session.Use(List);

    private static IReadOnlyList<VaultCardSummary> List(sqlite3 database)
    {
        if (!HasTable(database, "cards"))
        {
            return [];
        }

        int result = raw.sqlite3_prepare_v2(database, """
            SELECT items.id, items.title, cards.cardholder_name, items.created_at
            FROM items JOIN cards ON items.id = cards.item_id
            WHERE items.type = 'card'
            ORDER BY items.created_at DESC, items.id DESC;
            """, out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the card list query");
            var cards = new List<VaultCardSummary>();
            while ((result = raw.sqlite3_step(statement)) == raw.SQLITE_ROW)
            {
                cards.Add(new VaultCardSummary(
                    UuidCodec.FromBytes(raw.sqlite3_column_blob(statement, 0)),
                    ReadText(statement, 1)!, ReadText(statement, 2))
                {
                    CreatedAt = ReadTimestamp(statement, 3)
                });
            }

            CheckResult(result, "read the card list", raw.SQLITE_DONE);
            return cards;
        }
    }

    public VaultCardEntry? Find(Guid id)
        => session.Use(database => Find(database, id));

    private static VaultCardEntry? Find(sqlite3 database, Guid id)
    {
        if (!HasTable(database, "cards"))
        {
            return null;
        }

        int result = raw.sqlite3_prepare_v2(database, """
            SELECT items.title, cards.cardholder_name, cards.card_number, cards.expiry_month,
                   cards.expiry_year, cards.validation_code, cards.pin, cards.notes
            FROM items JOIN cards ON items.id = cards.item_id
            WHERE items.id = ?1 AND items.type = 'card';
            """, out sqlite3_stmt statement);

        using (statement)
        {
            CheckResult(result, "prepare the card query");
            CheckResult(raw.sqlite3_bind_blob(statement, 1, UuidCodec.ToBytes(id)), "bind the card ID");
            result = raw.sqlite3_step(statement);
            if (result == raw.SQLITE_DONE)
            {
                return null;
            }

            CheckResult(result, "read the card", raw.SQLITE_ROW);
            return new VaultCardEntry(ReadText(statement, 0)!)
            {
                CardholderName = ReadText(statement, 1),
                CardNumber = ReadText(statement, 2),
                ExpiryMonth = ReadInteger(statement, 3),
                ExpiryYear = ReadInteger(statement, 4),
                ValidationCode = ReadText(statement, 5),
                Pin = ReadText(statement, 6),
                Notes = ReadText(statement, 7)
            };
        }
    }

    private static void BindInteger(sqlite3_stmt statement, int index, int? value)
    {
        int result = value is { } number
            ? raw.sqlite3_bind_int(statement, index, number)
            : raw.sqlite3_bind_null(statement, index);
        CheckResult(result, "bind the card expiry field");
    }

    private static int? ReadInteger(sqlite3_stmt statement, int index)
        => raw.sqlite3_column_type(statement, index) == raw.SQLITE_NULL
            ? null : raw.sqlite3_column_int(statement, index);
}

public sealed record VaultCardSummary(Guid Id, string Title, string? CardholderName)
{
    public DateTimeOffset CreatedAt { get; internal init; }
}

public sealed class VaultCardEntry(string title)
{
    public string Title { get; } = title;
    public string? CardholderName { get; init; }
    public string? CardNumber { get; init; }
    public int? ExpiryMonth { get; init; }
    public int? ExpiryYear { get; init; }
    public string? ValidationCode { get; init; }
    public string? Pin { get; init; }
    public string? Notes { get; init; }
}
