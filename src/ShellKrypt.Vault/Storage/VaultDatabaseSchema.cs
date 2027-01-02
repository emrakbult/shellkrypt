using SQLitePCL;
using static ShellKrypt.Vault.Storage.SqlCipherRuntime;

namespace ShellKrypt.Vault.Storage;

internal static class VaultDatabaseSchema
{
    internal const uint Version = 2;

    private const string CreateTables = """
        CREATE TABLE vault_metadata (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            vault_id BLOB NOT NULL CHECK (
                length(vault_id) = 16 AND substr(hex(vault_id), 13, 1) = '4'
                AND substr(hex(vault_id), 17, 1) IN ('8', '9', 'A', 'B')
            ),
            schema_version INTEGER NOT NULL CHECK (schema_version BETWEEN 1 AND 4294967295)
        ) STRICT;

        CREATE TABLE item_lifecycle (
            item_id BLOB PRIMARY KEY NOT NULL CHECK (
                length(item_id) = 16 AND substr(hex(item_id), 13, 1) = '4'
                AND substr(hex(item_id), 17, 1) IN ('8', '9', 'A', 'B')
            ),
            state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'trashed', 'deleted'))
        ) STRICT;

        CREATE TABLE item_versions (
            item_id BLOB NOT NULL REFERENCES item_lifecycle(item_id) ON DELETE CASCADE,
            actor_id BLOB NOT NULL CHECK (
                length(actor_id) = 16 AND substr(hex(actor_id), 13, 1) = '4'
                AND substr(hex(actor_id), 17, 1) IN ('8', '9', 'A', 'B')
            ),
            counter ANY NOT NULL CHECK (typeof(counter) = 'integer' AND counter > 0),
            PRIMARY KEY (item_id, actor_id)
        ) STRICT;

        CREATE TABLE items (
            id BLOB PRIMARY KEY NOT NULL REFERENCES item_lifecycle(item_id) ON DELETE RESTRICT,
            type TEXT NOT NULL CHECK (type IN ('login', 'card', 'otp')),
            title TEXT NOT NULL CHECK (length(title) > 0),
            favorite INTEGER NOT NULL DEFAULT 0 CHECK (favorite IN (0, 1)),
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        ) STRICT;

        CREATE TABLE otps (
            item_id BLOB PRIMARY KEY NOT NULL REFERENCES items(id) ON DELETE CASCADE,
            account_name TEXT,
            secret TEXT NOT NULL CHECK (length(secret) > 0),
            otp_type TEXT NOT NULL CHECK (otp_type IN ('totp', 'hotp')),
            algorithm TEXT NOT NULL DEFAULT 'SHA1' CHECK (algorithm IN ('SHA1', 'SHA256', 'SHA512')),
            digits INTEGER NOT NULL DEFAULT 6 CHECK (digits > 0),
            period INTEGER CHECK (period > 0),
            counter INTEGER CHECK (counter >= 0),
            notes TEXT,
            CHECK (
                (otp_type = 'totp' AND period IS NOT NULL AND counter IS NULL)
                OR (otp_type = 'hotp' AND counter IS NOT NULL AND period IS NULL)
            )
        ) STRICT;

        CREATE TABLE logins (
            item_id BLOB PRIMARY KEY NOT NULL REFERENCES items(id) ON DELETE CASCADE,
            url TEXT,
            username TEXT,
            email TEXT,
            password TEXT,
            notes TEXT,
            otp_item_id BLOB REFERENCES otps(item_id) ON DELETE SET NULL
        ) STRICT;

        CREATE TABLE cards (
            item_id BLOB PRIMARY KEY NOT NULL REFERENCES items(id) ON DELETE CASCADE,
            cardholder_name TEXT,
            card_number TEXT,
            expiry_month INTEGER CHECK (expiry_month BETWEEN 1 AND 12),
            expiry_year INTEGER CHECK (expiry_year > 0),
            validation_code TEXT,
            pin TEXT,
            notes TEXT
        ) STRICT;
        """;

    internal static void Initialize(sqlite3 database, Guid vaultId)
    {
        CheckResult(raw.sqlite3_exec(database, "BEGIN IMMEDIATE;"), "begin the vault schema initialization");
        try
        {
            CheckResult(raw.sqlite3_exec(database, CreateTables), "create the vault schema");
            VaultDatabaseMetadata.Insert(database, vaultId, Version);
            CheckResult(raw.sqlite3_exec(database, "COMMIT;"), "commit the vault schema initialization");
        }
        catch
        {
            _ = raw.sqlite3_exec(database, "ROLLBACK;");
            throw;
        }
    }
}
