using ShellKrypt.Vault.Format;
using SQLitePCL;

namespace ShellKrypt.Vault.Storage;

public sealed class VaultSession : IDisposable
{
    private readonly object _gate = new();
    private readonly byte[] _metadata;
    private readonly VaultFileAccess.FileLease _ownership;
    private sqlite3? _database;
    private int _closing;

    internal VaultSession(sqlite3 database, VaultFileAccess.FileLease ownership, byte[] metadata)
    {
        _database = database;
        _ownership = ownership;
        _metadata = metadata;
    }

    public VaultPublicMetadata PublicMetadata => Use(_ => VaultMetadataCodec.Decode(_metadata));

    internal bool IsClosing => Volatile.Read(ref _closing) != 0;

    internal T Use<T>(Func<sqlite3, T> operation)
    {
        ObjectDisposedException.ThrowIf(IsClosing, this);
        lock (_gate)
        {
            sqlite3? database = _database;
            ObjectDisposedException.ThrowIf(database is null || IsClosing, this);
            return operation(database);
        }
    }

    public void Dispose()
    {
        // Mark closing before waiting so queued operations cannot start during disposal.
        Interlocked.Exchange(ref _closing, 1);
        lock (_gate)
        {
            Release();
        }

        GC.SuppressFinalize(this);
    }

    ~VaultSession() => Release();

    private void Release()
    {
        if (_database is not { } database)
        {
            return;
        }

        _database = null;
        try
        {
            database.Dispose();
        }
        finally
        {
            _ownership.Dispose();
        }
    }
}
