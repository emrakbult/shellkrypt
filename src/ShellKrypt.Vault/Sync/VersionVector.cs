namespace ShellKrypt.Vault.Sync;

public sealed class VersionVector
{
    private readonly Dictionary<Guid, long> _counters = new();

    public VersionVector()
    {
        
    }

    public VersionVector(IReadOnlyDictionary<Guid, long> counters)
    {
        ArgumentNullException.ThrowIfNull(counters);

        foreach (var pair in counters)
        {
            if (pair.Value <= 0)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(counters),
                    "Version counters must be positive."
                );
            }

            _counters.Add(pair.Key, pair.Value);
        }
    }

    public long GetCounter(Guid deviceId)
    {
        return _counters.TryGetValue(deviceId, out long counter)
            ? counter
            : 0;
    }

    public void Increment(Guid deviceId)
    {
        long current = GetCounter(deviceId);
        _counters[deviceId] = checked(current + 1);
    }

    public VersionVectorComparison Compare(VersionVector other)
    {
        ArgumentNullException.ThrowIfNull(other);

        var result = VersionVectorComparison.Equal;

        foreach (Guid deviceId in _counters.Keys.Union(other._counters.Keys))
        {
            long localCounter = GetCounter(deviceId);
            long otherCounter = other.GetCounter(deviceId);

            if (localCounter == otherCounter)
                continue;

            var comparison = localCounter > otherCounter
                ? VersionVectorComparison.Dominates
                : VersionVectorComparison.DominatedBy;

            if (result != VersionVectorComparison.Equal && result != comparison)
                return VersionVectorComparison.Concurrent;

            result = comparison;
        }

        return result;
    }

    public VersionVector Merge(VersionVector other)
    {
        ArgumentNullException.ThrowIfNull(other);

        var merged = new VersionVector();

        foreach (Guid deviceId in _counters.Keys.Union(other._counters.Keys))
        {
            long localCounter = GetCounter(deviceId);
            long otherCounter = other.GetCounter(deviceId);

            merged._counters[deviceId] = Math.Max(
                localCounter,
                otherCounter
            );
        }

        return merged;
    }

    public Dictionary<Guid, long> ToDictionary()
    {
        return new Dictionary<Guid, long>(_counters);
    }
}