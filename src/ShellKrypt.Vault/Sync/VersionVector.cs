namespace ShellKrypt.Vault.Sync;

public sealed class VersionVector
{
    private readonly Dictionary<Guid, long> _counters = new();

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

        bool hasGreater = false;
        bool hasSmaller = false;

        foreach (Guid deviceId in _counters.Keys.Union(other._counters.Keys))
        {
            long localCounter = GetCounter(deviceId);
            long otherCounter = other.GetCounter(deviceId);

            if (localCounter > otherCounter)
            {
                hasGreater = true;
            }
            else if (localCounter < otherCounter)
            {
                hasSmaller = true;
            }

            if (hasGreater && hasSmaller)
            {
                return VersionVectorComparison.Concurrent;
            }
        }

        if (hasGreater)
        {
            return VersionVectorComparison.Dominates;
        }

        if (hasSmaller)
        {
            return VersionVectorComparison.DominatedBy;
        }

        return VersionVectorComparison.Equal;
    }
}