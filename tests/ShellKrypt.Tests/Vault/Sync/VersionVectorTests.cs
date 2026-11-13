using System.Numerics;
using ShellKrypt.Vault.Sync;
using Xunit;

namespace ShellKrypt.Tests.Vault.Sync;

public sealed class VersionVectorTests
{
    [Fact]
    public void GetCounterReturnsZeroForUnknownDevice()
    {
        var vector = new VersionVector();
        Guid deviceId = Guid.NewGuid();

        long counter = vector.GetCounter(deviceId);

        Assert.Equal(0L, counter);
    }

    [Fact]
    public void IncrementStartsUnknownDeviceAtOne()
    {
        var vector = new VersionVector();
        Guid deviceId = Guid.NewGuid();

        vector.Increment(deviceId);

        Assert.Equal(1L, vector.GetCounter(deviceId));
    }

    [Fact]
    public void IncrementChangesOnlySpecifiedDevice()
    {
        var vector = new VersionVector();
        Guid deviceA = Guid.NewGuid();
        Guid deviceB = Guid.NewGuid();

        vector.Increment(deviceA);
        vector.Increment(deviceB);

        vector.Increment(deviceA);

        Assert.Equal(2L, vector.GetCounter(deviceA));
        Assert.Equal(1L, vector.GetCounter(deviceB));
    }

    [Theory]
    [InlineData(0, 0, 0, 0, VersionVectorComparison.Equal)]
    [InlineData(1, 1, 1, 1, VersionVectorComparison.Equal)]
    [InlineData(2, 1, 1, 1, VersionVectorComparison.Dominates)]
    [InlineData(1, 1, 2, 1, VersionVectorComparison.DominatedBy)]
    [InlineData(2, 1, 1, 2, VersionVectorComparison.Concurrent)]
    [InlineData(1, 0, 0, 1, VersionVectorComparison.Concurrent)]
    [InlineData(1, 0, 0, 0, VersionVectorComparison.Dominates)]
    [InlineData(0, 0, 0, 1, VersionVectorComparison.DominatedBy)]
    public void CompareReturnsExpectedRelationship(
        int localA,
        int localB,
        int otherA,
        int otherB,
        VersionVectorComparison expected)
    {
        var local = new VersionVector();
        var other = new VersionVector();

        Guid deviceA = Guid.NewGuid();
        Guid deviceB = Guid.NewGuid();

        for (int i = 0; i < localA; i++)
        {
            local.Increment(deviceA);
        }

        for (int i = 0; i < localB; i++)
        {
            local.Increment(deviceB);
        }

        for (int i = 0; i < otherA; i++)
        {
            other.Increment(deviceA);
        }

        for (int i = 0; i < otherB; i++)
        {
            other.Increment(deviceB);
        }

        Assert.Equal(expected, local.Compare(other));
    }

    [Fact]
    public void MergeUsesMaximumCounterForEachDevice()
    {
        var local = new VersionVector();
        var other = new VersionVector();

        Guid deviceA = Guid.NewGuid();
        Guid deviceB = Guid.NewGuid();
        Guid deviceC = Guid.NewGuid();

        // Local: { A: 2, B: 1 }
        local.Increment(deviceA);
        local.Increment(deviceA);
        local.Increment(deviceB);

        // Other: { A: 1, B: 2, C: 1 }
        other.Increment(deviceA);
        other.Increment(deviceB);
        other.Increment(deviceB);
        other.Increment(deviceC);

        VersionVector merged = local.Merge(other);

        Assert.Equal(2L, merged.GetCounter(deviceA));
        Assert.Equal(2L, merged.GetCounter(deviceB));
        Assert.Equal(1L, merged.GetCounter(deviceC));
    }

    [Fact]
    public void MergeReturnsIndependentVectorWithoutChangingSources()
    {
        var local = new VersionVector();
        var other = new VersionVector();

        Guid deviceA = Guid.NewGuid();
        Guid deviceB = Guid.NewGuid();

        local.Increment(deviceA);
        other.Increment(deviceB);

        VersionVector merged = local.Merge(other);

        merged.Increment(deviceA);
        merged.Increment(deviceB);

        Assert.Equal(2L, merged.GetCounter(deviceA));
        Assert.Equal(2L, merged.GetCounter(deviceB));

        Assert.Equal(1L, local.GetCounter(deviceA));
        Assert.Equal(0L, local.GetCounter(deviceB));

        Assert.Equal(0L, other.GetCounter(deviceA));
        Assert.Equal(1L, other.GetCounter(deviceB));
    }

    [Fact]
    public void MergeThenIncrementDominatesBothConcurrentBranches()
    {
        var local = new VersionVector();
        var other = new VersionVector();

        Guid deviceA = Guid.NewGuid();
        Guid deviceB = Guid.NewGuid();

        // Local: {A: 2, B: 1}
        local.Increment(deviceA);
        local.Increment(deviceA);
        local.Increment(deviceB);

        // Other: {A: 1, B: 2}
        other.Increment(deviceA);
        other.Increment(deviceB);
        other.Increment(deviceB);

        Assert.Equal(
            VersionVectorComparison.Concurrent,
            local.Compare(other)
        );

        // İki branch'in causal bilgisini birleştir.
        VersionVector resolved = local.Merge(other);

        // Çözümü yapan A cihazının sayacını artır.
        resolved.Increment(deviceA);

        Assert.Equal(3L, resolved.GetCounter(deviceA));
        Assert.Equal(2L, resolved.GetCounter(deviceB));

        Assert.Equal(
            VersionVectorComparison.Dominates,
            resolved.Compare(local)
        );

        Assert.Equal(
            VersionVectorComparison.Dominates,
            resolved.Compare(other)
        );
    }

    [Fact]
    public void ConstructorLoadsExistingCounters()
    {
        Guid deviceA = Guid.NewGuid();
        Guid deviceB = Guid.NewGuid();

        var counters = new Dictionary<Guid, long>
        {
            [deviceA] = 5,
            [deviceB] = 2
        };

        var vector = new VersionVector(counters);

        Assert.Equal(5L, vector.GetCounter(deviceA));
        Assert.Equal(2L, vector.GetCounter(deviceB));
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    public void ConstructorRejectsNonPositiveCounters(long counter)
    {
        var counters = new Dictionary<Guid, long>
        {
            [Guid.NewGuid()] = counter
        };

        Assert.Throws<ArgumentOutOfRangeException>(
            () => new VersionVector(counters)
        );
    }

    [Fact]
    public void ConstructorCopiesCountersInsteadOfSharingDictionary()
    {
        Guid deviceId = Guid.NewGuid();

        var counters = new Dictionary<Guid, long>
        {
            [deviceId] = 5
        };

        var vector = new VersionVector(counters);

        counters[deviceId] = 9;

        Assert.Equal(5L, vector.GetCounter(deviceId));

        vector.Increment(deviceId);

        Assert.Equal(6L, vector.GetCounter(deviceId));
        Assert.Equal(9L, counters[deviceId]);
    }

    [Fact]
    public void ToDictionaryReturnsAllCounters()
    {
        Guid deviceA = Guid.NewGuid();
        Guid deviceB = Guid.NewGuid();

        var vector = new VersionVector(new Dictionary<Guid, long>
        {
            [deviceA] = 5,
            [deviceB] = 2
        });

        Dictionary<Guid, long> counters = vector.ToDictionary();
        
        Assert.Equal(2, counters.Count);
        Assert.Equal(5L, counters[deviceA]);
        Assert.Equal(2L, counters[deviceB]);
    }

    [Fact]
    public void ToDictionaryReturnsIndependentCopy()
    {
        Guid deviceId = Guid.NewGuid();

        var vector = new VersionVector();
        vector.Increment(deviceId);

        Dictionary<Guid, long> counters = vector.ToDictionary();

        counters[deviceId] = 9;

        Assert.Equal(1L, vector.GetCounter(deviceId));

        vector.Increment(deviceId);

        Assert.Equal(2L, vector.GetCounter(deviceId));
        Assert.Equal(9L, counters[deviceId]);
    }

    [Fact]
    public void IncrementThrowsOnOverflowWithoutChangingCounter()
    {
        Guid deviceId = Guid.NewGuid();

        var vector = new VersionVector(new Dictionary<Guid, long>
        {
            [deviceId] = long.MaxValue
        });

        Assert.Throws<OverflowException>(
            () => vector.Increment(deviceId)
        );

        Assert.Equal(long.MaxValue, vector.GetCounter(deviceId));
    }
}
