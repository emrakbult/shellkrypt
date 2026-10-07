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
}
