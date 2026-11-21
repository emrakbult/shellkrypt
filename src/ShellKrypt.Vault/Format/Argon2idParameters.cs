namespace ShellKrypt.Vault.Format;

public sealed class Argon2idParameters
{
    public required byte[] Salt { get; init; }
    public required uint MemoryCostKiB { get; init; }
    public required uint Iterations { get; init; }
    public required uint Parallelism { get; init; }
}