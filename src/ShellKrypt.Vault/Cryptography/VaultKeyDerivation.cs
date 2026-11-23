using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using ShellKrypt.Vault.Format;

namespace ShellKrypt.Vault.Cryptography;

public static class VaultKeyDerivation
{
    private const int Argon2OutputSize = 32;
    private const int KekSize = 32;
    private const int VaultKeySize = 32;
    private const int SqlCipherKeySize = 32;
    private const uint MaxArgon2MemoryKiB = 256 * 1024;
    private const uint MaxArgon2Iterations = 10;
    private const uint MaxArgon2Parallelism = 8;

    public static byte[] DeriveArgon2id(
        byte[] passwordBytes,
        Argon2idParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(passwordBytes);
        ArgumentNullException.ThrowIfNull(parameters);

        if (parameters.Salt is not { Length: 16 }
            || parameters.Iterations is 0 or > MaxArgon2Iterations
            || parameters.Parallelism is 0 or > MaxArgon2Parallelism
            || parameters.MemoryCostKiB > MaxArgon2MemoryKiB
            || parameters.MemoryCostKiB < 8UL * parameters.Parallelism)
        {
            throw new ArgumentException(
                "The Argon2id parameters are invalid or exceed application limits.",
                nameof(parameters));
        }

        Argon2Parameters settings = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithVersion(Argon2Parameters.Version13)
            .WithSalt(parameters.Salt)
            .WithMemoryAsKB((int)parameters.MemoryCostKiB)
            .WithIterations((int)parameters.Iterations)
            .WithParallelism((int)parameters.Parallelism)
            .Build();

        var generator = new Argon2BytesGenerator();
        generator.Init(settings);

        byte[] output = new byte[Argon2OutputSize];
        generator.GenerateBytes(passwordBytes, output);

        return output;
    }

    public static byte[] DeriveKek(ReadOnlySpan<byte> argon2Output)
    {
        if (argon2Output.Length != Argon2OutputSize)
        {
            throw new ArgumentException(
                "The Argon2id output must contain 32 bytes.", nameof(argon2Output));
        }

        byte[] kek = new byte[KekSize];

        HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            argon2Output,
            kek,
            salt: default,
            info: "ShellKrypt/V1/KEK"u8);

        return kek;
    }

    public static byte[] DeriveSqlCipherKey(ReadOnlySpan<byte> vaultKey)
    {
        if (vaultKey.Length != VaultKeySize)
        {
            throw new ArgumentException(
                "The vault key must contain 32 bytes.", nameof(vaultKey));
        }

        byte[] sqlCipherKey = new byte[SqlCipherKeySize];

        HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            vaultKey,
            sqlCipherKey,
            salt: default,
            info: "ShellKrypt/V1/SQLCipher"u8);

        return sqlCipherKey;
    }

    public static byte[] DeriveKekFromPassword(
    byte[] passwordBytes,
    Argon2idParameters parameters)
    {
        byte[] argon2Output = DeriveArgon2id(passwordBytes, parameters);

        try
        {
            return DeriveKek(argon2Output);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(argon2Output);
        }
    }
}