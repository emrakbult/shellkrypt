using System.Security.Cryptography;

namespace ShellKrypt.Vault.Cryptography;

public static class VaultKeyDerivation
{
    private const int Argon2OutputSize = 32;
    private const int KekSize = 32;
    private const int VaultKeySize = 32;
    private const int SqlCipherKeySize = 32;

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
}