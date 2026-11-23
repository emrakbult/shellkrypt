using System.Security.Cryptography;
using ShellKrypt.Vault.Format;

namespace ShellKrypt.Vault.Cryptography;

public static class VaultKeyWrapper
{
    private const int VaultKeySize = 32;
    private const int KekSize = 32;
    private const int WrappedVaultKeySize = 40;

    public static byte[] Wrap(ReadOnlySpan<byte> vaultKey, ReadOnlySpan<byte> kek)
    {
        if (vaultKey.Length != VaultKeySize)
        {
            throw new ArgumentException(
                "The vault key must contain 32 bytes.", nameof(vaultKey));
        }

        if (kek.Length != KekSize)
        {
            throw new ArgumentException(
                "The key encryption key must contain 32 bytes.", nameof(kek));
        }

        using Aes aes = Aes.Create();
        aes.SetKey(kek);

        return aes.EncryptKeyWrapPadded(vaultKey);
    }

    public static byte[] WrapWithPassword(
        ReadOnlySpan<byte> vaultKey,
        byte[] passwordBytes,
        Argon2idParameters parameters)
    {
        byte[] kek = VaultKeyDerivation.DeriveKekFromPassword(
            passwordBytes, parameters);

        try
        {
            return Wrap(vaultKey, kek);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    public static byte[] Unwrap(ReadOnlySpan<byte> wrappedVaultKey, ReadOnlySpan<byte> kek)
    {
        if (wrappedVaultKey.Length != WrappedVaultKeySize)
        {
            throw new ArgumentException(
                "The wrapped vault key must contain 40 bytes.", nameof(wrappedVaultKey));
        }

        if (kek.Length != KekSize)
        {
            throw new ArgumentException(
                "The key encryption key must contain 32 bytes.", nameof(kek));
        }

        using Aes aes = Aes.Create();
        aes.SetKey(kek);

        byte[] vaultKey = aes.DecryptKeyWrapPadded(wrappedVaultKey);

        if (vaultKey.Length != VaultKeySize)
        {
            CryptographicOperations.ZeroMemory(vaultKey);
            throw new CryptographicException("The unwrapped vault key must contain 32 bytes.");
        }

        return vaultKey;
    }

    public static byte[] UnwrapWithPassword(
        ReadOnlySpan<byte> wrappedVaultKey,
        byte[] passwordBytes,
        Argon2idParameters parameters)
    {
        byte[] kek = VaultKeyDerivation.DeriveKekFromPassword(
            passwordBytes, parameters);

        try
        {
            return Unwrap(wrappedVaultKey, kek);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }
}