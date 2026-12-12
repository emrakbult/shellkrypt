using System.Security.Cryptography;

namespace ShellKrypt.Vault.Cryptography;

public static class PasswordGenerator
{
    private const string Characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%&*_-+=?";

    public static string Generate(int length = 24)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        return RandomNumberGenerator.GetString(Characters, length);
    }
}
