using System.Security.Cryptography;

namespace ShellKrypt.Vault.Cryptography;

public sealed record PasswordGeneratorOptions(
    int Length = PasswordGenerator.DefaultLength,
    bool IncludeUppercase = true,
    bool IncludeLowercase = true,
    bool IncludeDigits = true,
    bool IncludeSymbols = true);

public static class PasswordGenerator
{
    public const int DefaultLength = 24;

    private const string UppercaseLetters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string LowercaseLetters = "abcdefghijklmnopqrstuvwxyz";
    private const string Digits = "0123456789";
    private const string Symbols = "!@#$%&*_-+=?";

    public static string Generate(PasswordGeneratorOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return Generate(options.Length, options.IncludeUppercase, options.IncludeLowercase,
            options.IncludeDigits, options.IncludeSymbols);
    }

    public static string Generate(int length = DefaultLength, bool includeUppercase = true,
        bool includeLowercase = true, bool includeDigits = true, bool includeSymbols = true)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);

        string characters = string.Concat(
            includeUppercase ? UppercaseLetters : "",
            includeLowercase ? LowercaseLetters : "",
            includeDigits ? Digits : "",
            includeSymbols ? Symbols : "");

        if (characters.Length == 0)
        {
            throw new ArgumentException("Enable at least one character group.");
        }

        return RandomNumberGenerator.GetString(characters, length);
    }
}
