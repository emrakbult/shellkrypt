using ShellKrypt.Vault.Cryptography;
using Xunit;

namespace ShellKrypt.Tests.Vault.Cryptography;

public sealed class PasswordGeneratorTests
{
    [Theory]
    [InlineData(16)]
    [InlineData(32)]
    public void GenerateUsesRequestedLengthAndExcludesDisabledGroups(int length)
    {
        var options = new PasswordGeneratorOptions(Length: length, IncludeDigits: false, IncludeSymbols: false);
        string password = PasswordGenerator.Generate(options);

        Assert.Equal(length, password.Length);
        Assert.All(password, character => Assert.True(char.IsAsciiLetter(character)));
    }

    [Theory]
    [InlineData(true, false, 'A', 'Z')]
    [InlineData(false, true, 'a', 'z')]
    public void GenerateCanSelectUppercaseAndLowercaseIndependently(
        bool includeUppercase, bool includeLowercase, char firstLetter, char lastLetter)
    {
        var options = new PasswordGeneratorOptions(IncludeUppercase: includeUppercase,
            IncludeLowercase: includeLowercase, IncludeDigits: false, IncludeSymbols: false);

        string password = PasswordGenerator.Generate(options);

        Assert.Equal(options.Length, password.Length);
        Assert.All(password, character => Assert.InRange(character, firstLetter, lastLetter));
    }

    [Fact]
    public void GenerateRequiresAtLeastOneCharacterGroup()
        => Assert.Throws<ArgumentException>(() => PasswordGenerator.Generate(
            includeUppercase: false, includeLowercase: false, includeDigits: false, includeSymbols: false));
}
