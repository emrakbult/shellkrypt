using ShellKrypt.Vault.Storage;
using Xunit;

namespace ShellKrypt.Tests.Vault.Storage;

public sealed class CardNumberValidatorTests
{
    [Theory]
    [InlineData("12345674", true)]
    [InlineData(" 1234-5674 ", true)]
    [InlineData("79927398713", true)]
    [InlineData("1234 5675", false)]
    [InlineData("1234x5674", false)]
    [InlineData("- ", false)]
    [InlineData("0", false)]
    public void PassesLuhnChecksDigitsAndIgnoresSeparators(string number, bool expected)
        => Assert.Equal(expected, CardNumberValidator.PassesLuhn(number));
}
