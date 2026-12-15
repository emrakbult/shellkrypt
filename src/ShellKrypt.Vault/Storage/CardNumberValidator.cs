namespace ShellKrypt.Vault.Storage;

public static class CardNumberValidator
{
    public static bool PassesLuhn(ReadOnlySpan<char> cardNumber)
    {
        long sum = 0;
        int digitCount = 0;
        bool doubleDigit = false;

        for (int index = cardNumber.Length - 1; index >= 0; index--)
        {
            char character = cardNumber[index];
            if (character == '-' || char.IsWhiteSpace(character))
            {
                continue;
            }

            if (character is < '0' or > '9')
            {
                return false;
            }

            int digit = character - '0';
            if (doubleDigit)
            {
                digit *= 2;
                if (digit > 9)
                {
                    digit -= 9;
                }
            }

            sum += digit;
            digitCount++; 
            doubleDigit = !doubleDigit;
        }

        return digitCount >= 2 && sum % 10 == 0;
    }
}
