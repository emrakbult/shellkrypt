using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;

namespace ShellKrypt.Vault.Cryptography;

public static class Totp
{
    public const string DefaultAlgorithm = "SHA1";
    public const int DefaultDigits = 6;
    public const int DefaultPeriodSeconds = 30;

    public static (string Code, int SecondsRemaining) Generate(
        string secret, DateTimeOffset timestamp, string algorithm = DefaultAlgorithm,
        int digits = DefaultDigits, int periodSeconds = DefaultPeriodSeconds)
    {
        ValidateParameters(algorithm, digits, periodSeconds);
        long unixSeconds = timestamp.ToUnixTimeSeconds();
        ArgumentOutOfRangeException.ThrowIfNegative(unixSeconds, nameof(timestamp));

        Span<byte> counter = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(counter, unixSeconds / periodSeconds);
        Span<byte> digest = stackalloc byte[64];
        byte[] secretBytes = DecodeSecret(secret, out int length);

        try
        {
            ReadOnlySpan<byte> key = secretBytes.AsSpan(0, length);
            int digestLength = algorithm switch
            {
                "SHA1" => HMACSHA1.HashData(key, counter, digest),
                "SHA256" => HMACSHA256.HashData(key, counter, digest),
                "SHA512" => HMACSHA512.HashData(key, counter, digest),
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
            };

            int offset = digest[digestLength - 1] & 0x0F;
            int truncated = BinaryPrimitives.ReadInt32BigEndian(digest[offset..]) & int.MaxValue;
            int code = truncated % (int)Math.Pow(10, digits);
            int secondsRemaining = periodSeconds - (int)(unixSeconds % periodSeconds);
            return (code.ToString($"D{digits}", CultureInfo.InvariantCulture), secondsRemaining);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretBytes);
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    internal static void Validate(string secret, string algorithm, int digits, int periodSeconds)
    {
        ValidateParameters(algorithm, digits, periodSeconds);
        CryptographicOperations.ZeroMemory(DecodeSecret(secret, out _));
    }

    private static void ValidateParameters(string algorithm, int digits, int periodSeconds)
    {
        if (algorithm is not ("SHA1" or "SHA256" or "SHA512"))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm));
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(digits, 6);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(digits, 8);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(periodSeconds);
    }

    private static byte[] DecodeSecret(string secret, out int length)
    {
        ArgumentNullException.ThrowIfNull(secret);

        byte[] key = new byte[(int)(secret.Length * 5L / 8)];
        length = 0;
        int buffer = 0;
        int bits = 0;
        int symbols = 0;
        int padding = 0;

        try
        {
            foreach (char character in secret)
            {
                if (char.IsWhiteSpace(character))
                {
                    continue;
                }

                if (character == '=')
                {
                    padding++;
                    continue;
                }

                int symbol = character switch
                {
                    >= 'A' and <= 'Z' => character - 'A',
                    >= 'a' and <= 'z' => character - 'a',
                    >= '2' and <= '7' => character - '2' + 26,
                    _ => -1
                };

                if (symbol < 0 || padding != 0)
                {
                    throw new FormatException("Enter a valid Base32 secret.");
                }

                symbols++;
                buffer = (buffer << 5) | symbol;
                bits += 5;
                if (bits >= 8)
                {
                    bits -= 8;
                    key[length++] = (byte)(buffer >> bits);
                    buffer &= (1 << bits) - 1;
                }
            }

            int lastGroupLength = symbols % 8;
            int expectedPadding = (8 - lastGroupLength) % 8;
            if (length == 0 || lastGroupLength is 1 or 3 or 6 || buffer != 0
                || (padding != 0 && padding != expectedPadding))
            {
                throw new FormatException("Enter a valid Base32 secret.");
            }

            return key;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }
}
