namespace ShellKrypt.Vault.Identity;

public static class UuidCodec
{
    public const int ByteLength = 16;

    public static byte[] ToBytes(Guid value)
    {
        return value.ToByteArray(bigEndian: true);
    }

    public static Guid FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != ByteLength)
        {
            throw new ArgumentException(
                "A UUID must contain exactly 16 bytes.",
                nameof(bytes)
            );
        }

        return new Guid(bytes, bigEndian: true);
    }

    public static bool IsVersion4(ReadOnlySpan<byte> bytes)
    {
        return bytes.Length == ByteLength
            && (bytes[6] & 0xF0) == 0x40
            && (bytes[8] & 0xC0) == 0x80;
    }
}