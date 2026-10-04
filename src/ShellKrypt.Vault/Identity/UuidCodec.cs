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
}