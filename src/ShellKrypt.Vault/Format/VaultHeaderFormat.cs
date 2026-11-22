using System.Buffers.Binary;

namespace ShellKrypt.Vault.Format;

public static class VaultHeaderFormat
{
    public const int HeaderSize = 4096;

    private const int PrefixSize = 16;
    private static ReadOnlySpan<byte> Magic => "SKVAULT1"u8;

    public static int ReadMetadataLength(ReadOnlySpan<byte> header)
    {
        if (header.Length != HeaderSize)
        {
            throw new InvalidDataException("The vault header must be 4096 bytes.");
        }

        if (!header[..8].SequenceEqual(Magic))
        {
            throw new InvalidDataException("The vault file signature is invalid or unsupported.");
        }

        uint headerSize = BinaryPrimitives.ReadUInt32BigEndian(header[8..12]);

        if (headerSize != HeaderSize)
        {
            throw new InvalidDataException("The declared vault header size is invalid.");
        }

        uint metadataLength = BinaryPrimitives.ReadUInt32BigEndian(header[12..16]);

        if (metadataLength == 0 || metadataLength > HeaderSize - PrefixSize)
        {
            throw new InvalidDataException("The vault metadata length is invalid.");
        }

        return (int)metadataLength;
    }

    public static ReadOnlySpan<byte> ReadMetadata(ReadOnlySpan<byte> header)
    {
        int metadataLength = ReadMetadataLength(header);

        return header.Slice(PrefixSize, metadataLength);
    }

    public static byte[] CreateHeader(VaultPublicMetadata metadata)
    {
        byte[] metadataBytes = VaultMetadataCodec.Encode(metadata);

        if (metadataBytes.Length > HeaderSize - PrefixSize)
        {
            throw new ArgumentOutOfRangeException(
                nameof(metadata),
                "The vault metadata length is invalid.");
        }

        byte[] header = new byte[HeaderSize];

        Magic.CopyTo(header);
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(8, 4), HeaderSize);
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(12, 4), (uint)metadataBytes.Length);
        metadataBytes.AsSpan().CopyTo(header.AsSpan(PrefixSize));

        return header;
    }

    public static byte[] ReadMetadataFromFile(string path)
    {
        using FileStream file = File.OpenRead(path);

        byte[] header = new byte[HeaderSize];
        file.ReadExactly(header);

        return ReadMetadata(header).ToArray();
    }

    public static VaultPublicMetadata ReadPublicMetadataFromFile(string path)
    {
        byte[] metadataBytes = ReadMetadataFromFile(path);
        return VaultMetadataCodec.Decode(metadataBytes);
    }
}
