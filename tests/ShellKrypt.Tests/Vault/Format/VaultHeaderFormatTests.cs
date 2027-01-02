using System.Buffers.Binary;
using ShellKrypt.Vault.Format;
using ShellKrypt.Vault.Storage;
using Xunit;

namespace ShellKrypt.Tests.Vault.Format;

public sealed class VaultHeaderFormatTests
{
    [Fact]
    public void CreateHeaderWritesExpectedV1Layout()
    {
        VaultPublicMetadata metadata = CreateSampleMetadata();
        byte[] expectedMetadata = VaultMetadataCodec.Encode(metadata);

        byte[] expectedSignatureAndSize = Convert.FromHexString(
            "534B5641554C5431" + // SKVAULT1
            "00001000");        // 4096 byte başlık

        byte[] header = VaultHeaderFormat.CreateHeader(metadata);
        int metadataEnd = 16 + expectedMetadata.Length;

        Assert.Equal(4096, header.Length);
        Assert.Equal(expectedSignatureAndSize, header[..12]);
        Assert.Equal(
            (uint)expectedMetadata.Length,
            BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(12, 4)));
        Assert.Equal(expectedMetadata, header[16..metadataEnd]);
        Assert.All(header[metadataEnd..], value => Assert.Equal((byte)0, value));
    }

    [Theory]
    [InlineData("00000000")] // 0 byte
    [InlineData("00000FF1")] // 4081 byte
    public void ReadMetadataRejectsInvalidDeclaredLength(string encodedLength)
    {
        byte[] header = VaultHeaderFormat.CreateHeader(CreateSampleMetadata());

        byte[] lengthBytes = Convert.FromHexString(encodedLength);
        lengthBytes.CopyTo(header, 12);

        Assert.Throws<InvalidDataException>(() =>
        {
            VaultHeaderFormat.ReadMetadata(header);
        });
    }

    [Fact]
    public void ReadPublicMetadataFromFileReturnsMetadataWhenDataFollowsHeader()
    {
        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            VaultPublicMetadata expected = CreateSampleMetadata(schemaVersion: 2);
            byte[] header = VaultHeaderFormat.CreateHeader(expected);

            using (FileStream file = File.Create(path))
            {
                file.Write(header);
                file.WriteByte(0xFF);
            }

            VaultPublicMetadata result =
                VaultFile.ReadPublicMetadata(path);

            Assert.Equal(expected.VaultId, result.VaultId);
            Assert.Equal(expected.Name, result.Name);
            Assert.Equal(2u, result.SchemaVersion);
        }
        catch (Exception exception) when (exception is DllNotFoundException or PlatformNotSupportedException)
        {
            Assert.Skip("Native vault file access is required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static VaultPublicMetadata CreateSampleMetadata(uint schemaVersion = 1)
    {
        return new VaultPublicMetadata
        {
            VaultId = Guid.Parse("00112233-4455-4677-8899-aabbccddeeff"),
            SchemaVersion = schemaVersion,
            Name = "Sample vault",
            KdfParameters = new Argon2idParameters
            {
                Salt = new byte[16],
                MemoryCostKiB = 65536,
                Iterations = 3,
                Parallelism = 2
            },
            KeyWrapAlgorithm = "AES-256-KWP",
            WrappedVaultKey = new byte[40]
        };
    }
}
