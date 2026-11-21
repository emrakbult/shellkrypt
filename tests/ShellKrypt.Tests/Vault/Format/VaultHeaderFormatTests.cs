using ShellKrypt.Vault.Format;
using Xunit;

namespace ShellKrypt.Tests.Vault.Format;

public sealed class VaultHeaderFormatTests
{
    [Fact]
    public void CreateHeaderWritesExpectedV1Layout()
    {
        byte[] metadata = [0xA1, 0x01, 0x02];

        byte[] expectedPrefix = Convert.FromHexString(
            "534B5641554C5431" + // SKVAULT1
            "00001000" +         // 4096 byte başlık
            "00000003");         // 3 byte metadata

        byte[] header = VaultHeaderFormat.CreateHeader(metadata);

        Assert.Equal(4096, header.Length);
        Assert.Equal(expectedPrefix, header[..16]);
        Assert.Equal(metadata, header[16..19]);
        Assert.All(header[19..], value => Assert.Equal((byte)0, value));
    }

    [Theory]
    [InlineData("00000000")] // 0 byte
    [InlineData("00000FF1")] // 4081 byte
    public void ReadMetadataRejectsInvalidDeclaredLength(string encodedLength)
    {
        byte[] header = VaultHeaderFormat.CreateHeader([0xA1, 0x01, 0x02]);

        byte[] lengthBytes = Convert.FromHexString(encodedLength);
        lengthBytes.CopyTo(header, 12);

        Assert.Throws<InvalidDataException>(() =>
        {
            VaultHeaderFormat.ReadMetadata(header);
        });
    }

    [Fact]
    public void ReadMetadataFromFileReturnsMetadataWhenDataFollowsHeader()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            byte[] metadata = [0xA1, 0x01, 0x02];
            byte[] header = VaultHeaderFormat.CreateHeader(metadata);

            using (FileStream file = File.Create(path))
            {
                file.Write(header);
                file.WriteByte(0xFF);
            }

            byte[] result = VaultHeaderFormat.ReadMetadataFromFile(path);

            Assert.Equal(metadata, result);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
