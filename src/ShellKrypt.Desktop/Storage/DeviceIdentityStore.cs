using System.Text.Json;
using ShellKrypt.Vault.Identity;

namespace ShellKrypt.Desktop.Storage;

public sealed class DeviceIdentityStore
{
    private readonly string _filePath;

    public DeviceIdentityStore(string directoryPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directoryPath);

        _filePath = Path.Combine(directoryPath, "device.json");
    }

    public DeviceIdentity Load()
    {
        using FileStream stream = File.OpenRead(_filePath);

        DeviceIdentity identity =
            JsonSerializer.Deserialize<DeviceIdentity>(stream)
            ?? throw new InvalidDataException(
                "The device identity file must contain an object."
            );

        byte[] bytes = UuidCodec.ToBytes(identity.DeviceId);

        if ((bytes[6] & 0xF0) != 0x40 ||
            (bytes[8] & 0xC0) != 0x80)
        {
            throw new InvalidDataException(
                "The device identity must be a valid UUIDv4"
            );
        }

        return identity;
    }
}
