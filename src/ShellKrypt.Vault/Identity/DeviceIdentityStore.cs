using System.Text.Json;

namespace ShellKrypt.Vault.Identity;

public sealed class DeviceIdentityStore
{
    private readonly string _filePath;
    private readonly string _directoryPath;

    public DeviceIdentityStore(string directoryPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directoryPath);

        _directoryPath = directoryPath;

        _filePath = Path.Combine(directoryPath, "device.json");
    }

    public DeviceIdentityEntry Load()
    {
        using FileStream stream = File.OpenRead(_filePath);

        DeviceIdentityEntry identity =
            JsonSerializer.Deserialize(stream, DeviceIdentityJsonContext.Default.DeviceIdentityEntry)
            ?? throw new InvalidDataException(
                "The device identity file must contain an object."
            );

        byte[] bytes = UuidCodec.ToBytes(identity.DeviceId);

        if (!UuidCodec.IsVersion4(bytes))
        {
            throw new InvalidDataException(
                "The device identity must be a valid UUIDv4"
            );
        }

        return identity;
    }

    public DeviceIdentityEntry Create()
    {
        Directory.CreateDirectory(_directoryPath);

        var identity = new DeviceIdentityEntry
        {
            DeviceId = Guid.NewGuid()
        };

        string temporaryPath = Path.Combine(
            _directoryPath,
            $"device.{Guid.NewGuid():N}.tmp");

        var stream = new FileStream(
            temporaryPath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None);

        try
        {
            using (stream)
            {
                JsonSerializer.Serialize(stream, identity, DeviceIdentityJsonContext.Default.DeviceIdentityEntry);
                stream.Flush(flushToDisk: true);
            }

            File.Move(temporaryPath, _filePath, overwrite: false);

            return identity;
        }
        finally
        {
            File.Delete(temporaryPath);
        }
    }

    public DeviceIdentityEntry LoadOrCreate()
    {
        Directory.CreateDirectory(_directoryPath);

        try
        {
            return Load();
        }
        catch (FileNotFoundException)
        {
            try
            {
                return Create();
            }
            catch (IOException) when (File.Exists(_filePath))
            {
                return Load();
            }
        }
    }
}
