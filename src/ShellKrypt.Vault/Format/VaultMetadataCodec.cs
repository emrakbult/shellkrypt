using System.Formats.Cbor;
using ShellKrypt.Vault.Identity;

namespace ShellKrypt.Vault.Format;

public static class VaultMetadataCodec
{
    public static byte[] Encode(VaultPublicMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);

        if (metadata.SchemaVersion == 0)
        {
            throw new ArgumentException(
                "The schema version must be greater than zero.", nameof(metadata));
        }

        byte[] vaultIdBytes = UuidCodec.ToBytes(metadata.VaultId);

        if (!UuidCodec.IsVersion4(vaultIdBytes))
        {
            throw new ArgumentException(
                "The vault ID must be a valid UUIDv4.", nameof(metadata));
        }

        if (!IsValidKeyWrap(metadata.KeyWrapAlgorithm, metadata.WrappedVaultKey))
        {
            throw new ArgumentException(
                "V1 vaults require AES-256-KWP and a 40-byte wrapped key.",
                nameof(metadata));
        }

        if (!IsValidKdfParameters(metadata.KdfParameters))
        {
            throw new ArgumentException(
                "The Argon2id parameters are invalid.", nameof(metadata));
        }

        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartMap(10);

        writer.WriteTextString("name");
        writer.WriteTextString(metadata.Name);

        writer.WriteTextString("salt");
        writer.WriteByteString(metadata.KdfParameters.Salt);

        writer.WriteTextString("vault_id");
        writer.WriteByteString(vaultIdBytes);

        writer.WriteTextString("iterations");
        writer.WriteUInt32(metadata.KdfParameters.Iterations);

        writer.WriteTextString("description");
        writer.WriteTextString(metadata.Description);

        writer.WriteTextString("memory_cost");
        writer.WriteUInt32(metadata.KdfParameters.MemoryCostKiB);

        writer.WriteTextString("parallelism");
        writer.WriteUInt32(metadata.KdfParameters.Parallelism);

        writer.WriteTextString("schema_version");
        writer.WriteUInt32(metadata.SchemaVersion);

        writer.WriteTextString("wrapped_vault_key");
        writer.WriteByteString(metadata.WrappedVaultKey);

        writer.WriteTextString("key_wrap_algorithm");
        writer.WriteTextString(metadata.KeyWrapAlgorithm);

        writer.WriteEndMap();
        return writer.Encode();
    }

    public static VaultPublicMetadata Decode(ReadOnlyMemory<byte> bytes)
    {
        try
        {
            return DecodeCore(bytes);
        }
        catch (Exception exception) when (
            exception is CborContentException
                or InvalidOperationException
                or OverflowException)
        {
            throw new InvalidDataException(
                "The vault metadata contains invalid CBOR data.",
                exception);
        }
    }

    private static VaultPublicMetadata DecodeCore(ReadOnlyMemory<byte> bytes)
    {
        var reader = new CborReader(bytes, CborConformanceMode.Canonical);

        if (reader.ReadStartMap() != 10)
        {
            throw new InvalidDataException("Vault metadata must contain 10 fields.");
        }

        ReadKey(reader, "name");
        string name = reader.ReadTextString();

        ReadKey(reader, "salt");
        byte[] salt = reader.ReadByteString();

        ReadKey(reader, "vault_id");
        byte[] vaultIdBytes = reader.ReadByteString();

        if (!UuidCodec.IsVersion4(vaultIdBytes))
        {
            throw new InvalidDataException("The vault ID must be a valid UUIDv4.");
        }

        ReadKey(reader, "iterations");
        uint iterations = reader.ReadUInt32();

        ReadKey(reader, "description");
        string description = reader.ReadTextString();

        ReadKey(reader, "memory_cost");
        uint memoryCostKiB = reader.ReadUInt32();

        ReadKey(reader, "parallelism");
        uint parallelism = reader.ReadUInt32();

        ReadKey(reader, "schema_version");
        uint schemaVersion = reader.ReadUInt32();

        if (schemaVersion == 0)
        {
            throw new InvalidDataException(
                "The schema version must be greater than zero.");
        }

        ReadKey(reader, "wrapped_vault_key");
        byte[] wrappedVaultKey = reader.ReadByteString();

        ReadKey(reader, "key_wrap_algorithm");
        string keyWrapAlgorithm = reader.ReadTextString();

        if (!IsValidKeyWrap(keyWrapAlgorithm, wrappedVaultKey))
        {
            throw new InvalidDataException(
                "V1 vaults require AES-256-KWP and a 40-byte wrapped key.");
        }

        reader.ReadEndMap();

        if (reader.BytesRemaining != 0)
        {
            throw new InvalidDataException("Unexpected bytes after vault metadata.");
        }

        var kdfParameters = new Argon2idParameters
        {
            Salt = salt,
            MemoryCostKiB = memoryCostKiB,
            Iterations = iterations,
            Parallelism = parallelism
        };

        if (!IsValidKdfParameters(kdfParameters))
        {
            throw new InvalidDataException("The Argon2id parameters are invalid.");
        }

        return new VaultPublicMetadata
        {
            VaultId = UuidCodec.FromBytes(vaultIdBytes),
            SchemaVersion = schemaVersion,
            Name = name,
            Description = description,
            KdfParameters = kdfParameters,
            KeyWrapAlgorithm = keyWrapAlgorithm,
            WrappedVaultKey = wrappedVaultKey
        };
    }

    private static void ReadKey(CborReader reader, string expectedKey)
    {
        if (reader.ReadTextString() != expectedKey)
        {
            throw new InvalidDataException(
                $"Expected vault metadata field '{expectedKey}'.");
        }
    }

    private static bool IsValidKeyWrap(string algorithm, byte[] wrappedKey)
    {
        return algorithm == "AES-256-KWP" && wrappedKey is { Length: 40 };
    }

    private static bool IsValidKdfParameters(Argon2idParameters? parameters)
    {
        return parameters is not null
            && parameters.Salt is { Length: 16 }
            && parameters.Iterations > 0
            && parameters.Parallelism is >= 1 and <= 0x00FF_FFFF
            && parameters.MemoryCostKiB >= 8UL * parameters.Parallelism;
    }
}