using System.Formats.Cbor;
using ShellKrypt.Vault.Identity;

namespace ShellKrypt.Vault.Format;

public static class VaultMetadataCodec
{
    public static byte[] Encode(VaultPublicMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);

        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartMap(10);

        writer.WriteTextString("name");
        writer.WriteTextString(metadata.Name);

        writer.WriteTextString("salt");
        writer.WriteByteString(metadata.KdfParameters.Salt);

        writer.WriteTextString("vault_id");
        writer.WriteByteString(UuidCodec.ToBytes(metadata.VaultId));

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

        if (vaultIdBytes.Length != UuidCodec.ByteLength)
        {
            throw new InvalidDataException("The vault ID must contain 16 bytes.");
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

        ReadKey(reader, "wrapped_vault_key");
        byte[] wrappedVaultKey = reader.ReadByteString();

        ReadKey(reader, "key_wrap_algorithm");
        string keyWrapAlgorithm = reader.ReadTextString();

        reader.ReadEndMap();

        if (reader.BytesRemaining != 0)
        {
            throw new InvalidDataException("Unexpected bytes after vault metadata.");
        }

        return new VaultPublicMetadata
        {
            VaultId = UuidCodec.FromBytes(vaultIdBytes),
            SchemaVersion = schemaVersion,
            Name = name,
            Description = description,
            KdfParameters = new Argon2idParameters
            {
                Salt = salt,
                MemoryCostKiB = memoryCostKiB,
                Iterations = iterations,
                Parallelism = parallelism
            },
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
}