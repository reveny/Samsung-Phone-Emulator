#include "DynamicPartitions.hpp"

#include <cstring>
#include <vector>

static Types::U32 Le32(const Types::U8* bytes)
{
    return static_cast<Types::U32>(bytes[0]) | (static_cast<Types::U32>(bytes[1]) << 8) | (static_cast<Types::U32>(bytes[2]) << 16) |
           (static_cast<Types::U32>(bytes[3]) << 24);
}

static Types::U64 Le64(const Types::U8* bytes)
{
    return static_cast<Types::U64>(Le32(bytes)) | (static_cast<Types::U64>(Le32(bytes + 4)) << 32);
}

bool DynamicPartitions::Find(DynamicPartitions::Reader read, Types::U64 superOffset, Types::U64 superLength, const char* name,
                             DynamicPartitions::Partition& partition)
{
    Types::U8 geometry[DynamicPartitions::GEOMETRY_BYTES];

    std::memset(&partition, 0, sizeof(partition));

    if (read == nullptr || name == nullptr || std::strlen(name) >= DynamicPartitions::NAME_BYTES) return false;
    if (superLength < DynamicPartitions::RESERVED_BYTES + 2ull * DynamicPartitions::GEOMETRY_BYTES ||
        superOffset > ~Types::U64(0) - superLength)
        return false;
    if (!read(superOffset + DynamicPartitions::RESERVED_BYTES, geometry, sizeof(geometry))) return false;
    if (Le32(geometry) != DynamicPartitions::GEOMETRY_MAGIC) return false;

    const Types::U32 metadataBytes = Le32(geometry + 40);

    if (metadataBytes < DynamicPartitions::MIN_HEADER_BYTES || metadataBytes > DynamicPartitions::MAX_METADATA_BYTES) return false;

    const Types::U64 metadataOffset = DynamicPartitions::RESERVED_BYTES + 2ull * DynamicPartitions::GEOMETRY_BYTES;

    if (metadataOffset + metadataBytes > superLength) return false;

    std::vector<Types::U8> metadata(metadataBytes);

    if (!read(superOffset + metadataOffset, metadata.data(), metadataBytes)) return false;
    if (Le32(metadata.data()) != DynamicPartitions::HEADER_MAGIC) return false;

    const Types::U32 headerBytes = Le32(metadata.data() + 8);
    const Types::U32 tablesBytes = Le32(metadata.data() + 44);

    if (headerBytes < DynamicPartitions::MIN_HEADER_BYTES || static_cast<Types::U64>(headerBytes) + tablesBytes > metadataBytes) return false;

    const Types::U8* descriptors = metadata.data() + DynamicPartitions::HEADER_DESCRIPTOR_OFFSET;
    const Types::U8* tables = metadata.data() + headerBytes;
    const Types::U32 partitionsOffset = Le32(descriptors);
    const Types::U32 partitionCount = Le32(descriptors + 4);
    const Types::U32 partitionEntryBytes = Le32(descriptors + 8);
    const Types::U32 extentsOffset = Le32(descriptors + 12);
    const Types::U32 extentCount = Le32(descriptors + 16);
    const Types::U32 extentEntryBytes = Le32(descriptors + 20);

    if (partitionEntryBytes < DynamicPartitions::PARTITION_ENTRY_BYTES || extentEntryBytes < DynamicPartitions::EXTENT_ENTRY_BYTES) return false;
    if (static_cast<Types::U64>(partitionsOffset) + static_cast<Types::U64>(partitionCount) * partitionEntryBytes > tablesBytes) return false;
    if (static_cast<Types::U64>(extentsOffset) + static_cast<Types::U64>(extentCount) * extentEntryBytes > tablesBytes) return false;

    for (Types::U32 index = 0; index < partitionCount; ++index)
    {
        const Types::U8* entry = tables + partitionsOffset + static_cast<Types::U64>(index) * partitionEntryBytes;
        char entryName[DynamicPartitions::NAME_BYTES + 1] = {};

        std::memcpy(entryName, entry, DynamicPartitions::NAME_BYTES);

        if (std::strcmp(entryName, name) != 0) continue;

        const Types::U32 firstExtent = Le32(entry + 40);
        const Types::U32 count = Le32(entry + 44);

        if (count == 0 || count > DynamicPartitions::MAX_EXTENTS || static_cast<Types::U64>(firstExtent) + count > extentCount) return false;

        for (Types::U32 slot = 0; slot < count; ++slot)
        {
            const Types::U8* extent = tables + extentsOffset + static_cast<Types::U64>(firstExtent + slot) * extentEntryBytes;
            const Types::U64 sectors = Le64(extent);
            const Types::U64 startSector = Le64(extent + 12);

            if (Le32(extent + 8) != DynamicPartitions::TARGET_LINEAR || Le32(extent + 20) != 0) return false;
            if (sectors == 0 || sectors > superLength / DynamicPartitions::SECTOR_BYTES ||
                startSector > superLength / DynamicPartitions::SECTOR_BYTES)
                return false;

            const Types::U64 start = startSector * DynamicPartitions::SECTOR_BYTES;
            const Types::U64 length = sectors * DynamicPartitions::SECTOR_BYTES;

            if (start > superLength || length > superLength - start || length > ~Types::U64(0) - partition.length) return false;

            partition.offsets[slot] = superOffset + start;
            partition.lengths[slot] = length;
            partition.length += length;
        }

        partition.count = count;

        return true;
    }

    return false;
}

bool DynamicPartitions::Read(DynamicPartitions::Reader read, const DynamicPartitions::Partition& partition, Types::U64 offset,
                             void* destination, Types::U64 length)
{
    Types::U8* output = static_cast<Types::U8*>(destination);
    Types::U64 extentStart = 0;

    if (read == nullptr || (length != 0 && destination == nullptr) || partition.count > DynamicPartitions::MAX_EXTENTS ||
        offset > partition.length || length > partition.length - offset)
        return false;

    for (Types::U32 index = 0; index < partition.count && length != 0; ++index)
    {
        const Types::U64 extentEnd = extentStart + partition.lengths[index];

        if (offset < extentEnd)
        {
            const Types::U64 within = offset - extentStart;
            const Types::U64 chunk = partition.lengths[index] - within < length ? partition.lengths[index] - within : length;

            if (!read(partition.offsets[index] + within, output, chunk)) return false;

            output += chunk;
            offset += chunk;
            length -= chunk;
        }

        extentStart = extentEnd;
    }

    return length == 0;
}
