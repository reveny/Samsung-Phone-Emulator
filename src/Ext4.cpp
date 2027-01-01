#include "Ext4.hpp"

#include "Log.hpp"

#include <cstring>

struct Filesystem
{
    Types::U8 superblock[Ext4::BLOCK_BYTES];
    Types::U8 descriptors[Ext4::BLOCK_BYTES];
    Types::U32 blocksCount;
    Types::U32 inodesCount;
    Types::U32 inodesPerGroup;
    Types::U32 inodeSize;
    Types::U32 firstInode;
    Types::U32 blockBitmap;
    Types::U32 inodeBitmap;
    Types::U32 inodeTable;
};

struct Extents
{
    Types::U32 count;
    Types::U32 first[Ext4::MAX_EXTENTS];
    Types::U32 length[Ext4::MAX_EXTENTS];
    Types::U32 start[Ext4::MAX_EXTENTS];
};

static Types::U16 Load16(const Types::U8* bytes)
{
    return static_cast<Types::U16>(bytes[0] | (bytes[1] << 8));
}

static Types::U32 Load32(const Types::U8* bytes)
{
    return static_cast<Types::U32>(bytes[0]) | (static_cast<Types::U32>(bytes[1]) << 8) | (static_cast<Types::U32>(bytes[2]) << 16) |
           (static_cast<Types::U32>(bytes[3]) << 24);
}

static void Store16(Types::U8* bytes, Types::U32 value)
{
    bytes[0] = static_cast<Types::U8>(value);
    bytes[1] = static_cast<Types::U8>(value >> 8);
}

static void Store32(Types::U8* bytes, Types::U32 value)
{
    for (Types::U32 index = 0; index < 4; ++index) bytes[index] = static_cast<Types::U8>(value >> (index * 8));
}

static void StoreBe32(Types::U8* bytes, Types::U32 value)
{
    for (Types::U32 index = 0; index < 4; ++index) bytes[index] = static_cast<Types::U8>(value >> ((3 - index) * 8));
}

static Types::U8* Super(Filesystem& fs)
{
    return fs.superblock + Ext4::SUPERBLOCK_OFFSET;
}

static bool Load(const Ext4::Device& device, Filesystem& fs)
{
    if (device.read == nullptr) return false;
    if (!device.read(device.context, 0, fs.superblock)) return false;

    const Types::U8* sb = Super(fs);

    if (Load16(sb + 56) != Ext4::MAGIC) return false;

    fs.inodesCount = Load32(sb + 0);
    fs.blocksCount = Load32(sb + 4);
    fs.inodesPerGroup = Load32(sb + 40);
    fs.inodeSize = Load16(sb + 88);
    fs.firstInode = Load32(sb + 84);

    if (fs.inodesCount == 0 || fs.blocksCount == 0 || fs.inodesPerGroup == 0 ||
        fs.inodeSize < Ext4::GOOD_OLD_INODE_BYTES || fs.inodeSize > Ext4::BLOCK_BYTES ||
        (Ext4::BLOCK_BYTES % fs.inodeSize) != 0 || fs.firstInode == 0 || fs.firstInode > fs.inodesCount)
        return false;
    if (Load32(sb + 24) != 2) return false;
    if (!device.read(device.context, 1, fs.descriptors)) return false;

    fs.blockBitmap = Load32(fs.descriptors + 0);
    fs.inodeBitmap = Load32(fs.descriptors + 4);
    fs.inodeTable = Load32(fs.descriptors + 8);

    return true;
}

static bool Save(const Ext4::Device& device, Filesystem& fs)
{
    return device.write != nullptr && device.write(device.context, 0, fs.superblock) && device.write(device.context, 1, fs.descriptors);
}

static void AdjustFree(Filesystem& fs, Types::I32 blocks, Types::I32 inodes, Types::I32 directories)
{
    Types::U8* sb = Super(fs);

    Store32(sb + 12, static_cast<Types::U32>(static_cast<Types::I32>(Load32(sb + 12)) + blocks));
    Store32(sb + 16, static_cast<Types::U32>(static_cast<Types::I32>(Load32(sb + 16)) + inodes));
    Store16(fs.descriptors + 12, static_cast<Types::U32>(static_cast<Types::I32>(Load16(fs.descriptors + 12)) + blocks));
    Store16(fs.descriptors + 14, static_cast<Types::U32>(static_cast<Types::I32>(Load16(fs.descriptors + 14)) + inodes));
    Store16(fs.descriptors + 16, static_cast<Types::U32>(static_cast<Types::I32>(Load16(fs.descriptors + 16)) + directories));
}

static bool InodeLocation(const Filesystem& fs, Types::U32 number, Types::U64& block, Types::U32& offset)
{
    if (number == 0 || number > fs.inodesCount || number > fs.inodesPerGroup) return false;

    const Types::U64 byteOffset = static_cast<Types::U64>(number - 1) * fs.inodeSize;

    block = fs.inodeTable + byteOffset / Ext4::BLOCK_BYTES;
    offset = static_cast<Types::U32>(byteOffset % Ext4::BLOCK_BYTES);

    return offset <= Ext4::BLOCK_BYTES - fs.inodeSize;
}

static bool ReadRawInode(const Ext4::Device& device, const Filesystem& fs, Types::U32 number, Types::U8* raw)
{
    Types::U8 block[Ext4::BLOCK_BYTES];
    Types::U64 index = 0;
    Types::U32 offset = 0;

    if (!InodeLocation(fs, number, index, offset) || !device.read(device.context, index, block)) return false;

    const Types::U32 copyBytes = fs.inodeSize < Ext4::INODE_BYTES ? fs.inodeSize : Ext4::INODE_BYTES;
    if (offset > Ext4::BLOCK_BYTES - copyBytes) return false;

    std::memset(raw, 0, Ext4::INODE_BYTES);
    std::memcpy(raw, block + offset, copyBytes);

    return true;
}

static bool WriteRawInode(const Ext4::Device& device, const Filesystem& fs, Types::U32 number, const Types::U8* raw)
{
    Types::U8 block[Ext4::BLOCK_BYTES];
    Types::U64 index = 0;
    Types::U32 offset = 0;

    if (device.write == nullptr || fs.inodeSize < Ext4::INODE_BYTES) return false;
    if (!InodeLocation(fs, number, index, offset) || offset > Ext4::BLOCK_BYTES - Ext4::INODE_BYTES ||
        !device.read(device.context, index, block))
        return false;

    std::memcpy(block + offset, raw, Ext4::INODE_BYTES);

    return device.write(device.context, index, block);
}

static bool TestBit(const Types::U8* bitmap, Types::U32 bit)
{
    return (bitmap[bit / 8] >> (bit % 8)) & 1u;
}

static void SetBit(Types::U8* bitmap, Types::U32 bit, bool value)
{
    if (value) bitmap[bit / 8] = static_cast<Types::U8>(bitmap[bit / 8] | (1u << (bit % 8)));
    if (!value) bitmap[bit / 8] = static_cast<Types::U8>(bitmap[bit / 8] & ~(1u << (bit % 8)));
}

static bool AllocateInode(const Ext4::Device& device, Filesystem& fs, bool directory, Types::U32& number)
{
    Types::U8 bitmap[Ext4::BLOCK_BYTES];

    if (device.write == nullptr || fs.firstInode == 0 || fs.inodesCount == 0 ||
        fs.inodesCount > Ext4::BLOCK_BYTES * 8u || fs.firstInode > fs.inodesCount)
        return false;
    if (!device.read(device.context, fs.inodeBitmap, bitmap)) return false;

    for (Types::U32 index = fs.firstInode - 1; index < fs.inodesCount; ++index)
    {
        if (TestBit(bitmap, index)) continue;

        SetBit(bitmap, index, true);

        if (!device.write(device.context, fs.inodeBitmap, bitmap)) return false;

        AdjustFree(fs, 0, -1, directory ? 1 : 0);
        number = index + 1;

        return true;
    }

    return false;
}

static bool FreeInode(const Ext4::Device& device, Filesystem& fs, Types::U32 number, bool directory)
{
    Types::U8 bitmap[Ext4::BLOCK_BYTES];
    Types::U8 raw[Ext4::INODE_BYTES] = {};

    if (device.write == nullptr || number == 0 || number > fs.inodesCount || fs.inodesCount > Ext4::BLOCK_BYTES * 8u) return false;
    if (!device.read(device.context, fs.inodeBitmap, bitmap)) return false;

    SetBit(bitmap, number - 1, false);

    if (!device.write(device.context, fs.inodeBitmap, bitmap)) return false;

    AdjustFree(fs, 0, 1, directory ? -1 : 0);

    return WriteRawInode(device, fs, number, raw);
}

static bool AllocateBlocks(const Ext4::Device& device, Filesystem& fs, Types::U32 count, Types::U32 near, Types::U32& start)
{
    Types::U8 bitmap[Ext4::BLOCK_BYTES];

    if (device.write == nullptr || count == 0 || fs.blocksCount == 0 ||
        fs.blocksCount > Ext4::BLOCK_BYTES * 8u || count > fs.blocksCount)
        return false;
    if (!device.read(device.context, fs.blockBitmap, bitmap)) return false;

    for (Types::U32 pass = 0; pass < 2; ++pass)
    {
        Types::U32 run = 0;

        for (Types::U32 block = pass == 0 ? near : 0; block < fs.blocksCount; ++block)
        {
            run = TestBit(bitmap, block) ? 0 : run + 1;

            if (run < count) continue;

            start = block + 1 - count;

            for (Types::U32 index = 0; index < count; ++index) SetBit(bitmap, start + index, true);

            if (!device.write(device.context, fs.blockBitmap, bitmap)) return false;

            AdjustFree(fs, -static_cast<Types::I32>(count), 0, 0);

            return true;
        }
    }

    return false;
}

static bool FreeBlocks(const Ext4::Device& device, Filesystem& fs, Types::U32 start, Types::U32 count)
{
    Types::U8 bitmap[Ext4::BLOCK_BYTES];

    if (device.write == nullptr || fs.blocksCount == 0 || fs.blocksCount > Ext4::BLOCK_BYTES * 8u ||
        start >= fs.blocksCount || count > fs.blocksCount - start)
        return false;
    if (!device.read(device.context, fs.blockBitmap, bitmap)) return false;

    for (Types::U32 index = 0; index < count; ++index) SetBit(bitmap, start + index, false);

    if (!device.write(device.context, fs.blockBitmap, bitmap)) return false;

    AdjustFree(fs, static_cast<Types::I32>(count), 0, 0);

    return true;
}

static bool ParseExtents(const Types::U8* raw, Extents& extents)
{
    const Types::U8* header = raw + 40;

    extents.count = 0;

    if ((Load32(raw + 32) & Ext4::EXTENTS_FLAG) == 0) return false;
    if (Load16(header) != Ext4::EXTENT_MAGIC || Load16(header + 6) != 0) return false;

    const Types::U32 entries = Load16(header + 2);

    if (entries > Ext4::MAX_EXTENTS) return false;

    for (Types::U32 index = 0; index < entries; ++index)
    {
        const Types::U8* entry = header + 12 + index * 12;

        extents.first[index] = Load32(entry);
        extents.length[index] = Load16(entry + 4);
        extents.start[index] = Load32(entry + 8);
    }

    extents.count = entries;

    return true;
}

static void StoreExtents(Types::U8* raw, const Extents& extents)
{
    Types::U8* header = raw + 40;

    std::memset(header, 0, 60);
    Store16(header, Ext4::EXTENT_MAGIC);
    Store16(header + 2, extents.count);
    Store16(header + 4, Ext4::MAX_EXTENTS);

    for (Types::U32 index = 0; index < extents.count; ++index)
    {
        Types::U8* entry = header + 12 + index * 12;

        Store32(entry, extents.first[index]);
        Store16(entry + 4, extents.length[index]);
        Store32(entry + 8, extents.start[index]);
    }
}

static void StoreLabel(Types::U8* raw, const char* label)
{
    Types::U8* area = raw + Ext4::GOOD_OLD_INODE_BYTES + Ext4::EXTRA_ISIZE;

    std::memset(area, 0, Ext4::INODE_BYTES - Ext4::GOOD_OLD_INODE_BYTES - Ext4::EXTRA_ISIZE);

    if (label == nullptr) return;

    const Types::U32 nameLength = static_cast<Types::U32>(std::strlen(Ext4::XATTR_SELINUX));
    const Types::U32 valueLength = static_cast<Types::U32>(std::strlen(label)) + 1u;
    const Types::U32 space = Ext4::INODE_BYTES - Ext4::GOOD_OLD_INODE_BYTES - Ext4::EXTRA_ISIZE - 4u;
    const Types::U32 entryBytes = (16u + nameLength + 3u) & ~3u;
    const Types::U32 valueBytes = (valueLength + 3u) & ~3u;

    if (entryBytes + 4u + valueBytes > space) return;

    Types::U8* entries = area + 4;
    const Types::U32 valueOffset = space - valueBytes;

    Store32(area, Ext4::XATTR_MAGIC);
    entries[0] = static_cast<Types::U8>(nameLength);
    entries[1] = Ext4::XATTR_INDEX_SECURITY;
    Store16(entries + 2, valueOffset);
    Store32(entries + 8, valueLength);
    std::memcpy(entries + 16, Ext4::XATTR_SELINUX, nameLength);
    std::memcpy(entries + valueOffset, label, valueLength - 1u);
}

static void LoadLabel(const Types::U8* raw, char* label, Types::U32 capacity)
{
    if (label == nullptr || capacity == 0) return;

    label[0] = 0;

    const Types::U32 extra = Load16(raw + 128);

    if (extra == 0 || extra > Ext4::INODE_BYTES - Ext4::GOOD_OLD_INODE_BYTES - 4u) return;

    const Types::U8* area = raw + Ext4::GOOD_OLD_INODE_BYTES + extra;

    if (Load32(area) != Ext4::XATTR_MAGIC) return;

    const Types::U8* entries = area + 4;
    const Types::U8* end = raw + Ext4::INODE_BYTES;
    const Types::U8* entry = entries;
    const Types::U32 avail = static_cast<Types::U32>(end - entries);

    while (entry + 16 <= end && Load32(entry) != 0)
    {
        const Types::U32 nameLength = entry[0];
        const Types::U32 valueOffset = Load16(entry + 2);
        const Types::U32 valueLength = Load32(entry + 8);

        if (entry[1] == Ext4::XATTR_INDEX_SECURITY && nameLength == std::strlen(Ext4::XATTR_SELINUX) &&
            nameLength <= static_cast<Types::U32>(end - (entry + 16)) &&
            std::memcmp(entry + 16, Ext4::XATTR_SELINUX, nameLength) == 0 &&
            valueOffset <= avail && valueLength <= avail - valueOffset)
        {
            const Types::U32 copy = valueLength < capacity ? valueLength : capacity - 1u;

            std::memcpy(label, entries + valueOffset, copy);
            label[copy] = 0;
            return;
        }

        const Types::U32 step = (16u + nameLength + 3u) & ~3u;
        if (step > static_cast<Types::U32>(end - entry)) break;
        entry += step;
    }
}

static void BuildInode(Types::U8* raw, const Ext4::Owner& owner, Types::U16 type, Types::U64 size, Types::U16 links, Types::U32 timestamp,
                       const Extents& extents)
{
    Types::U32 blocks = 0;

    for (Types::U32 index = 0; index < extents.count; ++index) blocks += extents.length[index];

    std::memset(raw, 0, Ext4::INODE_BYTES);
    Store16(raw + 0, static_cast<Types::U32>(type | (owner.mode & 0x0FFFu)));
    Store16(raw + 2, owner.uid & 0xFFFFu);
    Store32(raw + 4, static_cast<Types::U32>(size));
    Store32(raw + 8, timestamp);
    Store32(raw + 12, timestamp);
    Store32(raw + 16, timestamp);
    Store16(raw + 24, owner.gid & 0xFFFFu);
    Store16(raw + 26, links);
    Store32(raw + 28, blocks * (Ext4::BLOCK_BYTES / 512u));
    Store32(raw + 32, Ext4::EXTENTS_FLAG);
    Store32(raw + 108, static_cast<Types::U32>(size >> 32));
    Store16(raw + 120, owner.uid >> 16);
    Store16(raw + 122, owner.gid >> 16);
    Store16(raw + 128, Ext4::EXTRA_ISIZE);
    StoreExtents(raw, extents);
    StoreLabel(raw, owner.label);
}

static Types::U32 EntryBytes(Types::U32 nameLength)
{
    return (8u + nameLength + 3u) & ~3u;
}

static bool FindEntry(const Ext4::Device& device, const Filesystem& fs, Types::U32 directory, const char* name, Types::U32& inode,
                      Types::U8* fileType)
{
    if (name == nullptr) return false;

    Types::U8 raw[Ext4::INODE_BYTES];
    Extents extents;
    const Types::U32 nameLength = static_cast<Types::U32>(std::strlen(name));

    if (!ReadRawInode(device, fs, directory, raw) || !ParseExtents(raw, extents)) return false;

    for (Types::U32 extent = 0; extent < extents.count; ++extent)
    {
        for (Types::U32 index = 0; index < extents.length[extent]; ++index)
        {
            Types::U8 block[Ext4::BLOCK_BYTES];

            if (!device.read(device.context, extents.start[extent] + index, block)) return false;

            Types::U32 offset = 0;

            while (offset + 8 <= Ext4::BLOCK_BYTES)
            {
                const Types::U32 entryInode = Load32(block + offset);
                const Types::U32 recordLength = Load16(block + offset + 4);

                if (recordLength < 8 || offset + recordLength > Ext4::BLOCK_BYTES) break;

                if (entryInode != 0 && block[offset + 6] == nameLength && nameLength <= recordLength - 8u &&
                    std::memcmp(block + offset + 8, name, nameLength) == 0)
                {
                    inode = entryInode;
                    if (fileType != nullptr) *fileType = block[offset + 7];
                    return true;
                }

                offset += recordLength;
            }
        }
    }

    return false;
}

static bool WriteEntry(Types::U8* block, Types::U32 offset, Types::U32 inode, Types::U32 recordLength, const char* name, Types::U8 type)
{
    const Types::U32 nameLength = static_cast<Types::U32>(std::strlen(name));

    Store32(block + offset, inode);
    Store16(block + offset + 4, recordLength);
    block[offset + 6] = static_cast<Types::U8>(nameLength);
    block[offset + 7] = type;
    std::memcpy(block + offset + 8, name, nameLength);

    return true;
}

static bool AddEntry(const Ext4::Device& device, Filesystem& fs, Types::U32 directory, const char* name, Types::U32 inode, Types::U8 type)
{
    if (name == nullptr || device.write == nullptr) return false;

    const Types::U64 rawNameLength = std::strlen(name);

    if (rawNameLength == 0 || rawNameLength > Ext4::MAX_NAME_BYTES) return false;

    Types::U8 raw[Ext4::INODE_BYTES];
    Extents extents;
    const Types::U32 needed = EntryBytes(static_cast<Types::U32>(rawNameLength));

    if (!ReadRawInode(device, fs, directory, raw) || !ParseExtents(raw, extents)) return false;

    for (Types::U32 extent = 0; extent < extents.count; ++extent)
    {
        for (Types::U32 index = 0; index < extents.length[extent]; ++index)
        {
            Types::U8 block[Ext4::BLOCK_BYTES];
            const Types::U64 number = extents.start[extent] + index;

            if (!device.read(device.context, number, block)) return false;

            Types::U32 offset = 0;

            while (offset + 8 <= Ext4::BLOCK_BYTES)
            {
                const Types::U32 entryInode = Load32(block + offset);
                const Types::U32 recordLength = Load16(block + offset + 4);

                if (recordLength < 8 || offset + recordLength > Ext4::BLOCK_BYTES) break;

                const Types::U32 used = entryInode == 0 ? 0 : EntryBytes(block[offset + 6]);

                if (used <= recordLength && recordLength - used >= needed)
                {
                    if (used != 0) Store16(block + offset + 4, used);

                    WriteEntry(block, offset + used, inode, recordLength - used, name, type);

                    return device.write(device.context, number, block);
                }

                offset += recordLength;
            }
        }
    }

    Types::U32 fresh = 0;
    const Types::U32 last = extents.count == 0 ? 0 : extents.start[extents.count - 1] + extents.length[extents.count - 1];

    if (!AllocateBlocks(device, fs, 1, last, fresh)) return false;

    if (extents.count != 0 && fresh == last && extents.length[extents.count - 1] < 32768u)
    {
        extents.length[extents.count - 1] = extents.length[extents.count - 1] + 1u;
    }
    else
    {
        if (extents.count >= Ext4::MAX_EXTENTS)
        {
            FreeBlocks(device, fs, fresh, 1);
            return false;
        }

        Types::U32 logical = 0;

        for (Types::U32 extent = 0; extent < extents.count; ++extent) logical += extents.length[extent];

        extents.first[extents.count] = logical;
        extents.length[extents.count] = 1;
        extents.start[extents.count] = fresh;
        extents.count = extents.count + 1u;
    }

    Types::U8 block[Ext4::BLOCK_BYTES] = {};

    WriteEntry(block, 0, inode, Ext4::BLOCK_BYTES, name, type);

    if (!device.write(device.context, fresh, block))
    {
        FreeBlocks(device, fs, fresh, 1);
        return false;
    }

    const Types::U64 size = static_cast<Types::U64>(Load32(raw + 4)) + Ext4::BLOCK_BYTES;

    Store32(raw + 4, static_cast<Types::U32>(size));
    Store32(raw + 28, Load32(raw + 28) + Ext4::BLOCK_BYTES / 512u);
    StoreExtents(raw, extents);

    return WriteRawInode(device, fs, directory, raw);
}

static bool RemoveEntry(const Ext4::Device& device, const Filesystem& fs, Types::U32 directory, const char* name)
{
    if (name == nullptr || device.write == nullptr) return false;

    Types::U8 raw[Ext4::INODE_BYTES];
    Extents extents;
    const Types::U32 nameLength = static_cast<Types::U32>(std::strlen(name));

    if (!ReadRawInode(device, fs, directory, raw) || !ParseExtents(raw, extents)) return false;

    for (Types::U32 extent = 0; extent < extents.count; ++extent)
    {
        for (Types::U32 index = 0; index < extents.length[extent]; ++index)
        {
            Types::U8 block[Ext4::BLOCK_BYTES];
            const Types::U64 number = extents.start[extent] + index;

            if (!device.read(device.context, number, block)) return false;

            Types::U32 offset = 0;
            Types::U32 previous = Ext4::BLOCK_BYTES;

            while (offset + 8 <= Ext4::BLOCK_BYTES)
            {
                const Types::U32 recordLength = Load16(block + offset + 4);

                if (recordLength < 8 || offset + recordLength > Ext4::BLOCK_BYTES) break;

                if (Load32(block + offset) != 0 && block[offset + 6] == nameLength && nameLength <= recordLength - 8u &&
                    std::memcmp(block + offset + 8, name, nameLength) == 0)
                {
                    if (previous == Ext4::BLOCK_BYTES)
                    {
                        Store32(block + offset, 0);
                    }
                    else
                    {
                        Store16(block + previous + 4, Load16(block + previous + 4) + recordLength);
                    }

                    return device.write(device.context, number, block);
                }

                previous = offset;
                offset += recordLength;
            }
        }
    }

    return false;
}

static bool ReleaseInode(const Ext4::Device& device, Filesystem& fs, Types::U32 number)
{
    Types::U8 raw[Ext4::INODE_BYTES];
    Extents extents;

    if (!ReadRawInode(device, fs, number, raw)) return false;

    const bool directory = (Load16(raw) & 0xF000u) == Ext4::MODE_DIRECTORY;

    if (ParseExtents(raw, extents))
    {
        for (Types::U32 index = 0; index < extents.count; ++index)
        {
            if (!FreeBlocks(device, fs, extents.start[index], extents.length[index])) return false;
        }
    }

    return FreeInode(device, fs, number, directory);
}

bool Ext4::Probe(const Ext4::Device& device)
{
    Filesystem fs;

    return Load(device, fs);
}

bool Ext4::Writable(const Ext4::Device& device)
{
    Filesystem fs;

    if (!Load(device, fs)) return false;

    const Types::U8* sb = Super(fs);
    const Types::U32 incompat = Load32(sb + 96);
    const Types::U32 roCompat = Load32(sb + 100);
    const Types::U32 blocksPerGroup = Load32(sb + 32);
    const Types::U32 inodesPerGroup = Load32(sb + 40);

    if ((incompat & ~Ext4::SUPPORTED_INCOMPAT) != 0) return false;
    if ((roCompat & ~Ext4::SUPPORTED_RO_COMPAT) != 0) return false;
    if (fs.blocksCount > Ext4::BLOCK_BYTES * 8u || fs.inodesCount > Ext4::BLOCK_BYTES * 8u) return false;
    if (fs.blocksCount > blocksPerGroup || fs.inodesCount != inodesPerGroup) return false;
    if (fs.inodeSize != Ext4::INODE_BYTES || Load32(sb + 20) != 0) return false;

    return fs.blocksCount <= device.blocks;
}

bool Ext4::Format(const Ext4::Device& device, const Ext4::Owner& root, Types::U32 timestamp, const Types::U8* uuid)
{
    if (device.write == nullptr || uuid == nullptr || device.blocks < Ext4::MIN_FORMAT_BLOCKS) return false;

    const Types::U32 blocks = device.blocks > Ext4::BLOCK_BYTES * 8u ? Ext4::BLOCK_BYTES * 8u : static_cast<Types::U32>(device.blocks);
    const Types::U32 inodes = Ext4::DEFAULT_INODES;
    const Types::U32 tableBlocks = inodes * Ext4::INODE_BYTES / Ext4::BLOCK_BYTES;
    const Types::U32 inodeTable = 4;
    const Types::U32 journalStart = inodeTable + tableBlocks;
    const Types::U32 rootBlock = journalStart + Ext4::JOURNAL_BLOCKS;
    const Types::U32 lostFoundBlock = rootBlock + 1;
    const Types::U32 usedBlocks = lostFoundBlock + 1;
    static Types::U8 zero[Ext4::BLOCK_BYTES];

    std::memset(zero, 0, sizeof(zero));

    for (Types::U32 block = 0; block < usedBlocks; ++block)
    {
        if (!device.write(device.context, block, zero)) return false;
    }

    Filesystem fs;

    std::memset(&fs, 0, sizeof(fs));

    Types::U8* sb = Super(fs);

    Store32(sb + 0, inodes);
    Store32(sb + 4, blocks);
    Store32(sb + 12, blocks - usedBlocks);
    Store32(sb + 16, inodes - Ext4::FIRST_INODE);
    Store32(sb + 24, 2);
    Store32(sb + 28, 2);
    Store32(sb + 32, Ext4::BLOCK_BYTES * 8u);
    Store32(sb + 36, Ext4::BLOCK_BYTES * 8u);
    Store32(sb + 40, inodes);
    Store32(sb + 48, timestamp);
    Store16(sb + 54, 0xFFFFu);
    Store16(sb + 56, Ext4::MAGIC);
    Store16(sb + 58, 1);
    Store16(sb + 60, 1);
    Store32(sb + 64, timestamp);
    Store32(sb + 76, 1);
    Store32(sb + 84, Ext4::FIRST_INODE);
    Store16(sb + 88, Ext4::INODE_BYTES);
    Store32(sb + 92, Ext4::COMPAT_HAS_JOURNAL | Ext4::COMPAT_EXT_ATTR);
    Store32(sb + 96, Ext4::INCOMPAT_FILETYPE | Ext4::INCOMPAT_EXTENTS);
    Store32(sb + 100, Ext4::RO_COMPAT_SPARSE_SUPER | Ext4::RO_COMPAT_LARGE_FILE | Ext4::RO_COMPAT_DIR_NLINK | Ext4::RO_COMPAT_EXTRA_ISIZE);
    std::memcpy(sb + 104, uuid, 16);
    std::memcpy(sb + 120, "efs", 3);
    Store32(sb + 224, Ext4::JOURNAL_INODE);
    std::memcpy(sb + 236, uuid, 16);
    sb[252] = 1;
    sb[253] = static_cast<Types::U8>(Ext4::JOURNAL_BACKUP_BLOCKS);
    Store32(sb + 264, timestamp);
    Store16(sb + 348, Ext4::EXTRA_ISIZE);
    Store16(sb + 350, Ext4::EXTRA_ISIZE);
    Store32(sb + 352, Ext4::FLAGS_UNSIGNED_HASH);

    Store32(fs.descriptors + 0, 2);
    Store32(fs.descriptors + 4, 3);
    Store32(fs.descriptors + 8, inodeTable);
    Store16(fs.descriptors + 12, blocks - usedBlocks);
    Store16(fs.descriptors + 14, inodes - Ext4::FIRST_INODE);
    Store16(fs.descriptors + 16, 2);

    fs.blocksCount = blocks;
    fs.inodesCount = inodes;
    fs.inodesPerGroup = inodes;
    fs.inodeSize = Ext4::INODE_BYTES;
    fs.firstInode = Ext4::FIRST_INODE;
    fs.blockBitmap = 2;
    fs.inodeBitmap = 3;
    fs.inodeTable = inodeTable;

    Types::U8 bitmap[Ext4::BLOCK_BYTES] = {};

    for (Types::U32 block = 0; block < usedBlocks; ++block) SetBit(bitmap, block, true);
    for (Types::U32 block = blocks; block < Ext4::BLOCK_BYTES * 8u; ++block) SetBit(bitmap, block, true);

    if (!device.write(device.context, fs.blockBitmap, bitmap)) return false;

    std::memset(bitmap, 0, sizeof(bitmap));

    for (Types::U32 inode = 0; inode < Ext4::FIRST_INODE; ++inode) SetBit(bitmap, inode, true);
    for (Types::U32 inode = inodes; inode < Ext4::BLOCK_BYTES * 8u; ++inode) SetBit(bitmap, inode, true);

    if (!device.write(device.context, fs.inodeBitmap, bitmap)) return false;

    Types::U8 raw[Ext4::INODE_BYTES];
    Extents extents = {};
    const Ext4::Owner system = { 0, 0, 0600, nullptr };

    extents.count = 1;
    extents.length[0] = Ext4::JOURNAL_BLOCKS;
    extents.start[0] = journalStart;
    BuildInode(raw, system, Ext4::MODE_FILE, static_cast<Types::U64>(Ext4::JOURNAL_BLOCKS) * Ext4::BLOCK_BYTES, 1, timestamp, extents);

    if (!WriteRawInode(device, fs, Ext4::JOURNAL_INODE, raw)) return false;

    std::memcpy(sb + 268, raw + 40, 60);
    Store32(sb + 268 + 64, Ext4::JOURNAL_BLOCKS * Ext4::BLOCK_BYTES);

    Types::U8 journal[Ext4::BLOCK_BYTES] = {};

    StoreBe32(journal + 0, Ext4::JOURNAL_MAGIC);
    StoreBe32(journal + 4, Ext4::JOURNAL_SUPERBLOCK_V2);
    StoreBe32(journal + 12, Ext4::BLOCK_BYTES);
    StoreBe32(journal + 16, Ext4::JOURNAL_BLOCKS);
    StoreBe32(journal + 20, 1);
    StoreBe32(journal + 24, 1);
    std::memcpy(journal + 48, uuid, 16);
    StoreBe32(journal + 64, 1);

    if (!device.write(device.context, journalStart, journal)) return false;

    extents.length[0] = 1;
    extents.start[0] = rootBlock;
    BuildInode(raw, root, Ext4::MODE_DIRECTORY, Ext4::BLOCK_BYTES, 3, timestamp, extents);

    if (!WriteRawInode(device, fs, Ext4::ROOT_INODE, raw)) return false;

    Types::U8 block[Ext4::BLOCK_BYTES] = {};

    WriteEntry(block, 0, Ext4::ROOT_INODE, 12, ".", Ext4::TYPE_DIRECTORY);
    WriteEntry(block, 12, Ext4::ROOT_INODE, 12, "..", Ext4::TYPE_DIRECTORY);
    WriteEntry(block, 24, Ext4::LOST_FOUND_INODE, Ext4::BLOCK_BYTES - 24, "lost+found", Ext4::TYPE_DIRECTORY);

    if (!device.write(device.context, rootBlock, block)) return false;

    const Ext4::Owner lostFound = { 0, 0, 0700, root.label };

    extents.start[0] = lostFoundBlock;
    BuildInode(raw, lostFound, Ext4::MODE_DIRECTORY, Ext4::BLOCK_BYTES, 2, timestamp, extents);

    if (!WriteRawInode(device, fs, Ext4::LOST_FOUND_INODE, raw)) return false;

    std::memset(block, 0, sizeof(block));
    WriteEntry(block, 0, Ext4::LOST_FOUND_INODE, 12, ".", Ext4::TYPE_DIRECTORY);
    WriteEntry(block, 12, Ext4::ROOT_INODE, Ext4::BLOCK_BYTES - 12, "..", Ext4::TYPE_DIRECTORY);

    if (!device.write(device.context, lostFoundBlock, block)) return false;

    return Save(device, fs);
}

bool Ext4::Lookup(const Ext4::Device& device, const char* path, Types::U32& inode)
{
    if (path == nullptr) return false;

    Filesystem fs;

    if (!Load(device, fs)) return false;

    inode = Ext4::ROOT_INODE;

    const char* cursor = path;

    while (*cursor != 0)
    {
        while (*cursor == '/') ++cursor;

        if (*cursor == 0) break;

        char name[Ext4::MAX_NAME_BYTES + 1];
        Types::U32 length = 0;

        while (cursor[length] != 0 && cursor[length] != '/' && length < Ext4::MAX_NAME_BYTES)
        {
            name[length] = cursor[length];
            ++length;
        }

        if (cursor[length] != 0 && cursor[length] != '/') return false;

        name[length] = 0;
        cursor += length;

        if (!FindEntry(device, fs, inode, name, inode, nullptr)) return false;
    }

    return true;
}

bool Ext4::ReadInode(const Ext4::Device& device, Types::U32 number, Ext4::Inode& inode)
{
    Filesystem fs;
    Types::U8 raw[Ext4::INODE_BYTES];
    Extents extents;

    if (!Load(device, fs) || !ReadRawInode(device, fs, number, raw)) return false;

    std::memset(&inode, 0, sizeof(inode));
    inode.mode = Load16(raw);
    inode.uid = Load16(raw + 2) | (static_cast<Types::U32>(Load16(raw + 120)) << 16);
    inode.gid = Load16(raw + 24) | (static_cast<Types::U32>(Load16(raw + 122)) << 16);
    inode.size = Load32(raw + 4) | (static_cast<Types::U64>(Load32(raw + 108)) << 32);
    inode.links = Load16(raw + 26);

    if (ParseExtents(raw, extents))
    {
        inode.extentCount = extents.count;

        for (Types::U32 index = 0; index < extents.count; ++index)
        {
            inode.extentFirst[index] = extents.first[index];
            inode.extentLength[index] = extents.length[index];
            inode.extentStart[index] = extents.start[index];
        }
    }

    LoadLabel(raw, inode.label, sizeof(inode.label));

    return true;
}

bool Ext4::ReadFile(const Ext4::Device& device, Types::U32 number, Types::U8* data, Types::U32 capacity, Types::U32& length)
{
    Ext4::Inode inode;

    if (!Ext4::ReadInode(device, number, inode) || inode.size > capacity || (inode.size != 0 && data == nullptr)) return false;

    length = static_cast<Types::U32>(inode.size);

    if (length != 0) std::memset(data, 0, length);

    for (Types::U32 extent = 0; extent < inode.extentCount; ++extent)
    {
        for (Types::U32 index = 0; index < inode.extentLength[extent]; ++index)
        {
            Types::U8 block[Ext4::BLOCK_BYTES];
            const Types::U64 position = (static_cast<Types::U64>(inode.extentFirst[extent]) + index) * Ext4::BLOCK_BYTES;

            if (position >= length) break;
            if (!device.read(device.context, inode.extentStart[extent] + index, block)) return false;

            const Types::U64 copy = length - position < Ext4::BLOCK_BYTES ? length - position : Ext4::BLOCK_BYTES;

            std::memcpy(data + position, block, copy);
        }
    }

    return true;
}

bool Ext4::MakeDirectory(const Ext4::Device& device, Types::U32 parent, const char* name, const Ext4::Owner& owner, Types::U32 timestamp,
                         Types::U32& inode)
{
    if (name == nullptr || device.write == nullptr) return false;

    Filesystem fs;
    Types::U8 type = 0;

    if (!Load(device, fs)) return false;
    if (FindEntry(device, fs, parent, name, inode, &type)) return type == Ext4::TYPE_DIRECTORY;

    Types::U32 block = 0;

    if (!AllocateInode(device, fs, true, inode)) return false;
    if (!AllocateBlocks(device, fs, 1, fs.inodeTable, block))
    {
        FreeInode(device, fs, inode, true);
        return false;
    }

    Types::U8 data[Ext4::BLOCK_BYTES] = {};

    WriteEntry(data, 0, inode, 12, ".", Ext4::TYPE_DIRECTORY);
    WriteEntry(data, 12, parent, Ext4::BLOCK_BYTES - 12, "..", Ext4::TYPE_DIRECTORY);

    if (!device.write(device.context, block, data)) return false;

    Types::U8 raw[Ext4::INODE_BYTES];
    Extents extents = {};

    extents.count = 1;
    extents.length[0] = 1;
    extents.start[0] = block;
    BuildInode(raw, owner, Ext4::MODE_DIRECTORY, Ext4::BLOCK_BYTES, 2, timestamp, extents);

    if (!WriteRawInode(device, fs, inode, raw)) return false;
    if (!AddEntry(device, fs, parent, name, inode, Ext4::TYPE_DIRECTORY)) return false;
    if (!ReadRawInode(device, fs, parent, raw)) return false;

    Store16(raw + 26, Load16(raw + 26) + 1u);

    if (!WriteRawInode(device, fs, parent, raw)) return false;

    return Save(device, fs);
}

bool Ext4::WriteFile(const Ext4::Device& device, Types::U32 parent, const char* name, const Types::U8* data, Types::U32 length,
                     const Ext4::Owner& owner, Types::U32 timestamp)
{
    if (name == nullptr || device.write == nullptr || (length != 0 && data == nullptr)) return false;

    Filesystem fs;
    Types::U32 existing = 0;
    Types::U8 type = 0;

    if (!Load(device, fs)) return false;

    const Types::U64 blocks64 = (static_cast<Types::U64>(length) + Ext4::BLOCK_BYTES - 1u) / Ext4::BLOCK_BYTES;

    if (blocks64 > 32768u || blocks64 > fs.blocksCount) return false;

    if (FindEntry(device, fs, parent, name, existing, &type))
    {
        if (type != Ext4::TYPE_FILE) return false;
        if (!RemoveEntry(device, fs, parent, name)) return false;
        if (!ReleaseInode(device, fs, existing)) return false;
    }

    const Types::U32 blocks = static_cast<Types::U32>(blocks64);
    Types::U32 inode = 0;
    Types::U32 start = 0;
    Extents extents = {};

    if (!AllocateInode(device, fs, false, inode)) return false;

    if (blocks != 0)
    {
        if (!AllocateBlocks(device, fs, blocks, fs.inodeTable, start))
        {
            FreeInode(device, fs, inode, false);
            return false;
        }

        extents.count = 1;
        extents.length[0] = blocks;
        extents.start[0] = start;
    }

    for (Types::U32 index = 0; index < blocks; ++index)
    {
        Types::U8 block[Ext4::BLOCK_BYTES] = {};
        const Types::U32 offset = index * Ext4::BLOCK_BYTES;
        const Types::U32 copy = length - offset < Ext4::BLOCK_BYTES ? length - offset : Ext4::BLOCK_BYTES;

        std::memcpy(block, data + offset, copy);

        if (!device.write(device.context, start + index, block)) return false;
    }

    Types::U8 raw[Ext4::INODE_BYTES];

    BuildInode(raw, owner, Ext4::MODE_FILE, length, 1, timestamp, extents);

    if (!WriteRawInode(device, fs, inode, raw)) return false;
    if (!AddEntry(device, fs, parent, name, inode, Ext4::TYPE_FILE)) return false;

    return Save(device, fs);
}
