TREE_NAMES = {
    1: 'Root tree',
    2: 'Extent tree',
    3: 'Chunk tree',
    4: 'Device tree',
    5: 'Top-level file tree',
    7: 'Checksum tree',
    8: 'Quota tree',
    9: 'UUID tree',
    10: 'Free-space tree',
    11: 'Block-group tree',
    12: 'RAID stripe tree',
    18446744073709551608: 'Tree relocation tree',
    18446744073709551607: 'Data relocation tree',
}

TREE_DESCRIPTIONS = {
    1: 'locations of subvolumes and metadata trees',
    2: 'allocated blocks and their references',
    3: 'logical addresses mapped to device locations',
    4: 'physical ranges allocated to chunks',
    5: 'names, inode metadata and file extents',
    7: 'checksums of file data',
    8: 'space usage and limits',
    9: 'look up subvolumes by UUID',
    10: 'ranges available for allocation',
    11: 'Block-group tree',
    12: 'RAID stripe tree',
    18446744073709551608: 'Tree relocation tree',
    18446744073709551607: 'Data relocation tree',
}

ITEM_TYPES = {
    1: "INODE_ITEM",
    12: "INODE_REF",
    13: "INODE_EXTREF",
    24: "XATTR_ITEM",
    48: "ORPHAN_ITEM",
    84: "DIR_ITEM",
    96: "DIR_INDEX",
    108: "EXTENT_DATA",
    128: "EXTENT_CSUM",
    132: "ROOT_ITEM",
    144: "ROOT_BACKREF",
    156: "ROOT_REF",
    168: "EXTENT_ITEM",
    169: "METADATA_ITEM",
    192: "BLOCK_GROUP_ITEM",
    198: "FREE_SPACE_INFO",
    199: "FREE_SPACE_EXTENT",
    200: "FREE_SPACE_BITMAP",
    204: "DEV_EXTENT",
    216: "DEV_ITEM",
    228: "CHUNK_ITEM",
    249: "PERSISTENT_ITEM",
    251: "UUID_KEY_SUBVOL",
    252: "UUID_KEY_RECEIVED_SUBVOL",
}


def key_description(objectid, type, offset):
    if type == 1:
        return f"Inode metadata: size, permissions and owner (inode {objectid})"
    if type == 12:
        return f"File name and parent directory: inode {objectid}, parent inode {offset}"
    if type == 13:
        return f"Extended parent reference: inode {objectid}, name hash 0x{offset:X}"
    if type == 24:
        return f"Extended attributes: inode {objectid}, name hash 0x{offset:X}"
    if type == 84:
        return f"Directory name lookup: inode {objectid}, hash 0x{offset:X}"
    if type == 96:
        return f"Directory entry {offset} (directory inode {objectid})"
    if type == 108:
        return f"File extent at byte {offset} (inode {objectid})"
    if type == 128:
        return f"Data checksums starting at logical address 0x{offset:X}"
    if type == 132:
        name = TREE_NAMES.get(objectid, "Subvolume / snapshot tree" if 256 <= objectid < (1 << 63) else "Metadata tree")
        return f"Tree root {objectid}: {name}"
    if type == 144:
        return f"Parent subvolume link: root {objectid}, parent root {offset}"
    if type == 156:
        return f"Child subvolume link: root {objectid}, child root {offset}"
    if type == 168:
        return f"Allocated extent at logical address 0x{objectid:X}, length {offset} bytes"
    if type == 169:
        return f"Allocated metadata block at logical address 0x{objectid:X}, tree level {offset}"
    if type == 192:
        return f"Block group at logical address 0x{objectid:X}, length {offset} bytes"
    if type in (198, 199, 200):
        role = {198: "Block group free-space summary", 199: "Free range", 200: "Free-space bitmap"}[type]
        return f"{role} at logical address 0x{objectid:X}, covering {offset} bytes"
    if type == 249:
        if objectid == 0:
            return f"Persistent error counters for device {offset}"
        return f"Persistent record of subtype {objectid} with lookup value {offset}"
    if type in (251, 252):
        identity = "received UUID" if type == 252 else "UUID"
        return f"Index entry mapping a subvolume {identity} to root IDs"
    if type == 204:
        return f"Device {objectid}: allocated range at physical offset 0x{offset:X}"
    if type == 216:
        return f"Device {offset}: identity, size and allocation information"
    if type == 228:
        return f"Chunk at logical address 0x{offset:X}: physical placement"
    if type == 48:
        return f"Orphan tracking record for object {offset}"
    return f"Unknown record type {type}: object {objectid}, key value {offset}"


def key_meanings(type, objectid=None):
    if type in (1, 12, 13, 24, 84, 96, 108):
        object_meaning = "Inode number within this metadata tree; not a subvolume ID"
    elif type in (132, 144, 156):
        object_meaning = "Tree or subvolume root ID"
    elif type in (198, 199, 200):
        object_meaning = "Logical starting byte of the range described by this free-space record."
    elif type in (251, 252):
        object_meaning = "First eight bytes of the UUID interpreted as a little-endian number. The other half is in key.offset."
    elif type == 249:
        object_meaning = "Persistent record subtype. Zero selects the device error counters."
    elif type in (168, 169, 192):
        object_meaning = "Logical starting byte of the allocated extent or block group. Use the chunk map to find its device."
    elif type == 204:
        object_meaning = "Device ID on which this physical extent is allocated."
    elif type == 128:
        object_meaning = "Reserved checksum object ID. The key offset gives the first logical byte covered."
    elif type == 48:
        object_meaning = "Reserved ID used to group objects awaiting orphan cleanup."
    elif type == 216:
        object_meaning = "Reserved object ID for device records; the device ID is in key.offset"
    elif type == 228:
        object_meaning = "Reserved object ID for chunk records; not an inode or subvolume ID"
    else:
        object_meaning = "First component used to order keys in the tree. This reader does not decode the object for this record type."
    offsets = {
        1: "Unused key component for an inode item, normally zero",
        12: "Parent inode number",
        13: "Hash used to index the extended inode reference",
        24: "Hash of an extended attribute name",
        48: "ID of the object tracked for cleanup in this tree.",
        84: "Hash used for directory name lookup; not a byte offset",
        96: "Directory entry index; not a byte offset",
        108: "Start of this extent within the logical file, in bytes",
        128: "Logical filesystem address of the first checksummed data",
        132: "Root-item key component, normally zero; not a physical address",
        144: "Parent root ID",
        156: "Child root ID",
        168: "Allocated extent length, in bytes",
        169: "Level of the allocated metadata block",
        192: "Block group length, in bytes",
        198: "Size in bytes of the block group whose free space is summarized here.",
        199: "Length of the contiguous free range in bytes.",
        200: "Length of the logical range covered by the bitmap, measured in bytes.",
        204: "Physical byte offset within the device",
        216: "Device ID (devid)",
        228: "Logical filesystem address at which this chunk starts",
        249: "ID of the device whose errors are counted." if objectid == 0 else "Lookup value within this persistent record subtype.",
        251: "Second half of the local subvolume UUID, interpreted as a little-endian number.",
        252: "Second half of the received subvolume UUID, interpreted as a little-endian number.",
    }
    name = ITEM_TYPES.get(type, "Unknown record type")
    return {"objectid": object_meaning, "type": f"{name} (code {type}). This code determines how to interpret the other key components and the payload.",
            "offset": offsets.get(type, "Final sorting component for entries with the same object ID and type. Its specific meaning is unknown for this type.")}


def chunk_description(logical, flags):
    uses = [name for bit, name in ((1, "Data"), (2, "System metadata"), (4, "Metadata")) if flags & bit]
    profile = chunk_profile(flags)
    placement = {"DUP": "two physical copies on one device", "RAID1": "two physical copies on different devices", "SINGLE": "one physical copy"}.get(profile, "unsupported placement")
    return f"{' / '.join(uses) or 'Unknown'} chunk at logical 0x{logical:X} ({profile}: {placement})"



def key_label(objectid, type, offset):
    if type == 1:
        return f"Inode {objectid}"
    if type == 12:
        return f"Name ref: inode {objectid}"
    if type == 13:
        return f"Extended ref: inode {objectid}"
    if type == 24:
        return f"Attributes: inode {objectid}"
    if type == 84:
        return f"Name lookup: dir {objectid}"
    if type == 96:
        return f"Entry {offset}: dir {objectid}"
    if type == 108:
        return f"Extent: inode {objectid}, offset {offset}"
    if type == 128:
        return f"Checksums at 0x{offset:X}"
    if type == 132:
        return f"Tree root {objectid}"
    if type == 144:
        return f"Parent root {offset}"
    if type == 156:
        return f"Child root {offset}"
    if type == 168:
        return f"Allocated extent 0x{objectid:X}"
    if type == 169:
        return f"Metadata block 0x{objectid:X}"
    if type == 192:
        return f"Block group 0x{objectid:X}"
    if type == 204:
        return f"Device extent 0x{offset:X}"
    if type == 216:
        return f"Device {offset}"
    if type == 228:
        return f"Chunk 0x{offset:X}"
    if type == 48:
        return f"Orphan {offset}"
    return f"Type {type}: object {objectid}"


def chunk_label(logical, flags):
    uses = [name for bit, name in ((1, "Data"), (2, "System"), (4, "Metadata")) if flags & bit]
    profile = chunk_profile(flags)
    return f"{'/'.join(uses) or 'Unknown'} chunk 0x{logical:X} ({profile})"


def chunk_profile(flags):
    return {0: "SINGLE", 0x10: "RAID1", 0x20: "DUP"}.get(int(flags) & ~7, f"Profile 0x{int(flags) & ~7:X}")
