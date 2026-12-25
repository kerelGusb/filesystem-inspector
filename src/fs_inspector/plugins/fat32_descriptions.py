from fs_inspector.core.models import Field


standard = {
    "bytes_per_sector": "Bytes in one logical sector. Boot-sector counts use this unit. This reader supports 512.",
    "sectors_per_cluster": "Number of consecutive sectors allocated as one cluster. Multiply by bytes per sector to obtain the allocation unit.",
    "reserved_sectors": "Sectors before the first FAT, including the boot sector and space for FSInfo and backups.",
    "fat_count": "Number of allocation tables on the volume, usually two. Each copy occupies fat_sectors sectors.",
    "root_entry_count": "Fixed root directory capacity on older FAT volumes. FAT32 uses a cluster chain instead and stores zero here.",
    "total_sectors_16": "Legacy 16-bit volume length. FAT32 stores zero here and uses total_sectors.",
    "media": "Media descriptor, usually 0xF8 for a fixed disk. Its value is repeated in the low byte of FAT entry 0.",
    "fat_sectors_16": "Legacy 16-bit table size. FAT32 stores zero here and uses fat_sectors.",
    "sectors_per_track": "Legacy disk geometry for cylinder, head and sector addressing. Cluster lookup uses linear sector numbers.",
    "heads": "Number of heads in the legacy disk geometry reported to boot code.",
    "hidden_sectors": "Sectors preceding the volume on its original disk. A standalone volume image may omit them.",
    "total_sectors": "Volume length in logical sectors, including reserved sectors, all FAT copies and the data area.",
    "fat_sectors": "Length of one allocation table in sectors. Multiply by fat_count to find the space occupied by all copies.",
    "ext_flags": "Bit 7 disables mirroring when set. In that case bits 0 to 3 select the active FAT, counting from zero.",
    "version": "FAT32 layout version. The high byte is the major version and the low byte is the minor version. Standard volumes use 0.0.",
    "root_cluster": "First cluster of the root directory. Often 2, the first valid data cluster.",
    "fsinfo_sector": "Sector number of the allocation hints relative to the volume start. Usually 1.",
    "backup_sector": "Volume-relative sector of the backup boot record. Usually 6. Zero indicates no backup.",
    "drive_number": "BIOS drive identifier used by boot code, commonly 0x80 for a hard disk.",
    "boot_signature": "Extended boot record marker. 0x29 indicates that the serial number and label fields follow.",
    "volume_id": "32-bit serial number assigned when formatting the volume. It helps distinguish volumes with the same label.",
    "Volume label": "Eleven-byte label in the boot record. A volume label in the root directory may differ.",
    "Type label": "Informational format text. The data cluster count determines the FAT variant.",
    "Cluster size": "Bytes per allocation unit, calculated as sectors per cluster times bytes per sector.",
    "Data clusters": "Whole clusters that fit after the reserved area and FAT copies. Cluster numbering starts at 2.",
    "Data area offset": "Byte position of cluster 2 from the volume start, calculated by skipping reserved sectors and all FAT copies.",
    "Active FAT": "Zero-based table used to follow chains. The reader uses copy 0 when mirroring is enabled.",
    "FAT mirroring": "True when bit 7 of ext_flags is clear. In this mode all table copies should receive the same updates.",
    "Signature": "Final two bytes of the 512-byte boot record. The expected byte sequence is 55 AA.",
    "lead_signature": "First FSInfo marker. The expected 32-bit value is 0x41615252.",
    "struct_signature": "Second FSInfo marker, 0x61417272, immediately before the allocation hints.",
    "free_count": "Cached estimate of free clusters. 0xFFFFFFFF means unknown. An exact count requires checking the FAT.",
    "next_free": "Suggested cluster to start a free-space search. 0xFFFFFFFF means unknown. The suggested cluster may already be used.",
    "trail_signature": "Final FSInfo marker. The expected value 0xAA550000 ends with bytes 55 AA on disk.",
    "Copy index": "Position of this table among FAT copies, numbered from zero in disk order.",
    "Active for chain traversal": "True if this copy supplies the next-cluster pointers used by the reader.",
    "FAT entries for this volume": "Data cluster count plus two reserved entries. Any extra padding at the end of the table is excluded.",
    "Entry index": "Slot in the selected table. Entries 0 and 1 are reserved. Other slots describe the cluster with the same number.",
    "Raw 32-bit value": "Four bytes read as a little-endian integer, including the four high bits reserved by FAT32.",
    "Lower 28 bits": "Raw value masked with 0x0FFFFFFF. Only these bits participate in the cluster chain.",
    "Meaning": "For data clusters, 0 means free, 0x0FFFFFF7 marks damage and 0x0FFFFFF8 or higher ends the chain. A valid cluster number points to the next cluster.",
    "First cluster": "Starting cluster of the data chain. In a directory entry the high and low halves occupy separate fields. Empty files can use zero.",
    "FAT used": "Zero-based index of the table used to follow the directory chain across clusters.",
    "Physical cluster": "Volume cluster number. Subtract 2 and multiply by cluster size to get its byte offset within the data area.",
    "Bytes": "Entire cluster in the data area, including any padding beyond the end of a file.",
    "Logical cluster index": "Position in this file's cluster chain, counted from zero even when clusters are scattered on disk.",
    "Physical offset": "Byte position in the image calculated from the data area start and the volume cluster number.",
    "File bytes in this cluster": "Bytes belonging to the file, limited by its remaining length. Unused space in the last cluster is excluded.",
    "Marker": "A zero first byte ends the directory listing. Remaining slots are unused.",
    "UTF-16 name fragment": "Up to 13 UTF-16 code units gathered from three parts of this slot. The sequence number determines their position in the long name.",
    "Name": "Display name assembled from valid long-name slots when available. Otherwise the short name is used.",
    "Short name (CP437)": "Eight bytes for the base name and three for the extension, decoded here with code page 437.",
    "Attributes": "Bit mask: 0x01 read-only, 0x02 hidden, 0x04 system, 0x08 volume label, 0x10 directory and 0x20 archive.",
    "File size": "Logical file length in bytes, excluding cluster padding. Directories store zero and use their cluster chain to determine capacity.",
}

long_name = {
    "Sequence": "Low six bits give the fragment position starting at 1. Bit 0x40 marks the last fragment of the name, stored first on disk.",
    "Attributes": "The special combination 0x0F marks a long-name fragment that belongs to a short directory entry.",
    "Type": "Long-name slot format. Standard long-name entries use zero.",
    "Short-name checksum": "Check byte computed from the 11-byte short name. It helps associate fragments with the correct short entry.",
    "First cluster": "Reserved slot in a long-name record. It must be zero because the short entry holds the cluster number.",
}

for event in ("Creation", "Access", "Modification"):
    standard[event + " date (raw)"] = (
        f"{event} date in local time. Bits 0 to 4 store the day, 5 to 8 the month and 9 to 15 the year since 1980."
    )
for event in ("Creation", "Modification"):
    standard[event + " time (raw)"] = (
        f"{event} time on the local clock. Bits 0 to 4 count two-second intervals, 5 to 10 minutes and 11 to 15 hours."
    )


def fat_field(name, value, ranges=(), descriptions=standard):
    return Field(name, value, descriptions[name], ranges)
