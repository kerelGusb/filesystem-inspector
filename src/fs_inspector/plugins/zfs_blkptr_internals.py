from caterpillar.py import *
import lz4.block

from fs_inspector.core.models import Field, Node, SourceRange
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.plugins.zfs_dmu_object_types import print_objtype
from fs_inspector.plugins.zfs_formatting_utils import format_bytes_hex
from fs_inspector.plugins.zfs_zio import print_checksum_function, print_compress_function

VDEV_DESC = "Virtual device (vdev) this block is in."
ASIZE_DESC = "Allocated size. The total size of all block allocated to hold the data this block pointer is pointing to. Can be \
larger than the physical size if the virtual device the data is on is a RAIDZ group, or if this block pointer points to a gang block."
GANG_DESC = "If set, this block pointer is pointing to a gang block. A gang block is a collection of small data blocks treated by \
the DMU (data management unit) as one large block. They are used when it is not possible to allocate a contiguous block of data of \
the requested size. Structurally they are similar to indirect blocks (see 'level of indirection' field), the block pointer points to \
a gang block header, which in its turn points to the data blocks. But whereas indirect blocks are used to point to large amounts of \
data, gang blocks are used to point to fragmented data."
OFFSET_DESC = "The physical address this block pointer is pointing to, in blocks of 512 bytes, starting from the end of the 2nd vdev \
label. (There are 4 vdev labels on each physical vdev, 2 at the front and 2 in the back. Block pointers can't point to data within \
these labels.)"
BYTE_ORDER_DESC = "Byte order (endianness) of the data pointed to by this block pointer. True for little endian, false for big endian."
DEDUP_DESC = "Deduplication; if set, the data pointed to by this block pointer may be referenced by other block pointers as well. \
Such data blocks are tracked in a deduplication table, or DDT."
IS_ENCRYPTED_DESC = "Is the data pointed to by this block pointer encrypted"
LEVEL_DESC = "If not zero, this block pointer is pointing to an array of block pointers called an indirect block. This allows block \
pointers to reference objects that don't fit into a single data block (128KB). The level of indirection is the number of indirect \
blocks between this block pointer and the data."
DMU_OBJTYPE_DESC = "The type of data this block pointer is pointing to. The layer of ZFS using these types is called the data \
management unit, or DMU. It groups the blocks of data pointed to by the block pointers into objects."
CHECKSUM_FUNC_DESC = "The checksum function used for computing the checksum field of this block pointer"
IS_EMBEDDED_DESC = "If set, the data this block pointer is referencing is embedded within its structure (so it's not really \
'pointing' to it in a literal sense)."
COMPRESS_FUNC_DESC = "The compression function used to compress the data block this block pointer is pointing to"
PSIZE_DESC = "The size of the data this block pointer is referencing after compression"
LSIZE_DESC = "The logical size of the data this block pointer is referencing (before compression)"
REWRITE_DESC = "Was this block rewritten"
PHYS_BIRTH_TXG_DESC = "Transaction group (txg) number in which this block was physically written to disks. Can be smaller than the \
birth txg because of deduplication and block cloning, or it can be bigger for rewritten/remapped blocks."
LOG_BIRTH_TXG_DESC = "Transaction group (txg) number in which this block was logically modified by the user"
FILL_COUNT_DESC = "The number of non-zero blocks under this block pointer"
CHECKSUM_DESC = "256-bit checksum of the data this block pointer describes"
PAYLOAD_DESC = "The data this block pointer is logically 'pointing to', embedded in its structure. This field is only present when \
the 'is embedded' flag is set."

@bitfield(order=Inherit)
class AsizeAndVdev:
    _       : 8
    vdev    : 24
    _1      : 8
    asize   : 24
    is_zero : Computed(this.vdev == 0 and this.asize == 0)

@bitfield(order=Inherit)
class OffsetAndGang:
    gang    : 1
    offset  : 63
    is_zero : Computed(this.gang == 0 and this.offset == 0)

@bitfield(order=Inherit)
class BlkPtrProps:
    byteorder : 1
    dedup     : 1
    encrypted : 1
    level     : 5
    type      : 8
    checksum  : 8
    embedded  : 1
    compress  : 7
    psize     : 16
    lsize     : 16

    def _get_source_ranges(self, address):
        if address.length == 0:
            return [()] * 10
        if address.endian:
            return [
                (SourceRange(address.source_id, address.offset + 7, 1),),
                (SourceRange(address.source_id, address.offset + 7, 1),),
                (SourceRange(address.source_id, address.offset + 7, 1),),
                (SourceRange(address.source_id, address.offset + 7, 1),),
                (SourceRange(address.source_id, address.offset + 6, 1),),
                (SourceRange(address.source_id, address.offset + 5, 1),),
                (SourceRange(address.source_id, address.offset + 4, 1),),
                (SourceRange(address.source_id, address.offset + 4, 1),),
                (SourceRange(address.source_id, address.offset + 2, 2),),
                (SourceRange(address.source_id, address.offset, 2),),
            ]
        else:
            return [
                (SourceRange(address.source_id, address.offset, 1),),
                (SourceRange(address.source_id, address.offset, 1),),
                (SourceRange(address.source_id, address.offset, 1),),
                (SourceRange(address.source_id, address.offset, 1),),
                (SourceRange(address.source_id, address.offset + 1, 1),),
                (SourceRange(address.source_id, address.offset + 2, 1),),
                (SourceRange(address.source_id, address.offset + 3, 1),),
                (SourceRange(address.source_id, address.offset + 3, 1),),
                (SourceRange(address.source_id, address.offset + 4, 2),),
                (SourceRange(address.source_id, address.offset + 6, 2),),
            ]

    def get_fields(self, address):
        source_ranges = self._get_source_ranges(address)
        return [
            Field("byte order", self.byteorder, BYTE_ORDER_DESC, source_ranges[0]),
            Field("dedup", self.dedup, DEDUP_DESC, source_ranges[1]),
            Field("encrypted", self.encrypted, IS_ENCRYPTED_DESC, source_ranges[2]),
            Field("level of indirection", self.level, LEVEL_DESC, source_ranges[3]),
            Field("DMU object type", f"{print_objtype(self.type)} ({self.type})", DMU_OBJTYPE_DESC, source_ranges[4]),
            Field("checksum function", f"{print_checksum_function(self.checksum)} ({self.checksum})", CHECKSUM_FUNC_DESC, source_ranges[5]),
            Field("is embedded", self.embedded, IS_EMBEDDED_DESC, source_ranges[6]),
            Field("compression function", f"{print_compress_function(self.compress)} ({self.compress})", COMPRESS_FUNC_DESC, source_ranges[7]),
            Field("physical size", self.psize, PSIZE_DESC, source_ranges[8]),
            Field("logical size", self.lsize, LSIZE_DESC, source_ranges[9]),
        ]

@bitfield(order=Inherit)
class BlkPtrPropsEmbedded:
    byteorder : 1
    dedup     : 1
    encrypted : 1
    level     : 5
    type      : 8
    checksum  : 8
    embedded  : 1
    compress  : 7
    psize     : 8
    lsize     : 24

    def _get_source_ranges(self, address):
        if address.length == 0:
            return [()] * 10
        if address.endian:
            return [
                (SourceRange(address.source_id, address.offset + 7, 1),),
                (SourceRange(address.source_id, address.offset + 7, 1),),
                (SourceRange(address.source_id, address.offset + 7, 1),),
                (SourceRange(address.source_id, address.offset + 7, 1),),
                (SourceRange(address.source_id, address.offset + 6, 1),),
                (SourceRange(address.source_id, address.offset + 5, 1),),
                (SourceRange(address.source_id, address.offset + 4, 1),),
                (SourceRange(address.source_id, address.offset + 4, 1),),
                (SourceRange(address.source_id, address.offset + 3, 1),),
                (SourceRange(address.source_id, address.offset, 3),),
            ]
        else:
            return [
                (SourceRange(address.source_id, address.offset, 1),),
                (SourceRange(address.source_id, address.offset, 1),),
                (SourceRange(address.source_id, address.offset, 1),),
                (SourceRange(address.source_id, address.offset, 1),),
                (SourceRange(address.source_id, address.offset + 1, 1),),
                (SourceRange(address.source_id, address.offset + 2, 1),),
                (SourceRange(address.source_id, address.offset + 3, 1),),
                (SourceRange(address.source_id, address.offset + 3, 1),),
                (SourceRange(address.source_id, address.offset + 4, 1),),
                (SourceRange(address.source_id, address.offset + 5, 3),),
            ]

    def get_fields(self, address):
        source_ranges = self._get_source_ranges(address)
        return [
            Field("byte order", self.byteorder, BYTE_ORDER_DESC, source_ranges[0]),
            Field("dedup", self.dedup, DEDUP_DESC, source_ranges[1]),
            Field("encrypted", self.encrypted, IS_ENCRYPTED_DESC, source_ranges[2]),
            Field("level of indirection", self.level, LEVEL_DESC, source_ranges[3]),
            Field("DMU object type", self.type, DMU_OBJTYPE_DESC, source_ranges[4]),
            Field("checksum function", self.checksum, CHECKSUM_FUNC_DESC, source_ranges[5]),
            Field("is embedded", self.embedded, IS_EMBEDDED_DESC, source_ranges[6]),
            Field("compress", self.compress, COMPRESS_FUNC_DESC, source_ranges[7]),
            Field("physical size", self.psize, PSIZE_DESC, source_ranges[8]),
            Field("logical size", self.lsize, LSIZE_DESC, source_ranges[9]),
        ]

@bitfield(order=Inherit)
class BlkPtrProps2:
    rewrite : 1
    _       : 63

    def _get_source_ranges(self, address):
        if address.length == 0:
            return ()
        if address.endian:
            return (SourceRange(address.source_id, address.offset + 7, 1),)
        else:
            return (SourceRange(address.source_id, address.offset, 1),)

    def get_fields(self, address):
        source_ranges = self._get_source_ranges(address)
        return [
            Field("rewrite", self.rewrite, REWRITE_DESC, source_ranges)
        ]

@struct(order=Inherit)
class DVA:
    word1   : AsizeAndVdev
    word2   : OffsetAndGang
    is_zero : Computed(this.word1.is_zero and this.word2.is_zero)

    def _get_source_ranges(self, address):
        if address.length == 0:
            return [()] * 4
        if address.endian:
            return [
                (SourceRange(address.source_id, address.offset + 4, 3),),
                (SourceRange(address.source_id, address.offset, 3),),
                (SourceRange(address.source_id, address.offset + 15, 1),),
                (SourceRange(address.source_id, address.offset + 8, 8),),
            ]
        else:
            return [
                (SourceRange(address.source_id, address.offset + 1, 3),),
                (SourceRange(address.source_id, address.offset + 5, 3),),
                (SourceRange(address.source_id, address.offset + 8, 1),),
                (SourceRange(address.source_id, address.offset + 8, 8),),
            ]

    def get_fields(self, address, index):
        source_ranges = self._get_source_ranges(address)
        return [
            Field("vdev " + index, self.word1.vdev, VDEV_DESC, source_ranges[0]),
            Field("allocated size " + index, self.word1.asize, ASIZE_DESC, source_ranges[1]),
            Field("gang " + index, self.word2.gang, GANG_DESC, source_ranges[2]),
            Field("offset " + index, self.word2.offset, OFFSET_DESC, source_ranges[3]),
        ]

@struct(order=Inherit)
class BlockPointerDefault:
    dvas: DVA[3]
    props: BlkPtrProps
    props2: BlkPtrProps2
    _: uint64
    physical_birth_txg: uint64
    logical_birth_txg: uint64
    fill_count: uint64
    checksum: Bytes(32)

    def _get_fields(self, address):
        fields_dva1 = self.dvas[0].get_fields(address, "1")
        fields_dva2 = self.dvas[1].get_fields(address + 16, "2")
        fields_dva3 = self.dvas[2].get_fields(address + 32, "3")
        fields_props = self.props.get_fields(address + 48)
        fields_props2 = self.props2.get_fields(address + 56)
        return tuple(fields_dva1 + fields_dva2 + fields_dva3 + fields_props + fields_props2 + [
            Field("physical birth txg", self.physical_birth_txg, PHYS_BIRTH_TXG_DESC, (SourceRange(address.source_id, address.offset + 72, 8),) if address.length > 0 else ()),
            Field("logical birth txg", self.logical_birth_txg, LOG_BIRTH_TXG_DESC, (SourceRange(address.source_id, address.offset + 80, 8),) if address.length > 0 else ()),
            Field("fill count", self.fill_count, FILL_COUNT_DESC, (SourceRange(address.source_id, address.offset + 88, 8),) if address.length > 0 else ()),
            Field("checksum", format_bytes_hex(self.checksum), CHECKSUM_DESC, (SourceRange(address.source_id, address.offset + 96, 32),) if address.length > 0 else ()),
        ])

# Block pointer of an encrypted block
@struct(order=Inherit)
class BlockPointerEncrypted:
    dvas: DVA[2]
    salt : uint64
    iv1 : uint64
    props: BlkPtrProps
    props2: BlkPtrProps2
    _: uint64
    physical_birth_txg: uint64
    logical_birth_txg: uint64
    iv2 : uint32
    fill_count: uint32
    checksum: Bytes(16)
    mac: Bytes(16)

    # TODO
    def _get_fields(self, address):
        raise NotImplementedError

    # TODO
    def get_children(self):
        raise NotImplementedError

# Block pointer that contains embedded data
@struct(order=Inherit)
class BlockPointerEmbedded:
    payload1 : Bytes(48)
    props : BlkPtrPropsEmbedded
    payload2 : Bytes(24)
    logical_birth_txg : uint64
    payload3 : Bytes(40)

    def _get_payload(self):
        return self.payload1 + self.payload2 + self.payload3

    def _get_fields(self, address):
        fields_props = self.props.get_fields(address + 48)
        return tuple(fields_props + [
            Field("logical birth txg", self.logical_birth_txg, LOG_BIRTH_TXG_DESC, ()),
            Field("payload", format_bytes_hex(self._get_payload()), PAYLOAD_DESC, ()),
        ])
