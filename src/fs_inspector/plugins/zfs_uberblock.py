from caterpillar.py import *

from fs_inspector.core.models import Field, Link, Node, NodeRef, SourceRange
from fs_inspector.core.plugin_api import LinkPage
from fs_inspector.plugins.zfs_caterpillar import BlkPtr
from fs_inspector.plugins.zfs_formatting_utils import display_timestamp, format_int64_hex
from fs_inspector.plugins.zfs_struct_interface import ZfsStruct
from fs_inspector.plugins.zfs_structures import BlockPointer

MAGIC_BIG_ENDIAN    = b"\x00\xba\xb1\x0c\x00\x00\x00\x00"
MAGIC_LITTLE_ENDIAN = b"\x0c\xb1\xba\x00\x00\x00\x00\x00"

MAGIC_DESC = "Magic number used to identify a device as containing ZFS data. The value should be 0x00bab10c (oo-ba-bloc)."
VERSION_DESC = "SPA (Storage Pool Allocator) version"
TXG_DESC = "The number of the transaction group in which this uberblock was written."
GUID_SUM_DESC = "The sum of guid fields (stored in the name/value pairs entry) of all leaf vdevs in this pool. Used to verify that \
all of the vdevs in this pool are available, when the pool is opened."
TIMESTAMP_DESC = "Seconds since January 1st 1970 (GMT) when this uberblock was written."
SOFTWARE_VERSION_DESC = "The highest SPA version supported by software that wrote this transaction group."

MMP_DESC = "Multi-Modifier Protection (MMP) is a feature that prevents the user from importing/opening the same pool on two different \
hosts at the same time. MMP operates by making frequent visible changes on disk. The fields frequently updated are the timestamp and \
MMP delay fields in uberblocks. The host trying to import a pool that is currently in use can detect those changes and abort the import."

MMP_MAGIC_DESC = " If this field is set to 0xa11cea11 (all-see-all), then the MMP-related fields (MMP delay and MMP config) are valid.\
\n\n" + MMP_DESC
MMP_DELAY_DESC = "The decaying average of the amount of time between two successive MMP writes, in nanoseconds, or zero is MMP is \
disabled.\n\n" + MMP_DESC
MMP_CONFIG_FAIL_INT_DESC = "If this many intervals pass without a successful MMP write, the pool gets suspended.\n\n" + MMP_DESC
MMP_CONFIG_SEQ_DESC = "If two uberblocks have the same timestamp, the one with the higher sequence number is newer.\n\n" + MMP_DESC
MMP_CONFIG_INT_DESC = "The frequency with which MMP writes are issued, in milliseconds.\n\n" + MMP_DESC

CHECKPOINT_TXG_DESC = "If this uberblock is a checkpoint, holds the value of the txg field of this uberblock at the time it was \
checkpointed. If it's not a checkpoint, this field is zero."

def check_magic(magic):
    print(magic)
    print(str(magic))
    return magic==MAGIC_BIG_ENDIAN

@bitfield(order=Inherit)
class MmpConfig:
    fail_interval          : 16
    seq                    : 16
    interval               : 24
    _                      : 5
    fail_interval_is_valid : 1
    seq_is_valid           : 1
    interval_is_valid      : 1

    def _get_source_ranges(self, source_id, offset, endian):
        if endian:
            return [
                (SourceRange(source_id, offset + 6, 2),),
                (SourceRange(source_id, offset + 4, 2),),
                (SourceRange(source_id, offset + 1, 3),),
                (SourceRange(source_id, offset, 1),),
                (SourceRange(source_id, offset, 1),),
                (SourceRange(source_id, offset, 1),),
            ]
        return [
            (SourceRange(source_id, offset, 2),),
            (SourceRange(source_id, offset + 2, 2),),
            (SourceRange(source_id, offset + 4, 3),),
            (SourceRange(source_id, offset + 7, 1),),
            (SourceRange(source_id, offset + 7, 1),),
            (SourceRange(source_id, offset + 7, 1),),
        ]

    def _get_fields(self, source_id, offset, endian):
        source_ranges = self._get_source_ranges(source_id, offset, endian)
        return (
            Field("MMP config: fail interval", self.fail_interval, MMP_CONFIG_FAIL_INT_DESC, source_ranges[0]),
            Field("MMP config: sequence number", self.seq, MMP_CONFIG_SEQ_DESC, source_ranges[1]),
            Field("MMP config: interval", self.interval, MMP_CONFIG_INT_DESC, source_ranges[2]),
            Field("MMP config: fail interval is valid", self.fail_interval_is_valid, "", source_ranges[3]),
            Field("MMP config: sequence number is valid", self.seq_is_valid, "", source_ranges[4]),
            Field("MMP config: interval is valid", self.interval_is_valid, "", source_ranges[5]),
        )

@struct(order=Dynamic, align_to=AlignTo(0x400, strict=False))
class Uberblock:
    magic             : Bytes(8)
    endian            : Computed(this.magic==MAGIC_LITTLE_ENDIAN)
    wrong_endian      : Computed(this.magic!=MAGIC_LITTLE_ENDIAN)
    version           : DynByteOrder(key=this.endian) + uint64
    txg               : DynByteOrder(key=this.endian) + uint64
    guid_sum          : DynByteOrder(key=this.endian) + uint64
    timestamp         : DynByteOrder(key=this.endian) + uint64
    rootbp            : DynByteOrder(key=this.endian) + BlkPtr
    software_version  : DynByteOrder(key=this.endian) + uint64
    mmp_magic         : DynByteOrder(key=this.endian) + uint64
    mmp_delay         : DynByteOrder(key=this.endian) + uint64
    mmp_config        : DynByteOrder(key=this.endian) + MmpConfig
    checkpoint_txg    : DynByteOrder(key=this.endian) + uint64
    raidz_reflow_info : DynByteOrder(key=this.endian) + uint64

    def _get_fields(self, source_id, offset, endian):
        magic_as_int = int.from_bytes(self.magic, byteorder="little" if self.endian else "little")
        return (
            Field("magic", format_int64_hex(magic_as_int), MAGIC_DESC, (SourceRange(source_id, offset, 8),)),
            Field("version", self.version, VERSION_DESC, (SourceRange(source_id, offset + 8, 8),)),
            Field("txg", self.txg, TXG_DESC, (SourceRange(source_id, offset + 16, 8),)),
            Field("guid sum", self.guid_sum, GUID_SUM_DESC, (SourceRange(source_id, offset + 24, 8),)),
            Field("timestamp", display_timestamp(self.timestamp), TIMESTAMP_DESC, (SourceRange(source_id, offset + 32, 8),)),
            Field("software version", self.software_version, SOFTWARE_VERSION_DESC, (SourceRange(source_id, offset + 168, 8),)),
            Field("MMP magic", format_int64_hex(self.mmp_magic), MMP_MAGIC_DESC, (SourceRange(source_id, offset + 176, 8),)),
            Field("MMP delay", self.mmp_delay, MMP_DELAY_DESC, (SourceRange(source_id, offset + 184, 8),)),
        ) + self.mmp_config._get_fields(source_id, offset + 192, endian) + (
            Field("checkpoint txg", self.checkpoint_txg, CHECKPOINT_TXG_DESC, (SourceRange(source_id, offset + 200, 8),)),
            Field("raidz reflow info", self.raidz_reflow_info, "", (SourceRange(source_id, offset + 208, 8),)),
        )

class UberblockStruct(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "Uberblock"
        self.kind = "uberblock"
        self.name = f"Uberblock {key}"
        self.key = f"uberblock{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address.set_endian(self.instance.endian)
        self.fields = self.instance._get_fields(self.address.source_id, self.address.offset, self.address.endian)
        self.children = [
            BlockPointer(
                self.instance.rootbp,
                (self.address + 40).set_length(128),
                0,
                None,
            ),
        ]
