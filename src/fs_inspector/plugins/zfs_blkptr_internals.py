from caterpillar.py import *
import lz4.block

from fs_inspector.core.models import Field, Node, SourceRange
from fs_inspector.core.plugin_api import LinkPage

@bitfield(order=Dynamic)
class AsizeAndVdev:
    _       : 8
    vdev    : 24
    _1      : 8
    asize   : 24
    is_zero : Computed(this.vdev == 0 and this.asize == 0)

@bitfield(order=Dynamic)
class OffsetAndGang:
    gang    : 1
    offset  : 63
    is_zero : Computed(this.gang == 0 and this.offset == 0)

@bitfield(order=Dynamic)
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

    #def _get_source_ranges(self, source_id, offset, endian):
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

    #def get_fields(self, source_id, offset, endian):
    def get_fields(self, address):
        #source_ranges = self._get_source_ranges(source_id, offset, endian)
        source_ranges = self._get_source_ranges(address)
        return [
            Field("byte order", self.byteorder, "", source_ranges[0]),
            Field("dedup", self.dedup, "", source_ranges[1]),
            Field("encrypted", self.encrypted, "", source_ranges[2]),
            Field("level of indirection", self.level, "", source_ranges[3]),
            Field("DMU object type", self.type, "", source_ranges[4]),
            Field("checksum function", self.checksum, "", source_ranges[5]),
            Field("is embedded", self.embedded, "", source_ranges[6]),
            Field("compress", self.compress, "", source_ranges[7]),
            Field("physical size", self.psize, "", source_ranges[8]),
            Field("logical size", self.lsize, "", source_ranges[9]),
        ]

@bitfield(order=Dynamic)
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

    #def _get_source_ranges(self, source_id, offset, endian):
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

    #def get_fields(self, source_id, offset, endian):
    def get_fields(self, address):
        #source_ranges = self._get_source_ranges(source_id, offset, endian)
        source_ranges = self._get_source_ranges(address)
        return [
            Field("byte order", self.byteorder, "", source_ranges[0]),
            Field("dedup", self.dedup, "", source_ranges[1]),
            Field("encrypted", self.encrypted, "", source_ranges[2]),
            Field("level of indirection", self.level, "", source_ranges[3]),
            Field("DMU object type", self.type, "", source_ranges[4]),
            Field("checksum function", self.checksum, "", source_ranges[5]),
            Field("is embedded", self.embedded, "", source_ranges[6]),
            Field("compress", self.compress, "", source_ranges[7]),
            Field("physical size", self.psize, "", source_ranges[8]),
            Field("logical size", self.lsize, "", source_ranges[9]),
        ]

@bitfield(order=Dynamic)
class BlkPtrProps2:
    rewrite : 1
    _       : 63

    #def _get_source_range(self, source_id, offset, endian):
    def _get_source_ranges(self, address):
        if address.length == 0:
            return ()
        if address.endian:
            return (SourceRange(address.source_id, address.offset + 7, 1),)
        else:
            return (SourceRange(address.source_id, address.offset, 1),)

    #def get_fields(self, source_id, offset, endian):
    def get_fields(self, address):
        #source_ranges = self._get_source_ranges(source_id, offset, endian)
        source_ranges = self._get_source_ranges(address)
        return [
            Field("rewrite", self.rewrite, "", source_ranges)
        ]

@struct(order=Dynamic)
class DVA:
    word1   : AsizeAndVdev
    word2   : OffsetAndGang
    is_zero : Computed(this.word1.is_zero and this.word2.is_zero)

    #def _get_source_ranges(self, source_id, offset, endian):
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

    #def get_fields(self, source_id, offset, endian, index):
    def get_fields(self, address, index):
        #source_ranges = self._get_source_ranges(source_id, offset, endian)
        source_ranges = self._get_source_ranges(address)
        return [
            Field("vdev " + index, self.word1.vdev, "", source_ranges[0]),
            Field("allocated size " + index, self.word1.asize, "", source_ranges[1]),
            Field("gang " + index, self.word2.gang, "", source_ranges[2]),
            Field("offset " + index, self.word2.offset, "", source_ranges[3]),
        ]

@struct(order=Dynamic)
class BlockPointerDefault:
    dvas: DVA[3]
    props: BlkPtrProps
    props2: BlkPtrProps2
    _: uint64
    physical_birth_txg: uint64
    logical_birth_txg: uint64
    fill_count: uint64
    checksum: Bytes(32)

    #def _get_fields(self, source_id, offset, endian):
    def _get_fields(self, address):
        fields_dva1 = self.dvas[0].get_fields(address, "1")
        fields_dva2 = self.dvas[1].get_fields(address + 16, "2")
        fields_dva3 = self.dvas[2].get_fields(address + 32, "3")
        fields_props = self.props.get_fields(address + 48)
        fields_props2 = self.props2.get_fields(address + 56)
        return tuple(fields_dva1 + fields_dva2 + fields_dva3 + fields_props + fields_props2 + [
            Field("physical birth txg", self.physical_birth_txg, "", (SourceRange(address.source_id, address.offset + 72, 8),) if address.length > 0 else ()),
            Field("logical birth txg", self.logical_birth_txg, "", (SourceRange(address.source_id, address.offset + 80, 8),) if address.length > 0 else ()),
            Field("fill count", self.fill_count, "", (SourceRange(address.source_id, address.offset + 88, 8),) if address.length > 0 else ()),
            Field("checksum", self.checksum, "", (SourceRange(address.source_id, address.offset + 96, 32),) if address.length > 0 else ()),
        ])

# Block pointer of an encrypted block
@struct(order=Dynamic)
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
    #def _get_fields(self, source_id, offset, endian):
    def _get_fields(self, address):
        raise NotImplementedError

    # TODO
    def get_children(self):
        raise NotImplementedError

# Block pointer that contains embedded data
@struct(order=Dynamic)
class BlockPointerEmbedded:
    payload1 : Bytes(48)
    props : BlkPtrPropsEmbedded
    payload2 : Bytes(24)
    logical_birth_txg : uint64
    payload3 : Bytes(40)

    def _get_payload(self):
        return self.payload1 + self.payload2 + self.payload3

    #def _get_fields(self, source_id, offset, endian):
    def _get_fields(self, address):
        #fields_props = self.props.get_fields(source_id, offset + 48, endian)
        fields_props = self.props.get_fields(address + 48)
        return tuple(fields_props + [
            Field("logical birth txg", self.logical_birth_txg, "", ()),
            Field("payload", self._get_payload(), "", ()),
        ])
