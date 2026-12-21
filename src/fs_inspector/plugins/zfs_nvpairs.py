from caterpillar.py import *
from caterpillar.shortcuts import lenof

from fs_inspector.core.models import Field, Link, Node, NodeRef, SourceRange
from fs_inspector.plugins.zfs_struct_interface import Address, ZfsStruct

class DataType:
    DONTCARE      = -1
    UNKNOWN       =  0
    BOOLEAN       =  1
    BYTE          =  2
    INT16         =  3
    UINT16        =  4
    INT32         =  5
    UINT32        =  6
    INT64         =  7
    UINT64        =  8
    STRING        =  9
    BYTE_ARRAY    = 10
    INT16_ARRAY   = 11
    UINT16_ARRAY  = 12
    INT32_ARRAY   = 13
    UINT32_ARRAY  = 14
    INT64_ARRAY   = 15
    UINT64_ARRAY  = 16
    STRING_ARRAY  = 17
    HRTIME        = 18
    NVLIST        = 19
    NVLIST_ARRAY  = 20
    BOOLEAN_VALUE = 21
    INT8          = 22
    UINT8         = 23
    BOOLEAN_ARRAY = 24
    INT8_ARRAY    = 25
    UINT8_ARRAY   = 26
    DOUBLE        = 27

def bytes_as_type(raw_data, type):
    match type:
        case DataType.DONTCARE:
            return raw_data
        case DataType.UNKNOWN:
            return raw_data
        case DataType.BOOLEAN:
            return raw_data
        case DataType.BYTE:
            return raw_data
        case DataType.INT16:
            return int.from_bytes(raw_data, byteorder="big", signed=True)
        case DataType.UINT16:
            return int.from_bytes(raw_data, byteorder="big", signed=False)
        case DataType.INT32:
            return int.from_bytes(raw_data, byteorder="big", signed=True)
        case DataType.UINT32:
            return int.from_bytes(raw_data, byteorder="big", signed=False)
        case DataType.INT64:
            return int.from_bytes(raw_data, byteorder="big", signed=True)
        case DataType.UINT64:
            return int.from_bytes(raw_data, byteorder="big", signed=False)
        case DataType.STRING:
            return raw_data[4:].decode()
        case DataType.BYTE_ARRAY:
            return raw_data
        case DataType.INT16_ARRAY:
            return raw_data
        case DataType.UINT16_ARRAY:
            return raw_data
        case DataType.INT32_ARRAY:
            return raw_data
        case DataType.UINT32_ARRAY:
            return raw_data
        case DataType.INT64_ARRAY:
            return raw_data
        case DataType.UINT64_ARRAY:
            return raw_data
        case DataType.STRING_ARRAY:
            return raw_data
        case DataType.HRTIME:
            return raw_data
        case DataType.NVLIST:
            return raw_data
        case DataType.NVLIST_ARRAY:
            return raw_data
        case DataType.BOOLEAN_VALUE:
            return raw_data
        case DataType.INT8:
            return raw_data
        case DataType.UINT8:
            return raw_data
        case DataType.BOOLEAN_ARRAY:
            return raw_data
        case DataType.INT8_ARRAY:
            return raw_data
        case DataType.UINT8_ARRAY:
            return raw_data
        case DataType.DOUBLE:
            return raw_data

def can_have_children(datatype):
    return datatype == DataType.NVLIST

def align(x):
    return (x + 3) & 0xFFFC

@struct(order=BigEndian)
class NVPair:
    enc_size  : uint32
    dec_size  : uint32
    name_len  : uint32
    name      : String(align(this.name_len))
    data_type : uint32
    n_elem    : uint32
    data      : Bytes(this.enc_size  - 12 - align(this.name_len) - 8)

@struct(order=BigEndian)
class NVList:
    nvl_version : uint32
    nvl_nvflag    : uint32
    nvpairs : NVPair[...]

@struct(order=BigEndian)
class PackedNVList:
    enc_method_and_host_endian : Bytes(4)
    nvlist                     : NVList

class NVPair2(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "Name/value pair"
        self.kind = "nvpair"
        self.name = f"Name/value pair {key}"
        self.key = f"nvpair{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        name_len = align(self.instance.name_len)
        source_ranges = [()] * 7 if address.compressed else [
            (SourceRange(address.source_id, address.offset, 4),),
            (SourceRange(address.source_id, address.offset + 4, 4),),
            (SourceRange(address.source_id, address.offset + 8, 4),),
            (SourceRange(address.source_id, address.offset + 12, name_len),),
            (SourceRange(address.source_id, address.offset + 12 + name_len, 4),),
            (SourceRange(address.source_id, address.offset + 16 + name_len, 4),),
            (SourceRange(address.source_id, address.offset + 20 + name_len, self.instance.enc_size - 20 - name_len),),
        ]
        self.fields = (
            Field("encoded size", self.instance.enc_size, "", source_ranges[0]),
            Field("decoded size", self.instance.dec_size, "", source_ranges[1]),
            Field("name length", self.instance.name_len, "", source_ranges[2]),
            Field("name", self.instance.name, "", source_ranges[3]),
            Field("data type", self.instance.data_type, "", source_ranges[4]),
            Field("number of elements", self.instance.n_elem, "", source_ranges[5]),
            Field("data", bytes_as_type(self.instance.data, self.instance.data_type), "", source_ranges[6]),
        )
        if self.instance.data_type == DataType.NVLIST:
            #hdr_len = 12 + align(self.instance.name_len) + 8
            self.children = [
                NVList2(unpack(NVList, self.instance.data), (address + 20 + name_len).set_length(self.instance.enc_size - 20 - name_len).child(), "")
            ]
        else:
            self.children = []

class NVList2(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "Name/value list"
        self.kind = "nvlist"
        self.name = f"Name/value list {key}"
        self.key = f"nvlist{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        source_ranges = [(), ()] if address.compressed else [
            (SourceRange(address.source_id, address.offset, 4),),
            (SourceRange(address.source_id, address.offset + 4, 4),),
        ]
        self.fields = (
            Field("version", self.instance.nvl_version, "", source_ranges[0]),
            Field("flag", self.instance.nvl_nvflag, "", source_ranges[1]),
        )
        self.children = []
        offset = 8
        for index in range(len(self.instance.nvpairs)):
            enc_size = self.instance.nvpairs[index].enc_size
            self.children.append(
                NVPair2(self.instance.nvpairs[index], (address + offset).set_length(enc_size).child(), index)
            )
            offset += enc_size

class PackedNVList2(ZfsStruct):
    def __init__(self, instance, address, key):
        self.title = "Name/value list"
        self.kind = "packed_nvlist"
        self.name = f"Name/value list {key}"
        self.key = f"packed_nvlist{key}"
        self.relation = "TODO: relation"
        self.hasLinks = None
        self.instance = instance
        self.address = address
        self.nvlist = NVList2(self.instance.nvlist, (address + 4).set_length(address.length - 4), "")
        source_range = () if address.compressed else (SourceRange(address.source_id, address.offset, 4),)
        self.fields = (
            Field("encoding method and host endian", "0x" + self.instance.enc_method_and_host_endian.hex(), "", source_range),
        ) + self.nvlist.fields
        self.children = self.nvlist.children


def decode_packed_nvlist(data, address, key):
    return PackedNVList2(unpack(PackedNVList, data), address, key)