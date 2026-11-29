from fs_inspector.core.models import Field, Link, Node, NodeRef, SourceRange
from fs_inspector.core.plugin_api import LinkPage

class ValueWithOffset:
    def __init__(self, value, offset):
        self.value = value
        self.offset = offset

class NVPair:
    def __init__(
        self,
        enc_size,
        dec_size,
        name,
        data_type,
        n_elem,
        data,
    ):
        self.enc_size = enc_size
        self.dec_size = dec_size
        self.name = name
        self.data_type = data_type
        self.n_elem = n_elem
        self.data = data

    def _get_self_node(self, ref, source_id, offset):
        return Node(
            ref,
            self.name.value,
            "nvpair",
            (
                Field(
                    "encoded size",
                    self.enc_size.value,
                    "",
                    (SourceRange(source_id, offset + self.enc_size.offset, self.dec_size.offset - self.enc_size.offset),)
                ),
                Field(
                    "decoded size",
                    self.dec_size.value,
                    "",
                    (SourceRange(source_id, offset + self.dec_size.offset, self.name.offset - self.dec_size.offset),)
                ),
                Field(
                    "name",
                    self.name.value,
                    "",
                    (SourceRange(source_id, offset + self.name.offset, self.data_type.offset - self.name.offset),)
                ),
                Field(
                    "data type",
                    self.data_type.value,
                    "",
                    (SourceRange(source_id, offset + self.data_type.offset, self.n_elem.offset - self.data_type.offset),)
                ),
                Field(
                    "number of elements",
                    self.n_elem.value,
                    "",
                    (SourceRange(source_id, offset + self.n_elem.offset, self.data.offset - self.n_elem.offset),)
                ),
                Field(
                    "data",
                    self.data.value,
                    "",
                    (SourceRange(source_id, offset + self.data.offset, self.enc_size.value - (self.data.offset - self.enc_size.offset)),)
                ),
            ),
            (SourceRange(source_id, offset + self.enc_size.offset, self.enc_size.value),)
        )

    def get_node(self, ref, key, source_id, offset):
        if key == "":
            return self._get_self_node(ref, source_id, offset)
        # assuming data is an nvlist for now
        return self.data.value.get_node(ref, key.split(":", maxsplit=1)[1], source_id, offset) # + self.data.offset)

    def get_children(self, ref, index):
        match self.data_type.value:
            case DataType.UINT32:
                return LinkPage(())
            case DataType.UINT64:
                return LinkPage(())
            case DataType.STRING:
                return LinkPage(())
            case DataType.NVLIST:
                return LinkPage(
                    (Link(
                        f"NVList: {self.name.value}",
                        "TODO",
                        NodeRef(ref.session_id, ref.context_id, f"{ref.key}:data")
                    ),)
                )
                #return LinkPage(())
        raise NotImplementedError

    def _get_children_links(self, ref):
        match self.data_type.value:
            case DataType.BOOLEAN:
                return LinkPage(())
            case DataType.UINT32:
                return LinkPage(())
            case DataType.UINT64:
                return LinkPage(())
            case DataType.STRING:
                return LinkPage(())
            case DataType.NVLIST:
                return LinkPage((
                    Link(
                        f"NVList: {self.name.value}",
                        "TODO",
                        NodeRef(ref.session_id, ref.context_id, f"{ref.key}data:")
                    ),
                ))

    def list_links(self, ref, key):
        if key == "":
            return self._get_children_links(ref)
        # assuming data is an nvlist for now
        return self.data.value.list_links(ref, key.split(":", maxsplit=1)[1])


class NVList:
    def __init__(
        self,
        nvl_version,
        nvl_nvflag,
        nvpairs,
        size
    ):
        self.nvl_version = nvl_version
        self.nvl_nvflag = nvl_nvflag
        self.nvpairs = nvpairs
        self._size = size

    def _get_self_node(self, ref, source_id, offset):
        return Node(
            ref,
            "Name/value list",
            "nvlist",
            (
                Field("nvl_version", self.nvl_version.value, "", (SourceRange(source_id, offset, 4),)),
                Field("nvl_nvflag", self.nvl_nvflag.value, "", (SourceRange(source_id, offset + 4, 4),)),
            ),
            (SourceRange(source_id, offset, self._size),)
        )

    def get_node(self, ref, key, source_id, offset):
        if key == "":
            return self._get_self_node(ref, source_id, offset)
        key_split = key.split(":", maxsplit=1)
        index = int(key_split[0])
        nvpair = self.nvpairs[index]
        return nvpair.value.get_node(ref, key_split[1], source_id, offset) # + nvpair.offset)

    def _get_children_links(self, ref):
        return LinkPage([
            Link(
                self.nvpairs[i].value.name.value,
                "TODO",
                NodeRef(ref.session_id, ref.context_id, f"{ref.key}{i}:"),
                data_type_can_has_links(self.nvpairs[i].value.data_type.value)
            )
            for i in range(len(self.nvpairs))
        ])

    def list_links(self, ref, key):
        if key == "":
            return self._get_children_links(ref)
        key_split = key.split(":", maxsplit=1)
        index = int(key_split[0])
        return self.nvpairs[index].value.list_links(ref, key_split[1])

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

def data_type_can_has_links(data_type):
    match data_type:
        case DataType.BOOLEAN:
            return False
        case DataType.UINT32:
            return False
        case DataType.UINT64:
            return False
        case DataType.STRING:
            return False
        case DataType.NVLIST:
            return None
        case _:
            raise NotImplementedError

def align(length, alignment=4):
    if length % alignment == 0:
        return length
    return length - length % alignment + alignment

class NVListDecoder:
    def __init__(self, data, init_offset=0):
        self._data = data
        self._offset = init_offset

    def _read_integer(self, length, signed):
        data = int.from_bytes(
            self._data[self._offset : self._offset + length],
            byteorder="big", # XDR uses big endian
            signed=signed
        )
        offset = self._offset
        self._offset += length
        return ValueWithOffset(data, offset)

    def _read_string(self):
        offset = self._offset
        length = self._read_integer(4, False).value
        data = self._data[self._offset : self._offset + length].decode()
        self._offset += align(length, 4)
        return ValueWithOffset(data, offset)

    def _read_nvpair(self):
        init_offset = self._offset
        enc_size = self._read(DataType.UINT32)
        dec_size = self._read(DataType.UINT32)
        if enc_size.value == 0 and dec_size.value == 0:
            return None
        try:
            name = self._read(DataType.STRING)
        except:
            self._offset = init_offset + enc_size.value
            return ValueWithOffset(None, init_offset)
        data_type = self._read(DataType.UINT32)
        n_elem = self._read(DataType.UINT32)
        try:
            data = self._read(data_type.value)
        except:
            res = ValueWithOffset(
                NVPair(enc_size, dec_size, name, data_type, n_elem, ValueWithOffset("Malformed data", self._offset)),
                init_offset
            )
            self._offset += init_offset + enc_size.value
            return res
        return ValueWithOffset(
            NVPair(enc_size, dec_size, name, data_type, n_elem, data),
            init_offset
        )

    def _read_nvlist(self):
        init_offset = self._offset
        nvl_version = self._read(DataType.UINT32)
        nvl_nvflag = self._read(DataType.UINT32)
        nvpairs = []
        while True:
            nvpair = self._read_nvpair()
            if nvpair == None:
                break
            nvpairs.append(nvpair)
        return ValueWithOffset(
            NVList(nvl_version, nvl_nvflag, nvpairs, self._offset - init_offset),
            init_offset
        )


    def _read(self, data_type):
        match data_type:
            case DataType.BOOLEAN:
                return ValueWithOffset(None, self._offset)
            case DataType.UINT32:
                return self._read_integer(4, False)
            case DataType.UINT64:
                return self._read_integer(8, False)
            case DataType.STRING:
                return self._read_string()
            case DataType.NVLIST:
                return self._read_nvlist()
            case _:
                raise NotImplementedError

    def decode(self):
        return self._read(DataType.NVLIST)
