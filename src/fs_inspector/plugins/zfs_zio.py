class ZioChecksumFunction:
    ZIO_CHECKSUM_INHERIT     =  0
    ZIO_CHECKSUM_ON          =  1
    ZIO_CHECKSUM_OFF         =  2
    ZIO_CHECKSUM_LABEL       =  3
    ZIO_CHECKSUM_GANG_HEADER =  4
    ZIO_CHECKSUM_ZILOG       =  5
    ZIO_CHECKSUM_FLETCHER_2  =  6
    ZIO_CHECKSUM_FLETCHER_4  =  7
    ZIO_CHECKSUM_SHA256      =  8
    ZIO_CHECKSUM_ZILOG2      =  9
    ZIO_CHECKSUM_NOPARITY    = 10
    ZIO_CHECKSUM_SHA512      = 11
    ZIO_CHECKSUM_SKEIN       = 12
    ZIO_CHECKSUM_EDONR       = 13
    ZIO_CHECKSUM_BLAKE3      = 14
    ZIO_CHECKSUM_FUNCTIONS   = 15

def print_checksum_function(function):
    match function:
        case ZioChecksumFunction.ZIO_CHECKSUM_INHERIT:
            return "Inherit"
        case ZioChecksumFunction.ZIO_CHECKSUM_ON:
            return "On (currently, this means Fletcher4 algorithm will be used)"
        case ZioChecksumFunction.ZIO_CHECKSUM_OFF:
            return "Off"
        case ZioChecksumFunction.ZIO_CHECKSUM_LABEL:
            return "Label (SHA-256)"
        case ZioChecksumFunction.ZIO_CHECKSUM_GANG_HEADER:
            return "Gang header (SHA-256)"
        case ZioChecksumFunction.ZIO_CHECKSUM_ZILOG:
            return "Zilog (Fletcher2). Deprecated"
        case ZioChecksumFunction.ZIO_CHECKSUM_FLETCHER_2:
            return "Fletcher2. Deprecated"
        case ZioChecksumFunction.ZIO_CHECKSUM_FLETCHER_4:
            return "Fletcher4"
        case ZioChecksumFunction.ZIO_CHECKSUM_SHA256:
            return "SHA-256"
        case ZioChecksumFunction.ZIO_CHECKSUM_ZILOG2:
            return "Zilog 2 (Fletcher4)"
        case ZioChecksumFunction.ZIO_CHECKSUM_NOPARITY:
            return "No parity (Off)"
        case ZioChecksumFunction.ZIO_CHECKSUM_SHA512:
            return "SHA-512"
        case ZioChecksumFunction.ZIO_CHECKSUM_SKEIN:
            return "Skein"
        case ZioChecksumFunction.ZIO_CHECKSUM_EDONR:
            return "Edon-R"
        case ZioChecksumFunction.ZIO_CHECKSUM_BLAKE3:
            return "BLAKE3"
        case ZioChecksumFunction.ZIO_CHECKSUM_FUNCTIONS:
            return "Functions"

class ZioCompressFunction:
    ZIO_COMPRESS_INHERIT   =  0
    ZIO_COMPRESS_ON        =  1
    ZIO_COMPRESS_OFF       =  2
    ZIO_COMPRESS_LZJB      =  3
    ZIO_COMPRESS_EMPTY     =  4
    ZIO_COMPRESS_GZIP_1    =  5
    ZIO_COMPRESS_GZIP_2    =  6
    ZIO_COMPRESS_GZIP_3    =  7
    ZIO_COMPRESS_GZIP_4    =  8
    ZIO_COMPRESS_GZIP_5    =  9
    ZIO_COMPRESS_GZIP_6    = 10
    ZIO_COMPRESS_GZIP_7    = 11
    ZIO_COMPRESS_GZIP_8    = 12
    ZIO_COMPRESS_GZIP_9    = 13
    ZIO_COMPRESS_ZLE       = 14
    ZIO_COMPRESS_LZ4       = 15
    ZIO_COMPRESS_ZSTD      = 16
    ZIO_COMPRESS_FUNCTIONS = 17

def print_compress_function(function):
    match function:
        case ZioCompressFunction.ZIO_COMPRESS_INHERIT:
            return "Inherit"
        case ZioCompressFunction.ZIO_COMPRESS_ON:
            return "On"
        case ZioCompressFunction.ZIO_COMPRESS_OFF:
            return "Off"
        case ZioCompressFunction.ZIO_COMPRESS_LZJB:
            return "LZJB"
        case ZioCompressFunction.ZIO_COMPRESS_EMPTY:
            return "Empty"
        case ZioCompressFunction.ZIO_COMPRESS_GZIP_1:
            return "gzip-1"
        case ZioCompressFunction.ZIO_COMPRESS_GZIP_2:
            return "gzip-2"
        case ZioCompressFunction.ZIO_COMPRESS_GZIP_3:
            return "gzip-3"
        case ZioCompressFunction.ZIO_COMPRESS_GZIP_4:
            return "gzip-4"
        case ZioCompressFunction.ZIO_COMPRESS_GZIP_5:
            return "gzip-5"
        case ZioCompressFunction.ZIO_COMPRESS_GZIP_6:
            return "gzip-6"
        case ZioCompressFunction.ZIO_COMPRESS_GZIP_7:
            return "gzip-7"
        case ZioCompressFunction.ZIO_COMPRESS_GZIP_8:
            return "gzip-8"
        case ZioCompressFunction.ZIO_COMPRESS_GZIP_9:
            return "gzip-9"
        case ZioCompressFunction.ZIO_COMPRESS_ZLE:
            return "ZLE"
        case ZioCompressFunction.ZIO_COMPRESS_LZ4:
            return "LZ4"
        case ZioCompressFunction.ZIO_COMPRESS_ZSTD:
            return "zstd"
        case ZioCompressFunction.ZIO_COMPRESS_FUNCTIONS:
            return "Functions"
