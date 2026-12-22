from datetime import datetime

def display_timestamp(timestamp):
    return datetime.utcfromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S')

def format_bytes_hex(data):
    if isinstance(data, bytes):
        return data.hex(" ", 4)
    return data

def format_int64_hex(data):
    return "0x" + data.to_bytes(8).hex()

def format_int32_hex(data):
    return "0x" + data.to_bytes(4).hex()
