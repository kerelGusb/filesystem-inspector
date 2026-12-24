def level_to_range_length(level):
    return 32 * pow(1024, level - 1)

def path_to_objnum(own_path, objnum):
    own_path_split = own_path.rsplit("objset", maxsplit=1)
    n_levels = own_path_split[1].split("dnode_arr", maxsplit=1)[0].count("bp")
    path = own_path_split[0] + "objset" + own_path_split[1].split(":", maxsplit=1)[0] + ":dnodemeta:"
    for level in range(n_levels, 1, -1):
        path = path + f"bp{objnum // level_to_range_length(level)}:indirectDVA0:"
    path = path + f"bp{objnum // 32}:dnode_arrDVA0:dnode{objnum}:"
    return path

class ObjnumRange:
    def __init__(self, start, length):
        self.start = start
        self.length = length

    def subrange(self, index, n_subranges):
        length = self.length // n_subranges
        return ObjnumRange(self.start + index * length, length)

    def print(self):
        if self.length > 1:
            return f"{self.start}-{self.start + self.length}"
        return f"{self.start}"

def objnum_range_by_level(index, level):
    length = level_to_range_length(level)
    return ObjnumRange(index * length, length)
