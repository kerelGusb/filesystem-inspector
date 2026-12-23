def align(x, y):
    return x // y * y

def path_to_objnum(own_path, objnum):
    own_path_split = own_path.rsplit("objset", maxsplit=1)
    n_levels = own_path_split[1].split("dnode_arr", maxsplit=1)[0].count("bp")
    path = own_path_split[0] + "objset" + own_path_split[1].split(":", maxsplit=1)[0] + ":dnodemeta:"
    for level in range(n_levels - 1, 0, -1):
        path = path + f"bp{align(objnum, 32 * pow(1024, level))}:indirectDVA0:"
    path = path + f"bp{align(objnum, 32)}:dnode_arrDVA0:dnode{objnum}:"
    return path