class DMUObjectType:
    DMU_OT_NONE                 = 0
    # general:
    DMU_OT_OBJECT_DIRECTORY     = 1 # ZAP
    DMU_OT_OBJECT_ARRAY         = 2 # UINT64
    DMU_OT_PACKED_NVLIST        = 3 # UINT8 (XDR by nvlist_pack/unpack)
    DMU_OT_PACKED_NVLIST_SIZE   = 4 # UINT64
    DMU_OT_BPOBJ                = 5 # UINT64
    DMU_OT_BPOBJ_HDR            = 6 # UINT64
    # spa:
    DMU_OT_SPACE_MAP_HEADER     = 7 # UINT64
    DMU_OT_SPACE_MAP            = 8 # UINT64
    # zil:
    DMU_OT_INTENT_LOG           = 9  # UINT64
    # dmu:
    DMU_OT_DNODE                = 10 # DNODE
    DMU_OT_OBJSET               = 11 # OBJSET
    # dsl:
    DMU_OT_DSL_DIR              = 12 # UINT64
    DMU_OT_DSL_DIR_CHILD_MAP    = 13 # ZAP
    DMU_OT_DSL_DS_SNAP_MAP      = 14 # ZAP
    DMU_OT_DSL_PROPS            = 15 # ZAP
    DMU_OT_DSL_DATASET          = 16 # UINT64
    # zpl:
    DMU_OT_ZNODE                = 17 # ZNODE
    DMU_OT_OLDACL               = 18 # Old ACL
    DMU_OT_PLAIN_FILE_CONTENTS  = 19 # UINT8
    DMU_OT_DIRECTORY_CONTENTS   = 20 # ZAP
    DMU_OT_MASTER_NODE          = 21 # ZAP
    DMU_OT_UNLINKED_SET         = 22 # ZAP
    # zvol:
    DMU_OT_ZVOL                 = 23 # UINT8
    DMU_OT_ZVOL_PROP            = 24 # ZAP
    # other; for testing only!
    DMU_OT_PLAIN_OTHER          = 25 # UINT8
    DMU_OT_UINT64_OTHER         = 26 # UINT64
    DMU_OT_ZAP_OTHER            = 27 # ZAP
    # new object types:
    DMU_OT_ERROR_LOG            = 28 # ZAP
    DMU_OT_SPA_HISTORY          = 29 # UINT8
    DMU_OT_SPA_HISTORY_OFFSETS  = 30 # spa_his_phys_t
    DMU_OT_POOL_PROPS           = 31 # ZAP
    DMU_OT_DSL_PERMS            = 32 # ZAP
    DMU_OT_ACL                  = 33 # ACL
    DMU_OT_SYSACL               = 34 # SYSACL
    DMU_OT_FUID                 = 35 # FUID table (Packed NVLIST UINT8)
    DMU_OT_FUID_SIZE            = 36 # FUID table size UINT64
    DMU_OT_NEXT_CLONES          = 37 # ZAP
    DMU_OT_SCAN_QUEUE           = 38 # ZAP
    DMU_OT_USERGROUP_USED       = 39 # ZAP
    DMU_OT_USERGROUP_QUOTA      = 41 # ZAP
    DMU_OT_USERREFS             = 42 # ZAP
    DMU_OT_DDT_ZAP              = 43 # ZAP
    DMU_OT_DDT_STATS            = 44 # ZAP
    DMU_OT_SA                   = 45 # System attr
    DMU_OT_SA_MASTER_NODE       = 47 # ZAP
    DMU_OT_SA_ATTR_REGISTRATION = 46 # ZAP
    DMU_OT_SA_ATTR_LAYOUTS      = 47 # ZAP
    DMU_OT_SCAN_XLATE           = 48 # ZAP
    DMU_OT_DEDUP                = 49 # fake dedup BP from ddt_bp_create()
    DMU_OT_DEADLIST             = 50 # ZAP
    DMU_OT_DEADLIST_HDR         = 51 # UINT64
    DMU_OT_DSL_CLONES           = 52 # ZAP
    DMU_OT_BPOBJ_SUBOBJ         = 53 # UINT64

    DMU_OT_NUMTYPES             = 54

    DMU_OTN_UINT64_METADATA     = 195
    DMU_OTN_ZAP_METADATA        = 196

def print_objtype(objtype):
    match objtype:
        case DMUObjectType.DMU_OT_NONE:
            return "None"
        case DMUObjectType.DMU_OT_OBJECT_DIRECTORY:
            return "Object directory"
        case DMUObjectType.DMU_OT_OBJECT_ARRAY:
            return "Object array"
        case DMUObjectType.DMU_OT_PACKED_NVLIST:
            return "Packed NVList"
        case DMUObjectType.DMU_OT_PACKED_NVLIST_SIZE:
            return "Packed NVList size"
        case DMUObjectType.DMU_OT_BPOBJ:
            return "Block pointer object"
        case DMUObjectType.DMU_OT_BPOBJ_HDR:
            return "Block pointer object header"
        case DMUObjectType.DMU_OT_SPACE_MAP_HEADER:
            return "Space map header"
        case DMUObjectType.DMU_OT_SPACE_MAP:
            return "Space map"
        case DMUObjectType.DMU_OT_INTENT_LOG:
            return "Intent log"
        case DMUObjectType.DMU_OT_DNODE:
            return "Dnode"
        case DMUObjectType.DMU_OT_OBJSET:
            return "Object set"
        case DMUObjectType.DMU_OT_DSL_DIR:
            return "DSL directory"
        case DMUObjectType.DMU_OT_DSL_DIR_CHILD_MAP:
            return "DSL directory child map"
        case DMUObjectType.DMU_OT_DSL_DS_SNAP_MAP:
            return "DSL dataset snap map"
        case DMUObjectType.DMU_OT_DSL_PROPS:
            return "DSL properties"
        case DMUObjectType.DMU_OT_DSL_DATASET:
            return "DSL dataset"
        case DMUObjectType.DMU_OT_ZNODE:
            return "ZNode"
        case DMUObjectType.DMU_OT_OLDACL:
            return "Old ACL"
        case DMUObjectType.DMU_OT_PLAIN_FILE_CONTENTS:
            return "Plain file contents"
        case DMUObjectType.DMU_OT_DIRECTORY_CONTENTS:
            return "Directory contents"
        case DMUObjectType.DMU_OT_MASTER_NODE:
            return "Master node"
        case DMUObjectType.DMU_OT_UNLINKED_SET:
            return "Unlinked set"
        case DMUObjectType.DMU_OT_ZVOL:
            return "ZVol"
        case DMUObjectType.DMU_OT_ZVOL_PROP:
            return "ZVol prop"
        case DMUObjectType.DMU_OT_PLAIN_OTHER:
            return "Plain other"
        case DMUObjectType.DMU_OT_UINT64_OTHER:
            return "uint64 other"
        case DMUObjectType.DMU_OT_ZAP_OTHER:
            return "ZAP other"
        case DMUObjectType.DMU_OT_ERROR_LOG:
            return "Error log"
        case DMUObjectType.DMU_OT_SPA_HISTORY:
            return "SPA history"
        case DMUObjectType.DMU_OT_SPA_HISTORY_OFFSETS:
            return "SPA history offsets"
        case DMUObjectType.DMU_OT_POOL_PROPS:
            return "Pool properties"
        case DMUObjectType.DMU_OT_DSL_PERMS:
            return "DSL perms"
        case DMUObjectType.DMU_OT_ACL:
            return "ACL"
        case DMUObjectType.DMU_OT_SYSACL:
            return "Sys ACl"
        case DMUObjectType.DMU_OT_FUID:
            return "fuid"
        case DMUObjectType.DMU_OT_FUID_SIZE:
            return "fuid size"
        case DMUObjectType.DMU_OT_NEXT_CLONES:
            return "Next clones"
        case DMUObjectType.DMU_OT_SCAN_QUEUE:
            return "Scan queue"
        case DMUObjectType.DMU_OT_USERGROUP_USED:
            return "Usergroup used"
        case DMUObjectType.DMU_OT_USERGROUP_QUOTA:
            return "Usergroup quota"
        case DMUObjectType.DMU_OT_USERREFS:
            return "Userrefs"
        case DMUObjectType.DMU_OT_DDT_ZAP:
            return "DDT ZAP"
        case DMUObjectType.DMU_OT_DDT_STATS:
            return "DDT stats"
        case DMUObjectType.DMU_OT_SA:
            return "SA"
        case DMUObjectType.DMU_OT_SA_MASTER_NODE:
            return "SA master node"
        case DMUObjectType.DMU_OT_SA_ATTR_REGISTRATION:
            return "SA attr registration"
        case DMUObjectType.DMU_OT_SA_ATTR_LAYOUTS:
            return "SA attr layouts"
        case DMUObjectType.DMU_OT_SCAN_XLATE:
            return "Scan xlate"
        case DMUObjectType.DMU_OT_DEDUP:
            return "Dedup"
        case DMUObjectType.DMU_OT_DEADLIST:
            return "Deadlist"
        case DMUObjectType.DMU_OT_DEADLIST_HDR:
            return "Deadlist HDR"
        case DMUObjectType.DMU_OT_DSL_CLONES:
            return "DSL clones"
        case DMUObjectType.DMU_OT_BPOBJ_SUBOBJ:
            return "BP object subobject"
        case DMUObjectType.DMU_OT_NUMTYPES:
            return "Numtypes"
        # TODO
        case DMUObjectType.DMU_OTN_UINT64_METADATA:
            return "uint64 metadata"
        case DMUObjectType.DMU_OTN_ZAP_METADATA:
            return "ZAP metadata"
