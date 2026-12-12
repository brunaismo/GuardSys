import os
import stat

def identify_path_type(path):
    try:
        permissions = os.lstat(path).st_mode
    except OSError:
        return "UNKNOWN"

    if stat.S_ISLNK(permissions):
        return "SYMBOLIC_LINK"

    if stat.S_ISDIR(permissions):
        return "DIRECTORY"

    if stat.S_ISREG(permissions):
        return "REGULAR_FILE"

    return "OTHER"

def check_directory_permissions(path):
    if identify_path_type(path) != "DIRECTORY":
        return "UNKNOWN"

    permissions = os.lstat(path).st_mode
    permission_bits = stat.S_IMODE(permissions)

    return oct(permission_bits)

def classify_directory_permissions(path):
    if identify_path_type(path) != "DIRECTORY":
        return "UNKNOWN"

    permissions = os.lstat(path).st_mode
    permission_bits = stat.S_IMODE(permissions)

    writable_permissions = stat.S_IWGRP | stat.S_IWOTH

    if permission_bits & writable_permissions:
        if permission_bits & stat.S_ISVTX:
            return "PASS"

        return "WARN"

    return "PASS"

def check_file_permissions(path):
    if identify_path_type(path) != "REGULAR_FILE":
        return "UNKNOWN"

    permissions = os.lstat(path).st_mode
    permission_bits = stat.S_IMODE(permissions)

    return oct(permission_bits)

def classify_file_permissions(path):
    if identify_path_type(path) != "REGULAR_FILE":
        return "UNKNOWN"

    permissions = os.lstat(path).st_mode
    permission_bits = stat.S_IMODE(permissions)

    if permission_bits & stat.S_IWOTH:
        return "WARN"

    return "PASS"

def check_special_permissions(path):
    try:
        permissions = os.lstat(path).st_mode
    except OSError:
        return "UNKNOWN"

    if not (stat.S_ISREG(permissions) or stat.S_ISDIR(permissions)):
        return "UNKNOWN"

    return {
        "suid": bool(permissions & stat.S_ISUID),
        "sgid": bool(permissions & stat.S_ISGID),
        "sticky_bit": bool(permissions & stat.S_ISVTX),
    }
