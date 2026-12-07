
import os
import stat


def check_directory_permissions(path):
    try:
        permissions = os.lstat(path).st_mode
    except OSError:
        return "UNKNOWN"

    if not stat.S_ISDIR(permissions):
        return "UNKNOWN"

    permission_bits = stat.S_IMODE(permissions)

    return oct(permission_bits)


def classify_directory_permissions(path):
    try:
        permissions = os.lstat(path).st_mode
    except OSError:
        return "UNKNOWN"

    if not stat.S_ISDIR(permissions):
        return "UNKNOWN"

    permission_bits = stat.S_IMODE(permissions)

    writable_permissions = stat.S_IWGRP | stat.S_IWOTH

    if permission_bits & writable_permissions:
        if permission_bits & stat.S_ISVTX:
            return "PASS"

        return "WARN"

    return "PASS"

def check_file_permissions(path):
    try:
        permissions = os.lstat(path).st_mode
    except OSError:
        return "UNKNOWN"

    if not stat.S_ISREG(permissions):
        return "UNKNOWN"

    permission_bits = stat.S_IMODE(permissions)
    return oct(permission_bits)

def classify_file_permissions(path):
    try:
        permissions = os.lstat(path).st_mode
    except OSError:
        return "UNKNOWN"

    if not stat.S_ISREG(permissions):
        return "UNKNOWN"

    permission_bits = stat.S_IMODE(permissions)

    if permission_bits & stat.S_IWOTH:
        return "WARN"

    return "PASS"

