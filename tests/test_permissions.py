import os
import stat

from guardsys.permissions import check_directory_permissions, classify_directory_permissions, classify_file_permissions, check_file_permissions, identify_path_type, check_special_permissions

def test_normal_permissions_return_pass(tmp_path):
    path = tmp_path / "normal"

    path.mkdir()
    os.chmod(path, 0o755)

    assert classify_directory_permissions(path) == "PASS"

def test_group_write_without_sticky_bit_returns_warn(tmp_path):
    path = tmp_path / "group_write"

    path.mkdir()
    os.chmod(path, 0o775)

    assert classify_directory_permissions(path) == "WARN"

def test_other_write_with_sticky_bit_returns_pass(tmp_path):
    path = tmp_path / "shared"

    path.mkdir()
    os.chmod(path, 0o1777)

    assert classify_directory_permissions(path) == "PASS"

def test_nonexistent_directory_returns_unknown(tmp_path):
    path = tmp_path / "doesnt_exist"

    assert classify_directory_permissions(path) == "UNKNOWN"

def test_nonexistent_directory_permissions_returns_unknown(tmp_path):
    path = tmp_path / "doesnt_exist"

    assert check_directory_permissions(path) == "UNKNOWN"

def test_file_path_returns_unknown(tmp_path):
    file_path = tmp_path / "regular_path"
    file_path.write_text("test")

    assert classify_directory_permissions(file_path) == "UNKNOWN"

def test_regular_file_returns_unknown(tmp_path):
    file_path = tmp_path / "regular_path"
    file_path.write_text("test")

    assert check_directory_permissions(file_path) == "UNKNOWN"
    assert classify_directory_permissions(file_path) == "UNKNOWN"

def test_normal_file_permissions_return_pass(tmp_path):
    file_path = tmp_path / "normal.txt"
    file_path.write_text("test")
    os.chmod(file_path, 0o644)

    assert classify_file_permissions(file_path) == "PASS"

def test_check_file_permissions_returns_octal(tmp_path):
    file_path = tmp_path / "normal.txt"
    file_path.write_text("test")
    os.chmod(file_path, 0o644)

    assert check_file_permissions(file_path) == "0o644"

def test_world_writable_file_returns_warn(tmp_path):
    file_path = tmp_path / "writable.txt"
    file_path.write_text("test")
    os.chmod(file_path, 0o646)

    assert classify_file_permissions(file_path) == "WARN"

def test_nonexistent_file_returns_unknown(tmp_path):
    file_path = tmp_path / "doesnt_exist.txt"

    assert classify_file_permissions(file_path) == "UNKNOWN"

def test_check_nonexistent_file_returns_unknown(tmp_path):
    file_path = tmp_path / "doesnt_exist.txt"

    assert check_file_permissions(file_path) == "UNKNOWN"

def test_directory_path_returns_unknown(tmp_path):
    directory = tmp_path / "directory"
    directory.mkdir()

    assert classify_file_permissions(directory) == "UNKNOWN"

def test_check_directory_path_returns_unknown(tmp_path):
    directory = tmp_path / "directory"
    directory.mkdir()

    assert check_file_permissions(directory) == "UNKNOWN"

def test_symbolic_link_returns_unknown(tmp_path):
    file_path = tmp_path / "original.txt"
    file_path.write_text("test")

    directory_path = tmp_path / "directory"
    directory_path.mkdir()

    file_link = tmp_path / "file_link"
    file_link.symlink_to(file_path)

    directory_link = tmp_path / "directory_link"
    directory_link.symlink_to(directory_path)

    assert classify_file_permissions(file_link) == "UNKNOWN"
    assert check_directory_permissions(directory_link) == "UNKNOWN"
    assert classify_directory_permissions(directory_link) == "UNKNOWN"
    assert check_file_permissions(file_link) == "UNKNOWN"

def test_identify_regular_file(tmp_path):
    file_path = tmp_path / "normal.txt"
    file_path.write_text("test")

    assert identify_path_type(file_path) == "REGULAR_FILE"

def test_identify_directory(tmp_path):
    directory = tmp_path / "folder"
    directory.mkdir()

    assert identify_path_type(directory) == "DIRECTORY"

def test_identify_symbolic_link(tmp_path):
    file_path = tmp_path / "original.txt"
    file_path.write_text("test")

    link_path = tmp_path / "link.txt"
    link_path.symlink_to(file_path)

    assert identify_path_type(link_path) == "SYMBOLIC_LINK"

def test_identify_broken_symbolic_link(tmp_path):
    link_path = tmp_path / "broken_link"
    link_path.symlink_to(tmp_path / "nonexistent.txt")

    assert identify_path_type(link_path) == "SYMBOLIC_LINK"

def test_identify_nonexistent_path(tmp_path):
    path = tmp_path / "nonexistent"

    assert identify_path_type(path) == "UNKNOWN"

def test_detect_suid_permission(tmp_path):
    file_path = tmp_path / "suid_file"
    file_path.write_text("test")
    os.chmod(file_path, 0o4755)

    result = check_special_permissions(file_path)

    assert result["suid"] is True
    assert result["sgid"] is False
    assert result["sticky_bit"] is False

def test_detect_sgid_permission(tmp_path):
    file_path = tmp_path / "sgid_file"
    file_path.write_text("test")
    os.chmod(file_path, 0o2755)

    result = check_special_permissions(file_path)

    assert result["suid"] is False
    assert result["sgid"] is True
    assert result["sticky_bit"] is False

def test_detect_sticky_bit_permission(tmp_path):
    directory = tmp_path / "shared"
    directory.mkdir()
    os.chmod(directory, 0o1777)

    result = check_special_permissions(directory)

    assert result["suid"] is False
    assert result["sgid"] is False
    assert result["sticky_bit"] is True

def test_no_special_permissions(tmp_path):
    file_path = tmp_path / "normal_file"
    file_path.write_text("test")
    os.chmod(file_path, 0o644)

    result = check_special_permissions(file_path)

    assert result["suid"] is False
    assert result["sgid"] is False
    assert result["sticky_bit"] is False

def test_special_permissions_on_symbolic_link_return_unknown(tmp_path):
    file_path = tmp_path / "original"
    file_path.write_text("test")

    link_path = tmp_path / "link"
    link_path.symlink_to(file_path)

    assert check_special_permissions(link_path) == "UNKNOWN"
