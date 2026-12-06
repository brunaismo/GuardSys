from guardsys.users import classify_uid_zero_accounts

def test_root_only_returns_pass():
    assert classify_uid_zero_accounts(["root"]) == "PASS"

def test_extra_uid_zero_account_returns_warn():
    assert classify_uid_zero_accounts(["root", "admin"]) == "WARN"

def test_empty_account_list_returns_unknown():
    assert classify_uid_zero_accounts([]) == "UNKNOWN"
