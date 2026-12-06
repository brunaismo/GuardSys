import pwd


def find_uid_zero_accounts():
    uid_zero_accounts = []

    for user in pwd.getpwall():
        if user.pw_uid == 0:
            uid_zero_accounts.append(user.pw_name)

    return uid_zero_accounts

def classify_uid_zero_accounts(accounts):
        if accounts == ["root"]:
            return "PASS"

        if accounts:
            return "WARN"

        return "UNKNOWN"
