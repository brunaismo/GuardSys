from guardsys.system_info import collect_system_info
from guardsys.users import find_uid_zero_accounts, classify_uid_zero_accounts

def main():
    info = collect_system_info()
    uid_zero_accounts = find_uid_zero_accounts()
    uid_status = classify_uid_zero_accounts(uid_zero_accounts)

    print()
    print("GUARDSYS - Security Auditor")
    print()
    print("------------------")
    print()
    print("SYSTEM INFORMATION")
    print()
    print(f"Distribution: {info['distribution']}")
    print(f"Kernel: {info['kernel']}")
    print(f"Architecture: {info['architecture']}")
    print(f"Hostname: {info['hostname']}")
    print("------------------")
    print()
    print("USER SECURITY AUDIT")
    print(f"Accounts with UID 0: {uid_zero_accounts}")
    print(f"Status: {uid_status}")

if __name__ == "__main__": main()
