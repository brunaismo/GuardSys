from guardsys.system_info import collect_system_info
from guardsys.users import find_uid_zero_accounts, classify_uid_zero_accounts
from guardsys.permissions import check_directory_permissions, classify_directory_permissions, check_file_permissions, classify_file_permissions

def main():
    info = collect_system_info()
    uid_zero_accounts = find_uid_zero_accounts()
    uid_status = classify_uid_zero_accounts(uid_zero_accounts)
    directories_to_check = ["/etc", "/tmp", "/var/tmp", "/home",]
    files_to_check = ["/etc/passwd", "/etc/shadow", "/etc/group",]

    directory_audits = []
    file_audits = []

    for directory in directories_to_check:
        permissions = check_directory_permissions(directory)
        status = classify_directory_permissions(directory)

        directory_audits.append({
            "directory": directory,
            "permissions": permissions,
            "status": status,
        })

    for file in files_to_check:
        permissions = check_file_permissions(file)
        status = classify_file_permissions(file)

        file_audits.append({
            "file": file,
            "permissions": permissions,
            "status": status,
        })

    audit_statuses = [uid_status]
    for audit in directory_audits:
        audit_statuses.append(audit["status"])

    for audit in file_audits:
        audit_statuses.append(audit["status"])

    if "WARN" in audit_statuses:
        overall_status = "WARN"
    elif "UNKNOWN" in audit_statuses:
        overall_status = "UNKNOWN"
    else:
        overall_status = "PASS"

    print()
    print("------------------------------")
    print()
    print("GUARDSYS - Security Auditor")
    print()
    print("------------------------------")
    print()
    print("SYSTEM INFORMATION")
    print()
    print(f"Distribution: {info['distribution']}")
    print(f"Kernel: {info['kernel']}")
    print(f"Architecture: {info['architecture']}")
    print(f"Hostname: {info['hostname']}")
    print()
    print("USER SECURITY AUDIT")
    print()
    print(f"Accounts with UID 0: {uid_zero_accounts}")
    print(f"Status: {uid_status}")
    print()
    print("DIRECTORY PERMISSIONS AUDIT")
    print()
    for audit in directory_audits:
        print(f"Directory:{audit['directory']}")
        print(f"Permissions:{audit['permissions']}")
        print(f"Status:{audit['status']}")
        print()
    print("FILE PERMISSIONS AUDIT")
    print()
    for audit in file_audits:
        print(f"File: {audit['file']}")
        print(f"Permissions: {audit['permissions']}")
        print(f"Status: {audit['status']}")
        print()
    print("OVERALL AUDIT SUMMARY")
    print()
    print(f"Overall status: {overall_status}")

if __name__ == "__main__": main()
