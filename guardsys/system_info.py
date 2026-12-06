import platform
import socket

def collect_system_info():
    os_info = platform.freedesktop_os_release()

    system_info = {
        "distribution":
            os_info.get("PRETTY_NAME", "Unknown"),
            "kernel": platform.release(),
            "architecture": platform.machine(),
            "hostname": socket.gethostname(),
        }

    return system_info
