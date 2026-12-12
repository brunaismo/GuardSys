COLORS = {
    "PASS": "\033[32m",
    "WARN": "\033[33m",
    "UNKNOWN": "\033[90m",
}

RESET = "\033[0m"

def color_status(status):
    color = COLORS.get(status)

    if color is None:
        return status

    return f"{color}{status}{RESET}"
