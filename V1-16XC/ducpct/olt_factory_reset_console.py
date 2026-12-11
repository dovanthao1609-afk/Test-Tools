import re
import telnetlib
import time
from datetime import datetime

OLT_HOST = "192.168.103.254"
OLT_PORT = 5003
OLT_USERNAME = "admin"
OLT_PASSWORD = r"DZSone23456!"

LOGIN_PROMPT = re.compile(r"(?:login|username)\s*:\s*", re.IGNORECASE)
CLI_PROMPT = re.compile(r"(?m)^[^\r\n]*[>#]\s*$")
LOGIN_OR_CLI_PROMPT = re.compile(
    r"(?:login|username)\s*:\s*|^[^\r\n]*[>#]\s*$",
    re.IGNORECASE | re.MULTILINE,
)
CONFIG_MODE_PROMPT = re.compile(r"(?m)^[^\r\n]*\(config(?:-[^)]*)?\)#\s*$")
PASSWORD_PROMPT = re.compile(r"password\s*:\s*", re.IGNORECASE)
YES_NO_PROMPT = re.compile(r"\[y/n\]\s*", re.IGNORECASE)
PRIVILEGED_PROMPT = re.compile(r"(?m)^[^\r\n]*#\s*$")
CONFIG_PROMPT = re.compile(r"(?m)^[^\r\n]*\(config\)#\s*$")
MGMT_PROMPT = re.compile(r"(?m)^[^\r\n]*\(config-if\[mgmt\]\)#\s*$")
LINE_PROMPT = re.compile(r"(?m)^[^\r\n]*\(config-line\)#\s*$")


def log(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] {message}", flush=True)


def read_until_match(tn, pattern, timeout, stage):
    output = bytearray()
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        try:
            chunk = tn.read_very_eager()
        except EOFError as exc:
            raise ConnectionError(f"Console disconnected while waiting for {stage}") from exc

        if chunk:
            output.extend(chunk)
            text = output.decode(errors="replace")
            print(chunk.decode(errors="replace"), end="", flush=True)
            if "incorrect" in text.lower() or "authentication failed" in text.lower():
                raise PermissionError(f"OLT authentication failed during {stage}")
            if pattern.search(text):
                return text
        else:
            time.sleep(0.1)

    received = output.decode(errors="replace")
    raise TimeoutError(
        f"Timed out waiting for {stage}; received: {received[-300:]!r}"
    )


def send_command(tn, command, expected, stage, timeout=60):
    log(f"> {command}")
    tn.write((command + "\r\n").encode())
    return read_until_match(tn, expected, timeout, stage)


def login(tn, password, stage):
    tn.write(b"\r\n")
    output = read_until_match(
        tn,
        LOGIN_OR_CLI_PROMPT,
        60,
        f"{stage} login or CLI prompt",
    )
    login_matches = list(LOGIN_PROMPT.finditer(output))
    cli_matches = list(CLI_PROMPT.finditer(output))
    if cli_matches and (
        not login_matches or cli_matches[-1].start() > login_matches[-1].start()
    ):
        config_matches = list(CONFIG_MODE_PROMPT.finditer(output))
        if config_matches and config_matches[-1].start() == cli_matches[-1].start():
            log(f"{stage} console is in configuration mode; returning to privileged mode")
            send_command(
                tn,
                "end",
                PRIVILEGED_PROMPT,
                f"{stage} privileged prompt",
            )
        log(f"{stage} console is already logged in; skipping authentication")
        return

    tn.write((OLT_USERNAME + "\r\n").encode())
    read_until_match(tn, PASSWORD_PROMPT, 30, f"{stage} password prompt")
    tn.write((password + "\r\n").encode())
    read_until_match(tn, CLI_PROMPT, 60, f"{stage} CLI prompt")
    log(f"{stage} login successful")


def wait_for_login_after_reboot(tn, timeout=900):
    deadline = time.monotonic() + timeout
    output = bytearray()

    while time.monotonic() < deadline:
        if tn is None:
            try:
                tn = telnetlib.Telnet(
                    OLT_HOST,
                    OLT_PORT,
                    timeout=min(10, max(1, int(deadline - time.monotonic()))),
                )
                log("Reconnected to console; waiting for OLT login prompt")
                output.clear()
            except OSError:
                time.sleep(3)
                continue

        try:
            chunk = tn.read_very_eager()
        except (EOFError, OSError):
            tn.close()
            tn = None
            output.clear()
            time.sleep(3)
            continue

        if chunk:
            output.extend(chunk)
            text = output.decode(errors="replace")
            print(chunk.decode(errors="replace"), end="", flush=True)
            if LOGIN_PROMPT.search(text):
                return tn
        elif getattr(tn, "eof", False):
            tn.close()
            tn = None
            output.clear()
            time.sleep(3)
        else:
            time.sleep(0.2)

    raise TimeoutError(f"OLT did not return to a login prompt within {timeout} seconds")


def reset_and_configure():
    tn = None
    try:
        log(f"Connecting to OLT console {OLT_HOST}:{OLT_PORT}")
        tn = telnetlib.Telnet(OLT_HOST, OLT_PORT, timeout=15)
        login(tn, OLT_PASSWORD, "Initial")

        send_command(tn, "enable", PRIVILEGED_PROMPT, "enable prompt")
        log("> restore factory-defaults")
        tn.write(b"restore factory-defaults\r\n")
        read_until_match(tn, YES_NO_PROMPT, 60, "factory-default confirmation")
        tn.write(b"y\r\n")
        read_until_match(
            tn,
            PRIVILEGED_PROMPT,
            120,
            "factory-default completion",
        )

        log("> reload")
        tn.write(b"reload\r\n")
        read_until_match(tn, YES_NO_PROMPT, 60, "reload confirmation")
        tn.write(b"y\r\n")
        log("Reload accepted; waiting for the OLT to boot")

        tn = wait_for_login_after_reboot(tn)
        log("OLT booted; waiting 30 seconds before post-reset login")
        time.sleep(30)
        login(tn, OLT_PASSWORD, "Post-reset")

        send_command(tn, "enable", PRIVILEGED_PROMPT, "enable prompt")
        send_command(tn, "configure terminal", CONFIG_PROMPT, "configuration prompt")
        send_command(tn, "interface mgmt", MGMT_PROMPT, "management interface prompt")
        send_command(
            tn,
            "ip address 192.168.100.247/22",
            MGMT_PROMPT,
            "management IP configuration",
        )
        send_command(tn, "exit", CONFIG_PROMPT, "configuration prompt")

        log("> service netconf")
        tn.write(b"service netconf\r\n")
        read_until_match(tn, YES_NO_PROMPT, 60, "NETCONF confirmation")
        tn.write(b"y\r\n")
        read_until_match(tn, CONFIG_PROMPT, 180, "NETCONF service completion")

        send_command(tn, "service ssh", CONFIG_PROMPT, "SSH service completion", 300)
        send_command(tn, "service telnet", CONFIG_PROMPT, "Telnet service completion", 120)
        send_command(tn, "ip route default 192.168.100.254", CONFIG_PROMPT, "default route")
        send_command(tn, "line vty 0 871", LINE_PROMPT, "VTY line prompt")
        send_command(tn, "exec-timeout 0", LINE_PROMPT, "VTY exec timeout")
        send_command(tn, "exit", CONFIG_PROMPT, "configuration prompt")
        send_command(tn, "line console 0", LINE_PROMPT, "console line prompt")
        send_command(tn, "exec-timeout 0", LINE_PROMPT, "console exec timeout")
        send_command(tn, "exit", CONFIG_PROMPT, "configuration prompt")
        send_command(tn, "do write", CONFIG_PROMPT, "configuration save", 180)
        log("OLT reset, configuration, and save completed successfully.")
    finally:
        if tn is not None:
            tn.close()


if __name__ == "__main__":
    try:
        reset_and_configure()
    except Exception as exc:
        log(f"FAILED: {exc}")
        raise
