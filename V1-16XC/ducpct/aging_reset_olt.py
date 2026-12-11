
import telnetlib
import time
import re
import os
import subprocess

from ping_check import *

# ==================================================
# OLT INFO
# ==================================================
LOG_DIR = "D:/aging_log"
os.makedirs(LOG_DIR, exist_ok=True)

LOOP_COUNT = 1
TIMESTAMP    = datetime.now().strftime("%Y%m%d_%H%M%S")
LOG_FILE     = os.path.join(LOG_DIR, f"terminal_log_{TIMESTAMP}.txt")

RESULT_SUMMARY = []
OLT_HOST = "192.168.100.247"
CONSOLE_SERVER = "192.168.103.254"
OLT_PORT = 23
OLT_CONSOLE_PORT = 5003
OLT_USERNAME = "admin"
# OLT_PASSWORD = r"Zhone1234%^&"
OLT_PASSWORD = r"DZSone23456!"

ONU_KEYWORD = "onu004"
ONU_USERNAME   = "admin"
ONU_PASSWORD   = "dzsi"
DEV_PASS     = "g4GwshWN"
ZNID_AP_HOST = "192.168.100.1"
ZNID_5228XG_HOST = "192.168.9.1"
ZNID_2466GN_HOST = "192.168.1.1"

VERIFY_PPPOE = [
    "gpon0/3/23",
    "xgspon0/3/23",
]
 
VERIFY_IPV6_DHCP = [
    "gpon0/3/24",
    "xgspon0/3/24",
]
 
VERIFY_IP_DHCP = [
    "gpon0/3/21",
    "gpon0/3/22",
    "gpon0/3/24",
    "gpon0/3/25",
    "xgspon0/3/21",
    "xgspon0/3/22",
    "xgspon0/3/24",
    "xgspon0/3/25",
]
 
VERIFY_MAC = [
    "gpon0/3/21",
    "gpon0/3/22",
    "gpon0/3/23",
    "gpon0/3/24",
    "gpon0/3/25",
    "xgspon0/3/21",
    "xgspon0/3/22",
    "xgspon0/3/23",
    "xgspon0/3/24",
    "xgspon0/3/25",
]

def write_result(loop, phase, section_results):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"\n{'=' * 60}\n")
        f.write(f"LOOP {loop}  |  {phase}  |  {ts}\n")
        f.write(f"{'=' * 60}\n")

        for section_name, raw_output, check_list in section_results:
            f.write(f"\n--- {section_name} ---\n")
            f.write(raw_output.strip() + "\n")
            f.write("\n[VERIFY]\n")
            for target, status in check_list:
                f.write(f"  {status}: {target}\n")


def write_log(msg):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{ts}] {msg}\n")


def write_summary_to_log(summary_lines):
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write("\n" + "\n".join(summary_lines) + "\n")


def read_until_match(tn, pattern, timeout, stage):
    output = bytearray()
    deadline = time.monotonic() + timeout
    matcher = re.compile(pattern, re.IGNORECASE | re.MULTILINE)

    while time.monotonic() < deadline:
        chunk = tn.read_very_eager()
        if chunk:
            output.extend(chunk)
            text = output.decode(errors="ignore")
            if "incorrect" in text.lower():
                print(text)
                raise Exception("OLT login failed")
            if matcher.search(text):
                print(text)
                return text
        time.sleep(0.1)

    text = output.decode(errors="ignore")
    print(text)
    raise TimeoutError(f"Timed out waiting for OLT {stage}; received: {text[-200:]!r}")


def olt_login(tn):
    tn.write(b"\r\n")
    read_until_match(tn, r"(?:login|username)\s*:\s*", 15, "login prompt")

    tn.write((OLT_USERNAME + "\r\n").encode())
    read_until_match(tn, r"password\s*:\s*", 15, "password prompt")

    tn.write((OLT_PASSWORD + "\r\n").encode())
    read_until_match(tn, r"(?:^|\r?\n)[^\r\n]*[>#]\s*$", 30, "CLI prompt")

def send_olt_cmd(tn, cmd, wait=2):
    tn.write((cmd + "\r\n").encode())
    time.sleep(wait)
    out = tn.read_very_eager().decode(errors="ignore")
    print(out)
    return out


def open_olt_session(host, port):
    tn = telnetlib.Telnet(host, port, timeout=10)
    try:
        olt_login(tn)
    except Exception:
        tn.close()
        raise
    return tn


def open_console_session():
    return open_olt_session(CONSOLE_SERVER, OLT_CONSOLE_PORT)


def OLT_CLI(file, tn):
    time.sleep(1)
    send_olt_cmd(tn, "enable", 1)
    time.sleep(1)
    send_olt_cmd(tn, "terminal length 0", 1)
    time.sleep(1)
    with open(file, "r", encoding="utf-8") as f:
        for line in f:
            cmd = line.strip()
            if cmd and not cmd.startswith("#"):
                send_olt_cmd(tn, cmd, wait=3)


def reset_and_provision(loop):
    print("\n[STEP] Connect to OLT management telnet and restore factory defaults")
    write_log(f"[LOOP {loop}] Start factory reset via OLT_HOST:{OLT_PORT}")
    reset_session = open_olt_session(OLT_HOST, OLT_PORT)
    try:
        send_olt_cmd(reset_session, "enable", wait=3)
        send_olt_cmd(reset_session, "restore factory-defaults", wait=3)
        send_olt_cmd(reset_session, "y", wait=3)
        send_olt_cmd(reset_session, "reload", wait=3)
        send_olt_cmd(reset_session, "y", wait=3)
    finally:
        reset_session.close()

    print("[WAIT] 300s after closing the factory-reset telnet session")
    write_log(f"[LOOP {loop}] Factory-reset session closed; waiting 300 seconds before console")
    time.sleep(300)

    print("[STEP] Connect to OLT console and run DHCP relay provisioning")
    measurement_session = open_console_session()
    provision_file = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "DHCP_Relay_Transparent.txt",
    )
    try:
        OLT_CLI(provision_file, measurement_session)
    finally:
        measurement_session.close()
    write_log(f"[LOOP {loop}] DHCP relay provisioning complete")


def get_ONU_IP(PON_ID):
    tn = telnetlib.Telnet(OLT_HOST, OLT_PORT, timeout=10)
    olt_login(tn)
    time.sleep(1)
    send_olt_cmd(tn, "enable", 1)
    time.sleep(1)
    onu_dhcpip_vlan_200=send_olt_cmd(tn, f"show ip dhcp snooping binding vlan 200", wait=3)

    def parse_binding(output, ipv6=False):
        result = []
        pattern = r'^[\da-f:.]+$' if ipv6 else r'^\d+\.\d+\.\d+\.\d+$'
        for line in output.splitlines():
            if not line.strip() or line.startswith('=') or line.startswith('V') \
               or 'IP Address' in line or 'Total' in line:
                continue
            cols = [c.strip() for c in line.split('|')]
            if len(cols) >= 7:
                ip = cols[0].strip()
                subif_name = cols[6].strip()
                if PON_ID in subif_name and re.match(pattern, ip):
                    result.append(ip)
        return result

    onu_ipv4_vlan200 = parse_binding(onu_dhcpip_vlan_200, ipv6=False)
    print(f"IPv4 VLAN 200 for {PON_ID}: {onu_ipv4_vlan200}")
    return onu_ipv4_vlan200
 
def ping_ip_reachable(ip: str, count: int = 2, timeout_ms: int = 2000) -> tuple[bool, str]:
    cmd = ["ping", "-n", str(count), "-w", str(timeout_ms), ip]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        output = (result.stdout or "") + (result.stderr or "")
        reachable = (
            "reply from" in output.lower()
            or "bytes=" in output.lower()
            or "ttl=" in output.lower()
        ) and "100% loss" not in output.lower()
        return reachable, output.strip()
    except Exception as exc:
        return False, str(exc)


def olt_reboot_ont(port: str, onu_id: str = "4"):
    """Reboot chỉ ONT đang lỗi trên đúng cổng gpon/xgspon."""
    try:
        tn = telnetlib.Telnet(OLT_HOST, OLT_PORT, timeout=10)
        olt_login(tn)
        time.sleep(1)
        send_olt_cmd(tn, "enable", 1)
        time.sleep(1)
        send_olt_cmd(tn, "configure terminal", 1)
        time.sleep(1)
        send_olt_cmd(tn, f"interface {port} 0/3", 1)
        time.sleep(1)
        send_olt_cmd(tn, f"onu reset {onu_id}", 1)
        send_olt_cmd(tn, "y", 1)
        send_olt_cmd(tn, "end", 1)
        send_olt_cmd(tn, "write", 2)
        write_log(f"[OLT-REBOOT] SUCCESS - reboot ONT {onu_id} trên {port} 0/3")
        tn.close()
    except Exception as exc:
        write_log(f"[OLT-REBOOT] FAIL - reboot ONT {onu_id} trên {port} 0/3 | error={exc}")


def olt_fallback_check(label: str, onu_ip: str = "") -> str:
    """Fallback khi ONU VLAN 200 không reachable hoặc telnet VoIP thất bại.
    Tự telnet lại vào OLT và chạy lệnh check liên quan.
    """
    try:
        tn = telnetlib.Telnet(OLT_HOST, OLT_PORT, timeout=10)
        olt_login(tn)
        time.sleep(1)
        send_olt_cmd(tn, "enable", 1)
        time.sleep(1)
        send_olt_cmd(tn, "terminal length 0", 1)
        time.sleep(1)

        commands = [
            "show ip dhcp snooping binding vlan 200",
            "show mac address-table",
            "show pppoe session all",
            "show onu status",
        ]

        output_chunks = []
        for cmd in commands:
            out = send_olt_cmd(tn, cmd, wait=3)
            output_chunks.append(f"--- {cmd} ---\n{out}\n")

        final_output = "\n".join(output_chunks)
        write_log(f"[OLT-FALLBACK] {label} | ONU={onu_ip or 'N/A'}")
        write_log(final_output[:2000])
        return final_output
    except Exception as exc:
        write_log(f"[OLT-FALLBACK] FAIL | {label} | ONU={onu_ip or 'N/A'} | error={exc}")
        return ""
    finally:
        try:
            tn.close()
        except Exception:
            pass


def ping_onu(onu_ipv4_vlan200, HOSTS):
    for ip in onu_ipv4_vlan200:
        reachable, output = ping_ip_reachable(ip, count=10, timeout_ms=2000)
        if not reachable:
            write_log(f"[PING-ONU] FAIL - IP {ip} không ping được trước khi telnet. Output: {output[:300]}")
            olt_fallback_check("ONU VLAN 200 unreachable before telnet", ip)
            olt_reboot_ont("gpon", "4")
            continue

        write_log(f"[PING-ONU] PASS - IP {ip} ping được trước khi telnet")
        ping_znid_check(ip, HOSTS)


def check_targets(output, targets, label, expect_present=True):
    results  = []
    all_pass = True

    for t in targets:
        found = t in output
        if expect_present:
            ok     = found
            status = "PASS - FOUND" if ok else "FAIL - NOT FOUND"
        else:
            ok     = not found
            status = "PASS - NOT FOUND" if ok else "FAIL - STILL FOUND"

        if not ok:
            all_pass = False

        results.append((t, status))
        print(f"  [{label}] {status}: {t}")
        write_log(f"[{label}] {status}: {t}")

    return all_pass, results

def verify_provision(loop):
    tn = telnetlib.Telnet(OLT_HOST, OLT_PORT, timeout=10)
    olt_login(tn)
    time.sleep(1)
    send_olt_cmd(tn, "enable", 1)
    time.sleep(1)
    send_olt_cmd(tn, "terminal length 0", 1)
    time.sleep(1)
    send_olt_cmd(tn, f"show onu firmware version gpon 0/3 4",wait=3)
    send_olt_cmd(tn, f"show onu firmware version xgspon 0/3 4",wait=3)
    out_mac    = send_olt_cmd(tn, f"show mac address-table",wait=3)
    out_pppoe  = send_olt_cmd(tn, f"show pppoe session all",wait=3)
    out_ipv6   = send_olt_cmd(tn, f"show ipv6 dhcp snooping binding",wait=3)
    out_ipdhcp = send_olt_cmd(tn, f"show ip dhcp snooping binding ", wait=3)

    tn.close()

    print(f"\n[LOOP {loop}] === VERIFY PROVISION ===")
    write_log(f"[LOOP {loop}] === VERIFY PROVISION ===")

    ok4, res4 = check_targets(out_mac,    VERIFY_MAC,        "MAC",      expect_present=True)
    ok1, res1 = check_targets(out_pppoe,  VERIFY_PPPOE,     "PPPoE",    expect_present=True)
    ok2, res2 = check_targets(out_ipv6,   VERIFY_IPV6_DHCP, "IPv6-DHCP",expect_present=True)
    ok3, res3 = check_targets(out_ipdhcp, VERIFY_IP_DHCP,   "IP-DHCP",  expect_present=True)

    write_result(loop, "AFTER PROVISION", [
        (f"show pppoe session all ",              out_pppoe,  res1),
        (f"show ipv6 dhcp snooping binding ",     out_ipv6,   res2),
        (f"show ip dhcp snooping binding ",       out_ipdhcp, res3),
        (f"show mac address-table",              out_mac,    res4),
    ])
    return ok1 and ok2 and ok3 and ok4

HOST1 = [
    "-I eth0.v40 192.168.40.254",
    "-I eth0.v200 192.168.200.254",
    "-I ppp0.2021 10.10.10.1",
    "-I eth0.v2022 20.20.20.1",
    "-I eth0.v2211 172.16.221.254",
    "-6 2001:db8:8000::1",
    "-6 2001:db8:20::1",
]
HOST2 = [
    "-I ppp0.35 192.168.35.1",
    "-I eth0.v200 192.168.200.254",
    "-I eth0.v1234 31.1.1.254",
    "-I eth0.v30 192.168.30.254",
    "-I eth0.v1234 3031:3031::1",
]

# ==================================================
# MAIN LOOP
# ==================================================
def main():
    print(f"Starting test | Loops: {LOOP_COUNT} | ONU: {ONU_KEYWORD}")
    write_log(f"START | LOOP_COUNT={LOOP_COUNT} | ONU={ONU_KEYWORD}")

    for i in range(1, LOOP_COUNT+1):
        print(f"\n{'=' * 55}")
        print(f"  LOOP {i} / {LOOP_COUNT}")
        print(f"{'=' * 55}")
        write_log(f"LOOP {i} START")

        start  = datetime.now()
        result = "FAIL"

        try:
            # ── 1. Factory reset and provision ────────────────────
            reset_and_provision(i)

            znid_checks = [
                ("GPON", ZNID_2466GN_HOST),
                ("XGS", ZNID_5228XG_HOST),
            ]
            # ── 2. Reboot ONTs before running the service checks ──
            for label, device_ip in znid_checks:
                print(f"[STEP] Telnet to {label} ONT {device_ip} and reboot")
                reboot_znid(device_ip)

            print("[WAIT] 180s for ONTs to reboot before service checks")
            time.sleep(180)

            # ── 3. Service Check ────────────────────────────────────
            print("[STEP] Run PING checks")
            for label, znid_host in znid_checks:
                print(f"[STEP] PING from {label} ZNID {znid_host} to upstream hosts")
                ping_znid_check(znid_host, HOST1)

            voip_passed = True
            write_log("[VOIP] START - begin GPON/XGS ONT voice status check")

            for label, device_ip in znid_checks:
                voip_res = check_voip_status(device_ip)
                voip_passed = voip_passed and voip_res["ok"]
                detail = ", ".join(
                    f"Line {n}={s['registration_status'] or 'Unknown'}"
                    for n, s in voip_res["lines"].items()
                ) or voip_res.get("error", "no line parsed")
                write_log(f"[VOIP][{label}] RESULT: {'PASS' if voip_res['ok'] else 'FAIL'} | {detail}")

            write_log(
                f"[VOIP] FINAL: {'PASS' if voip_passed else 'FAIL'} | "
                f"GPON={bool(ZNID_2466GN_HOST)} | XGS={bool(ZNID_5228XG_HOST)}"
            )
            # ── 3. VERIFY PROVISION ──────────────────────────
            print("[WAIT] 5s before OLT verify (provision)...")
            time.sleep(5)
            passed1 = verify_provision(i)
            passed1 = passed1 and voip_passed
            result = "PASS" if passed1 else "FAIL"

            print("[WAIT] 10s before next loop...")
            time.sleep(10)

        except Exception as e:
            print(f"[ERROR] {e}")
            write_log(f"[ERROR] {e}")

        end      = datetime.now()
        duration = str(end - start)

        RESULT_SUMMARY.append({
            "loop":     i,
            "result":   result,
            "duration": duration,
        })

        write_log(f"LOOP {i} => {result} | duration={duration}")
        print(f"\n  >> LOOP {i} RESULT: {result}  (duration: {duration})")

    # ==================================================
    # FINAL SUMMARY
    # ==================================================
    pass_c = sum(1 for r in RESULT_SUMMARY if r["result"] == "PASS")
    fail_c = len(RESULT_SUMMARY) - pass_c

    summary_lines = [
        "=" * 60,
        f"FINAL SUMMARY  |  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "=" * 60,
        f"TOTAL : {len(RESULT_SUMMARY)}",
        f"PASS  : {pass_c}",
        f"FAIL  : {fail_c}",
        "-" * 60,
    ]
    for r in RESULT_SUMMARY:
        line = f"  Loop {r['loop']:>3} | {r['result']:4} | {r['duration']}"
        summary_lines.append(line)

    print("\n" + "\n".join(summary_lines))

    write_summary_to_log(summary_lines)
    write_log(f"DONE | PASS={pass_c} FAIL={fail_c}")


if __name__ == "__main__":
    main()
