"""Stream detector UDP packets from a Wireshark capture."""

import os
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path


def find_tshark():
    executable = shutil.which("tshark")
    if executable:
        return executable

    if os.name == "nt":
        import winreg

        uninstall_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Wireshark"
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, uninstall_key, 0,
                                    winreg.KEY_READ | view) as key:
                    directory, _ = winreg.QueryValueEx(key, "InstallLocation")
            except OSError:
                continue
            if directory:
                executable = Path(os.path.expandvars(directory)) / "tshark.exe"
                if executable.is_file():
                    return str(executable)

        for variable in ("ProgramFiles", "ProgramFiles(x86)"):
            directory = os.environ.get(variable)
            if directory:
                executable = Path(directory) / "Wireshark" / "tshark.exe"
                if executable.is_file():
                    return str(executable)

    raise SystemExit("TShark not found. Install TShark or add its directory to PATH.")


def read_packets(capture_file, display_filter, command, header):
    """Yield frame number, capture time, decoded header, and UDP payload hex."""
    command_hex = f"{command:02x}"
    header_hex_len = header.size * 2
    # ICMP errors can expose the quoted packet's UDP fields to display filters.
    capture_filter = (
        f"({display_filter}) && !icmp && !icmpv6 && udp.payload[2:1] == 0x{command_hex}"
    )
    command_line = [
        find_tshark(), "-n", "-r", capture_file, "-Y", capture_filter,
        "-T", "fields", "-E", "occurrence=f",
        "-e", "frame.number", "-e", "frame.time_epoch", "-e", "udp.payload",
    ]
    try:
        process = subprocess.Popen(
            command_line, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            text=True, encoding="ascii",
        )
    except OSError as error:
        raise SystemExit(f"Could not start TShark: {error}") from error

    with process:
        try:
            for line in process.stdout:
                number, epoch, payload = line.rstrip("\n").split("\t", 2)
                if payload[4:6] != command_hex:
                    continue
                if len(payload) < header_hex_len:
                    print(f"Frame {number}: truncated command 0x{command_hex} header",
                          file=sys.stderr)
                    continue
                fields = header.unpack(bytes.fromhex(payload[:header_hex_len]))
                yield number, datetime.fromtimestamp(float(epoch)), fields, payload

            status = process.wait()
            if status:
                raise SystemExit(f"TShark could not read {capture_file} (exit code {status}).")
        finally:
            if process.poll() is None:
                process.kill()
