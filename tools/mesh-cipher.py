#!/usr/bin/env python3
"""
mesh-cipher.py - switch Meshtastic channels between AES and GOST (meshtastic-gost firmware).

    mesh-cipher.py status [PORT ...]            show each channel's cipher suite and PSK kind
    mesh-cipher.py gost   [PORT ...] [options]  switch channels to CIPHER_SUITE_GOST (Kuznyechik-MGM)
    mesh-cipher.py aes    [PORT ...] [options]  switch channels back to CIPHER_SUITE_AES

PORT is a serial port (/dev/cu.usbmodem1101; on macOS a /dev/tty.* name is changed to its /dev/cu.*
twin, since opening /dev/tty.* waits for a carrier and hangs). status with no PORT shows every /dev/cu.usbmodem* and
/dev/cu.usbserial* port; aes and gost need their PORTs named, or --all-ports to switch every board
plugged in. Switch every node of a mesh in one run: a GOST channel has a
different channel hash than the AES channel of the same name and PSK, so AES and GOST nodes no
longer hear each other.

Options:
    --ch N       channel index to switch (repeatable; default: 0, the primary channel)
    --all-ch     switch every enabled channel
    --psk P      also set the PSK: "random" (fresh 256-bit key, the same on every PORT),
                 "base64:..." or "hex:..."; without it the channel keeps its PSK
    --force      switch to GOST even with the public default PSK (AQ==)
    --all-ports  aes/gost: switch every board plugged in (status does this by default)

The firmware derives the GOST channel key from the PSK, so a GOST channel needs one: an empty
PSK (no encryption) is refused, and the public default key only goes with --force.

Needs the meshtastic Python package with the cipher_suite field (meshtastic-cli-gost's venv, see
its patch_cli.py). If this Python lacks it, the script re-runs itself with the interpreter behind
the meshtastic-gost command, or $MESHTASTIC_GOST_PYTHON.
"""
import argparse
import base64
import glob
import os
import secrets
import shutil
import sys
import time


def _ensure_gost_cli():
    """Re-exec under a Python whose meshtastic package knows ChannelSettings.cipher_suite."""
    try:
        from meshtastic.protobuf import channel_pb2

        if "cipher_suite" in channel_pb2.ChannelSettings.DESCRIPTOR.fields_by_name:
            return
    except ImportError:
        pass
    if os.environ.get("_MESH_CIPHER_REEXEC"):
        sys.exit("error: this meshtastic package has no cipher_suite field; run patch_cli.py in the CLI's venv")
    python = os.environ.get("MESHTASTIC_GOST_PYTHON")
    if not python:
        cli = shutil.which("meshtastic-gost")
        if cli:
            with open(os.path.realpath(cli), "rb") as f:
                first = f.readline().decode(errors="replace").strip()
            if first.startswith("#!"):
                python = first[2:].strip().split()[0]
    if not python or not os.path.exists(python):
        sys.exit("error: no meshtastic package with cipher_suite found; set MESHTASTIC_GOST_PYTHON to the "
                 "meshtastic-cli-gost venv's python")
    os.environ["_MESH_CIPHER_REEXEC"] = "1"
    os.execv(python, [python, os.path.abspath(__file__)] + sys.argv[1:])


_ensure_gost_cli()

import meshtastic.serial_interface  # noqa: E402
from meshtastic.protobuf import channel_pb2  # noqa: E402

AES = channel_pb2.ChannelSettings.CipherSuite.CIPHER_SUITE_AES
GOST = channel_pb2.ChannelSettings.CipherSuite.CIPHER_SUITE_GOST
SUITE_NAME = {AES: "AES", GOST: "GOST"}
DISABLED = channel_pb2.Channel.Role.DISABLED
ROLE_NAME = {channel_pb2.Channel.Role.PRIMARY: "primary", channel_pb2.Channel.Role.SECONDARY: "secondary"}


def psk_kind(psk: bytes) -> str:
    if len(psk) == 0:
        return "none (unencrypted)"
    if len(psk) == 1:
        return "default key (public)" if psk[0] == 1 else "simple key %d (public)" % psk[0]
    return "%d-bit" % (len(psk) * 8)


def psk_is_public(psk: bytes) -> bool:
    return len(psk) <= 1


def parse_psk(text: str) -> bytes:
    if text == "random":
        return secrets.token_bytes(32)
    if text.startswith("base64:"):
        key = base64.b64decode(text[7:], validate=True)
    elif text.startswith("hex:"):
        key = bytes.fromhex(text[4:])
    else:
        sys.exit('error: --psk takes "random", "base64:..." or "hex:..."')
    if len(key) not in (16, 32):
        sys.exit("error: a PSK is 16 or 32 bytes (got %d)" % len(key))
    return key


def find_ports():
    ports = sorted(glob.glob("/dev/cu.usbmodem*") + glob.glob("/dev/cu.usbserial*") + glob.glob("/dev/ttyACM*") +
                   glob.glob("/dev/ttyUSB*"))
    if not ports:
        sys.exit("error: no serial ports found; name one")
    return ports


def callout_port(port):
    """On macOS, /dev/tty.* is the call-in side of a serial port: opening it waits for a carrier the board never
    raises, so it hangs. Use the call-out side, /dev/cu.*, which opens at once."""
    if sys.platform == "darwin" and port.startswith("/dev/tty."):
        cu = "/dev/cu." + port[len("/dev/tty."):]
        if os.path.exists(cu):
            print("note: using %s (on macOS, %s waits for a carrier and hangs)" % (cu, port), file=sys.stderr)
            return cu
    return port


def connect(port):
    try:
        return meshtastic.serial_interface.SerialInterface(devPath=port, noProto=False)
    except Exception as e:  # the library raises plain Exceptions and OSErrors alike
        sys.exit("error: %s: %s (is a monitor or another CLI holding the port?)" % (port, e))


def describe(iface):
    node = iface.localNode
    user = iface.getMyUser() or {}
    print("%s  %s (%s)" % (iface.devPath, user.get("longName", "?"), user.get("shortName", "?")))
    for ch in node.channels or []:
        if ch.role == DISABLED:
            continue
        s = ch.settings
        print("    ch %d  %-9s  %-12s  %-4s  PSK %s" % (ch.index, ROLE_NAME.get(ch.role, "?"), '"%s"' % s.name,
                                                    SUITE_NAME.get(s.cipher_suite, str(s.cipher_suite)),
                                                    psk_kind(bytes(s.psk))))


def targets(node, args):
    enabled = [ch for ch in node.channels or [] if ch.role != DISABLED]
    if args.all_ch:
        return enabled
    wanted = args.ch or [0]
    by_index = {ch.index: ch for ch in enabled}
    missing = [i for i in wanted if i not in by_index]
    if missing:
        sys.exit("error: channel %s is disabled or doesn't exist" % ", ".join(map(str, missing)))
    return [by_index[i] for i in wanted]


def switch(port, suite, args, psk):
    iface = connect(port)
    try:
        node = iface.localNode
        chans = targets(node, args)
        for ch in chans:
            new_psk = psk if psk is not None else bytes(ch.settings.psk)
            if suite == GOST and len(new_psk) == 0:
                sys.exit("error: %s ch %d has no PSK; GOST needs one (add --psk random)" % (port, ch.index))
            if suite == GOST and psk_is_public(new_psk) and not args.force:
                sys.exit("error: %s ch %d uses a public PSK; GOST with it protects nothing. Use --psk random, "
                         "or --force to switch anyway" % (port, ch.index))
        for ch in chans:
            changed = ch.settings.cipher_suite != suite or (psk is not None and bytes(ch.settings.psk) != psk)
            if not changed:
                print("%s  ch %d already %s" % (port, ch.index, SUITE_NAME[suite]))
                continue
            ch.settings.cipher_suite = suite
            if psk is not None:
                ch.settings.psk = psk
            node.writeChannel(ch.index)
            print("%s  ch %d -> %s" % (port, ch.index, SUITE_NAME[suite]))
        wanted = {ch.index for ch in chans}
    finally:
        iface.close()
    return wanted


def verify(port, suite, indexes, psk):
    # Read back over a fresh connection: a firmware without GOST drops the unknown field silently
    for attempt in range(5):
        try:
            iface = meshtastic.serial_interface.SerialInterface(devPath=port)
            break
        except Exception:
            time.sleep(2)
    else:
        print("%s  could not reconnect to verify" % port)
        return False
    try:
        ok = True
        for ch in iface.localNode.channels or []:
            if ch.index not in indexes:
                continue
            good = ch.settings.cipher_suite == suite and (psk is None or bytes(ch.settings.psk) == psk)
            ok &= good
            if not good:
                print("%s  ch %d is %s, not %s%s" % (port, ch.index, SUITE_NAME.get(ch.settings.cipher_suite, "?"),
                                                    SUITE_NAME[suite],
                                                    " - is this board running the GOST firmware?" if suite == GOST
                                                    else ""))
        describe(iface)
        return ok
    finally:
        iface.close()


def main():
    p = argparse.ArgumentParser(description="Switch Meshtastic channels between AES and GOST.",
                                epilog="See the docstring at the top of this file for details.")
    p.add_argument("command", choices=["status", "aes", "gost"])
    p.add_argument("ports", nargs="*", metavar="PORT")
    p.add_argument("--ch", type=int, action="append", metavar="N", help="channel index (repeatable; default 0)")
    p.add_argument("--all-ch", action="store_true", help="every enabled channel")
    p.add_argument("--psk", metavar="P", help='"random", "base64:..." or "hex:..."')
    p.add_argument("--force", action="store_true", help="allow GOST with the public default PSK")
    p.add_argument("--all-ports", action="store_true", help="aes/gost: every board plugged in")
    args = p.parse_args()

    if not args.ports and args.command != "status" and not args.all_ports:
        sys.exit("error: name the PORTs to switch, or use --all-ports to switch every board plugged in")
    ports = [callout_port(p) for p in args.ports] or find_ports()
    if args.command == "status":
        for port in ports:
            iface = connect(port)
            try:
                describe(iface)
            finally:
                iface.close()
        return

    suite = GOST if args.command == "gost" else AES
    psk = parse_psk(args.psk) if args.psk else None
    done = {port: switch(port, suite, args, psk) for port in ports}
    time.sleep(2)
    ok = all([verify(port, suite, indexes, psk) for port, indexes in done.items()])
    if psk is not None and args.psk == "random":
        print("\nNew PSK (give it to any other node of this mesh): base64:%s" % base64.b64encode(psk).decode())
    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
