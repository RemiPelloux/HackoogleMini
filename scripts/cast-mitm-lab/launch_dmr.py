#!/usr/bin/env python3
"""Trigger a Cast app launch (Default Media Receiver by default) on a target device.

Default Media Receiver launch makes cast_shell fetch its receiver page
(https://www.gstatic.com/cast/sdk/default_receiver/1.0/app.html?...) so with the
MITM lab running, that request is answered with probe.html -> JS execution.

Usage: python3 launch_dmr.py <device-ip> [app-id]
Requires: pip install pychromecast
"""
import sys
import time

import pychromecast


def main():
    if len(sys.argv) < 2:
        print("usage: launch_dmr.py <device-ip> [app-id]", file=sys.stderr)
        return 2
    host = sys.argv[1]
    app_id = sys.argv[2] if len(sys.argv) > 2 else "CC1AD845"
    casts, browser = pychromecast.get_chromecasts(timeout=15)
    targets = [c for c in casts if c.cast_info.host == host]
    if not targets:
        print(f"device {host} not found by mDNS; discovered: "
              f"{[(c.cast_info.host, c.cast_info.friendly_name) for c in casts]}", file=sys.stderr)
        return 1
    cc = targets[0]
    cc.wait(timeout=15)
    cc.socket_client.receiver_controller.launch_app(app_id)
    time.sleep(5)
    print("launch sent:", app_id)
    browser.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
