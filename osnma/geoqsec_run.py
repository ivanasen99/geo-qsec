#!/usr/bin/env python3
"""
GEO-QSEC: OSNMAlib runner with a live status file and a data-tampering switch.

Put this file in ~/OSNMA/live_galmon_run/ and run it from that folder.

  python geoqsec_run.py                          # Galmon live (default)
  python geoqsec_run.py --source sbf             # recorded data from ../custom_run/current_config.sbf
  python geoqsec_run.py --source sbf --file X    # another SBF recording

While it runs, the latest subframe status is written as JSON to --status
(default ~/geoqsec/last_state.json). bridge.py reads that file.

Attack switch (scenario 4): while the flag file exists (default /tmp/geoqsec_attack),
bits of the Galileo navigation data (ephemeris words 1-5) are flipped before they
reach OSNMAlib. The OSNMA tags then no longer match the data and verification fails.
  touch /tmp/geoqsec_attack   -> attack ON
  rm /tmp/geoqsec_attack      -> attack OFF
"""

import argparse
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))  # ~/OSNMA

from osnma.receiver.receiver import OSNMAReceiver          # noqa: E402
from osnma.input_formats.base_classes import PageIterator  # noqa: E402

# Bits flipped inside the 240-bit I/NAV page. The word type sits at bits 2-7 and
# the IODnav at bits 8-17, so these positions land in the ephemeris/clock data.
TAMPER_BITS = (60, 61, 62)
TAMPER_WORD_TYPES = {1, 2, 3, 4, 5}


class TamperingInput(PageIterator):
    """Wraps any OSNMAlib input module and flips nav-data bits while the attack is on.

    The attack is on while the flag file exists, or (for recorded data) while the page
    TOW is inside --attack-window. When the attack stops, the receiver's cached ephemeris
    blocks are flushed: OSNMAlib freezes a data block per IOD once all five words are in,
    so a block assembled from tampered pages would otherwise keep failing until Galileo
    issues the next IOD.
    """

    def __init__(self, inner: PageIterator, flag_file: Path, window=None):
        super().__init__()
        self.inner = inner
        self.flag_file = flag_file
        self.window = window  # (tow_start, tow_end) or None
        self.receiver = None  # set after the OSNMAReceiver is created
        self.provides_independent_clock = getattr(inner, "provides_independent_clock", False)
        self.attack_was_on = False
        self.tampered_pages = 0

    def _flush_nav_cache(self):
        if self.receiver is None:
            return
        managers = self.receiver.receiver_state.nav_data_structure.adkd0_data_managers
        n_blocks = sum(len(m.adkd0_data_blocks) for m in managers.values())
        for manager in managers.values():
            manager.adkd0_data_blocks.clear()
        print(f"######## GEO-QSEC: flushed {n_blocks} cached ephemeris blocks, re-authenticating ########\n",
              flush=True)

    def __next__(self):
        page = next(self.inner)
        attack_on = self.flag_file.exists()
        if self.window is not None:
            tow = page.gst_page.tow
            attack_on = attack_on or (self.window[0] <= tow < self.window[1])

        if attack_on != self.attack_was_on:
            state = "ON - navigation data is being modified" if attack_on else "OFF - authentic data"
            print(f"\n######## GEO-QSEC ATTACK {state} ########\n", flush=True)
            self.attack_was_on = attack_on
            # Flush on both edges. ON: a spoofer takes over the signal, the receiver re-locks and
            # re-assembles ephemeris from the (now forged) pages instead of reusing an already
            # verified block with the same IOD. OFF: drop everything collected during the attack.
            self._flush_nav_cache()

        if attack_on:
            word_type = page.nav_bits[2:8].uint
            if word_type in TAMPER_WORD_TYPES:
                for bit in TAMPER_BITS:
                    page.nav_bits.invert(bit)
                self.tampered_pages += 1
        return page


def main():
    parser = argparse.ArgumentParser(description="GEO-QSEC OSNMAlib runner")
    parser.add_argument("--source", choices=["galmon", "sbf"], default="galmon")
    parser.add_argument("--file", default=str(HERE.parent / "custom_run" / "current_config.sbf"),
                        help="SBF file for --source sbf")
    parser.add_argument("--status", default=str(Path.home() / "geoqsec" / "last_state.json"),
                        help="where to write the latest status JSON")
    parser.add_argument("--attack-flag", default="/tmp/geoqsec_attack")
    parser.add_argument("--host", default="86.82.68.237", help="Galmon host")
    parser.add_argument("--port", type=int, default=10000, help="Galmon port")
    parser.add_argument("--no-file-logs", action="store_true",
                        help="console logging only (for long-running containers)")
    parser.add_argument("--attack-window", default=None,
                        help="TOW_START,TOW_END in Galileo seconds of week: scripted attack, mainly for recorded data")
    args = parser.parse_args()
    window = tuple(int(x) for x in args.attack_window.split(",")) if args.attack_window else None

    status_path = Path(args.status).expanduser().resolve()
    status_path.parent.mkdir(parents=True, exist_ok=True)

    if args.source == "galmon":
        from osnma.input_formats.input_galmon import GALMON
        exec_path = HERE
        inner = GALMON(host=args.host, port=args.port)
    else:
        from osnma.input_formats.input_sbf import SBF
        exec_path = HERE.parent / "custom_run"
        inner = SBF(args.file)

    config_dict = {
        "exec_path": str(exec_path),
        "logs_path": str(status_path.parent / "osnma_logs"),
        "merkle_name": "OSNMA_MerkleTree.xml",
        "pubk_name": "OSNMA_PublicKey_2.xml",
        "do_last_status_logging": True,
        "last_status_file": str(status_path),
    }
    if args.no_file_logs:
        config_dict.update({"log_file": False})   # keep do_status_log: it also writes last_state.json
    Path(config_dict["logs_path"]).mkdir(parents=True, exist_ok=True)

    flag = Path(args.attack_flag)
    print(f"GEO-QSEC: source={args.source}, status file={status_path}, attack flag={flag}", flush=True)
    tamper = TamperingInput(inner, flag, window)
    receiver = OSNMAReceiver(tamper, config_dict)
    tamper.receiver = receiver
    receiver.start()


if __name__ == "__main__":
    main()
