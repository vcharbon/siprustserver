"""The lab router's drops (deploy/k8s/tor/): what start.sh installs from the rendered
frr.conf, against a stand-in `ip`."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from charts import SIPRUST

DEPLOY = SIPRUST.parents[1]
TOR = DEPLOY / "k8s" / "tor"
RENDER = f"""
K8S_DIR={DEPLOY}/k8s
die() {{ echo "$*" >&2; exit 1; }}
source "$K8S_DIR/lib/net-env.sh"; source "$K8S_DIR/lib/proxy-env.sh"; source {DEPLOY}/helm/lib/tor.sh
tor_config
"""

# Stand-in ip: a VIP has one stale route and the priority one stale rule, each gone once
# deleted.
IP = """#!/bin/sh
echo "$*" >> "$STATE/calls"
case "$*" in
  *" del "*) key="$(echo "$*" | tr ' /' '__')"; [ ! -e "$STATE/$key" ] || exit 2; touch "$STATE/$key" ;;
esac
"""


class PlaneIsolation(unittest.TestCase):
    def test_what_the_external_bridge_sends_to_the_cluster_is_dropped_and_nothing_else(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            state = Path(d)
            conf = subprocess.run(["bash", "-euc", RENDER], capture_output=True, text=True, check=True,
                                  env={"PATH": os.environ["PATH"]}).stdout
            (state / "frr.conf").write_text(conf)
            (state / "ip").write_text(IP)
            (state / "ip").chmod(0o755)
            script = (TOR / "start.sh").read_text().replace("/etc/frr/frr.conf", f"{d}/frr.conf")
            subprocess.run(["sh", "-c", script, "start.sh", "rules"], check=True, timeout=30,
                           env={"PATH": f"{d}:{os.environ['PATH']}", "STATE": d})
            calls = (state / "calls").read_text().splitlines()
        rules = [c for c in calls if c.startswith("rule")]
        self.assertEqual(rules, [
            "rule del priority 5060", "rule del priority 5060",
            "rule add priority 5060 iif br-sipext to 10.244.0.0/16 blackhole",
            "rule add priority 5060 iif br-sipext to 10.96.0.0/12 blackhole"])
        self.assertIn("route del 172.20.255.250/32", calls)


if __name__ == "__main__":
    unittest.main()
