"""The BGP announcement of the proxy's VIPs through MetalLB (ADR-0056): the
objects the chart renders into MetalLB's namespace, what it refuses, and the
render relations between the readiness probe, the propagation of a
withdrawal, the drain and the rollout."""
import unittest

from charts import SIPRUST, METALLB_APIS, find, kind_values, render, render_error

KIND = kind_values(SIPRUST)
KIND_VALUES = ["-f", str(SIPRUST / "values-kind.yaml")]


class MetallbObjects(unittest.TestCase):
    def test_one_pool_per_face_and_one_advertisement_per_node_to_that_faces_routers(self) -> None:
        docs = render(SIPRUST, *KIND)
        self.assertEqual(sum(d["kind"] == "BGPAdvertisement" for d in docs), 4)
        for face, vip, peer in (("internal", "172.20.255.250", "tor-internal"),
                                ("external", "192.168.60.250", "tor-external")):
            name = f"sip-test-sip-front-proxy-{face}"
            pool = find(docs, "IPAddressPool", name)
            self.assertEqual(pool["metadata"]["namespace"], "metallb-system")
            self.assertEqual(pool["spec"], {"addresses": [f"{vip}/32"], "autoAssign": False})
            for node in ("sip-e2e-worker", "sip-e2e-worker2"):
                adv = find(docs, "BGPAdvertisement", f"{name}-{node}")["spec"]
                self.assertEqual(adv, {
                    "ipAddressPools": [name], "aggregationLength": 32,
                    "nodeSelectors": [{"matchLabels": {"kubernetes.io/hostname": node}}],
                    "peers": [f"sip-test-sip-front-proxy-{peer}"]})

    def test_a_proxy_may_patch_the_advertisements_its_env_names_and_nothing_else(self) -> None:
        docs = render(SIPRUST, *KIND, "--set", "worker.replicas=3")
        name = "sip-test-sip-front-proxy-route-rank"
        role = find(docs, "Role", name)
        self.assertEqual(role["metadata"]["namespace"], "metallb-system")
        [rule] = role["rules"]
        self.assertEqual((rule["apiGroups"], rule["resources"], rule["verbs"]),
                         (["metallb.io"], ["bgpadvertisements"], ["patch"]))
        self.assertEqual(find(docs, "RoleBinding", name)["subjects"], [
            {"kind": "ServiceAccount", "name": "sip-front-proxy", "namespace": "sip-test"}])
        spec = find(docs, "Deployment", "sip-front-proxy")["spec"]["template"]["spec"]
        entries = {e["name"]: e for e in spec["containers"][0]["env"]}
        env = {k: e.get("value") for k, e in entries.items()}
        nodes = env["PROXY_RANK_NODES"].split(",")
        self.assertEqual(nodes, ["sip-e2e-worker", "sip-e2e-worker2"])
        written = {f"{adv}-{node}" for adv in env["PROXY_RANK_ADVERTISEMENTS"].split(",") for node in nodes}
        self.assertEqual(written, set(rule["resourceNames"]))
        self.assertEqual(written, {d["metadata"]["name"] for d in docs if d["kind"] == "BGPAdvertisement"})
        self.assertEqual((env["PROXY_RANK_NAMESPACE"], env["PROXY_RANK_WORKERS"]), ("metallb-system", "3"))
        self.assertEqual(entries["PROXY_NODE_NAME"]["valueFrom"], {"fieldRef": {"fieldPath": "spec.nodeName"}})
        [term] = spec["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
        self.assertEqual(term["matchExpressions"], [
            {"key": "kubernetes.io/hostname", "operator": "In", "values": nodes}])

    def test_fewer_ordered_nodes_than_proxies_are_refused(self) -> None:
        err = render_error(SIPRUST, *KIND, "--set", "proxy.announce.metallb.nodes={sip-e2e-worker}")
        self.assertIn("proxy.announce.metallb.nodes=[sip-e2e-worker]", err)
        self.assertIn("proxy.replicas=2", err)

    def test_peers_from_the_proxy_nodes_with_bfd_and_no_graceful_restart(self) -> None:
        docs = render(SIPRUST, *KIND)
        bfd = find(docs, "BFDProfile", "sip-test-sip-front-proxy")["spec"]
        self.assertEqual(bfd, {"receiveInterval": 300, "transmitInterval": 300,
                               "detectMultiplier": 3})
        for peer, address in (("tor-internal", "172.20.0.1"), ("tor-external", "192.168.60.1")):
            spec = find(docs, "BGPPeer", f"sip-test-sip-front-proxy-{peer}")["spec"]
            self.assertEqual((spec["myASN"], spec["peerASN"], spec["peerAddress"]),
                             (64513, 64512, address))
            self.assertEqual(spec["bfdProfile"], "sip-test-sip-front-proxy")
            self.assertIs(spec["enableGracefulRestart"], False)
            self.assertEqual(spec["nodeSelectors"], [{"matchLabels": {"tier": "edge"}}])

    def test_off_leaves_the_objects_to_the_operator_and_keeps_the_services(self) -> None:
        docs = render(SIPRUST, *KIND, "--set", "proxy.announce.metallb.enabled=false",
                      "--set", "proxy.routeGuard.peers={172.20.0.1}")
        self.assertFalse([d for d in docs if d["apiVersion"].startswith("metallb.io/")])
        find(docs, "Service", "sip-front-proxy-internal")
        find(docs, "Service", "sip-front-proxy-external")
        self.assertFalse([d for d in docs if d["metadata"].get("namespace") == "metallb-system"])
        self.assertNotIn("PROXY_RANK_NODES", str(find(docs, "Deployment", "sip-front-proxy")))

    def test_a_cluster_without_metallb_is_refused(self) -> None:
        self.assertIn("needs MetalLB's metallb.io/v1beta1 API", render_error(SIPRUST, *KIND_VALUES))
        self.assertIn("metallb.io/v1beta2",
                      render_error(SIPRUST, *KIND_VALUES, "--api-versions", "metallb.io/v1beta1"))

    def test_a_face_with_no_router_is_refused(self) -> None:
        err = render_error(SIPRUST, *KIND, "--set", "proxy.announce.metallb.peers.external=null")
        self.assertIn("proxy.announce.metallb.peers.external is empty", err)

    def test_the_external_next_hops_are_the_external_peers(self) -> None:
        err = render_error(SIPRUST, *KIND, "--set", "network.externalNextHops={192.168.60.9}")
        self.assertIn("network.externalNextHops=[192.168.60.9] must be the external BGP peers", err)
        self.assertIn("[192.168.60.1]", err)
        render(SIPRUST, *KIND, "--set", "proxy.announce.metallb.enabled=false",
               "--set", "proxy.routeGuard.enabled=false",
               "--set", "network.externalNextHops={192.168.60.9}")

    def test_a_load_balancer_class_is_passed_on(self) -> None:
        docs = render(SIPRUST, *KIND, "--set", "proxy.announce.loadBalancerClass=metallb")
        self.assertEqual(find(docs, "Service", "sip-front-proxy-internal")["spec"]
                         ["loadBalancerClass"], "metallb")


class RenderRelations(unittest.TestCase):
    """One refusal per relation, each naming every value involved."""

    def test_the_drain_outlasts_the_withdrawal(self) -> None:
        err = render_error(SIPRUST, *KIND, "--set", "proxy.announce.propagationMs=6800")
        for name in ("PROXY_DRAIN_GRACE_MS=8800", "periodSeconds=1", "failureThreshold=2",
                     "propagationMs=6800"):
            self.assertIn(name, err)
        render(SIPRUST, *KIND, "--set", "proxy.announce.propagationMs=6799",
               "--set", "proxy.minReadySeconds=20")

    def test_a_rollout_waits_for_the_announcement(self) -> None:
        err = render_error(SIPRUST, *KIND, "--set", "proxy.minReadySeconds=6")
        self.assertIn("proxy.minReadySeconds=6 s", err)
        self.assertIn("propagationMs=5000", err)

    def test_the_announce_port_is_never_a_listener(self) -> None:
        for port in ("9090", "5060"):
            err = render_error(SIPRUST, *KIND, "--set", f"proxy.announce.port={port}")
            self.assertIn(f"proxy.announce.port={port}", err)

    def test_the_lab_apis_are_what_the_kind_render_states(self) -> None:
        self.assertEqual(METALLB_APIS[1::2], ["metallb.io/v1beta1", "metallb.io/v1beta2"])


if __name__ == "__main__":
    unittest.main()
