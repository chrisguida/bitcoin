#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Knots developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that a node only poses as a Libre Relay node with -librerelay."""

from test_framework.messages import NODE_PREFERENTIAL_PEERING
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class LibreRelayTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.extra_args = [[], ["-librerelay=1"]]

    def run_test(self):
        off, on = (node.getnetworkinfo() for node in self.nodes)

        self.log.info("The preferential peering service bit is only advertised with -librerelay")
        assert_equal(int(off["localservices"], 16) & NODE_PREFERENTIAL_PEERING, 0)
        assert "PREFERENTIAL_PEERING" not in off["localservicesnames"]
        assert_equal(int(on["localservices"], 16) & NODE_PREFERENTIAL_PEERING, NODE_PREFERENTIAL_PEERING)
        assert "PREFERENTIAL_PEERING" in on["localservicesnames"]

        self.log.info("Peers see the same service bits in the version message")
        for node, expected in ((self.nodes[0], 0), (self.nodes[1], NODE_PREFERENTIAL_PEERING)):
            peer = node.add_p2p_connection(P2PInterface())
            assert_equal(peer.nServices & NODE_PREFERENTIAL_PEERING, expected)

        self.log.info("A node posing as Libre Relay does not say it is Knots")
        assert "Knots" not in on["subversion"]


if __name__ == '__main__':
    LibreRelayTest(__file__).main()
