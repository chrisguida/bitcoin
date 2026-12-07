#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Knots developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that a rejected transaction is given back to the peer that sent it only with -librerelay."""

from test_framework.messages import (
    CInv,
    MSG_WTX,
    msg_getdata,
    msg_tx,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


class ReturnAnnouncedTxTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.extra_args = [[], ["-librerelay=1"]]

    def run_test(self):
        wallet = MiniWallet(self.nodes[0])

        for node, expect_returned in ((self.nodes[0], False), (self.nodes[1], True)):
            self.log.info(f"Send a transaction the node rejects, then ask for it back (expect returned: {expect_returned})")
            tx = wallet.create_self_transfer(fee_rate=0)["tx"]
            wtxid = int(tx.getwtxid(), 16)
            peer = node.add_p2p_connection(P2PInterface())
            peer.send_and_ping(msg_tx(tx))
            assert_equal(node.getrawmempool(), [])

            peer.send_and_ping(msg_getdata([CInv(MSG_WTX, wtxid)]))
            if expect_returned:
                assert_equal(peer.last_message["tx"].tx.getwtxid(), tx.getwtxid())
                assert "notfound" not in peer.last_message
            else:
                assert "tx" not in peer.last_message
                assert_equal(peer.last_message["notfound"].vec[0].hash, wtxid)
            peer.peer_disconnect()


if __name__ == '__main__':
    ReturnAnnouncedTxTest(__file__).main()
