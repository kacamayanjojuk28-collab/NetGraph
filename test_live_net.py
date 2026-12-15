import unittest
from unittest.mock import patch

import bant
import lab_agent
import netgraph_app as app


SAMPLE_TC = """class htb 1:1 root rate 40Mbit ceil 40Mbit burst 1600b cburst 1600b
 Sent 1000000 bytes 700 pkt (dropped 0, overlimits 0 requeues 0)
class htb 1:10 parent 1:1 prio 0 rate 26Mbit ceil 26Mbit burst 1600b cburst 1600b
 Sent 800000 bytes 550 pkt (dropped 0, overlimits 0 requeues 0)
class htb 1:11 parent 1:10 prio 0 rate 8Mbit ceil 8Mbit burst 1600b cburst 1600b
 Sent 300000 bytes 200 pkt (dropped 0, overlimits 0 requeues 0)
class htb 1:12 parent 1:1 prio 0 rate 8Mbit ceil 8Mbit burst 1600b cburst 1600b
 Sent 200000 bytes 150 pkt (dropped 0, overlimits 0 requeues 0)
class htb 1:13 parent 1:10 prio 0 rate 6600Kbit ceil 6600Kbit burst 1600b cburst 1600b
 Sent 250000 bytes 175 pkt (dropped 1, overlimits 12 requeues 0)
class htb 1:14 parent 1:10 prio 0 rate 8Mbit ceil 8Mbit burst 1600b cburst 1600b
 Sent 250000 bytes 175 pkt (dropped 0, overlimits 0 requeues 0)
"""


class Faz2LiveNetTests(unittest.TestCase):
    def test_parse_rate_mbps(self):
        self.assertEqual(lab_agent.parse_rate_mbps('8Mbit'), 8.0)
        self.assertEqual(lab_agent.parse_rate_mbps('6600Kbit'), 6.6)
        self.assertEqual(lab_agent.parse_rate_mbps('1000000bit'), 1.0)
        self.assertEqual(lab_agent.parse_rate_mbps('1Gbit'), 1000.0)
        with self.assertRaises(ValueError):
            lab_agent.parse_rate_mbps('bad')

    def test_parse_tc_classes_and_read_tc(self):
        parsed = lab_agent.parse_tc_classes(SAMPLE_TC)
        self.assertEqual(parsed['1:1']['ceil_mbps'], 40.0)
        self.assertEqual(parsed['1:10']['ceil_mbps'], 26.0)
        self.assertEqual(parsed['1:13']['ceil_mbps'], 6.6)
        self.assertEqual(parsed['1:13']['sent_bytes'], 250000)

        with patch.object(lab_agent, 'run_cmd', return_value=SAMPLE_TC):
            state = lab_agent.read_tc('eth1')
            self.assertEqual(state['rates'], {'İdari': 8.0, 'Tesis': 8.0, 'Üretim': 6.6, 'BT': 8.0})
            self.assertEqual(state['pool_mbps'], 40.0)
            self.assertEqual(state['link_mbps'], 26.0)
            self.assertEqual(state['counters']['Üretim']['sent_pkts'], 175)

    def test_live_driver_calls(self):
        drv = bant.LiveNetDriver('http://core-router:18090')
        drv.configure(40, 26)
        with patch.object(drv, '_call') as mock_call:
            mock_call.return_value = {'rates': {'İdari': 8, 'Tesis': 8, 'Üretim': 6.6, 'BT': 8}, 'iface': 'eth1'}
            self.assertEqual(drv.current()['Üretim'], 6.6)
            drv.apply({'İdari': 8, 'Tesis': 8, 'Üretim': 6.6, 'BT': 8})
            mock_call.assert_called_with('/apply', {'rates': {'İdari': 8, 'Tesis': 8, 'Üretim': 6.6, 'BT': 8}, 'pool': 40, 'link': 26}, timeout=60)

    def test_cisco_qos_reference(self):
        qos = bant.cisco_qos({'İdari': 8, 'Tesis': 8, 'Üretim': 6.6, 'BT': 8}, 40, 26)
        self.assertTrue(any('policy-map NG-DEPT-QOS' in line for line in qos['apply']))
        self.assertTrue(any('shape average 6600000' in line for line in qos['apply']))
        self.assertTrue(any('no service-policy output NG-SHARED-CORE-N31' in line for line in qos['rollback']))

    def test_lab_health_online_and_degraded(self):
        class FakeLab:
            def __init__(self, kind): self.kind = kind
            def get(self, path, *a, **k):
                return {'ok': True, 'iface': 'eth1', 'clients': {'İdari': True, 'Tesis': True, 'Üretim': True, 'BT': True}}

        with patch.object(app, 'Client', FakeLab):
            st = app.health('LAB')
            self.assertEqual(st['status'], 'ONLINE')
            self.assertEqual(st['iface'], 'eth1')


if __name__ == '__main__':
    unittest.main()
