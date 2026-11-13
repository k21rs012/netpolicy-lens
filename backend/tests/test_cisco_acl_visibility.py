from app.parsers import ParserRegistry
from app.reachability import analyze_reachability

CONFIG = '''version 17.15
hostname acl-lab
interface GigabitEthernet0/0
 ip address dhcp
interface Port-channel1.100
 ip address 192.0.2.1 255.255.255.0
 ip access-group USERS in
ip access-list extended USERS
 10 permit ip 198.51.100.0 0.0.0.255 any
 10 deny tcp any any eq 22 log
end
acl-lab#
 20 permit udp any any eq 53
'''


def test_dhcp_and_duplicate_acl_keep_evidence_without_claiming_order():
    c, _ = ParserRegistry.parse(CONFIG, 'acl.conf')
    assert len(c.policies) == len({p.id for p in c.policies}) == 2
    assert all(p.confidence == 'PARTIAL' and p.unsupported_matches for p in c.policies)
    assert all(p.interface == 'Port-channel1.100' for p in c.policies)
    assert c.policies[0].dst == ['any']
    assert c.policies[0].trace.line_start == 9
    dhcp = next(s for s in c.segments if 'DHCP' in s.name)
    assert dhcp.networks == []
    assert not any('invalid IPv4' in w.reason for w in c.warnings)
    assert any('番号 10 が重複' in w.reason for w in c.warnings)
    assert any('ACL名のない' in w.reason for w in c.unsupported)
    assert analyze_reachability([c], 'acl-lab-port-channel1-100', dhcp.id, 'tcp', 22)['result'] == 'UNKNOWN'


def test_unique_acl_rules_keep_existing_identity_and_confidence():
    c, _ = ParserRegistry.parse(CONFIG.replace('10 deny', '20 deny'), 'acl.conf')
    assert all(p.confidence == 'EXACT' for p in c.policies)
    assert {p.id for p in c.policies} == {'acl-lab:USERS:10', 'acl-lab:USERS:20'}


def test_duplicate_sequence_cannot_turn_matching_rule_into_certain_allow():
    raw = CONFIG.replace('interface GigabitEthernet0/0\n ip address dhcp', 'interface GigabitEthernet0/0\n ip address 203.0.113.1 255.255.255.0').replace('198.51.100.0', '192.0.2.0')
    c, _ = ParserRegistry.parse(raw, 'acl.conf')
    result = analyze_reachability([c], 'acl-lab-port-channel1-100', 'acl-lab-gigabitethernet0-0', 'tcp', 22)
    assert result['result'] == 'PARTIAL'
