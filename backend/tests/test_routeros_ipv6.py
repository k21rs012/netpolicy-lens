from pathlib import Path
import pytest
from app.parsers import ParserRegistry
from app.reachability import analyze_reachability

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize('family', [4, 6])
def test_dual_stack_ecmp_families_and_branch_verdicts(family):
    configs = [ParserRegistry.parse(f.read_text(), f.name)[0] for f in sorted((ROOT/'lab/scenarios/routeros-ecmp/after').glob('*.rsc'))]
    result = analyze_reachability(configs, 'chr0-ether1', 'chr3-ether3', 'tcp', 443, ip_version=family)
    assert result['result'] == 'PARTIAL'
    assert len(result['paths']) == 2
    by_device = {next(s['device'] for s in p['steps'] if s['device'] in {'chr1','chr2'}):p['result'] for p in result['paths']}
    assert by_device == {'chr1':'ALLOW', 'chr2':'DENY'}
    for config in configs:
        assert {p.ip_version for p in config.policies} == {4,6}
        assert len({p.chain_id for p in config.policies}) == 2


def test_ipv6_address_lists_are_separate_from_ipv4_and_nat():
    raw = '''# RouterOS 7
/system identity
set name=edge
/ip firewall address-list
add list=CLIENTS address=10.44.1.0/24
add list=ONLY4 address=10.44.2.0/24
/ipv6 firewall address-list
add list=CLIENTS address=2001:db8:44:1::/64
/ip firewall filter
add chain=forward action=accept src-address-list=CLIENTS
/ipv6 firewall filter
add chain=forward action=drop src-address-list=CLIENTS
add chain=forward action=accept src-address-list=ONLY4
add chain=forward action=accept src-address-list=!CLIENTS
/ip firewall nat
add chain=srcnat action=masquerade
'''
    config = ParserRegistry.parse(raw, 'edge.rsc')[0]
    assert config.policies[0].src == ['10.44.1.0/24']
    assert config.policies[1].src == ['2001:db8:44:1::/64']
    assert config.policies[2].src == ['ipv6:ONLY4']
    assert config.policies[3].src_negate and config.policies[3].src == ['2001:db8:44:1::/64']
    assert config.nat[0].ip_version == 4


def test_disabled_ipv6_routes_and_addresses_are_not_active():
    raw = '''# RouterOS 7
/ipv6 address
add address=2001:db8:1::1/64 interface=ether1
add address=2001:db8:2::1/64 interface=ether2 disabled=yes
/ipv6 route
add gateway=2001:db8:1::2
add dst-address=2001:db8:3::/64 gateway=2001:db8:1::3 disabled=yes
'''
    config = ParserRegistry.parse(raw, 'disabled.rsc')[0]
    assert len(config.interfaces) == len(config.routes) == 1
    assert config.routes[0].destination == '::/0'


def test_export_omitted_ipv6_prefix_uses_64_and_preserves_explicit_prefix():
    config = ParserRegistry.parse("# RouterOS 7\n/ipv6 address\nadd address=2001:db8::1 interface=ether1\nadd address=2001:db8:1::1/127 interface=ether2\n", 'edge.rsc')[0]
    assert [i.addresses for i in config.interfaces] == [['2001:db8::1/64'], ['2001:db8:1::1/127']]
