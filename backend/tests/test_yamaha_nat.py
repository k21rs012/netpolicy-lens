import pytest
from fastapi.testclient import TestClient
from app import dependencies, main
from app.models import NATRule, Trace
from app.nat_pipeline import apply_nat_stage
from app.parsers import ParserRegistry
from app.reachability import analyze_reachability
from app.reachability_models import Packet
from app.storage import SnapshotStore

CONFIG = '''hostname rtx1200
ip lan1 address 192.168.100.1/24
ip lan2 address 203.0.113.2/29
ip lan3 address 192.168.200.1/24
ip filter 100 pass * 192.168.100.10 tcp * 443
ip filter 101 reject * * * * *
ip filter 200 pass 192.168.100.0/24 * tcp * *
ip lan2 secure filter in 100 101
ip lan2 secure filter out 200 101
nat descriptor type 1 masquerade
nat descriptor address outer 1 primary
ip lan2 nat descriptor 1
nat descriptor masquerade static 1 10 192.168.100.10 tcp 8443=443
'''


def parse(raw=CONFIG):
    return ParserRegistry.parse(raw, 'rtx1200.conf')[0]


def inbound(config, port=8443):
    return analyze_reachability([config], 'rtx1200-lan2', 'rtx1200-lan2', 'tcp', port,
        source_ip='203.0.113.3', destination_ip='203.0.113.2', source_port=12345)


def test_reimported_rtx_static_mapping_and_filter_use_internal_port():
    for _ in range(2):
        config = parse()
        assert all(r.semantics_version == 1 for r in config.nat)
        result = inbound(config)
        assert result['result'] == 'ALLOW', result
        assert result['flow']['current']['destination_addresses'] == ['192.168.100.10/32']
        assert result['flow']['current']['destination_port'] == 443
        assert result['steps'][0]['nat'][0]['applied']
    assert inbound(parse(CONFIG.replace('100 pass * 192.168.100.10 tcp * 443', '100 pass * 192.168.100.10 tcp * 8443')))['result'] == 'DENY'


def test_static_mapping_reverse_and_dynamic_snat_after_filter():
    config = parse()
    def outbound(source, source_port):
        return analyze_reachability([config], 'rtx1200-lan1', 'rtx1200-lan2', 'tcp', 443,
            source_ip=source, destination_ip='203.0.113.3', source_port=source_port)
    static = outbound('192.168.100.10', 443)
    assert static['result'] == 'ALLOW', static
    assert static['flow']['current']['source_addresses'] == ['203.0.113.2/32']
    assert static['flow']['current']['source_port'] == 8443
    dynamic = outbound('192.168.100.20', 12345)
    assert dynamic['result'] == 'PARTIAL'
    assert dynamic['flow']['current']['source_addresses'] == ['203.0.113.2/32']
    assert dynamic['flow']['current']['source_port'] is None


def test_descriptor_does_not_translate_unbound_lan_or_ipv6():
    config = parse()
    packet = Packet(source_addresses=('192.168.100.20/32',), destination_addresses=('192.168.200.10/32',),
        protocol='tcp', source_port=12345, destination_port=443, ip_version=4)
    by_name = {s.name:s for s in config.segments}
    for stage in ('destination', 'source'):
        assert apply_nat_stage(config, packet, by_name['LAN1'], by_name['LAN3'], stage).effects == []
        assert apply_nat_stage(config, packet.model_copy(update={'ip_version':6}), by_name['LAN2'], by_name['LAN2'], stage).effects == []


@pytest.mark.parametrize('old,new,reason', [
    ('nat descriptor address outer 1 primary\n', '', 'ipcp'),
    ('primary', '203.0.113.2-203.0.113.5', '外側アドレス'),
    ('8443=443', '8000-8010', 'port範囲'),
    ('type 1 masquerade', 'type 1 nat-masquerade', 'type nat-masquerade'),
    ('ip lan2 nat descriptor 1', 'ip lan2 nat descriptor 1 2', '連続適用'),
])
def test_uncertain_settings_explain_limitation_not_reimport(old, new, reason):
    result = inbound(parse(CONFIG.replace(old, new)))
    assert result['result'] == 'PARTIAL', result
    assert reason in result['route_reason']
    assert '再取り込み' not in result['route_reason']


@pytest.mark.parametrize('extra,reason', [
    ('nat descriptor address inner 1 192.168.100.1-192.168.100.200', '内側アドレス'),
    ('nat descriptor static 1 1 203.0.113.4=192.168.100.30', '未対応のNAT設定'),
    ('nat descriptor masquerade static 1 11 192.168.100.11 tcp 8443=443', '重複'),
])
def test_unsupported_conditions_cannot_be_ignored(extra, reason):
    result = inbound(parse(CONFIG+extra+'\n'))
    assert result['result'] == 'PARTIAL'
    assert reason in result['route_reason']


def test_unmatched_incoming_is_not_assumed_allowed():
    result = inbound(parse(), 22)
    assert result['result'] == 'PARTIAL'
    assert 'incoming reject' in result['route_reason']


def test_fixed_outer_address_and_descriptor_reused_on_two_interfaces():
    config = parse(CONFIG.replace('primary', '198.51.100.10')+'ip lan3 nat descriptor 1\n')
    translations = [r for r in config.nat if r.translated_dst]
    assert {tuple(r.in_interfaces) for r in translations} == {('lan2',), ('lan3',)}
    assert all(r.original_dst == '198.51.100.10' for r in translations)


def test_pp_selection_preserves_binding_and_unresolved_ipcp():
    raw = CONFIG.replace('nat descriptor address outer 1 primary\n', '').replace('ip lan2 nat descriptor 1', 'pp select 1\nip pp nat descriptor 1\npp select 2\nip pp nat descriptor 2\nip route default gateway pp 1')
    config = parse(raw)
    assert {tuple(r.in_interfaces) for r in config.nat if r.in_interfaces} == {('pp1',), ('pp2',)}
    assert config.routes[0].interface == 'pp1' and config.routes[0].next_hop is None
    assert {'pp1', 'pp2'} <= {i.name for i in config.interfaces}


def test_old_supported_model_requests_reimport_but_unsupported_os_does_not():
    config = parse()
    config.nat = [NATRule(device=config.device.id, name='old', type='source',
        trace=Trace(source_file='old.conf', line_start=1, raw_config='old'))]
    assert '再取り込み' in inbound(config)['route_reason']
    config.device.network_os = 'panos'
    assert '未対応' in inbound(config)['route_reason']
    assert '再取り込み' not in inbound(config)['route_reason']


def test_api_import_reimport_persistence_and_matrix(tmp_path, monkeypatch):
    monkeypatch.setattr(dependencies, 'store', SnapshotStore(str(tmp_path / 'rtx.db')))
    client = TestClient(main.app)
    snapshots = []
    for _ in range(2):
        response = client.post('/api/configs/import', files=[('files', ('rtx1200.conf', CONFIG, 'text/plain'))])
        assert response.status_code == 200, response.text
        assert not response.json()['errors']
        snapshots.append(response.json()['snapshot_id'])
    assert len(set(snapshots)) == 2
    for snapshot in snapshots:
        params = dict(snapshot_id=snapshot, src='rtx1200-lan2', dst='rtx1200-lan2', protocol='tcp', port=8443,
            source_ip='203.0.113.3', destination_ip='203.0.113.2', source_port=12345)
        response = client.get('/api/reachability', params=params)
        assert response.status_code == 200
        assert response.json()['result'] == 'ALLOW', response.json()
        matrix = client.get('/api/matrix/rtx1200-lan1/rtx1200-lan2', params=dict(snapshot_id=snapshot, protocol='tcp', port=443))
        assert matrix.status_code == 200
        assert '旧NATモデル' not in matrix.text


def test_ipv6_same_number_filter_cannot_replace_ipv4_nat_filter():
    config = parse(CONFIG + 'ipv6 filter 100 reject * * * * *\nipv6 lan2 secure filter in 100\n')
    assert inbound(config)['result'] == 'ALLOW'
    assert {p.ip_version for p in config.policies} == {4, 6}
    assert len({p.id for p in config.policies}) == len(config.policies)


@pytest.mark.parametrize('suffix', ['pp select 1\nip pp nat descriptor 1', 'tunnel select 1\nip tunnel nat descriptor 1'])
def test_scoped_fixed_ip_nat_keeps_interface_identity(suffix):
    config = parse(CONFIG.replace('ip lan2 nat descriptor 1', suffix).replace('primary', '198.51.100.1'))
    expected = 'pp1' if suffix.startswith('pp') else 'tunnel1'
    assert all(r.in_interfaces == [expected] for r in config.nat if r.type == 'destination')
    assert all(r.out_interfaces == [expected] for r in config.nat if r.type == 'source')


def test_unbound_descriptor_and_type_none_are_inactive():
    assert parse(CONFIG.replace('ip lan2 nat descriptor 1\n', '')).nat == []
    assert parse(CONFIG.replace('type 1 masquerade', 'type 1 none')).nat == []


def test_dynamic_masquerade_non_tcp_udp_is_explicitly_partial():
    config = parse()
    packet = Packet(source_addresses=('192.168.100.20/32',), destination_addresses=('203.0.113.3/32',), protocol='icmp', ip_version=4)
    result = apply_nat_stage(config, packet, config.segments[0], config.segments[1], 'source')
    assert result.blocked
    assert 'TCP/UDP以外' in result.effects[-1].note


def test_old_source_only_rtx_model_without_trace_still_requires_migration():
    config = parse()
    config.nat = [NATRule(device=config.device.id, name='old-source', type='source', translated_src='interface:lan2')]
    assert '再取り込み' in inbound(config)['route_reason']


@pytest.mark.parametrize('protocol', ['tcp', 'udp'])
def test_single_unchanged_port_static_mapping(protocol):
    config = parse(CONFIG.replace('tcp', protocol).replace('8443=443', '443'))
    packet = Packet(source_addresses=('203.0.113.3/32',), destination_addresses=('203.0.113.2/32',),
        protocol=protocol, source_port=12345, destination_port=443, ip_version=4)
    result = apply_nat_stage(config, packet, config.segments[1], None, 'destination')
    assert not result.blocked
    assert result.packet.destination_addresses == ('192.168.100.10/32',)
    assert result.packet.destination_port == 443


def test_unknown_global_nat_option_is_not_silently_ignored():
    result = inbound(parse(CONFIG+'nat descriptor backward-compatibility 2\n'))
    assert result['result'] == 'PARTIAL'
    assert 'NAT共通設定' in result['route_reason']
