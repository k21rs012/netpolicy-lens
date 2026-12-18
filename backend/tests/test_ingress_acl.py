import pytest
from fastapi.testclient import TestClient
from app import dependencies, main
from app.flow import FlowInputError, create_flow
from app.models import Segment
from app.parsers import ParserRegistry
from app.reachability import analyze_reachability
from app.storage import SnapshotStore

RAW = '''version 17.15
hostname entry
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.252
 ip access-group INPUT in
interface GigabitEthernet0/1
 ip address dhcp
ip access-list extended INPUT
 10 deny tcp host 198.51.100.9 any eq 443
 20 permit ip 198.51.100.0 0.0.0.255 any
ip nat inside source list NAT interface GigabitEthernet0/1 overload
ip access-list standard NAT
 10 permit any
'''


def trace(raw=RAW, **kwargs):
    c, _ = ParserRegistry.parse(raw, 'entry.conf')
    return analyze_reachability([c], 'entry-gigabitethernet0-0', 'entry-gigabitethernet0-1',
        'tcp', 443, source_ip='198.51.100.10', source_mode='ingress', **kwargs)


def test_remote_source_with_missing_destination_network_still_checks_ingress_acl():
    result = trace()
    assert result['result'] == 'UNKNOWN'
    assert result['source_mode'] == 'ingress'
    assert result['flow']['original']['source_addresses'] == ['198.51.100.10/32']
    assert result['ingress_acl']['result'] == 'ALLOW'
    assert '20 permit ip' in result['ingress_acl']['trace']['raw_config']


def test_nat_unresolved_cannot_hide_input_acl_or_become_end_to_end_allow():
    result = trace(RAW.replace('ip address dhcp', 'ip address 203.0.113.1 255.255.255.0'))
    assert result['result'] == 'PARTIAL'
    assert result['ingress_acl']['result'] == 'ALLOW'


@pytest.mark.parametrize('source,expected', [('198.51.100.9','DENY'), ('198.51.100.10','ALLOW'), ('203.0.113.10','DENY')])
def test_real_api_observes_first_match_and_implicit_deny(tmp_path, monkeypatch, source, expected):
    monkeypatch.setattr(dependencies, 'store', SnapshotStore(str(tmp_path/'entry.db')))
    client = TestClient(main.app)
    response = client.post('/api/configs/import', files={'files':('entry.conf', RAW)})
    assert response.status_code == 200
    params = dict(snapshot_id=response.json()['snapshot_id'], src='entry-gigabitethernet0-0',
        dst='entry-gigabitethernet0-1', source_ip=source, protocol='tcp', port=443)
    assert client.get('/api/reachability', params=params).status_code == 422
    response = client.get('/api/reachability', params={**params, 'source_mode':'ingress'})
    assert response.status_code == 200, response.text
    assert response.json()['ingress_acl']['result'] == expected
    assert response.json()['result'] == 'UNKNOWN'
    for changes in ({'source_ip':'bad'}, {'source_ip':'2001:db8::1'}, {'source_mode':'typo'}, {'destination_ip':'8.8.8.8'}):
        assert client.get('/api/reachability', params={**params,'source_mode':'ingress',**changes}).status_code == 422


def test_unbound_or_outbound_permit_is_not_input_permission():
    for raw in (RAW.replace('ip access-group INPUT in', 'ip access-group INPUT out'), RAW.replace(' ip access-group INPUT in\n','')):
        assert trace(raw)['ingress_acl']['result'] == 'UNKNOWN'


def test_ambiguous_duplicate_sequence_stays_partial():
    result = trace(RAW.replace('20 permit', '10 permit'))
    assert result['ingress_acl']['result'] == 'PARTIAL'
    assert 'ACL番号が重複' in result['ingress_acl']['reason']


def test_external_source_with_ipv6_and_local_source_protection():
    source = Segment(id='s', name='s', type='interface', device='d', networks=['2001:db8:1::/64'])
    dest = Segment(id='d', name='d', type='interface', device='d', networks=['2001:db8:2::/64'])
    flow = create_flow(source,dest,'tcp',443,'new',None,6,'2001:db8:99::10',source_mode='ingress')
    assert flow.original.source_addresses == ('2001:db8:99::10/128',)
    with pytest.raises(FlowInputError):
        create_flow(source.model_copy(update={'type':'local'}),dest,'tcp',443,'new',None,6,'2001:db8:99::10',source_mode='ingress')


def test_same_selected_segment_does_not_bypass_router_for_remote_sender():
    c, _ = ParserRegistry.parse(RAW.replace('ip nat inside source list NAT interface GigabitEthernet0/1 overload',''), 'entry.conf')
    result = analyze_reachability([c], 'entry-gigabitethernet0-0', 'entry-gigabitethernet0-0',
        'tcp',443,source_ip='198.51.100.10',source_mode='ingress')
    assert result['result'] != 'SAME_SEGMENT'
    assert result['ingress_acl']['result'] == 'ALLOW'


def test_missing_bound_acl_definition_is_unknown_not_permission():
    assert trace(RAW.replace('ip access-group INPUT in', 'ip access-group MISSING in'))['ingress_acl']['result'] == 'UNKNOWN'
