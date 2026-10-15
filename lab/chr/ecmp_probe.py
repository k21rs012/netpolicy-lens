"""Four native CHR routers; isolated socket cables; dual-stack TCP/ECMP probes.

Run inside the existing CHR image. No host interfaces, raw sockets or privileges.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import select
import socket
import struct
import time

import pexpect
from scapy.all import ARP, Ether, IP, IPv6, TCP, ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6NDOptDstLLAddr

OUT = Path('/results')
FIXTURES = Path('/lab/scenarios/routeros-ecmp')
SIZES = (3, 2, 2, 3)
LINKS = (((0, 1), (1, 0)), ((0, 2), (2, 0)), ((1, 1), (3, 0)), ((2, 1), (3, 1)))
CLIENT = (0, 0)
SERVER = (3, 2)
CLIENT_MAC, SERVER_MAC = '02:00:00:00:00:01', '02:00:00:00:00:02'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def router_mac(node, nic):
    return f'52:54:00:12:{node:02x}:{nic+1:02x}'


class Router:
    def __init__(self, node):
        self.node = node
        self.log = (OUT / f'chr{node}-console.log').open('w')
        self.vm = None
        self.version = ''

    def start(self):
        args = ['-accel', 'tcg', '-m', '512', '-drive', 'file=/opt/chr.img,format=raw,if=virtio,snapshot=on',
                '-display', 'none', '-serial', 'stdio', '-monitor', 'none']
        for nic in range(SIZES[self.node]):
            args += ['-netdev', f'socket,id=n{nic},listen=127.0.0.1:{18000+self.node*10+nic}',
                     '-device', f'virtio-net-pci,netdev=n{nic},mac={router_mac(self.node,nic)}']
        self.vm = pexpect.spawn('qemu-system-x86_64', args, encoding='utf8', timeout=240, dimensions=(40, 240))
        self.vm.logfile_read = self.log
        self.vm.expect('Login:'); self.vm.sendline('admin+ct')
        self.vm.expect('Password:'); self.vm.sendline('')
        prompt = r'\[admin@[^\]]+\] >'
        n = self.vm.expect(['Do you want to see the software license', 'new password>', prompt])
        if n == 0:
            self.vm.sendline('n'); n = self.vm.expect(['new password>', prompt]) + 1
        if n == 1:
            self.vm.sendline('Synthetic-Lab-Only-482!'); self.vm.expect('repeat new password>')
            self.vm.sendline('Synthetic-Lab-Only-482!'); self.vm.expect(prompt)
        self.version = self.command(':put [/system resource get version]').splitlines()[-1].strip()
        self.command('/ip dhcp-client remove [find]')
        print(f'chr{self.node}: booted {self.version}', flush=True)

    def command(self, value):
        self.vm.sendline(value)
        self.vm.expect(r'\[admin@[^\]]+\] >', timeout=45)
        result = re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', '', self.vm.before).replace('\r', '')
        if re.search(r'(syntax error|bad command|failure:|expected end of command)', result, re.I):
            raise AssertionError(result)
        return result

    def apply(self):
        prefix = ''
        for line in (FIXTURES / 'before' / f'chr{self.node}.rsc').read_text().splitlines():
            if not line or line.startswith('#'): continue
            if line.startswith('/'): prefix = line
            else: self.command(prefix + ' ' + line)

    def export(self, stage):
        raw = self.command('/export')
        lines = [line for line in raw[raw.find('#'):].strip().splitlines() if not line.startswith('# system id =')]
        directory = OUT / stage
        directory.mkdir(exist_ok=True)
        (directory / f'chr{self.node}.rsc').write_text('\n'.join(lines) + '\n')

    def counter(self, family, comment):
        prefix = 'ip' if family == 4 else 'ipv6'
        action = self.command(f':put [/{prefix} firewall filter get [find comment="{comment}"] action]')
        assert '\ndrop\n' in action, action
        raw = self.command(f':put [/{prefix} firewall filter get [find comment="{comment}"] packets]')
        values = re.findall(r'(?m)^\s*(\d+)\s*$', raw)
        assert len(values) == 1, raw
        return int(values[0])

    def close(self):
        if self.vm: self.vm.close(force=True)
        self.log.close()


class Network:
    def __init__(self):
        self.sockets, self.buffers = {}, {}
        self.peers = {a:b for pair in LINKS for a,b in (pair, pair[::-1])}
        self.flows = {}
        self.clients = {4: {f'10.44.1.{i}' for i in range(10,42)},
                        6: {f'2001:db8:44:1::{i:x}' for i in range(10,42)}}
        self.servers = {4:'10.44.9.20', 6:'2001:db8:44:9::20'}
        for n, count in enumerate(SIZES):
            for nic in range(count):
                sock = socket.create_connection(('127.0.0.1', 18000+n*10+nic))
                self.sockets[(n,nic)] = sock; self.buffers[sock] = b''
        self.endpoints = {sock:key for key,sock in self.sockets.items()}

    def send(self, endpoint, frame):
        raw = bytes(frame)
        self.sockets[endpoint].sendall(struct.pack('!I', len(raw)) + raw)

    def receive(self, seconds):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            ready, _, _ = select.select(list(self.sockets.values()), [], [], min(.1, max(0, until-time.monotonic())))
            for sock in ready:
                raw = sock.recv(65536)
                if not raw: raise RuntimeError('QEMU NIC closed')
                self.buffers[sock] += raw
                while len(self.buffers[sock]) >= 4:
                    size = struct.unpack('!I', self.buffers[sock][:4])[0]
                    if size > 65535: raise RuntimeError('invalid frame length')
                    if len(self.buffers[sock]) < size+4: break
                    frame = self.buffers[sock][4:4+size]; self.buffers[sock] = self.buffers[sock][size+4:]
                    endpoint = self.endpoints[sock]
                    packet = Ether(frame)
                    if endpoint in self.peers: self.send(self.peers[endpoint], frame)
                    self.inspect(endpoint, packet)

    def inspect(self, endpoint, packet):
        if endpoint in (CLIENT, SERVER):
            mac = CLIENT_MAC if endpoint == CLIENT else SERVER_MAC
            addresses4 = self.clients[4] if endpoint == CLIENT else {self.servers[4]}
            addresses6 = self.clients[6] if endpoint == CLIENT else {self.servers[6]}
            if ARP in packet and packet[ARP].op == 1 and packet[ARP].pdst in addresses4:
                self.send(endpoint, Ether(src=mac,dst=packet.src)/ARP(op=2,hwsrc=mac,psrc=packet[ARP].pdst,hwdst=packet[ARP].hwsrc,pdst=packet[ARP].psrc))
            if ICMPv6ND_NS in packet and packet[ICMPv6ND_NS].tgt in addresses6:
                self.send(endpoint, Ether(src=mac,dst=packet.src)/IPv6(src=packet[ICMPv6ND_NS].tgt,dst=packet[IPv6].src,hlim=255)/ICMPv6ND_NA(tgt=packet[ICMPv6ND_NS].tgt,R=0,S=1,O=1)/ICMPv6NDOptDstLLAddr(lladdr=mac))
        if TCP not in packet or not (IP in packet or IPv6 in packet): return
        layer = IP if IP in packet else IPv6
        family = 4 if layer == IP else 6
        tcp, ip = packet[TCP], packet[layer]
        forward = ip.dst == self.servers[family]
        key = (family, ip.src if forward else ip.dst, tcp.sport if forward else tcp.dport)
        flow = self.flows.get(key)
        if flow is None: return
        if forward and endpoint in ((0,1),(0,2)) and int(tcp.flags)==2:
            flow['branches'].add(endpoint[1])
        if endpoint == SERVER and forward:
            if int(tcp.flags)==2:
                flow['server_syn'] = True
                reply = layer(src=ip.dst,dst=ip.src)/TCP(sport=tcp.dport,dport=tcp.sport,flags='SA',seq=45678,ack=tcp.seq+1)
                self.send(SERVER, Ether(src=SERVER_MAC,dst=packet.src)/reply)
            if int(tcp.flags)==16 and tcp.ack==45679: flow['handshake'] = True
        if endpoint == CLIENT and not forward and int(tcp.flags)==18:
            flow['client_synack'] = True
            reply = layer(src=ip.dst,dst=ip.src)/TCP(sport=tcp.dport,dport=tcp.sport,flags='A',seq=tcp.ack,ack=tcp.seq+1)
            self.send(CLIENT, Ether(src=CLIENT_MAC,dst=packet.src)/reply)

    def probe(self, routers, stage, family, port):
        prefix = 'ip' if family == 4 else 'ipv6'
        for router in routers: router.command(f'/{prefix} firewall filter reset-counters-all')
        self.flows = {}
        layer = IP if family == 4 else IPv6
        for i, source in enumerate(sorted(self.clients[family])):
            sport = (41000 if stage=='before' else 42000) + i + (100 if port==22 else 0)
            self.flows[(family,source,sport)] = {'source':source,'source_port':sport,'branches':set(),'server_syn':False,'client_synack':False,'handshake':False}
            self.send(CLIENT, Ether(src=CLIENT_MAC,dst=router_mac(*CLIENT))/layer(src=source,dst=self.servers[family])/TCP(sport=sport,dport=port,flags='S',seq=12345))
        self.receive(12)
        flows = list(self.flows.values())
        drop_count = 0
        if port == 22:
            assert all(not f['server_syn'] and not f['branches'] for f in flows), flows
            drop_count = routers[0].counter(family, 'ssh-deny')
            assert drop_count >= len(flows), drop_count
            expected = 'DENY'
        else:
            assert all(len(f['branches'])==1 for f in flows), flows
            assert {b for f in flows for b in f['branches']} == {1,2}, 'both ECMP branches must actually carry traffic'
            for flow in flows:
                allowed = stage == 'before' or flow['branches'] == {1}
                assert flow['handshake'] == allowed and flow['server_syn'] == allowed and flow['client_synack'] == allowed, flow
            if stage == 'after':
                drop_count = routers[2].counter(family, 'branch-https')
                assert drop_count >= sum(f['branches']=={2} for f in flows), drop_count
            expected = 'ALLOW' if stage=='before' else 'PARTIAL'
        for flow in flows: flow['branches'] = sorted(flow['branches'])
        result = {'stage':stage,'family':family,'port':port,'destination':self.servers[family],'result':expected,
                  'drop_packets':drop_count,'flows':flows}
        print(f'{stage} IPv{family} TCP/{port}: {expected}, {sum(f["handshake"] for f in flows)}/{len(flows)} handshakes, drop={drop_count}', flush=True)
        return result

    def close(self):
        for sock in self.sockets.values(): sock.close()


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT/'native.json').write_text(json.dumps({'status':'incomplete'})+'\n')
    routers = [Router(i) for i in range(4)]
    network = None
    try:
        with ThreadPoolExecutor(max_workers=4) as pool: list(pool.map(lambda r:r.start(), routers))
        network = Network()
        with ThreadPoolExecutor(max_workers=4) as pool: list(pool.map(lambda r:r.apply(), routers))
        network.receive(8)  # DAD, ARP and neighbor discovery across real links.
        checks = []
        for stage in ('before','after'):
            if stage=='after':
                for prefix in ('ip','ipv6'):
                    routers[2].command(f'/{prefix} firewall filter set [find comment="branch-https"] action=drop')
            for router in routers: router.export(stage)
            for family in (4,6):
                prefix='ip' if family==4 else 'ipv6'
                (OUT/f'{stage}-ipv{family}-routes.txt').write_text(routers[0].command(f'/{prefix} route print detail without-paging'))
                for port in (443,22): checks.append(network.probe(routers, stage, family, port))
        files = {str(p.relative_to(OUT)):digest(p) for stage in ('before','after') for p in (OUT/stage).glob('*.rsc')}
        fixtures = {str(p.relative_to(FIXTURES)):digest(p) for stage in ('before','after') for p in (FIXTURES/stage).glob('*.rsc')}
        report = {'status':'passed','created_at':datetime.now(timezone.utc).isoformat(),'versions':[r.version for r in routers],
                  'image_sha256':Path('/opt/chr.sha256').read_text().split()[0],'export_sha256':files,'fixture_sha256':fixtures,'checks':checks}
        (OUT/'native.json').write_text(json.dumps(report,indent=2)+'\n')
    finally:
        if network: network.close()
        for router in routers: router.close()


if __name__ == '__main__':
    main()
