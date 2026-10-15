# 2026-10-15 13:10:01 by RouterOS 7.23.7
#
/interface ethernet
set [ find default-name=ether1 ] disable-running-check=no
set [ find default-name=ether2 ] disable-running-check=no
set [ find default-name=ether3 ] disable-running-check=no
/ip address
add address=198.51.100.2/30 interface=ether1 network=198.51.100.0
add address=198.51.100.6/30 interface=ether2 network=198.51.100.4
add address=10.44.9.1/24 interface=ether3 network=10.44.9.0
/ip firewall filter
add action=drop chain=forward comment=ssh-deny dst-port=22 protocol=tcp
add action=accept chain=forward comment=transit
/ip route
add distance=1 dst-address=10.44.1.0/24 gateway=198.51.100.1
add distance=1 dst-address=10.44.1.0/24 gateway=198.51.100.5
/ipv6 route
add distance=1 dst-address=2001:db8:44:1::/64 gateway=2001:db8:100:3::1
add distance=1 dst-address=2001:db8:44:1::/64 gateway=2001:db8:100:4::1
/ipv6 address
add address=2001:db8:100:3::2 advertise=no interface=ether1
add address=2001:db8:100:4::2 advertise=no interface=ether2
add address=2001:db8:44:9::1 advertise=no interface=ether3
/ipv6 firewall filter
add action=drop chain=forward comment=ssh-deny dst-port=22 protocol=tcp
add action=accept chain=forward comment=transit
/system identity
set name=chr3
