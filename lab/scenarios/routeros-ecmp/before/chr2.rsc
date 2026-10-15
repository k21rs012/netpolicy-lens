# RouterOS 7 dual-stack ECMP laboratory
/system identity
set name=chr2
/ip address
add address=192.0.2.6/30 interface=ether1
add address=198.51.100.5/30 interface=ether2
/ip route
add dst-address=10.44.9.0/24 gateway=198.51.100.6 distance=1
add dst-address=10.44.1.0/24 gateway=192.0.2.5 distance=1
/ip firewall filter
add chain=forward action=drop protocol=tcp dst-port=22 comment=ssh-deny
add chain=forward action=accept protocol=tcp dst-port=443 comment=branch-https
add chain=forward action=accept comment=transit
/ipv6 address
add address=2001:db8:100:2::2/64 interface=ether1 advertise=no
add address=2001:db8:100:4::1/64 interface=ether2 advertise=no
/ipv6 route
add dst-address=2001:db8:44:9::/64 gateway=2001:db8:100:4::2 distance=1
add dst-address=2001:db8:44:1::/64 gateway=2001:db8:100:2::1 distance=1
/ipv6 firewall filter
add chain=forward action=drop protocol=tcp dst-port=22 comment=ssh-deny
add chain=forward action=accept protocol=tcp dst-port=443 comment=branch-https
add chain=forward action=accept comment=transit
