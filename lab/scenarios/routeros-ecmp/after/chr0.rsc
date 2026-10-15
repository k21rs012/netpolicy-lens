# RouterOS 7 dual-stack ECMP laboratory
/system identity
set name=chr0
/ip address
add address=10.44.1.1/24 interface=ether1
add address=192.0.2.1/30 interface=ether2
add address=192.0.2.5/30 interface=ether3
/ip route
add dst-address=10.44.9.0/24 gateway=192.0.2.2 distance=1
add dst-address=10.44.9.0/24 gateway=192.0.2.6 distance=1
/ip firewall filter
add chain=forward action=drop protocol=tcp dst-port=22 comment=ssh-deny
add chain=forward action=accept comment=transit
/ipv6 address
add address=2001:db8:44:1::1/64 interface=ether1 advertise=no
add address=2001:db8:100:1::1/64 interface=ether2 advertise=no
add address=2001:db8:100:2::1/64 interface=ether3 advertise=no
/ipv6 route
add dst-address=2001:db8:44:9::/64 gateway=2001:db8:100:1::2 distance=1
add dst-address=2001:db8:44:9::/64 gateway=2001:db8:100:2::2 distance=1
/ipv6 firewall filter
add chain=forward action=drop protocol=tcp dst-port=22 comment=ssh-deny
add chain=forward action=accept comment=transit
