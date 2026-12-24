package tuic

import M "github.com/sagernet/sing/common/metadata"

const (
	addressFqdn = 0x00
	addressIPv4 = 0x01
	addressIPv6 = 0x02
	addressNone = 0xff
)

var AddressSerializer = M.NewSerializer(
	M.AddressFamilyByte(addressFqdn, M.AddressFamilyFqdn),
	M.AddressFamilyByte(addressIPv4, M.AddressFamilyIPv4),
	M.AddressFamilyByte(addressIPv6, M.AddressFamilyIPv6),
	M.AddressFamilyByte(addressNone, M.AddressFamilyEmpty),
)
