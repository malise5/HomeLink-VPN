module github.com/malise5/HomeLink-VPN/services/gateway-agent

go 1.26.0

require (
	github.com/malise5/HomeLink-VPN/packages/netengine v0.0.0
	golang.zx2c4.com/wireguard/wgctrl v0.0.0-20241231184526-a9ab2273dd10
)

require (
	github.com/vishvananda/netlink v1.3.1 // indirect
	github.com/vishvananda/netns v0.0.5 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/malise5/HomeLink-VPN/packages/netengine => ../../packages/netengine
