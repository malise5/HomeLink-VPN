// Package netengine is HomeLink's operating-system networking layer (spec
// component 4). Subpackages manage WireGuard, the HomeLink nftables table,
// policy routing and host detection. All values that reach the kernel or the
// nft parser are validated, typed values; nothing is interpolated from
// untrusted strings.
package netengine

import (
	"fmt"
	"regexp"
)

// Linux IFNAMSIZ is 16 including the trailing NUL.
const maxIfNameLen = 15

var ifNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// ValidateIfName reports whether name is a safe Linux interface name. The
// accepted alphabet is deliberately narrower than the kernel's so names can be
// embedded in nft scripts and logs without quoting concerns.
func ValidateIfName(name string) error {
	if name == "" {
		return fmt.Errorf("interface name is empty")
	}
	if len(name) > maxIfNameLen {
		return fmt.Errorf("interface name %q exceeds %d characters", name, maxIfNameLen)
	}
	if !ifNameRE.MatchString(name) {
		return fmt.Errorf("interface name %q contains unsupported characters", name)
	}
	return nil
}
