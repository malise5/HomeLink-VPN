package netengine

import "testing"

func TestValidateIfName(t *testing.T) {
	valid := []string{"hl0", "wlan0", "enp1s0", "br-68e5672190c5", "eth0.100", "a", "abcdefghijklmno"}
	for _, name := range valid {
		if err := ValidateIfName(name); err != nil {
			t.Errorf("ValidateIfName(%q) = %v, want nil", name, err)
		}
	}
	invalid := []string{"", ".", "..", "-x", "abcdefghijklmnop", "wl an0", "eth0;drop", `x"y`, "a/b", "a}b", "é0"}
	for _, name := range invalid {
		if err := ValidateIfName(name); err == nil {
			t.Errorf("ValidateIfName(%q) = nil, want error", name)
		}
	}
}
