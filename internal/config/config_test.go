package config

import "testing"

func TestValidateDeviceName(t *testing.T) {
	valid := []string{"fw-hq", "FW_HQ", "a", "fw1.site", "console", "nulled", "com10", "fw_"}
	for _, n := range valid {
		if _, err := ValidateDeviceName(n); err != nil {
			t.Errorf("%q: unexpected error %v", n, err)
		}
	}
	invalid := []string{"", ".fw", "fw.", "fw..", "con", "CON", "nul", "aux", "prn", "com1", "lpt9", "con.hq", "lpt1.site", "-fw"}
	for _, n := range invalid {
		if _, err := ValidateDeviceName(n); err == nil {
			t.Errorf("%q: expected rejection", n)
		}
	}
}
