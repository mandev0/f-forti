package secret

import "testing"

func TestRoundTrip(t *testing.T) {
	p, err := Protect("group key ü")
	if err != nil {
		t.Fatal(err)
	}
	if s, err := Unprotect(p); err != nil || s != "group key ü" {
		t.Fatal(s, err)
	}
	for _, bad := range []string{"", "!!", "AAAA"} {
		if _, err := Unprotect(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
