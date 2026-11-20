package hostguard

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// A made-up UUID in the real ioreg format.
const fakeUUID = "0A1B2C3D-4E5F-6789-ABCD-EF0123456789"

const sample = `+-o J604AP  <class IOPlatformExpertDevice, id 0x1000002b9, registered, matched, active, busy 0 (0 ms), retain 30>
    {
      "IOPolledInterface" = "AppleARMWatchdogTimerHibernateHandler is not serializable"
      "IOPlatformSerialNumber" = "XXXXXXXXXX"
      "IOPlatformUUID" = "` + fakeUUID + `"
      "model" = <"Mac16,1">
    }
`

func TestParseUUID(t *testing.T) {
	got, err := ParseUUID(sample)
	if err != nil || got != fakeUUID {
		t.Fatalf("ParseUUID = %q, %v", got, err)
	}
	lower, err := ParseUUID(strings.Replace(sample, fakeUUID, strings.ToLower(fakeUUID), 1))
	if err != nil || lower != fakeUUID {
		t.Fatalf("lower-case input = %q, %v", lower, err)
	}
	for _, bad := range []string{"", "garbage\n", `"IOPlatformUUID" = "not-a-uuid"`, `"IOPlatformUUID" = ""`} {
		if _, err := ParseUUID(bad); err == nil {
			t.Errorf("ParseUUID(%q) accepted", bad)
		}
	}
}

func TestIDStableAndNotRaw(t *testing.T) {
	run := func() ([]byte, error) { return []byte(sample), nil }
	a, err := ID(run)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ID(run)
	if a != b {
		t.Fatal("ID is not stable")
	}
	sum := sha256.Sum256([]byte("claude-tunnel:" + fakeUUID))
	if a != hex.EncodeToString(sum[:]) {
		t.Fatalf("ID = %s", a)
	}
	if len(a) != 64 {
		t.Fatalf("ID length %d", len(a))
	}
	for _, part := range strings.Split(fakeUUID, "-") {
		if strings.Contains(strings.ToUpper(a), part) {
			t.Fatalf("ID contains a raw UUID part %s", part)
		}
	}
	if _, err := ID(func() ([]byte, error) { return nil, errors.New("no ioreg") }); err == nil {
		t.Fatal("ioreg error not returned")
	}
	if _, err := ID(func() ([]byte, error) { return []byte("garbage"), nil }); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestForbidden(t *testing.T) {
	id := strings.Repeat("ab", 32)
	list := []byte("# owner machines\n\n" + strings.Repeat("cd", 32) + "\n  " + strings.ToUpper(id) + "  \n")
	cases := []struct {
		name string
		list []byte
		id   string
		want bool
	}{
		{"listed, other case and spaces", list, id, true},
		{"not listed", list, strings.Repeat("ef", 32), false},
		{"empty list", nil, id, false},
		{"comment only", []byte("# " + id + "\n"), id, false},
		{"empty id", list, "", false},
	}
	for _, c := range cases {
		if got := Forbidden(c.list, c.id); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
