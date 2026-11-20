// Package hostguard identifies the Mac without storing its hardware UUID,
// so the seeded client can refuse to run on the owner's own machines.
package hostguard

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

// IoregArgs is the read-only ioreg call that prints IOPlatformUUID.
var IoregArgs = []string{"/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"}

var (
	uuidLine = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([^"]*)"`)
	uuidForm = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
)

// ParseUUID returns IOPlatformUUID from ioreg output, in upper case.
func ParseUUID(ioregOut string) (string, error) {
	m := uuidLine.FindStringSubmatch(ioregOut)
	if m == nil {
		return "", errors.New("hostguard: IOPlatformUUID not found")
	}
	if !uuidForm.MatchString(m[1]) {
		return "", errors.New("hostguard: IOPlatformUUID has an unexpected form")
	}
	return strings.ToUpper(m[1]), nil
}

// ID returns the host ID: the hex SHA-256 of "claude-tunnel:" + UUID.
// run returns the ioreg output; the raw UUID is never returned or stored.
func ID(run func() ([]byte, error)) (string, error) {
	out, err := run()
	if err != nil {
		return "", fmt.Errorf("hostguard: ioreg: %w", err)
	}
	uuid, err := ParseUUID(string(out))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte("claude-tunnel:" + uuid))
	return hex.EncodeToString(sum[:]), nil
}

// RunIoreg runs the real read-only ioreg command.
func RunIoreg() ([]byte, error) {
	return exec.Command(IoregArgs[0], IoregArgs[1:]...).Output()
}

// Forbidden reports whether id is listed in list: one ID per line; blank
// lines and lines starting with "#" are ignored; case is ignored.
func Forbidden(list []byte, id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	sc := bufio.NewScanner(bytes.NewReader(list))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.EqualFold(line, id) {
			return true
		}
	}
	return false
}
