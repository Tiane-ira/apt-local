package runtime

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func lookupIdentityLine(data []byte, id int, minFields int) (string, bool) {
	targetID := strconv.Itoa(id)
	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	for _, raw := range strings.Split(normalized, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < minFields {
			continue
		}
		if fields[2] == targetID {
			return line, true
		}
	}
	return "", false
}

func lookupPasswdLine(data []byte, uid int) (string, bool) {
	return lookupIdentityLine(data, uid, 7)
}

func lookupGroupLine(data []byte, gid int) (string, bool) {
	return lookupIdentityLine(data, gid, 4)
}

func sanitizeIdentityField(s string) string {
	r := strings.NewReplacer(":", "", "\r", "", "\n", "")
	return strings.TrimSpace(r.Replace(s))
}

func runGetentLine(database string, id int, minFields int) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "getent", database, strconv.Itoa(id)).Output()
	if err != nil {
		return "", false
	}
	return lookupIdentityLine(out, id, minFields)
}

func resolveHostIdentityLines(uid, gid int) (passwdLine, groupLine string) {
	if uid != 0 {
		if data, err := os.ReadFile("/etc/passwd"); err == nil {
			if line, ok := lookupPasswdLine(data, uid); ok {
				passwdLine = line
			}
		}
		if passwdLine == "" {
			if line, ok := runGetentLine("passwd", uid, 7); ok {
				passwdLine = line
			}
		}
		if passwdLine == "" {
			user := sanitizeIdentityField(os.Getenv("USER"))
			if user == "" {
				user = sanitizeIdentityField(os.Getenv("LOGNAME"))
			}
			if user == "" {
				user = fmt.Sprintf("u%d", uid)
			}

			home := sanitizeIdentityField(os.Getenv("HOME"))
			if home == "" {
				if h, err := os.UserHomeDir(); err == nil {
					home = sanitizeIdentityField(h)
				}
			}
			if home == "" {
				home = "/home/" + user
			}

			shell := sanitizeIdentityField(os.Getenv("SHELL"))
			if shell == "" {
				shell = "/bin/bash"
			}

			passwdLine = fmt.Sprintf("%s:x:%d:%d::%s:%s", user, uid, gid, home, shell)
		}
	}

	if gid != 0 {
		if data, err := os.ReadFile("/etc/group"); err == nil {
			if line, ok := lookupGroupLine(data, gid); ok {
				groupLine = line
			}
		}
		if groupLine == "" {
			if line, ok := runGetentLine("group", gid, 4); ok {
				groupLine = line
			}
		}
		if groupLine == "" {
			groupName := ""
			if passwdLine != "" {
				if idx := strings.IndexByte(passwdLine, ':'); idx > 0 {
					groupName = sanitizeIdentityField(passwdLine[:idx])
				}
			}
			if groupName == "" {
				groupName = fmt.Sprintf("g%d", gid)
			}
			groupLine = fmt.Sprintf("%s:x:%d:", groupName, gid)
		}
	}

	return passwdLine, groupLine
}

func mergeIdentityFile(guestData []byte, id int, minFields int, entryLine string) ([]byte, bool) {
	entry := strings.TrimRight(strings.ReplaceAll(entryLine, "\r\n", "\n"), "\r\n")
	if entry == "" {
		return guestData, false
	}

	targetID := strconv.Itoa(id)
	normalized := strings.ReplaceAll(string(guestData), "\r\n", "\n")
	normalized = strings.TrimSuffix(normalized, "\n")

	var lines []string
	if normalized != "" {
		lines = strings.Split(normalized, "\n")
	}

	found := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Split(trimmed, ":")
		if len(fields) < minFields {
			continue
		}
		if fields[2] == targetID {
			lines[i] = entry
			found = true
		}
	}
	if !found {
		lines = append(lines, entry)
	}

	merged := []byte(strings.Join(lines, "\n") + "\n")
	return merged, !bytes.Equal(guestData, merged)
}
