package service

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Unit represents a parsed systemd .service definition adapted for userspace execution.
type Unit struct {
	Name             string            `json:"name"`
	Package          string            `json:"package"`
	Description      string            `json:"description,omitempty"`
	Type             string            `json:"type,omitempty"`
	ExecStart        []string          `json:"exec_start"`
	ExecStartPre     [][]string        `json:"exec_start_pre,omitempty"`
	ExecStop         []string          `json:"exec_stop,omitempty"`
	WorkingDirectory string            `json:"working_directory,omitempty"`
	Environment      map[string]string `json:"environment,omitempty"`
	EnvironmentFiles []string          `json:"environment_files,omitempty"`
	Restart          string            `json:"restart,omitempty"`
	SourcePath       string            `json:"source_path"`
}

func ServicesDir(dbDir string) string {
	return filepath.Join(dbDir, "services")
}

// ParseSystemdUnit parses an INI-style systemd .service file.
func ParseSystemdUnit(name, pkgName, sourcePath, content string) (Unit, error) {
	u := Unit{
		Name:        strings.TrimSuffix(name, ".service"),
		Package:     pkgName,
		SourcePath:  sourcePath,
		Environment: make(map[string]string),
	}

	scanner := bufio.NewScanner(strings.NewReader(content))
	var section string
	var pendingLine string

	for scanner.Scan() {
		raw := scanner.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasSuffix(trimmed, "\\") {
			pendingLine += strings.TrimSuffix(trimmed, "\\") + " "
			continue
		}
		line := strings.TrimSpace(pendingLine + trimmed)
		pendingLine = ""

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])

		switch section {
		case "Unit":
			if key == "Description" {
				u.Description = val
			}
		case "Service":
			switch key {
			case "Type":
				u.Type = val
			case "ExecStart":
				if val == "" {
					u.ExecStart = nil
				} else {
					u.ExecStart = parseExecCommand(val)
				}
			case "ExecStartPre":
				if parsed := parseExecCommand(val); len(parsed) > 0 {
					u.ExecStartPre = append(u.ExecStartPre, parsed)
				}
			case "ExecStop":
				u.ExecStop = parseExecCommand(val)
			case "WorkingDirectory":
				u.WorkingDirectory = val
			case "Restart":
				u.Restart = val
			case "Environment":
				parseEnvAssignments(val, u.Environment)
			case "EnvironmentFile":
				u.EnvironmentFiles = append(u.EnvironmentFiles, strings.TrimPrefix(val, "-"))
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return Unit{}, fmt.Errorf("scan unit %s: %w", name, err)
	}
	if len(u.ExecStart) == 0 {
		return Unit{}, fmt.Errorf("service %s has no ExecStart", name)
	}
	return u, nil
}

// RegisterFromFiles scans installedFiles inside rootfsDir for systemd .service units
// and persists them into dbDir/services/.
func RegisterFromFiles(dbDir, rootfsDir, pkgName string, installedFiles []string) ([]Unit, error) {
	svcDir := ServicesDir(dbDir)
	if err := os.MkdirAll(svcDir, 0o755); err != nil {
		return nil, fmt.Errorf("create services dir: %w", err)
	}

	var registered []Unit
	seen := make(map[string]bool)

	for _, dpkgPath := range installedFiles {
		if !isSystemdServicePath(dpkgPath) {
			continue
		}
		hostFile := filepath.Join(rootfsDir, filepath.FromSlash(strings.TrimPrefix(dpkgPath, "/")))
		info, err := os.Lstat(hostFile)
		if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		data, err := os.ReadFile(hostFile)
		if err != nil {
			continue
		}
		unitName := strings.TrimSuffix(filepath.Base(hostFile), ".service")
		if seen[unitName] {
			continue
		}
		unit, err := ParseSystemdUnit(unitName, pkgName, dpkgPath, string(data))
		if err != nil {
			continue
		}
		seen[unitName] = true
		if err := SaveUnit(dbDir, unit); err != nil {
			return registered, err
		}
		registered = append(registered, unit)
	}
	return registered, nil
}

func isSystemdServicePath(dpkgPath string) bool {
	if !strings.HasSuffix(dpkgPath, ".service") {
		return false
	}
	// Skip template units like foo@.service unless instantiated.
	if strings.Contains(filepath.Base(dpkgPath), "@.service") {
		return false
	}
	prefixes := []string{
		"/lib/systemd/system/",
		"/usr/lib/systemd/system/",
		"/etc/systemd/system/",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(dpkgPath, p) {
			return true
		}
	}
	return false
}

func SaveUnit(dbDir string, unit Unit) error {
	svcDir := ServicesDir(dbDir)
	if err := os.MkdirAll(svcDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(unit, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(svcDir, unit.Name+".json"), append(data, '\n'), 0o644)
}

func LoadUnit(dbDir, name string) (Unit, error) {
	name = strings.TrimSuffix(name, ".service")
	data, err := os.ReadFile(filepath.Join(ServicesDir(dbDir), name+".json"))
	if err != nil {
		return Unit{}, fmt.Errorf("load service %q: %w", name, err)
	}
	var u Unit
	if err := json.Unmarshal(data, &u); err != nil {
		return Unit{}, fmt.Errorf("parse service %q: %w", name, err)
	}
	return u, nil
}

func ListUnits(dbDir string) ([]Unit, error) {
	entries, err := os.ReadDir(ServicesDir(dbDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []Unit
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		u, err := LoadUnit(dbDir, strings.TrimSuffix(e.Name(), ".json"))
		if err == nil {
			out = append(out, u)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func RemovePackageUnits(dbDir, pkgName string) {
	units, err := ListUnits(dbDir)
	if err != nil {
		return
	}
	for _, u := range units {
		if u.Package == pkgName {
			_ = os.Remove(filepath.Join(ServicesDir(dbDir), u.Name+".json"))
		}
	}
}

func parseExecCommand(raw string) []string {
	tokens := splitShellWords(raw)
	if len(tokens) == 0 {
		return nil
	}
	// Strip systemd ExecStart prefixes (-, @, +, !, !!) from the executable path.
	tokens[0] = strings.TrimLeft(tokens[0], "-@+!:")
	if tokens[0] == "" {
		return nil
	}
	return tokens
}

func parseEnvAssignments(raw string, dst map[string]string) {
	for _, tok := range splitShellWords(raw) {
		eq := strings.IndexByte(tok, '=')
		if eq > 0 {
			dst[tok[:eq]] = tok[eq+1:]
		}
	}
}

func splitShellWords(s string) []string {
	var args []string
	var cur strings.Builder
	var quote rune
	inWord := false

	for i := 0; i < len(s); i++ {
		c := rune(s[i])
		if quote != 0 {
			if c == quote {
				quote = 0
				continue
			}
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			cur.WriteRune(c)
			continue
		}

		switch {
		case c == '\'' || c == '"':
			quote = c
			inWord = true
		case c == ' ' || c == '\t':
			if inWord {
				args = append(args, cur.String())
				cur.Reset()
				inWord = false
			}
		case c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			inWord = true
		default:
			cur.WriteRune(c)
			inWord = true
		}
	}
	if inWord {
		args = append(args, cur.String())
	}
	return args
}
