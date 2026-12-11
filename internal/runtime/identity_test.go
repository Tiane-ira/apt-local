package runtime

import (
	"strings"
	"testing"
)

func TestLookupPasswdAndGroupLines(t *testing.T) {
	passwdData := []byte("# comment\nmalformed:line\nroot:x:0:0:root:/root:/bin/bash\ndamn:x:1001:1001:damn,,,:/home/damn:/bin/bash\n")
	if got, ok := lookupPasswdLine(passwdData, 1001); !ok || got != "damn:x:1001:1001:damn,,,:/home/damn:/bin/bash" {
		t.Fatalf("lookupPasswdLine(1001) = (%q, %v)", got, ok)
	}
	if _, ok := lookupPasswdLine(passwdData, 2000); ok {
		t.Fatalf("expected missing uid 2000")
	}

	groupData := []byte("# comment\nbad:group\nroot:x:0:\ndamn:x:1001:\n")
	if got, ok := lookupGroupLine(groupData, 1001); !ok || got != "damn:x:1001:" {
		t.Fatalf("lookupGroupLine(1001) = (%q, %v)", got, ok)
	}
	if _, ok := lookupGroupLine(groupData, 2000); ok {
		t.Fatalf("expected missing gid 2000")
	}
}

func TestMergeIdentityFileAppendReplaceAndNoop(t *testing.T) {
	guestPasswd := []byte("root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n")
	hostEntry := "damn:x:1001:1001:damn,,,:/home/damn:/bin/bash"

	// Append missing UID while preserving existing system entries.
	merged, changed := mergeIdentityFile(guestPasswd, 1001, 7, hostEntry)
	if !changed {
		t.Fatalf("expected changed=true when appending missing UID")
	}
	got := string(merged)
	if !strings.Contains(got, "root:x:0:0:root:/root:/bin/bash\n") || !strings.Contains(got, hostEntry+"\n") {
		t.Fatalf("unexpected merged passwd:\n%s", got)
	}

	// Exact entry already present -> changed=false.
	mergedAgain, changedAgain := mergeIdentityFile(merged, 1001, 7, hostEntry)
	if changedAgain || string(mergedAgain) != got {
		t.Fatalf("expected no-op when entry already matches, changed=%v", changedAgain)
	}

	// Colliding UID entry -> replaced with host entry.
	colliding := []byte("root:x:0:0:root:/root:/bin/bash\nubuntu:x:1001:1001:Ubuntu:/home/ubuntu:/bin/bash\n")
	replaced, changedReplace := mergeIdentityFile(colliding, 1001, 7, hostEntry)
	if !changedReplace {
		t.Fatalf("expected changed=true when replacing colliding UID")
	}
	if strings.Contains(string(replaced), "ubuntu:x:1001:") || !strings.Contains(string(replaced), hostEntry+"\n") {
		t.Fatalf("expected ubuntu entry replaced by hostEntry, got:\n%s", string(replaced))
	}
}

func TestSanitizeIdentityField(t *testing.T) {
	got := sanitizeIdentityField("  alice:bad\r\nname  ")
	if got != "alicebadname" {
		t.Fatalf("sanitizeIdentityField = %q, want %q", got, "alicebadname")
	}
}
