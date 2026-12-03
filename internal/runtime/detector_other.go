//go:build !linux

package runtime

import "runtime"

// DetectCapabilities returns non-Linux host capability defaults (for development/offline-pack hosts).
func DetectCapabilities() Capabilities {
	return Capabilities{
		GOOS:        runtime.GOOS,
		UserNS:      false,
		UserNSNote:  "Linux namespaces are only available on Linux",
		OverlayNote: "not applicable on " + runtime.GOOS,
	}
}
