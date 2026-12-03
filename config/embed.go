package runtimeconfig

import _ "embed"

// DefaultRuntimeList holds the embedded default runtime package list fallback.
//
//go:embed runtime-default.list
var DefaultRuntimeList []byte

// DeltaRuntimeList holds the embedded incremental runtime package list fallback.
//
//go:embed runtime-delta.list
var DeltaRuntimeList []byte
