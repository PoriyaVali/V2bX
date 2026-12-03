//go:build !linux

package shield

func supported() error             { return errUnsupported }
func readPressure() pressure       { return pressure{} }
func harden() ([]string, []string) { return nil, nil }
func listeners() []listener        { return nil }
func sshConfigPorts() []uint16     { return nil }
func ephemeralPorts() portRange    { return portRange{32768, 60999} }
func ufwEnabled() bool             { return false }
func ufwRules() (string, string)   { return "", "" }
func enableAccounting() string     { return "" }

func legacyTables() []string { return nil }
