// Derived from Apple Silicon hardware/OS matrices documented in
// https://github.com/yreidev/workbuddy2api-panel/blob/main/internal/upstream/device_profile.go
package workbuddy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
)

const (
	defaultDeviceName       = "MacBook Pro"
	defaultCPUModel         = "Apple M2"
	defaultCPUCores         = 8
	defaultMemoryGB         = 16
	defaultOSProductVersion = "15.6"
	defaultDarwinRelease    = "24.6.0"
	defaultChromeMajorVer   = "138.0.7204.251"
	defaultElectronVer      = "37.10.3"
	maxDeviceNameHeaderLen  = 64
)

// macDeviceProfile describes a coherent virtual Apple Silicon Mac profile so
// chat, billing, check-in, login, and session presence stay self-consistent.
type macDeviceProfile struct {
	DeviceName       string
	CPUModel         string
	CPUCores         int
	MemoryGB         int
	OSProductVersion string
	DarwinRelease    string
}

func (p macDeviceProfile) platformVersion() string {
	ver := strings.TrimSpace(p.OSProductVersion)
	if ver == "" {
		ver = defaultOSProductVersion
	}
	return "macos/" + ver
}

type macHardwareSpec struct {
	deviceName string
	cpuModel   string
	cpuCores   int
	memoryGB   int
}

type macOSReleasePair struct {
	productVersion string
	darwinRelease  string
}

var defaultMacDeviceProfile = macDeviceProfile{
	DeviceName:       defaultDeviceName,
	CPUModel:         defaultCPUModel,
	CPUCores:         defaultCPUCores,
	MemoryGB:         defaultMemoryGB,
	OSProductVersion: defaultOSProductVersion,
	DarwinRelease:    defaultDarwinRelease,
}

var macHardwareSpecs = []macHardwareSpec{
	{"MacBook Air", "Apple M1", 8, 8},
	{"MacBook Air", "Apple M1", 8, 16},
	{"MacBook Pro", "Apple M1 Pro", 10, 16},
	{"MacBook Pro", "Apple M1 Pro", 10, 32},
	{"MacBook Air", "Apple M2", 8, 16},
	{"MacBook Air", "Apple M2", 8, 24},
	{"MacBook Pro", "Apple M2", 8, 16},
	{"MacBook Pro", "Apple M2 Pro", 10, 16},
	{"MacBook Pro", "Apple M2 Pro", 12, 32},
	{"Mac mini", "Apple M2", 8, 16},
	{"Mac Studio", "Apple M2 Max", 12, 32},
	{"MacBook Air", "Apple M3", 8, 16},
	{"MacBook Air", "Apple M3", 8, 24},
	{"MacBook Pro", "Apple M3", 8, 16},
	{"MacBook Pro", "Apple M3 Pro", 11, 18},
	{"MacBook Pro", "Apple M3 Pro", 12, 36},
	{"MacBook Pro", "Apple M3 Max", 14, 36},
	{"iMac", "Apple M3", 8, 16},
	{"MacBook Air", "Apple M4", 10, 16},
	{"MacBook Air", "Apple M4", 10, 24},
	{"MacBook Pro", "Apple M4", 10, 16},
	{"MacBook Pro", "Apple M4", 10, 24},
	{"MacBook Pro", "Apple M4 Pro", 12, 24},
	{"MacBook Pro", "Apple M4 Pro", 14, 48},
	{"MacBook Pro", "Apple M4 Max", 14, 36},
	{"Mac mini", "Apple M4", 10, 16},
	{"Mac mini", "Apple M4 Pro", 12, 24},
}

var macOSReleases = []macOSReleasePair{
	{"15.2", "24.2.0"},
	{"15.3.1", "24.3.0"},
	{"15.3.2", "24.3.0"},
	{"15.4.1", "24.4.0"},
	{"15.5", "24.5.0"},
	{"15.6", "24.6.0"},
	{"15.6.1", "24.6.0"},
}

func randomDeviceUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func deterministicDeviceUUID(seed string) string {
	sum := sha256.Sum256([]byte("wb-device-id:v1:" + strings.ToLower(strings.TrimSpace(seed))))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// accountDeviceID returns the persisted device_id when present, otherwise a
// deterministic lowercase UUID v4 derived from site + uid.
func accountDeviceID(stored credential) string {
	if id := strings.ToLower(strings.TrimSpace(stored.DeviceID)); id != "" {
		return id
	}
	seed := strings.TrimSpace(stored.Site) + "|" + strings.TrimSpace(stored.UID)
	if strings.TrimSpace(stored.UID) == "" {
		return ""
	}
	return deterministicDeviceUUID(seed)
}

func deviceProfileForSeed(seed string) macDeviceProfile {
	seed = strings.ToLower(strings.TrimSpace(seed))
	if seed == "" {
		return defaultMacDeviceProfile
	}
	sum := sha256.Sum256([]byte("wb-mac-profile:v1:" + seed))
	hw := macHardwareSpecs[int(binary.BigEndian.Uint32(sum[0:4])%uint32(len(macHardwareSpecs)))]
	rel := macOSReleases[int(binary.BigEndian.Uint32(sum[4:8])%uint32(len(macOSReleases)))]
	return macDeviceProfile{
		DeviceName:       hw.deviceName,
		CPUModel:         hw.cpuModel,
		CPUCores:         hw.cpuCores,
		MemoryGB:         hw.memoryGB,
		OSProductVersion: rel.productVersion,
		DarwinRelease:    rel.darwinRelease,
	}
}

func accountDeviceProfile(stored credential) macDeviceProfile {
	return deviceProfileForSeed(accountDeviceID(stored))
}

func encodeDeviceNameHeader(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	runes := []rune(name)
	if len(runes) > maxDeviceNameHeaderLen {
		name = string(runes[:maxDeviceNameHeaderLen])
	}
	return url.PathEscape(name)
}
