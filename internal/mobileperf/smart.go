package mobileperf

import (
	"encoding/json"
	"errors"
	"math"
	"sort"
	"time"
)

// These are statistics, never a native-session, path, or adoption capability.
const SmartPerformanceTTL = 15 * time.Minute
const smartSampleLimit = 128

type SmartPerformanceSample struct {
	Mode           string  `json:"mode"`
	Download       float64 `json:"download_mbps"`
	Upload         float64 `json:"upload_mbps"`
	Idle           float64 `json:"idle_ms"`
	DownloadLoaded float64 `json:"download_loaded_ms"`
	UploadLoaded   float64 `json:"upload_loaded_ms"`
	ObservedUnixMS int64   `json:"observed_unix_ms"`
}

func (s SmartPerformanceSample) valid(now time.Time) bool {
	stamp := now.UnixMilli()
	if s.Mode == "" || s.ObservedUnixMS <= 0 || s.ObservedUnixMS > stamp || stamp-s.ObservedUnixMS > SmartPerformanceTTL.Milliseconds() {
		return false
	}
	for _, value := range []float64{s.Download, s.Upload, s.Idle, s.DownloadLoaded, s.UploadLoaded} {
		if value <= 0 || math.IsNaN(value) || math.IsInf(value, 0) {
			return false
		}
	}
	return true
}

// RankSmartPerformanceSamples preserves the desktop's complete-set speed band.
// Each platform retains all filtering, measurement and connection authority.
func RankSmartPerformanceSamples(samples []SmartPerformanceSample, now time.Time) []string {
	if len(samples) > smartSampleLimit {
		return nil
	}
	valid := make([]SmartPerformanceSample, 0, len(samples))
	seen := make(map[string]bool)
	var down, up float64
	for _, sample := range samples {
		if !sample.valid(now) || seen[sample.Mode] {
			continue
		}
		seen[sample.Mode] = true
		valid = append(valid, sample)
		down, up = math.Max(down, sample.Download), math.Max(up, sample.Upload)
	}
	speed := func(s SmartPerformanceSample) float64 {
		return math.Sqrt(s.Download/down) * math.Sqrt(s.Upload/up)
	}
	var fastest float64
	for _, sample := range valid {
		fastest = math.Max(fastest, speed(sample))
	}
	sort.SliceStable(valid, func(i, j int) bool {
		a, b := valid[i], valid[j]
		as, bs := speed(a), speed(b)
		ab, bb := as >= fastest*0.9, bs >= fastest*0.9
		if ab != bb {
			return ab
		}
		if !ab && as != bs {
			return as > bs
		}
		al, bl := math.Max(a.DownloadLoaded, a.UploadLoaded), math.Max(b.DownloadLoaded, b.UploadLoaded)
		if al != bl {
			return al < bl
		}
		if a.Idle != b.Idle {
			return a.Idle < b.Idle
		}
		if as != bs {
			return as > bs
		}
		return a.Mode < b.Mode
	})
	order := make([]string, len(valid))
	for i, sample := range valid {
		order[i] = sample.Mode
	}
	return order
}

// RankSmartPerformance is the bounded, strict JSON binding used by both mobile
// apps. Malformed/ambiguous requests fail. Invalid, expired and future samples
// are excluded; they never become zero-latency winners.
func RankSmartPerformance(request string) (string, error) {
	var value struct {
		Schema  int                      `json:"schema"`
		Samples []SmartPerformanceSample `json:"samples"`
	}
	if err := exact(request, &value, 64*1024); err != nil {
		return "", err
	}
	if value.Schema != 1 || len(value.Samples) > smartSampleLimit {
		return "", errors.New("SMART ranking requires schema 1 and at most 128 samples")
	}
	filtered := make([]SmartPerformanceSample, 0, len(value.Samples))
	for _, sample := range value.Samples {
		if len(sample.Mode) == 0 || len(sample.Mode) > 96 {
			continue
		}
		safe := true
		for _, c := range sample.Mode {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
				safe = false
				break
			}
		}
		if safe {
			filtered = append(filtered, sample)
		}
	}
	result := struct {
		Schema int      `json:"schema"`
		Order  []string `json:"ranked_modes"`
	}{1, RankSmartPerformanceSamples(filtered, time.Now())}
	body, err := json.Marshal(result)
	return string(body), err
}
