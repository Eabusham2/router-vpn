package main

import (
	"math"
	"sync"
	"time"

	"router-vpn/internal/mobileperf"
)

const smartPerformanceTTL = 15 * time.Minute

// Statistics only: a cached rank never proves that a tunnel is connected.
type smartPerformanceSample struct {
	Mode                                                 string
	Download, Upload, Idle, DownloadLoaded, UploadLoaded float64
	Observed                                             time.Time
}

func (s smartPerformanceSample) valid(now time.Time) bool {
	if s.Mode == "" || s.Observed.IsZero() || s.Observed.After(now) || now.Sub(s.Observed) > smartPerformanceTTL {
		return false
	}
	for _, v := range []float64{s.Download, s.Upload, s.Idle, s.DownloadLoaded, s.UploadLoaded} {
		if v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			return false
		}
	}
	return true
}

// Form the speed band over the entire set before sorting. A pairwise 10%
// comparator is non-transitive and can select a slower path depending on order.
// Normalize both directions so a large download cannot hide unusable upload.
func rankSmartPerformance(samples []smartPerformanceSample, now time.Time) []string {
	rows := make([]mobileperf.SmartPerformanceSample, 0, len(samples))
	for _, s := range samples {
		if !s.valid(now) {
			continue
		}
		rows = append(rows, mobileperf.SmartPerformanceSample{Mode: s.Mode, Download: s.Download, Upload: s.Upload,
			Idle: s.Idle, DownloadLoaded: s.DownloadLoaded, UploadLoaded: s.UploadLoaded, ObservedUnixMS: s.Observed.UnixMilli()})
	}
	order := mobileperf.RankSmartPerformanceSamples(rows, now)
	if len(order) == 0 {
		return nil
	}
	return order
}

// Bounded, private, in-memory statistics. Keys contain only hashes of the
// exact network/profile/assets, never credentials or a transferable path proof.
type smartPerformanceCache struct {
	mu      sync.Mutex
	samples map[string]smartPerformanceSample
}

func (c *smartPerformanceCache) put(key string, sample smartPerformanceSample, now time.Time) {
	if key == "" || !sample.valid(now) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.samples == nil {
		c.samples = make(map[string]smartPerformanceSample)
	}
	for k, s := range c.samples {
		if !s.valid(now) {
			delete(c.samples, k)
		}
	}
	if _, exists := c.samples[key]; !exists && len(c.samples) >= 128 {
		var oldest string
		var stamp time.Time
		for k, s := range c.samples {
			if oldest == "" || s.Observed.Before(stamp) {
				oldest, stamp = k, s.Observed
			}
		}
		delete(c.samples, oldest)
	}
	c.samples[key] = sample
}

func (c *smartPerformanceCache) get(key string, now time.Time) (smartPerformanceSample, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.samples[key]
	return s, key != "" && ok && s.valid(now)
}
