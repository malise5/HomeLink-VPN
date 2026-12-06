package main

import (
	"testing"
	"time"
)

func TestNextWait(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		expiry time.Time
		want   time.Duration
	}{
		{"no expiry", time.Time{}, time.Minute},
		{"expiry after interval", now.Add(time.Hour), time.Minute},
		{"expiry before interval", now.Add(10 * time.Second), 10*time.Second + 100*time.Millisecond},
		{"already expired", now.Add(-time.Second), minDelay},
	}
	for _, c := range cases {
		if got := nextWait(now, c.expiry, time.Minute); got != c.want {
			t.Errorf("%s: nextWait = %v, want %v", c.name, got, c.want)
		}
	}
}
