package cve

import "time"

// Default sync backoff values. A failed refresh is retried soon, then backs off
// exponentially so a broken upstream feed cannot hammer NVD every tick.
const (
	DefaultRetryBackoff      = 2 * time.Second
	DefaultSyncBackoff       = time.Minute
	DefaultSyncMaxBackoff    = 6 * time.Hour
	DefaultSyncMaxStaleness  = 2 * time.Hour
	DefaultContinuousOverlap = 72 * time.Hour
)

// BackoffDelay returns the wait before retry number failures+1. failures is the
// number of consecutive failures; base is the first retry delay and max caps
// the series. A non-positive failures value means the first retry.
func BackoffDelay(failures int, base, max time.Duration) time.Duration {
	if failures < 1 {
		failures = 1
	}
	if base <= 0 {
		base = DefaultSyncBackoff
	}
	if max <= 0 {
		max = DefaultSyncMaxBackoff
	}
	if max < base {
		max = base
	}
	d := base
	for i := 1; i < failures; i++ {
		if d >= max/2 {
			return max
		}
		d *= 2
	}
	if d > max {
		return max
	}
	return d
}

// SyncDue reports whether a continuous sync should run now. nextAttempt wins
// when set (failure backoff); otherwise the interval since the last success is
// used. A zero interval means every tick is due.
func SyncDue(now time.Time, lastSuccess, nextAttempt *time.Time, interval time.Duration) bool {
	now = now.UTC()
	if nextAttempt != nil {
		return !nextAttempt.After(now)
	}
	if interval <= 0 || lastSuccess == nil {
		return true
	}
	return !now.Before(lastSuccess.UTC().Add(interval))
}
