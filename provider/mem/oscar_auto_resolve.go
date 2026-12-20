// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package mem

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/common/model"

	"github.com/prometheus/alertmanager/alert"
)

// AutoResolveAnnotation is the OSCAR receivers' auto-resolve marker: the
// rule's duration (`<n>s|m|h|d`), posted with endsAt = post time + duration.
const AutoResolveAnnotation = "auto_resolve_after"

var autoResolveDuration = regexp.MustCompile(`^(\d{1,9})([smhd])$`)

// maxAutoResolve bounds the duration as the receivers bound legacy expiry (365 days),
// so the end time can never overflow; a longer value leaves the post unchanged.
const maxAutoResolve = 365 * 24 * time.Hour

// clearSeverities are the receivers' clear values (oscar-trapreceiver auto_resolve.CLEARED_SEVERITIES):
// a clear is never stamped and must not restart a problem's clock.
var clearSeverities = map[string]bool{"clear": true, "cleared": true, "ok": true, "normal": true}

var autoResolveUnits = map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}

// parseAutoResolve returns the marker's duration, or false when it does not parse.
func parseAutoResolve(value model.LabelValue) (time.Duration, bool) {
	match := autoResolveDuration.FindStringSubmatch(strings.ToLower(strings.TrimSpace(string(value))))
	if match == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(match[1], 10, 64)
	unit := autoResolveUnits[match[2]]
	if err != nil || n <= 0 || n > int64(maxAutoResolve/unit) {
		return 0, false
	}
	return time.Duration(n) * unit, true
}

// isClear matches the receivers' is_clear: a clear severity or is_resolution=true.
func isClear(labels model.LabelSet) bool {
	return clearSeverities[strings.ToLower(strings.TrimSpace(string(labels["severity"])))] ||
		strings.ToLower(strings.TrimSpace(string(labels["is_resolution"]))) == "true"
}

// keepAutoResolveClock is OSC-1405 (Netcool parity). A repeat posted without an
// end time (its auto-resolve rule did not match, was switched off, or could not
// be evaluated) of an alert that is still active and has an auto-resolve
// duration (its stored marker, or one an earlier repeat inherited) restarts the
// alert's own clock: endsAt = this post + the duration. Netcool expiry closes such
// a row at its last repeat plus the row's own time; it never closes it on a
// shorter default. Without this, the newest post's Timeout flag makes the alert
// end one resolve_timeout after a second unstamped repeat.
//
// The post's annotations are not changed: the resolve carries no marker of its
// own, so OSCAR History decides with its episode's stored marker exactly as for
// any other unmarked resolve (it closes an episode that had the marker at this
// endsAt; an episode that never had it stays as before). Only durations of at
// least the resolve timeout and at most 365 days are kept, so no alert ends
// earlier than before. Posts admitted by native persistence (fork main only) are
// left as before: their journaled lease must equal the stored end. Called under the
// store lock with the stored alert of the same fingerprint.
func keepAutoResolveClock(old, incoming *alert.Alert) {
	if old == nil || incoming == nil || !incoming.Timeout || incoming.EndTimeSource != alert.EndTimeSourceAlertmanagerTimeout {
		return
	}
	if _, own := incoming.Annotations[AutoResolveAnnotation]; own || isClear(incoming.Labels) {
		return
	}
	if old.ResolvedAt(incoming.UpdatedAt) {
		return
	}
	duration := old.AutoResolveAfter
	if marker, ok := old.Annotations[AutoResolveAnnotation]; ok {
		duration, ok = parseAutoResolve(marker)
		if !ok {
			return
		}
	}
	// A duration shorter than the resolve timeout is left to the timeout as before: the marker
	// does not say whether it is an expiry (Netcool closes at last repeat + N) or a cleaner policy
	// that no longer applies (Netcool never closes), and the timeout is never earlier than either.
	if duration <= 0 || incoming.ResolveTimeout <= 0 || duration < incoming.ResolveTimeout || duration > maxAutoResolve {
		return
	}
	// Timeout stays true, as on a 26.4.6 alert whose sender end was kept through one unstamped
	// repeat (Timeout true, source sender): the next post, stamped or not, replaces this end in
	// Merge, so the end always follows the latest repeat (last repeat + its current time).
	incoming.EndsAt = incoming.UpdatedAt.Add(duration)
	incoming.EndTimeSource = alert.EndTimeSourceSender
	incoming.ResolveTimeout = 0
	incoming.AutoResolveAfter = duration
}
