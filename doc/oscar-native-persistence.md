# Native persistence

Native persistence delays selected automatic actions on an original firing.
The alert remains visible. Existing correlation rules that create a parent
continue to use their own evaluator.

## VMAlert evaluation frequency

The shared VMAlert notifier accepts fresh updates with less than 30 seconds remaining. For example, a five-second check can refresh a 240-second wait with a series of 20-second updates. The first fresh update after the deadline releases the alert. The receiver preserves the sender’s expiry and records updates that could still be live after the deadline so replaying one after restart cannot release the wait. The dedicated receiver keeps its 30-second minimum.

## Pairing and activation

An image with `org.oscar.alertmanager.persistence-contract=1` includes the
publisher and lifecycle bridge. The publisher is disabled by default. Set
`--oscar.persistence-key-file` to the dedicated publisher credential. This
does not load the managed inhibition overlay. Configure the managed receiver
owner and its separate bearer credential, the authenticated private callback
and the current OSCAR receiver graph. Every receiver must use the verified
private webhook. Other graphs cannot activate this feature.

The managed receiver owner must advertise persistence version 1, grant an
ownership term and recover its durable records. The operator must pair all
workers and migrate the owner database before enabling rules. A container
label alone does not demonstrate that a deployment supports the protocol.

## Private endpoints

Only the Correlator publisher calls the following routes under
`/api/v2/oscar/persistence`. They reuse the publisher client's
`X-Oscar-Inhibition-Key` header with the distinct persistence credential.
Keep this credential outside browsers and logs.

- GET `/status` returns runtime ID, ETag, active digest and revision,
  persisted revision, owner term, readiness, verified state, configured rules,
  limits and the count and oldest admission time of unknown bindings.
- POST `/validate` accepts a revision and complete rules array. The optional
  `preview_id` names a rule in that set. An example carries the fingerprint and
  exact start time. Preview has no publication effects.
- PUT `/rules` requires the current `If-Match` value. An empty rules array
  disables future enrollment. A stale edit returns 412. The native process syncs
  the replacement file and directory before activation. On a 503, recheck
  readiness, current term and desired state before retrying the same content. Restart changes
  the ETag and requires a publisher reconciliation. Concurrent changes to
  the admission snapshot trigger one automatic restaging attempt. A second
  conflict returns 503 with `Retry-After` and leaves the prior policy intact.

A rule has a UUID, name, structured matchers, actions, duration in whole
seconds from 1 through 7200 and a Critical confirmation flag. At most 500
rules and 20 matchers per rule are accepted. Supported actions are ticket,
email, callout and webhook. Each action takes the longest applicable wait from
trusted admission. Missing labels do not match. Only a confirmed explicit
Critical match can delay a Critical firing. Silence and inhibition still apply.

POST `/check` uses the managed receiver bearer instead. It validates a current
term, source, incarnation, generation, fingerprint, exact start and pinned
revision and digest. A request can contain up to 100 checks. The caller
must recheck before dispatch and fence its effect in the durable owner.
See [the shared fixture](../api/v2/testdata/oscar-persistence.json).

## Recovery and reads

The native process writes `oscar-persistence.json` in its storage directory.
It retains admission misses at cutover. Each enrolled transition has a private
`persistence-<receipt UUID>.json` handoff until the durable owner acknowledges
it. Provider acceptance commits the journal after validating quotas. Startup
cancels uncommitted reservations and reconciles committed members by receipt.
Preserve these files across restarts. A lost journal with a pending owner
reservation requires reconciliation. Check process logs independently of
held receivers. The native limits are 65,536 tracked episodes and 128 KiB per
handoff. Keep storage private and provision room for an outage.

The owner can refuse a handoff, for example a repeated clear of an alert that
it has already closed. Replay continues with the other files and tries the
refused file again in the next complete scan. A second refusal moves the file
to `refused/<receipt UUID>.json` in the storage directory. The log line
`Native persistence handoff file set aside` names the receipt, the operation
and the reason. These files are not replayed or removed automatically. Keep
them until the alert they describe has been checked. An unreachable owner or a
lost ownership term never moves a file.

The owner can also fail on a single handoff, for example with 503 while its
History cannot take the state. If it accepts another request right after that,
the file stays in place and every scan tries it again. The log line `Native persistence
handoff file kept for a later scan` names the receipt. Only this alert waits.

Until the first complete scan, a clear without a known History receipt gets
500, because its firing can still be at the owner or in a file. The sender
repeats it.

An alert that repeats while its file waits gets 500, and its newer state is
queued in that file. Once new alerts are accepted, replay sends the file and
its queued state together, so a fast sender cannot keep the alert waiting.
After a restart an alert is released as soon as its last file is dealt with,
but not before the first complete scan.

New alerts are accepted after the first complete scan, also when files are left
for a later scan. Only an error from the owner or the disk, or a lost term,
closes admission again. After an error it opens as soon as the owner answers
under the same term, without another complete scan.

Keep the whole storage directory, including snapshot retirement logs and
`renewal-<fingerprint>-<receipt UUID>` files. A renewal extends the end of an
existing direct alert that acquired a History receipt while startup policy
was unknown and was later verified as unmatched. It can only extend the
same owner receipt, incarnation and generation. It cannot create an alert
or undo a clear. A changed projection or clear still goes to the owner.

Publication retains the exact confirmed rule set for each unresolved
admission across subsequent revisions. The next publication compacts
settled bindings. Four closed local activation intervals supplement this
evidence for historical recovery. Conflicting clocks cannot override an
exact confirmed binding. When evidence is unavailable the binding stays
unknown. A 32 MiB overlay limit prevents an edit from evicting live proof.
Review storage and reconcile outstanding admissions before retrying.
A resolved ordinary alert can reopen with the same start time. A previously
enrolled direct occurrence needs a distinct start to disambiguate its receipt.

The scoped page accepts a comma-separated `delivery_controls` intersection
of silenced, inhibited, persistence and unknown. The response map
`delivery_controls_by_fingerprint` contains the selected rows' server time,
independent flags and pending action timestamps. The native status remains
separate. Eligibility is the earliest time an action may proceed.

For rollback, stop new enrollment, verify settlement of every outstanding
receipt and only then downgrade the paired applications. Removing a key or
deleting files cannot release or reconcile a pending action. An image from
before the `refused/` directory ignores it, and a new refused handoff stops
its intake again.
