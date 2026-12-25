## Unreleased — A repeat without an end time keeps an auto-resolve alarm's own clock (OSC-1463, OSC-1405)

- Fixed: an alert that an OSCAR receiver stamped with `auto_resolve_after` (for example an AT&T Netcool expiry or
  cleaner time) ended one `resolve_timeout` (1 h) after two repeats that came without an end time (rule switched
  off, rule no longer matching, or rule lookup failed), and its resolve lost the marker. Such a repeat of an alert
  that is still active now restarts the alert's own clock: the end is the repeat's time plus the stored duration
  (kept internally for later repeats; the post's annotations are not changed). OSCAR closes an episode that had the
  marker at that time as `auto_resolve`. This is Netcool's expiry rule: last repeat plus the row's own time.
- Unchanged: durations shorter than `resolve_timeout` or longer than 365 days, posts with their own end time or
  marker, clear posts (clear severity or `is_resolution=true`), alerts without a marker or with an unreadable one,
  alerts that already ended (the repeat starts a new alert as before), managed-owned fingerprints, and every other
  merge. No alert ends earlier than before; a later end that is already stored still wins.
- Known limit (this branch only): posts admitted by native persistence keep the old behaviour, because their renewal
  lease must equal the stored end. With persistence on (managed receivers), that can be most alerts. Follow-up
  OSC-1488. Release branches 26.4 and candidate/26.4.7 have no native persistence and are not affected.
- No configuration change. Needs no OSCAR change; works with OSCAR 26.4.6 and later.

## Unreleased — Preserve webhook order when clocks differ (OSC-1807)

- Opted-in profiles keep original sender times for ordering even when display times are capped at receipt. An old clear can no longer close a newer active alarm with matching sender evidence.
- Deploy the native OSC-1807 image with the OSC-1575 Compose and receiver changes before enabling these mappings. Older native images reject the new ingress binding. No database migration is required.

## Unreleased — A refused handoff file no longer blocks new alerts (OSC-1653)

- Fixed: after a restart, one leftover `persistence-<receipt>.json` file that the owner refuses stopped the replay, and
  every new alert was answered with 500 until somebody removed the file. The file is now moved to `refused/` in the storage
  directory after its second refusal, with an error in the log, and the other files are replayed.
- Fixed: a leftover file that the owner answers with an error of its own, such as 503, stopped the replay although the
  owner was available. If the owner accepts another request right after it, the file stays and is tried again, only its
  alert waits, and the other files are replayed.
- Fixed: alerts that arrived during the replay could keep admission closed for as long as they kept arriving.
- Fixed: a leftover file that the owner accepts also stopped the replay when the alert had changed in the meantime, for
  example when its end time had passed or it had fired again.
- Fixed: after a restart, a clear that arrived before the leftover files were read could get 200 and be lost. Until then, a
  clear without a known History receipt now gets 500 like a new firing alert, and the sender repeats it.
- Fixed: an alert that repeated faster than one scan of the leftover files kept getting 500, and its actions stayed held,
  although the owner was available again.
- Fixed: after a short failure of the owner, intake stayed closed until all leftover files had been read again. After the
  first complete scan of a process, it now opens as soon as the owner answers under the same term.
- Fixed: an alert whose later state waited in a file stayed refused until the next complete scan ended, also after that
  state had been delivered. It is now released with its last file, but not before the first complete scan (OSC-1684).
- Changed: the log line for a stopped replay names the file.
- Unchanged: while the owner cannot be reached or another process holds the term, all files stay and are tried again.
- No configuration change. Rollback: settle outstanding receipts first, as before any downgrade. The previous image
  ignores `refused/`, and a new refused file blocks it again.

## Unreleased — Fast VMAlert checks reach persistence (OSC-1648)

- Fixed an HTTP 503 response that prevented alarms evaluated every five seconds from entering a wait. The shared notifier now accepts fresh short-lived updates and remembers overlapping refreshes across restarts.

## Unreleased — An escalated alert closes when its source clears it (OSC-1403)

- Fixed: an escalation reaches the receiver itself and moves the alert to the notification group of its new
  severity. That group's log may not hold the alert, so deduplication dropped its clear as never notified. The
  clear of an escalated alert is now always sent. OSCAR admits one clear per receiver and episode.
- Needs the OSCAR change of the same issue, which keeps the raised severity on a closed episode. Install both
  together: with only the OSCAR change, clears of escalated alerts are lost.

## Unreleased — An identical re-send after a closure opens the next generation (OSC-637)

- Fixed: when an ordinary alert closed because no update arrived in time (the resolve timeout, or a sender's
  `endsAt` that lapsed during an outage), its next identical re-send (same fingerprint and `startsAt`) was held
  with `ACTION_RECONCILIATION_REQUIRED` for as long as it kept firing. It now opens the next generation of the
  same episode and is delivered. Seen at POL-01 (Grafana's 4-hour re-send) and after a Grafana outage longer
  than 4 rule intervals.
- Unchanged: managed and manual episodes still hold. A takeover by another owner in the same window still holds;
  use the manual recovery in the OSCAR 26.4.7 notes.
- Known limits: a late explicit clear for the same fingerprint and `startsAt` closes the new generation, because it
  names the same alert. Rebuilding the terminal index (only after schema drift) restores the old generation's lookup
  key, and the next same-start re-send is then held as before.
- Requires OSCAR with OSC-637, which moves the terminal lookup to the new generation. Ship both together.
  Rollback: the previous native image; re-sends are then held as before.

## Unreleased — Send the resolve for an alert that joined a group after its first notification (OSC-544)

- Fixed: when a tracked alert joined a native group that had already notified, its delivery was not
  recorded in the group's notification log. After a sibling's resolve was logged, the joiner's own
  later resolve looked never notified, so the group dropped it without sending or logging anything,
  and OSCAR kept the alert firing (until OSC-402 expiry on 26.4.6, or for ever on older builds).
  A delivered member the group log has not acknowledged is now logged as firing. A flush with a held
  sibling still fails as before; the joiner is logged on the retry.
- Changed: a group whose first flush delivers only some tracked members now records them and starts
  the repeat clock, instead of recording nothing.
- No wire, configuration or journal change. Rollback: the previous native image.

## Unreleased — Test fixture journal synchronized for the race detector (OSC-391)

- Fixed: a data race in a native-action test fixture (`terminalFixtureJournal` in `app/oscar_timing_reloader_test.go`) that failed several `app` tests under `go test -race` on Linux. The fixture now guards its state with a mutex; test code only, with no production code, expected value or skip changed.
- Verified in a `golang:1.27` Linux container: `./app/` without the four commissioning tests, and those four with their own time budget, run with no race warning. The issue's literal command `go test -race -count=3 ./app/` still exits on the default ten-minute package timeout inside a commissioning test; that timeout is older than this change and is tracked separately (OSC-518).

## Unreleased — Show alerts held for reconciliation and log routine holds at debug level (OSC-403)

- Added: `alertmanager_oscar_native_reconciliation_held` (alerts currently held for reconciliation)
  and `alertmanager_oscar_native_reconciliation_holds_total{reason}` (each hold decision: a failed
  classification or a held flush, by the bounded reason code also used by `held_total`).
- Added: an alert held for more than 5 minutes logs one WARN per 10 minutes, `Native alert held for
  reconciliation`, with `fingerprint`, `reason` and `age`. A hold starts at the first failed
  classification, or at the first group flush held with `ACTION_RECONCILIATION_REQUIRED` for that
  alert: its re-send is not yet classified, it depends on an inhibiting alert that is not yet
  classified, the lease or configuration graph is not current, its group copy is stale, or OSCAR
  refused its admission. An unclassified alert stays held until it is classified; any other hold
  ends three `group_interval`s after the last flush that met it. When the held alert also held back
  the delivery of its group's other alerts (prepared integrations such as Slack, email or a
  templated webhook), the WARN adds `group_blocked=true`, `group` and `blocked_alerts`.
- Changed: a held alert is retried 1 s after the first failure, then after 2, 4, 8 and 16 s and at
  most every 30 s, instead of every second forever. A re-send, an OSCAR publication or a new lease
  epoch still reclassifies or installs it at once. A backed-off alert no longer delays other alerts
  waiting for classification, and a queue-overflow rescan keeps each alert's backoff.
- Changed: a group flush that fails only on such holds logs `Notify failed` and `Notify for alerts
  failed` at DEBUG instead of ERROR, however long the hold lasts, so a stuck alert logs one WARN per
  10 minutes instead of an ERROR every flush. A flush where any other failure (retry backoff, a
  timeout, OSCAR unavailable, a failed settlement, resolved alerts cut by the content limit) joins
  the hold still logs at ERROR.
- No wire, configuration or journal change. Rollback: the previous native image.

## Unreleased — Ordinary re-sends after a native restart keep their open episode (OSC-401)

- Fixed: after a native restart, an ordinary (unsigned, unmanaged) alert re-sent with a new
  `startsAt` for an episode still firing in the OSCAR journal was held, retried every second and
  hidden for up to an hour, and its clear was held too, so History stayed firing. Trap, webhook and
  SMTP receivers stamp each report with its own time, so every restart hit this. Native now adopts
  the journal episode's start for such a re-send (a firing report at or after it; a resolve at or
  after its millisecond truncation, including start=end clears) and delivers it as that episode.
  Reports, clears and re-fires queued during boot recovery apply in order to that episode, and a
  clear that carries the millisecond start read back from the API or History resolves it. A
  repeated clear with a later start after the episode resolved replays that closure instead of
  being held.
- Unchanged: an earlier start (including a firing re-send at the millisecond-truncated start), a
  closed episode, signed conversion, managed-receiver and manual sources keep exact identity.
- Accepted trade-off: a problem that cleared and re-fired while native was down, with the clear
  lost, continues as one episode (one History record, no new ticket; the original stays open), as
  upstream merging does while an alert is resident. This is not bounded in wall-clock time: OSCAR's
  absent-episode expiry counts only while native holds a live lease and restarts its clock when
  OSCAR restarts, so after an outage of any length a re-fire within the first hour of native uptime
  merges into the episode opened before the outage.
- Cost: once per affected fingerprint after a restart, adoption adds one provider store and a
  hand-off drain (about 5 to 7 journal calls, including one firing lifecycle write), instead of one
  `recover` call per second for up to an hour. The common path is unchanged.

## Unreleased — Native boot recovery reads its pages back to back (OSC-398)

- Fixed: after a native restart, or a lease-epoch change such as an OSCAR middleware restart,
  native hid and held every alert for 12–18 minutes. Boot recovery read one page of 64 retained
  source keys per one-second tick; with about 54,000 keys that is about 870 s of waiting for about
  30 s of journal work. Recovery now reads the pages back to back in one turn, 100 keys per page
  (OSCAR's existing cap), so a restart recovers in about the lease wait plus the journal reads.
- Unchanged: the epoch check on every page and every key, cursor fencing and resume after a failed
  page, refusal of oversized, unordered or malformed pages, and complete recovery before entry.
  Lease renewal keeps its own goroutine and connections.
- Observability: one INFO line `native action recovery started` (epoch) and one
  `native action recovery complete` (epoch, pages, keys, duration) per recovery scan.
- No wire, configuration or journal change. Rollback: the previous native image.

## Unreleased — Back off the native operation recovery scan (OSC-174)

- Changed: the native owner's operation recovery scan no longer walks every unfinished operation
  each second. It still reads one page of 32 operations per tick and recovers each operation once
  per pass, but a new pass starts about 17 s (16 s plus one tick) after the previous one started.
  About 32 stuck operations (for example after webhook failures) previously cost about 95
  native-actions requests a second with no alerts; the bound is now 1 + 3N/16 per second.
- Unchanged: manual-source pulls keep their 1 s cadence, boot recovery runs once per lease epoch
  and an owner restart starts a fresh pass at once. The scan is the crash-recovery path; the normal
  delivery path does not wait for it. Pass spacing stays below the 30 s permit window while a pass
  fits (up to about 380 operations; production holds about 32).
- No wire or configuration change. Pairs with OSCAR OSC-173 (reconciled operations leave
  `recover()`); either can ship first. Rollback: the previous native image.

## Unreleased — Native per-alert delivery ledger (OSC-136)

- The native reader remembers, per alert and native target, the ordinary coverage this process
  confirmed with OSCAR. A tick contacts OSCAR only for alerts that are new, changed (labels,
  severity revision, episode or lifecycle), resolved, due for a repeat or due for a retry, instead
  of re-admitting every tracked firing alert every `group_interval`.
- Failed or timed-out calls back off per alert (30 s, 1 m, 2 m, 4 m, then 5 m) while the alert is
  unchanged; siblings are not re-sent. A deferred resolve keeps its group.
- The ledger clears on a lease epoch change and on every configuration reload. Covered replies
  start a skip only when OSCAR returns `next_eligible` (OSC-144); older stores omit it and the
  reader keeps asking. No wire change is required; the field is optional.
- Observability: `alertmanager_oscar_native_ledger_entries`,
  `alertmanager_oscar_native_ledger_decisions_total{decision,reason}` (skip/covered, defer/backoff,
  contact/new|changed|resolved|due|retry|fallback) and
  `alertmanager_oscar_native_ledger_invalidations_total{cause}` (lease, config, revision,
  confirmed_contact). A read-only `GET /api/v2/oscar/ledger?fingerprint=<fp>` returns one alert's
  entries (lifecycle, label hash, next due time, retry backoff, lease epoch, invalidation version).

## Unreleased — Native lease isolation and capacity metrics (OSC-139)

- Lease acquire and renew use a dedicated two-connection client, so delivery and recovery calls
  can no longer starve renewal and hold every native member.
- New flags `--oscar.action-store-max-conns` (default 16, today's pool) and
  `--oscar.action-store-timeout` (default 3s) size the delivery pool. Zero uses the default.
- New metrics: `alertmanager_oscar_native_calls_total{command,outcome}`,
  `alertmanager_oscar_native_call_duration_seconds{command}`,
  `alertmanager_oscar_native_pool_wait_seconds{pool}`, `alertmanager_oscar_native_held_total{reason,state}`,
  `alertmanager_oscar_native_resident_slots`, `alertmanager_oscar_native_handoff_overflow_total`,
  `alertmanager_oscar_native_handoff_backpressure_total` and `alertmanager_oscar_native_lease_ready`. Wire formats are unchanged; no OSCAR change is required.

## Unreleased — Native capacity back-pressure

- Lifecycle edges of evicted native episodes are no longer discarded when the handoff queue is
  full. Each key queues at most one handoff, so a GC close or resolve reaches the journal instead of
  leaving the OSCAR episode firing. While handoffs are at their bound and slots are saturated, new
  enrollments fail fast and retry (held until saturation or the queue clears) so queued edges drain
  first.
- New flags `--oscar.action-max-episodes` and `--oscar.action-max-handoffs`, both default 65,536
  (previously a fixed 4,096), sized for 10 alerts/s with 30-minute lifetimes. The episode bound
  also caps detached direct entries and in-flight manual sources. Zero selects the default;
  negative values fail startup when the native owner is enabled.
- No OSCAR, wire or schema change; existing deployments pick up the new defaults. Episodes already
  left firing by earlier drops are not repaired. Per-alert backoff (OSC-136) is not included:
  callers refused a slot retry on the existing hold and next-flush paths. Operator qualification
  is pending.

## Unreleased — Route policy escalations on the effective severity

- The native policy command accepts an empty destination scope for escalation. Pending destinations
  can renew under the original operation while entered siblings retain their original provider token.
- Pair native source `e92c1dc1` with OSCAR source `d1491edcb` before commissioning. The v1
  wire schema and generated artifacts remain compatible. Operator qualification is UNRUN.

## Unreleased — Source severity for Active Alerts

- The version 2 Active Alerts page includes an optional source severity map for selected alerts whose effective severity is higher. Matching and sorting use the existing effective view.
- Pair native source `09688a83` with OSCAR Alertmanager and Middleware source `a09ec7fea` and AdminUI source `292304d34`. The read contract is additive and uses the existing C2/C3 storage prerequisites. Operator qualification is pending.

## Unreleased — Scheduled native action concurrency

- The leased native owner admits at most four concurrent scheduled policy executions, including requests whose callers have timed out. It checks the signed expiry for initial and recovery mutations.
- Pair native source `0b065e06` with OSCAR source `eca179df0`. The existing assertion and response wire formats apply. Deploy the matching owner before enabling scheduling. Operator qualification is pending.

## Unreleased — Leased OSCAR manual alert publication

- Native Alertmanager pulls ordered manual source transitions from its authenticated action store. Observations replace the previous variant at the original start. Exact stamp retries preserve the resident and subscriber stream. Recovery and policy clear use the source owner's terminal position.
- Native source `157edead` pairs with OSCAR source `b1b892990` and its manual bridge migration. Update both writers together. The public alert API retains its existing contract. Commissioning and runtime qualification are pending.

## Unreleased — Canonical callback provenance

- Native Alertmanager includes the sending graph, request target, group identity and original severity on its private canonical entry command. The retained structural routes include matching canonical siblings. Oversized descriptions leave policy scope unavailable while the physical callback proceeds.
- Pair native source `0939a5eb` with OSCAR's callback receipt migration and matching private writer before commissioning. The signed v1 callback body and destination identity remain compatible. Operator qualification is pending.

## Unreleased — Direct notification receipts during terminal reconciliation

- Native Alertmanager records the accepted members of a direct notification even when settlement and lookup both fail for an excluded terminal token. A subsequent flush can hold that terminal and honor the direct sibling's earlier delivery. A rejected provider request retains its original failure reason.
- Source `76b82742` uses the existing private store and configuration. This native-only fix requires no migration or activation. Runtime qualification is pending.

## Unreleased — Terminal permit expiry during grouped delivery

- Native Alertmanager rechecks each member's original source and wire before private admission. When a permit expires between admission chunks, the remaining eligible members can reach the configured recipient in their original order. The expired member settles with its original token.
- Native source `cbde7c83` uses the existing version 2 private cohort contract. The paired OSCAR Alertmanager fixture `b11a4e19a` covers expiry inside the store transaction. The feature defaults off, requires no additional migration or configuration, and awaits runtime qualification.

## Unreleased — Ordinary terminal group admission

- Native Alertmanager claims a tracked group’s firing and terminal members in bounded private requests. A clear keeps its deterministic identity and original receipt when the group exceeds 4,096 members. An eligible subset can enter after a concurrent receipt only when its rendered members and recipient still match.
- Pair native source `a2f63cef` with OSCAR Alertmanager `d592f7c09`. Readiness requires `ordinary_cohort: 2`. Canonical callbacks also require B2’s durable receipt capability. This default-off change uses the existing schema and settings. Runtime qualification is pending.

## Unreleased — Managed timeout recovery

- An expired managed raise or update can reach its signed terminal callback after its mutable episode slot is reclaimed. Alertmanager verifies the native variant and generation, then checks the promoted managed record before closing the interval and claiming the existing terminal receipt. Source `8da616f6` uses the current configuration and store schema. The feature defaults off and awaits runtime qualification.

## Unreleased — Native ordinary entry and terminal delivery

- Alertmanager verifies each untracked direct or legacy callback's original resident token and issuing epoch at provider entry. When a tracked alert expires, the next due flush recovers its terminal receipt through the current slot or the indexed source.
- Tracked firing groups split private inspection and admission requests at both 64 members and 256 KiB of encoded JSON. Long receiver names retain the native group and original receipt tokens. Source `7300d30f` uses the existing store contract and default-off setting. This native change requires no migration. Runtime qualification is pending.

## Unreleased — Native action recovery and group entry

- Alertmanager checks the earliest active source or claim expiry at the provider transition. Rehydrated slots reread the durable row, read-side inhibition uses the original provider identity, and unsupported first-enrollment severities release capacity for supported alerts.
- Tracked full-scope firing groups use the private `ordinary_cohort: 1` store commands. First and repeat notifications retain the native group and each admitted member's receipt. Canonical graphs also require B2's `native_delivery_receipts: 1`. Pair native source `a8951628` with OSCAR Alertmanager source `d93ac2365`. The feature defaults off. This change introduces no configuration or schema migration. Runtime qualification remains pending.

## Unreleased — Native action recovery and commissioning

- Alertmanager installs the dispatch adapter when the existing native action flag is enabled. Recovered severity drives routing, inhibition, templates and native reads. Possible inhibitors hold their matching dependents while the owner verifies current resident identity.
- Up to 4,096 mutable episode slots serve a larger live alert population through indexed rehydration. Original-token settlement survives eviction and lease loss. Canonical commissioning requires the authenticated `native_delivery_receipts: 1` lease response from B2. Direct-only graphs retain their existing store and recipient-binding requirements. The stock private HTTP callback and verified HTTPS callback use scheme-specific TLS checks.
- Source `889d7387` affects the native Alertmanager reader. The default stays disabled. There is no new schema migration or configuration value. B2 consumer commissioning and operator qualification are pending.

## Unreleased — Native action delivery transports

- Dormant native dispatch now delivers outstanding incident.io group members when tracked or direct repeats fill a size-limited payload. The wire count includes members omitted for payload size and for `max_alerts`. The group log records the members actually delivered during recovery. Native implementation `f551a091` uses the existing store schema and configuration.

- Dormant native dispatch preserves completed clear receipts and the firing repeat deadline during persistent partial-resolution holds. Exact operator replay returns conclusive no-effect target receipts, and permanent private authority redirects invalidate local readiness. Implementation `aa975e49` uses the existing version 2 store schema and requires no additional migration.

- The dormant native action reader now requires recipient-binding version 2. Incompatible renewals fence local delivery, and valid pending recipients can renew independently when a sibling's file is unavailable. Ordinary firing reservations bind the inspected lifecycle and severity. Partially acknowledged resolved groups retain their remaining work. Pair native implementation `997c7bc0` with OSCAR `3456c500f` and its authority migration before qualification.

- Native transport review fixes preserve ordinary Telegram token redaction, validate direct expiry before later writes, and independently revalidate previously admitted recipients. Reduced groups use their actual rendered route labels and address. Incident.io freezes retained content before reservation and preserves resolved tails through dispatcher cleanup. Jira records a resolved no-send in the ordinary group lifecycle. SNS pins file-based addressing headers on its native HTTP path. Implementation `b4b813a5`.
- Pair with OSCAR store `04aeee7ee` and its updated `add_native_alert_actions.sql` migration. The private lease now provides a stable per-authority recipient key, preserving contact ownership and repeat deadlines across authentication rotation. Pre-upgrade NULL authorities with retained work require verified continuity. Native action version remains zero. Operator qualification is pending.


- The dormant Alertmanager action reader binds the configured recipients of all 18 receiver kinds and checks its entry permit before each provider mutation. Selected notifications use the chosen alert and detached group metadata. Group sends record the members accepted by incident.io after its payload-size fallback. SMTP finalization, Telegram diagnostics, Slack updates, Jira transitions and SNS FIFO publish use their configured provider semantics. Implementation `1f2d5361`.
- This native-only checkpoint keeps action version zero. It introduces no database migration or new configuration. That initial source checkpoint derived recipient bindings from the store credential. The paired transport review fix above supersedes that derivation. Inhibition recovery, downstream commissioning and runtime qualification remain pending.

## Unreleased — Tracked terminal contact checkpoint

- Native webhook batches with an unverifiable input and a configured alert limit wait for the next group evaluation. Partial ordinary success records an accepted direct sibling in the notification log while preserving existing coverage deadlines. Paged takeover discards progress after a lease change and refreshes resident projections that an intervening owner may have closed. Implementation `044d263b`. This native-only correction uses the existing private journal and configuration. Operator qualification is pending.

- Terminal contacts validate the outgoing copy, exact source evidence and managed promotion before provider entry. Ordinary grouped delivery keeps member order and reserves only the native post-filter webhook prefix. Proposed canonical configuration must pass commissioning before replacing the prior graph.
- Native takeover resumes indexed membership pages within the same epoch. This reader requires the new private lease marker and the paired OSCAR terminal index upgrade. Existing releases remain disabled pending transport, inhibition and operator qualification. Implementation `b5b18c84`.

- Native dispatch reserves a due tracked clear through OSCAR's private terminal journal, validates the original provider alert at entry, and retains its stable delivery identity across reservation replay. Ordinary group eligibility and send-resolved filtering still apply.
- A dormant embedded adapter leaves the ordinary notification pipeline in place. Native action version remains zero pending full transport and restart qualification. Pair implementation `a2dc58b6` with the matching OSCAR journal. This change requires the existing A2 schema and adds no migration.

## Unreleased — Native firing-member dispatch checkpoint

- Stage effective route/group and inhibition updates, exact provider identity on notification copies, and per-member firing coverage for selected and ordinary webhook dispatch.
- The source checkpoint keeps native action version zero. The CLI cannot advertise or commission this reader. Terminal receipt semantics, transport coverage, and restart publication remain open.
- No database migration, new configuration, or release pin change accompanies this checkpoint. The A2 migration and matching OSCAR consumers remain deployment prerequisites. See [native action dispatch](doc/design/oscar-native-action-dispatch.md).

## Unreleased — Native action admission

- Add signed action, lookup and eligibility endpoints, a leased episode owner and bounded notification-entry permits. Native requires the matching OSCAR store protocol and a commissioned v1 dispatch reader before advertising readiness. Existing deployments default to disabled.
- Journal managed changes after durable promotion or closure. During lease takeover, retire superseded ordinary observations and hold unproven resident intervals until definitive provider garbage collection. Revalidate the source before effects and preserve late delivery evidence.
- Require a fresh Middleware recovery grant for held policy work and successor creation. Execute conflicts include the linked child operation ID when the store returns a receipt. The generated Go and Elm clients expose that receipt.
- Native action receipts preserve submillisecond permit expiry for signed recovery. Go clients can format the new `*time.Time` with `time.RFC3339Nano`. Elm clients can reuse the timestamp string directly. The served API schema publishes inclusive zero lower bounds for cancellation generation and severity revision. These client and schema corrections require no database migration.
- Deployment requires the matching OSCAR database migration, separate action credentials and dispatch integration. Runtime and load qualification remain pending.

## Unreleased — Native action delivery contract

- The signed native callback builder accepts a resolved managed raise/update when the delivered end matches the provider member’s elapsed end. Its same-generation renewal regression awaits operator execution. No configuration or migration change.
- The confined signed delivery builder binds its real provider member and owner-issued operation kind. A managed clear can report a resolved logical episode while the transport is still firing. The ordinary webhook continues to use its existing status. Operator qualification is pending; no migration or configuration change.
- The fork defines the signed native action webhook and immutable dispatch view. The normal notifier continues to emit its existing webhook format. The durable owner must be installed before action delivery can be enabled. Matching Python verifier and source matrix land in OSCAR. No migration or operator configuration change.
- The shared protocol vector is frozen at SHA256 `ec481659f721adce5b5531669a065b2cf925f6a3bfe437205cac97fdeeb1c94c`. Go behavior and runtime qualification await operator execution.

## Unreleased — Configured internal managed-owner transport

- Managed episode ownership accepts the deployment's explicit internal HTTP or HTTPS scheme through `--oscar.managed-owner-scheme`. Existing callers default to HTTPS. The destination remains fixed to `alertmanager-middleware:9400`; callback and owner schemes must agree. HTTP uses the existing protected internal network, while HTTPS still requires the configured CA and hostname verification. Both retain independent owner/callback credentials, signed operations, and redirect rejection. OSCAR Compose must pass the scheme selected by its existing internal transport configuration; no global TLS migration is required. No schema or state migration.

## Unreleased — Managed History notification callbacks

- The local native qualification fixture can advance the same notification group with only an ordinary member present. This exercises managed target receipt recovery when the member later reappears.

- A terminal clear keeps its notification context until native expiry and provider removal, including group waits longer than the stale-write barrier.

- Verified native group webhooks include the applied episode, generation, event and last successful notification-log timestamp. Each send rechecks current provider membership, routing, mute intervals, inhibition and silence. Install with the matching private AM callback and ordinary History worker. Commission one verified OSCAR webhook per receiver. Default installations keep their existing transport.

## Unreleased — Managed native episode owner

- The optional managed owner stages provider mutations, protects owned fingerprints, preserves ordered subscription delivery, and reconciles signed operations with AM over verified HTTPS. Bootstrap requires independent credentials, compatible AM storage and a ready History worker. Ordinary installations retain their release image and settings. Operator qualification requires rebuilding this fork and commissioning the matching AM configuration.

- Identical timeout refreshes persist the acknowledged expiry with AM. Startup and periodic maintenance bound each ordered handoff, visit sibling episodes, and wait a full retry interval after each pass so live sources can acquire their episode. After completed restoration, an expired, unpromoted prior-process proposal can be superseded under its generation. Signed publication, status and confirmation return retryable unavailable for a future managed start before calculating the native expiry. The original start remains eligible once the native clock catches up. Qualify alongside the matching private AM owner before enabling managed sources.

## Unreleased — Managed receiver operation admission

- The exact-body native guard recognizes the confined SMTP producer and validates one managed operation against its actor, bounded attempt, labels and original or clear start. The native endpoint returns unavailable until the episode owner and worker are installed. Ordinary writes scrub the reserved lifecycle claim.
- Managed native admission checks the mapped source ID for named TL1 webhook operations and rejects all SMTP fingerprint controls in labels and annotations. Deploy with the matching receiver updates.
- Deploy with the matching OSCAR backend and secret bootstrap. Default unconfigured operation requires no data migration.
## GitLab CI compute policy — 2026-11-19

- Keep Depot workflows opt-in and disable GitHub Actions at repository level; GitLab runners are the default after deliberate pushes. Preserve workflow job definitions for a future explicit provider switch. Affected component: CI only; no service restart, build, or schema migration. GitLab rollout/coverage must be verified per branch.

## Depot CI workflows — 2026-11-19

- Add Depot CI workflows generated from GitHub Actions; retain the original GitHub workflows. Affected component: CI only; no runtime, schema, or service configuration changes.
- Activation requires the `.depot/` files on the repository default branch. No service rebuild, restart, or database migration is required.

## OSCAR runtime branding — 2026-11-15

- Mantine UI uses OSCAR's managed favicon and appearance-specific logo through the public branding asset endpoint. Uploaded branding takes precedence; standalone deployments retain a text header if OSCAR assets are unavailable.

## main / (unreleased)

Please do **not** add any entries in this section. If your change affects
behaviour, describe it in the pull request description. Those entries are added
here, when the release is prepared.

## 0.34.2 / 2026-10-29

* [SECURITY] api: Alertmanager no longer sends CORS headers by default. This means `api/v2` now disallows cross-origin requests. This is a breaking change. The new `--web.cors.origin` flag can be used to restore the previous behaviour. #5664
* [SECURITY] Build with Go 1.26.10, which distrusts the eight compromised eMudhra intermediate CA certificates in `crypto/x509`. CVE-2026-111943

## 0.34.1 / 2026-09-17

* [BUGFIX] inhibit: Fix several issues related to inhibitions that caused alerts to be improperly un-muted in some cases. #5542, #5449, #5559

## 0.34.0 / 2026-08-16

* [CHANGE] notify: The `reason` label on `alertmanager_notifications_failed_total` now distinguishes `authError` (HTTP 401/403) and `rateLimited` (HTTP 429) from the generic `clientError`. Dashboards/alerts matching `reason="clientError"` for these codes must be updated. #5332
* [FEATURE] Add optional templatable labels to alert routes. #5328
* [FEATURE] eventrecorder: Add inhibit rule names to `inhibition_muted_alert` events. #5315
* [FEATURE] eventrecorder: Add stdout output type. #5311
* [FEATURE] silences: Add active, expired, and pending boolean filter parameters to GET /api/v2/silences to allow filtering silences by state server-side. #5406
* [FEATURE] sns: Add aws `external_id` support in sigv4 configuration. #5157
* [FEATURE] template: Add `toDate` and `mustToDate` functions. #5327
* [ENHANCEMENT] doc: Add AlertmanagerClusterFailedPeers alertmanager-mixin. #5301
* [ENHANCEMENT] doc: Add description for Rocketchat parameters in global config. #5181
* [ENHANCEMENT] doc: Add top level tracing configuration key. #5314
* [ENHANCEMENT] doc: Fix Alertmanager port in amtool config routes example. #5312
* [ENHANCEMENT] eventrecorder: Add optional webhook batching. #5392
* [ENHANCEMENT] notify: The discord and webex integrations now report a failure `reason` on `alertmanager_notifications_failed_total`. #5332
* [ENHANCEMENT] ui: Improve responsiveness of UI when loading thousands of alerts. #5357
* [BUGFIX] eventrecorder: Fixed a minor performance regression when the event recorder is enabled. #5307
* [BUGFIX] msteamsv2: Inherit global `proxy_url` into partial `http_config`. #5379
* [BUGFIX] webhook: Keep custom `payload` string values verbatim instead of reinterpreting JSON leaves that look like YAML (e.g. values ending with a colon). #5304

## 0.33.1 / 2026-07-04

* [BUGFIX] doc: fix missing `notification_reason` field in webhook documentation (#5329)
* [BUGFIX] silences: fix silences snapshot missing legacy matchers field. This caused a bug that prevented older alertmanager versions from reading newer snapshots unnecessarily. (#5330)
* [BUGFIX] silence with no matchers should populate an empty array in API response (#5331)

## 0.32.3 / 2026-07-04

* [BUGFIX] doc: fix missing `notification_reason` field in webhook documentation (#5329)
* [BUGFIX] silences: fix silences snapshot missing legacy matchers field. This caused a bug that prevented older alertmanager versions from reading newer snapshots unnecessarily. (#5330)
* [BUGFIX] silence with no matchers should populate an empty array in API response (#5331)

## 0.33.0 / 2026-06-12

* [CHANGE] The '--enable-feature=auto-gomaxprocs' option has been removed. This flag had no effect since v0.29 and was deprecated in v0.32. It can be safely removed from any startup scripts. #5090, #5251
* [CHANGE] Add `group-key-in-metrics` feature flag. #5047
* [CHANGE] Move `AlertMarker`, `GroupMarker` to `marker` package. #5047
* [CHANGE] Remove `alertmanager_marked_alerts`. #5047
* [CHANGE] Remove the following from `types` package: `MemMarker`, `AlertState*`, `AlertStatus`. #5047
* [FEATURE] Introduce per aggregation group AlertMarkers and drop Global Alert Marker. #5047
* [FEATURE] ui: Add support for silence annotations. #5017
* [FEATURE] api: Add receiver labels and `receiver_matchers` filter to `/api/v2/receivers`, `/api/v2/alerts`, and `/api/v2/alerts/groups`. #5152
* [FEATURE] eventrecorder: Add structured event recorder behind `--enable-feature=event-recorder`, with file, webhook, and kafka outputs. #5072, #5246
* [ENHANCEMENT] Add the `use_aws_http_client` config option to the sns notifier. #5178
* [ENHANCEMENT] template: Add now function to get current time. #5188
* [ENHANCEMENT] docs: Clarify YAML quoting vs matcher token quoting in UTF-8 matchers section. #5264
* [BUGFIX] jira: Allow disabling the resolve transition when `resolve_transition` is not set. #4821
* [BUGFIX] jira: Include unresolved issues in `wont_fix_resolution` JQL to prevent duplicate issue creation. #5185
* [BUGFIX] sns: Support the `AWS_CA_BUNDLE` env variable for the sns notifier. #5178

## 0.32.2 / 2026-06-05

* [BUGFIX] Fix dispatcher goroutine leaks on destroyed alertgroup swap. #5241

## 0.32.1 / 2026-04-29

* [BUGFIX] dispatcher: Fix issue with dispatching to a contended route. #5179
* [BUGFIX] ui: Provide prebuilt ui assets in release. #5191
* [ENHANCEMENT] ui: Support building artifacts in containers with Docker or Podman. #5102

## 0.32.0 / 2026-04-08

* [CHANGE] `go get github.com/prometheus/alertmanager/ui` will now fail as compiled UI assets are no longer checked into the repository. Downstream builds that rely on these assets being present in the source tree must now build the UI from source. #5113
* [CHANGE] The '--enable-feature=auto-gomaxprocs' option is deprecated and will be removed in v0.33. This flag currently has no effect and can be safely removed from any startup scripts. #5090
* [CHANGE] Update internal function signatures across multiple packages. This affects any project that integrates `Alertmanager` code.
* [ENHANCEMENT] Add static asset caching. #5113
* [ENHANCEMENT] Reduce memory allocations through pre-sizing collections and batch allocation. #5020
* [ENHANCEMENT] Replace help with documentation in navigation bar. #4943
* [ENHANCEMENT] docs(ha): Update high availability documentation. #5136
* [ENHANCEMENT] docs: Add `auth_secret_file` for smtp in document. #5036
* [ENHANCEMENT] docs: Add description for global `telegram_bot_token`. #5114
* [ENHANCEMENT] docs: Add note about notifier timeouts. #5077
* [ENHANCEMENT] docs: Fix `force_implicit_tls` config field name. #5030
* [ENHANCEMENT] docs: Link community supported integrations. #4978
* [ENHANCEMENT] docs: Remove duplicate header. #5034
* [ENHANCEMENT] docs: Update mutual tls reference in high availability documentation. #5120
* [ENHANCEMENT] tracing: Use noop spans when tracing disabled. #5118
* [ENHANCEMENT] ui: Serve pre-compressed assets. #5133
* [FEATURE] Add silence annotations. #4965
* [FEATURE] Add silence logging option. #4163
* [FEATURE] Add support for multiple matcher set silences. #4957
* [FEATURE] Add the reason for notifying in dedup stage. #4971
* [FEATURE] mattermost: Flatten attachments into top-level config. #5009
* [FEATURE] mattermost: Support global webhook url. #4998
* [FEATURE] slack: Add default color from template. #5014
* [FEATURE] slack: Allow receiver to edit existing messages. #5007
* [FEATURE] template: Add dict, map and append functions. #5093
* [FEATURE] webhook: Add full payload templating support for notifier. #5011
* [BUGFIX] config: Check for empty cluster tls client config. #5126
* [BUGFIX] config: Don't crash upon reading empty config for notifier. #4979
* [BUGFIX] config: Fix ipv6 address handling in hostport.string(). #5040
* [BUGFIX] mattermost: Omit empty text field in notifications. #4985
* [BUGFIX] telegram: Send fallback message when notification exceeds character limit. #5074
* [BUGFIX] tracing: Properly shutdown tracer provider. #5131
* [BUGFIX] ui: Fix escaping for matcher values with quotes. #4862
* [BUGFIX] ui: Handle special chars in silence regex-matchers. #4942
* [BUGFIX] ui: Support utf-8 label names in matchers. #5089

## 0.31.1 / 2026-02-11

* [BUGFIX] docs: Fix email TLS configuration example. #4976
* [BUGFIX] docs: Add telegram bot token options to global config docs. #4999

## 0.31.0 / 2026-02-02

* [ENHANCEMENT] docs(opsgenie): Fix description of `api_url` field. #4908
* [ENHANCEMENT] docs(slack): Document missing app configs. #4871
* [ENHANCEMENT] docs: Fix `max-silence-size-bytes`. #4805
* [ENHANCEMENT] docs: Update expr for `AlertmanagerClusterFailedToSendAlerts` to exclude value 0. #4872
* [ENHANCEMENT] docs: Use matchers for inhibit rules examples. #4131
* [ENHANCEMENT] docs: add notification integrations. #4901
* [ENHANCEMENT] docs: update `slack_config` attachments documentation links. #4802
* [ENHANCEMENT] docs: update description of filter query params in openapi doc. #4810
* [ENHANCEMENT] provider: Reduce lock contention. #4809
* [FEATURE] slack: Add support for top-level text field in slack notification. #4867
* [FEATURE] smtp: Add support for authsecret from file. #3087
* [FEATURE] smtp: Customize the ssl/tls port support (#4757). #4818
* [FEATURE] smtp: Enhance email notifier configuration validation. #4826
* [FEATURE] telegram: Add `chat_id_file` configuration parameter. #4909
* [FEATURE] telegram: Support global bot token. #4823
* [FEATURE] webhook: Support templating in url fields. #4798
* [FEATURE] wechat: Add config directive to pass api secret via file. #4734
* [FEATURE] provider: Implement per alert limits. #4819
* [BUGFIX] Allow empty `group_by` to override parent route. #4825
* [BUGFIX] Set `spellcheck=false` attribute on silence filter input. #4811
* [BUGFIX] jira: Fix for handling api v3 with ADF. #4756
* [BUGFIX] jira: Prevent hostname corruption in cloud api url replacement. #4892

## 0.30.1 / 2026-01-12

* [BUGFIX] Fix memory leak in tracing client. #4828

## 0.30.0 / 2025-12-15

* [CHANGE] Don't allow calling qids with an empty ids list. #4707
* [FEATURE] Add mattermost integration. #4090
* [FEATURE] Add saturday to the first day of the week options. #4473
* [FEATURE] Add templating functions for working with urls. #4625
* [FEATURE] cluster: Allow persistent peer names. #4636
* [FEATURE] dispatch: Add start delay. #4704
* [FEATURE] provider: Add subscriber channel metrics. #4630
* [FEATURE] template: Add tojson function. #4773
* [FEATURE] Add api http metrics. #4162
* [FEATURE] Add distributed tracing support. #4745
* [FEATURE] Add names to inhibit rules. #4628
* [FEATURE] Add timeout option for pagerduty notifier. #4354
* [FEATURE] Add timeout option for slack notifier. #4355
* [FEATURE] Allow nested details fields in pagerduty. #3944
* [FEATURE] Implement `phantom_threading` to group email alerts into threads. #4623
* [FEATURE] gc: Report errors, but remove erroneous silences and continue. #4724
* [FEATURE] jira: Template customfields. #4029
* [FEATURE] jira: Allow configuring issue update via parameter. #4621
* [FEATURE] Slack app support. #4211
* [ENHANCEMENT] Add comment about smtp plain authentication. #4741
* [ENHANCEMENT] Add documentation about high availability. #4708
* [ENHANCEMENT] Add documentation for `client_allowed_sans`. #4706
* [ENHANCEMENT] Improve logging around webhook dispatch failure. #4511
* [ENHANCEMENT] Compile silence matchers when the silence is added. #4695
* [ENHANCEMENT] Fix '`s/client/alerts_api/g`' broken link in 0.29. #4718
* [ENHANCEMENT] Fix `rocketchat_config` docs. #4767
* [ENHANCEMENT] Fix: `<mute_time_interval>` was renamed. #4729
* [ENHANCEMENT] Improve inhibition performance. #4607
* [ENHANCEMENT] Loadsnapshot: update matcher index properly while not holding lock. #4714
* [ENHANCEMENT] Logging improvements. #4113
* [ENHANCEMENT] Move query locking back into private query function. #4694
* [ENHANCEMENT] Optimize the new inhibitor implementation for ~2.5x performance improvement. #4668
* [ENHANCEMENT] Reduce the time dispatch.group holds the mutex. #4670
* [ENHANCEMENT] Use b.loop() to simplify the code and improve performance. #4642
* [ENHANCEMENT] Remove duplicate slice during silences query. #4696
* [ENHANCEMENT] Silences: optimize incremental mutes queries via a silence version index. #4723
* [ENHANCEMENT] Update description for filter param in openapi. #4775
* [BUGFIX] Add new behavior to avoid races on config reload. #4705
* [BUGFIX] config: Fix duplicate header detection for all case variants. #2810
* [BUGFIX] marker: Stop state leakage from aggregation groups. #4438
* [BUGFIX] Fix pprof debug endpoints not working with --web.route-prefix. #4698
* [BUGFIX] Set context timeout for resolvepeers. #4343

## 0.29.0 / 2025-11-01

* [FEATURE] Add incident.io notifier. #4372
* [FEATURE] Add monospace message formatting. #4362
* [FEATURE] Add ability to customize interval for maintenance to run. #4541
* [ENHANCEMENT] Update Jira notifier to support both Jira cloud API v3 and Jira datacenter API v2. #4542
* [ENHANCEMENT] Increase mixin rate intervals for alert `FailedToSendAlerts`. #4206
* [ENHANCEMENT] Make /alertmanager group writable in docker image. #4469
* [BUGFIX] Fix logged notification count on error in notify. #4323
* [BUGFIX] Fix docker image permissions path. #4288
* [BUGFIX] Fix error handling in template rendering for Telegram. #4353
* [BUGFIX] Fix duplicate `other` in error messages for config. #4366
* [BUGFIX] Fix logic that considers an alert reopened in Jira. #4478
* [BUGFIX] Fix Jira issue count #4615

## 0.28.1 / 2025-03-07

* [ENHANCEMENT] Improved performance of inhibition rules when using Equal labels. #4119
* [ENHANCEMENT] Improve the documentation on escaping in UTF-8 matchers. #4157
* [ENHANCEMENT] Update alertmanager_config_hash metric help to document the hash is not cryptographically strong. #4210
* [BUGFIX] Fix panic in amtool when using `--verbose`. #4218
* [BUGFIX] Fix templating of channel field for Rocket.Chat. #4220
* [BUGFIX] Fix `rocketchat_configs` written as `rocket_configs` in docs. #4217
* [BUGFIX] Fix usage for `--enable-feature` flag. #4214
* [BUGFIX] Trim whitespace from OpsGenie API Key. #4195
* [BUGFIX] Fix Jira project template not rendered when searching for existing issues. #4291
* [BUGFIX] Fix subtle bug in JSON/YAML encoding of inhibition rules that would cause Equal labels to be omitted. #4292
* [BUGFIX] Fix header for `slack_configs` in docs. #4247
* [BUGFIX] Fix weight and wrap of Microsoft Teams notifications. #4222
* [BUGFIX] Fix format of YAML examples in configuration.md. #4207

## 0.28.0 / 2025-01-15

* [CHANGE] Templating errors in the SNS integration now return an error. #3531 #3879
* [CHANGE] Adopt log/slog, drop go-kit/log #4089
* [FEATURE] Add a new Microsoft Teams integration based on Flows #4024
* [FEATURE] Add a new Rocket.Chat integration #3600
* [FEATURE] Add a new Jira integration #3590 #3931
* [FEATURE] Add support for `GOMEMLIMIT`, enable it via the feature flag `--enable-feature=auto-gomemlimit`. #3895
* [FEATURE] Add support for `GOMAXPROCS`, enable it via the feature flag `--enable-feature=auto-gomaxprocs`. #3837
* [FEATURE] Add support for limits of silences including the maximum number of active and pending silences, and the maximum size per silence (in bytes). You can use the flags `--silences.max-silences` and `--silences.max-silence-size-bytes` to set them accordingly #3852 #3862 #3866 #3885 #3886 #3877
* [FEATURE] Muted alerts now show whether they are suppressed or not in both the `/api/v2/alerts` endpoint and the Alertmanager UI. #3793 #3797 #3792
* [ENHANCEMENT] Add support for `content`, `username` and `avatar_url` in the Discord integration. `content` and `username` also support templating. #4007
* [ENHANCEMENT] Only invalidate the silences cache if a new silence is created or an existing silence replaced - should improve latency on both `GET api/v2/alerts` and `POST api/v2/alerts` API endpoint. #3961
* [ENHANCEMENT] Add image source label to Dockerfile. To get changelogs shown when using Renovate #4062
* [ENHANCEMENT] Build using go 1.23 #4071
* [ENHANCEMENT] Support setting a global SMTP TLS configuration. #3732
* [ENHANCEMENT] The setting `room_id` in the WebEx integration can now be templated to allow for dynamic room IDs. #3801
* [ENHANCEMENT] Enable setting `message_thread_id` for the Telegram integration. #3638
* [ENHANCEMENT] Support the `since` and `humanizeDuration` functions to templates. This means users can now format time to more human-readable text. #3863
* [ENHANCEMENT] Support the `date` and `tz` functions to templates. This means users can now format time in a specified format and also change the timezone to their specific locale. #3812
* [ENHANCEMENT] Latency metrics now support native histograms. #3737
* [ENHANCEMENT] Add full width to adaptive card for msteamsv2 #4135
* [ENHANCEMENT] Add timeout option for webhook notifier. #4137
* [ENHANCEMENT] Update config to allow showing secret values when marshaled #4158
* [ENHANCEMENT] Enable templating for Jira project and issue_type #4159
* [BUGFIX] Fix the SMTP integration not correctly closing an SMTP submission, which may lead to unsuccessful dispatches being marked as successful. #4006
* [BUGFIX]  The `ParseMode` option is now set explicitly in the Telegram integration. If we don't HTML tags had not been parsed by default. #4027
* [BUGFIX] Fix a memory leak that was caused by updates silences continuously. #3930
* [BUGFIX] Fix hiding secret URLs when the URL is incorrect. #3887
* [BUGFIX] Fix a race condition in the alerts - it was more of a hypothetical race condition that could have occurred in the alert reception pipeline. #3648
* [BUGFIX] Fix a race condition in the alert delivery pipeline that would cause a firing alert that was delivered earlier to be deleted from the aggregation group when instead it should have been delivered again. #3826
* [BUGFIX] Fix version in APIv1 deprecation notice. #3815
* [BUGFIX] Fix crash errors when using `url_file` in the Webhook integration. #3800
* [BUGFIX] fix `Route.ID()` returns conflicting IDs. #3803
* [BUGFIX] Fix deadlock on the alerts memory store. #3715
* [BUGFIX] Fix `amtool template render` when using the default values. #3725
* [BUGFIX] Fix `webhook_url_file` for both the Discord and Microsoft Teams integrations. #3728 #3745
* [BUGFIX] Fix wechat api link #4084
* [BUGFIX] Fix build info metric #4166
* [BUGFIX] Fix UTF-8 not allowed in Equal field for inhibition rules #4177

## 0.27.0 / 2024-02-28

* [CHANGE] Discord Integration: Enforce max length in `message`. #3597
* [CHANGE] API: Removal of all `api/v1/` endpoints. These endpoints now log and return a deprecation message and respond with a status code of `410`. #2970
* [FEATURE] UTF-8 Support: Introduction of support for any UTF-8 character as part of label names and matchers. Please read more below. #3453, #3483, #3567, #3570
* [FEATURE] Metrics: Introduced the experimental feature flag `--enable-feature=receiver-name-in-metrics` to include the receiver name in the following metrics: #3045
  * `alertmanager_notifications_total`
  * `alertmanager_notifications_failed_totall`
  * `alertmanager_notification_requests_total`
  * `alertmanager_notification_requests_failed_total`
  * `alertmanager_notification_latency_seconds`
* [FEATURE] Metrics: Introduced a new gauge named `alertmanager_inhibition_rules` that counts the number of configured inhibition rules. #3681
* [FEATURE] Metrics: Introduced a new counter named `alertmanager_alerts_supressed_total` that tracks muted alerts, it contains a `reason` label to indicate the source of the mute. #3565
* [ENHANCEMENT] Discord Integration: Introduced support for `webhook_url_file`. #3555
* [ENHANCEMENT] Microsoft Teams Integration: Introduced support for `webhook_url_file`. #3555
* [ENHANCEMENT] Microsoft Teams Integration: Add support for `summary`. #3616
* [ENHANCEMENT] Metrics: Notification metrics now support two new values for the label `reason`, `contextCanceled` and `contextDeadlineExceeded`. #3631
* [ENHANCEMENT] Email Integration: Contents of `auth_password_file` are now trimmed of prefixed and suffixed whitespace. #3680
* [BUGFIX] amtool: Fixes the error `scheme required for webhook url` when using amtool with `--alertmanager.url`. #3509
* [BUGFIX] Mixin: Fix `AlertmanagerFailedToSendAlerts`, `AlertmanagerClusterFailedToSendAlerts`, and `AlertmanagerClusterFailedToSendAlerts` to make sure they ignore the `reason` label. #3599

### Removal of API v1

The Alertmanager `v1` API has been deprecated since January 2019 with the release of Alertmanager `v0.16.0`. With the release of version `0.27.0` it is now removed.
A successful HTTP request to any of the `v1` endpoints will log and return a deprecation message while responding with a status code of `410`.
Please ensure you switch to the `v2` equivalent endpoint in your integrations before upgrading.

### Alertmanager support for all UTF-8 characters in matchers and label names

Starting with Alertmanager `v0.27.0`, we have a new parser for matchers that has a number of backwards incompatible changes. While most matchers will be forward-compatible, some will not. Alertmanager is operating a transition period where it supports both UTF-8 and classic matchers, so **it's entirely safe to upgrade without any additional configuration**. With that said, we recommend the following:

- If this is a new Alertmanager installation, we recommend enabling UTF-8 strict mode before creating an Alertmanager configuration file. You can enable strict mode with `alertmanager --config.file=config.yml --enable-feature="utf8-strict-mode"`.

- If this is an existing Alertmanager installation, we recommend running the Alertmanager in the default mode called fallback mode before enabling UTF-8 strict mode. In this mode, Alertmanager will log a warning if you need to make any changes to your configuration file before UTF-8 strict mode can be enabled. **Alertmanager will make UTF-8 strict mode the default in the next two versions**, so it's important to transition as soon as possible.

Irrespective of whether an Alertmanager installation is a new or existing installation, you can also use `amtool` to validate that an Alertmanager configuration file is compatible with UTF-8 strict mode before enabling it in Alertmanager server by running `amtool check-config config.yml` and inspecting the log messages.

Should you encounter any problems, you can run the Alertmanager with just the classic parser enabled by running `alertmanager --config.file=config.yml --enable-feature="classic-mode"`. If so, please submit a bug report via GitHub issues.

## 0.26.0 / 2023-08-23

* [SECURITY] Fix stored XSS via the /api/v1/alerts endpoint in the Alertmanager UI. CVE-2023-40577
* [CHANGE] Telegram Integration: `api_url` is now optional. #2981
* [CHANGE] Telegram Integration: `ParseMode` default is now `HTML` instead of `MarkdownV2`. #2981
* [CHANGE] Webhook Integration: `url` is now marked as a secret. It will no longer show up in the logs as clear-text. #3228
* [CHANGE] Metrics: New label `reason` for `alertmanager_notifications_failed_total` metric to indicate the type of error of the alert delivery. #3094 #3307
* [FEATURE] Clustering: New flag `--cluster.label`, to help to block any traffic that is not meant for the cluster. #3354
* [FEATURE] Integrations: Add Microsoft Teams as a supported integration. #3324
* [ENHANCEMENT] Telegram Integration: Support `bot_token_file` for loading this secret from a file. #3226
* [ENHANCEMENT] Webhook Integration: Support `url_file` for loading this secret from a file. #3223
* [ENHANCEMENT] Webhook Integration: Leading and trailing white space is now removed for the contents of `url_file`. #3363
* [ENHANCEMENT] Pushover Integration: Support options `device` and `sound` (sound was previously supported but undocumented). #3318
* [ENHANCEMENT] Pushover Integration: Support `user_key_file` and `token_file` for loading this secret from a file. #3200
* [ENHANCEMENT] Slack Integration: Support errors wrapped in successful (HTTP status code 200) responses. #3121
* [ENHANCEMENT] API: Add `CORS` and `Cache-Control` HTTP headers to all version 2 API routes. #3195
* [ENHANCEMENT] UI: Receiver name is now visible as part of the alerts page. #3289
* [ENHANCEMENT] Templating: Better default text when using `{{ .Annotations }}` and `{{ .Labels }}`. #3256
* [ENHANCEMENT] Templating: Introduced a new function `trimSpace` which removes leading and trailing white spaces. #3223
* [ENHANCEMENT] CLI: `amtool silence query` now supports the `--id` flag to query an individual silence. #3241
* [ENHANCEMENT] Metrics: Introduced `alertmanager_nflog_maintenance_total` and `alertmanager_nflog_maintenance_errors_total` to monitor maintenance of the notification log. #3286
* [ENHANCEMENT] Metrics: Introduced `alertmanager_silences_maintenance_total` and `alertmanager_silences_maintenance_errors_total` to monitor maintenance of silences. #3285
* [ENHANCEMENT] Logging: Log GroupKey and alerts on alert delivery when using debug mode. #3438
* [BUGFIX] Configuration: Empty list of `receivers` and `inhibit_rules` would cause the alertmanager to crash. #3209
* [BUGFIX] Templating: Fixed a race condition when using the `title` function. It is now race-safe. #3278
* [BUGFIX] API: Fixed duplicate receiver names in the `api/v2/receivers` API endpoint. #3338
* [BUGFIX] API: Attempting to delete a silence now returns the correct status code, `404` instead of `500`. #3352
* [BUGFIX] Clustering: Fixes a panic when `tls_client_config` is empty. #3443
* [BUGFIX] Fix stored XSS via the /api/v1/alerts endpoint in the Alertmanager UI.

## 0.25.0 / 2022-12-22

* [CHANGE] Change the default `parse_mode` value from `MarkdownV2` to `HTML` for Telegram. #2981
* [CHANGE] Make `api_url` field optional for Telegram. #2981
* [CHANGE] Use CanonicalMIMEHeaderKey instead of TitleCasing for email headers. #3080
* [CHANGE] Reduce the number of notification logs broadcasted between peers by expiring them after (2 * repeat interval). #2982
* [FEATURE] Add `proxy_url` support for OAuth2 in HTTP client configuration. #3010
* [FEATURE] Reload TLS certificate and key from disk when updated. #3168
* [FEATURE] Add Discord integration. #2948
* [FEATURE] Add Webex integration. #3132
* [ENHANCEMENT] Add `--web.systemd-socket` flag to systemd socket activation listeners instead of port listeners (Linux only). #3140
* [ENHANCEMENT] Add `enable_http2` support in HTTP client configuration. #3010
* [ENHANCEMENT] Add `min_version` support to select the minimum TLS version in HTTP client configuration. #3010
* [ENHANCEMENT] Add `max_version` support to select the maximum TLS version in HTTP client configuration. #3168
* [ENHANCEMENT] Emit warning logs when truncating messages in notifications. #3145
* [ENHANCEMENT] Add `--data.maintenance-interval` flag to define the interval between the garbage collection and snapshotting to disk of the silences and the notification logs. #2849
* [ENHANCEMENT] Support HEAD method for the `/-/healty` and `/-/ready` endpoints. #3039
* [ENHANCEMENT] Truncate messages with the `…` ellipsis character instead of the 3-dots string `...`. #3072
* [ENHANCEMENT] Add support for reading global and local SMTP passwords from files. #3038
* [ENHANCEMENT] Add Location support to time intervals. #2782
* [ENHANCEMENT] UI: Add 'Link' button to alerts in list. #2880
* [ENHANCEMENT] Add the `source` field to the PagerDuty configuration. #3106
* [ENHANCEMENT] Add support for reading PagerDuty routing and service keys from files. #3107
* [ENHANCEMENT] Log response details when notifications fail for Webhooks, Pushover and VictorOps. #3103
* [ENHANCEMENT] UI: Allow to choose the first day of the week as Sunday or Monday. #3093
* [ENHANCEMENT] Add support for reading VictorOps API key from file. #3111
* [ENHANCEMENT] Support templating for Opsgenie's responder type. #3060
* [BUGFIX] Fail configuration loading if `api_key` and `api_key_file` are defined at the same time. #2910
* [BUGFIX] Fix the `alertmanager_alerts` metric to avoid counting resolved alerts as active. Also added a new `alertmanager_marked_alerts` metric that retain the old behavior. #2943
* [BUGFIX] Trim contents of Slack API URLs when reading from files. #2929
* [BUGFIX] amtool: Avoid panic when the label value matcher is empty. #2968
* [BUGFIX] Fail configuration loading if `api_url` is empty for OpsGenie. #2910
* [BUGFIX] Fix email template for resolved notifications. #3166
* [BUGFIX] Use the HTML template engine when the parse mode is HTML for Telegram. #3183

## 0.24.0 / 2022-03-24

* [CHANGE] Add the `/api/v2` prefix to all endpoints in the OpenAPI specification and generated client code. #2696
* [CHANGE] Remove the `github.com/prometheus/alertmanager/client` Go package. #2763
* [FEATURE] Add `--cluster.tls-config` experimental flag to secure cluster traffic via mutual TLS. #2237
* [FEATURE] Add support for active time intervals. Active and mute time intervals should be defined via `time_intervals` rather than `mute_time_intervals` (the latter is deprecated but it will be supported until v1.0). #2779
* [FEATURE] Add Telegram integration. #2827
* [ENHANCEMENT] Add `update_alerts` field to the OpsGenie configuration to update message and description when sending alerts. #2519
* [ENHANCEMENT] Add `--cluster.allow-insecure-public-advertise-address-discovery` feature flag to enable discovery and use of public IP addresses for clustering. #2719
* [ENHANCEMENT] Add `entity` and `actions` fields to the OpsGenie configuration. #2753
* [ENHANCEMENT] Add `opsgenie_api_key_file` field to the global configuration. #2728
* [ENHANCEMENT] Add support for `teams` responders to the OpsGenie configuration. #2685
* [ENHANCEMENT] Add the User-Agent header to all notification requests. #2730
* [ENHANCEMENT] Re-enable HTTP/2. #2720
* [ENHANCEMENT] web: Add support for security-related HTTP headers. #2759
* [ENHANCEMENT] amtool: Allow filtering of silences by `createdBy` author. #2718
* [ENHANCEMENT] amtool: add `--http.config.file` flag to configure HTTP settings. #2764
* [BUGFIX] Fix HTTP client configuration for the SNS receiver. #2706
* [BUGFIX] Fix unclosed file descriptor after reading the silences snapshot file. #2710
* [BUGFIX] Fix field names for `mute_time_intervals` in JSON marshaling. #2765
* [BUGFIX] Ensure that the root route doesn't have any matchers. #2780
* [BUGFIX] Truncate the message's title to 1024 chars to avoid hitting Slack limits. #2774
* [BUGFIX] Fix the default HTML email template (`email.default.html`) to match with the canonical source. #2798
* [BUGFIX] Detect SNS FIFO topic based on the rendered value. #2819
* [BUGFIX] Avoid deleting and recreating a silence when an update is possible. #2816
* [BUGFIX] api/v2: Return 200 OK when deleting an expired silence. #2817
* [BUGFIX] amtool: Fix the silence's end date when adding a silence. The end date is (start date + duration) while it used to be (current time + duration). The new behavior is consistent with the update operation. #2741

## 0.23.0 / 2021-08-25

* [FEATURE] Add AWS SNS receiver. #2615
* [FEATURE] amtool: add new template render command. #2538
* [ENHANCEMENT] amtool: Add ability to skip TLS verification for amtool. #2663
* [ENHANCEMENT] amtool: Detect version drift and warn users. #2672
* [BUGFIX] Time-based muting: Ensure time interval comparisons are in UTC. #2648
* [BUGFIX] amtool: Fix empty isEqual when talking to incompatible alertmanager. #2668

## 0.22.2 / 2021-06-01

* [BUGFIX] Include pending silences for future muting decisions. #2590

## 0.22.1 / 2021-05-27

This release addresses a regression in the API v1 that was introduced in 0.22.0.
Matchers in silences created with the API v1 could be considered negative
matchers. This affects users using amtool prior to v0.17.0.

* [BUGFIX] API v1: Decode matchers without isEqual are positive matchers. #2603

## 0.22.0 / 2021-05-21

* [CHANGE] Amtool and Alertmanager binaries help now prints to stdout. #2505
* [CHANGE] Use path relative to the configuration file for certificates and password files. #2502
* [CHANGE] Display Silence and Alert dates in ISO8601 format. #2363
* [FEATURE] Add date picker to silence form views. #2262
* [FEATURE] Add support for negative matchers. #2434 #2460 and many more.
* [FEATURE] Add time-based muting to routing tree. #2393
* [FEATURE] Support TLS and basic authentication on the web server. #2446
* [FEATURE] Add OAuth 2.0 client support in HTTP client. #2560
* [ENHANCEMENT] Add composite durations in the configuration (e.g. 2h20m). #2353
* [ENHANCEMENT] Add follow_redirect option to disable following redirects. #2551
* [ENHANCEMENT] Add metric for permanently failed notifications. #2383
* [ENHANCEMENT] Add support for custom authorization scheme. #2499
* [ENHANCEMENT] Add support for not following HTTP redirects. #2499
* [ENHANCEMENT] Add support to set the Slack URL from a file. #2534
* [ENHANCEMENT] amtool: Add alert status to extended and simple output. #2324
* [ENHANCEMENT] Do not omit false booleans in the configuration page. #2317
* [ENHANCEMENT] OpsGenie: Propagate labels to Opsgenie details. #2276
* [ENHANCEMENT] PagerDuty: Filter out empty images and links. #2379
* [ENHANCEMENT] WeChat: add markdown support. #2309
* [BUGFIX] Fix a possible deadlock on shutdown. #2558
* [BUGFIX] UI: Fix extended printing of regex sign. #2445
* [BUGFIX] UI: Fix the favicon when using a path prefix. #2392
* [BUGFIX] Make filter labels consistent with Prometheus. #2403
* [BUGFIX] alertmanager_config_last_reload_successful takes templating failures into account. #2373
* [BUGFIX] amtool: avoid nil dereference in silence update. #2427
* [BUGFIX] VictorOps: Catch routing_key templating errors. #2467

## 0.21.0 / 2020-06-16

This release removes the HipChat integration as it is discontinued by Atlassian on June 30th 2020.

* [CHANGE] [HipChat] Remove HipChat integration as it is end-of-life. #2282
* [CHANGE] [amtool] Remove default assignment of environment variables. #2161
* [CHANGE] [PagerDuty] Enforce 512KB event size limit. #2225
* [ENHANCEMENT] [amtool] Add `cluster` command to show cluster and peer statuses. #2256
* [ENHANCEMENT] Add redirection from `/` to the routes prefix when it isn't empty. #2235
* [ENHANCEMENT] [Webhook] Add `max_alerts` option to limit the number of alerts included in the payload. #2274
* [ENHANCEMENT] Improve logs for API v2, notifications and clustering. #2177 #2188 #2260 #2261 #2273
* [BUGFIX] Fix child routes not inheriting their parent route's grouping when `group_by: [...]`. #2154
* [BUGFIX] [UI] Fix the receiver selector in the Alerts page when the receiver name contains regular expression metacharacters such as `+`. #2090
* [BUGFIX] Fix error message about start and end time validation. #2173
* [BUGFIX] Fix a potential race condition in dispatcher. #2208
* [BUGFIX] [API v2] Return an empty array of peers when the clustering is disabled. #2203
* [BUGFIX] Fix the registration of `alertmanager_dispatcher_aggregation_groups` and `alertmanager_dispatcher_alert_processing_duration_seconds` metrics. #2200
* [BUGFIX] Always retry notifications with back-off. #2290

## 0.20.0 / 2019-12-11

* [CHANGE] Check that at least one silence matcher matches a non-empty string. #2081
* [ENHANCEMENT] [pagerduty] Check that PagerDuty keys aren't empty. #2085
* [ENHANCEMENT] [template] Add the `stringSlice` function. #2101
* [ENHANCEMENT] Add `alertmanager_dispatcher_aggregation_groups` and `alertmanager_dispatcher_alert_processing_duration_seconds` metrics. #2113
* [ENHANCEMENT] Log unused receivers. #2114
* [ENHANCEMENT] Add `alertmanager_receivers` metric. #2114
* [ENHANCEMENT] Add `alertmanager_integrations` metric. #2117
* [ENHANCEMENT] [email] Add Message-Id Header to outgoing emails. #2057
* [BUGFIX] Don't garbage-collect alerts from the store. #2040
* [BUGFIX] [ui] Disable the grammarly plugin on all textareas. #2061
* [BUGFIX] [config] Forbid nil regexp matchers. #2083
* [BUGFIX] [ui] Fix Silences UI when several filters are applied. #2075

Contributors:

* @CharlesJUDITH
* @NotAFile
* @Pger-Y
* @TheMeier
* @johncming
* @n33pm
* @ntk148v
* @oddlittlebird
* @perlun
* @qoops-1
* @roidelapluie
* @simonpasquier
* @stephenreddek
* @sylr
* @vrischmann

## 0.19.0 / 2019-09-03

* [CHANGE] Reject invalid external URLs at startup. #1960
* [CHANGE] Add Fingerprint to template data. #1945
* [CHANGE] Check Smarthost validity at config loading. #1957
* [ENHANCEMENT] Improve error messages for email receiver. #1953
* [ENHANCEMENT] Log error messages from OpsGenie API. #1965
* [ENHANCEMENT] Add the ability to configure Slack markdown field. #1967
* [ENHANCEMENT] Log warning when repeat_interval > retention. #1993
* [ENHANCEMENT] Add `alertmanager_cluster_enabled` metric. #1973
* [ENHANCEMENT] [ui] Recreate silence with previous comment. #1927
* [BUGFIX] [ui] Fix /api/v2/alerts/groups endpoint with similar alert groups. #1964
* [BUGFIX] Allow slashes in receivers. #2011
* [BUGFIX] [ui] Fix expand/collapse button with identical alert groups. #2012

## 0.18.0 / 2019-07-08

* [CHANGE] Remove quantile labels from Summary metrics. #1921
* [CHANGE] [OpsGenie] Move from the deprecated `teams` field in the configuration to `responders`. #1863
* [CHANGE] [ui] Collapse alert groups on the initial view. #1876
* [CHANGE] [Wechat] Set the default API secret to blank. #1888
* [CHANGE/BUGFIX] [PagerDuty] Fix embedding of images, the `text` field in the configuration has been renamed to `href`. #1931
* [ENHANCEMENT] Use persistent HTTP clients. #1904
* [ENHANCEMENT] Add `alertmanager_cluster_alive_messages_total`, `alertmanager_cluster_peer_info` and `alertmanager_cluster_pings_seconds` metrics. #1941
* [ENHANCEMENT] [api] Add missing metrics for API v2. #1902
* [ENHANCEMENT] [Slack] Log error message on retry errors. #1655
* [ENHANCEMENT] [ui] Allow to create silences from the alerts filter bar. #1911
* [ENHANCEMENT] [ui] Enable auto resize the textarea fields. #1893
* [BUGFIX] [amtool] Use scheme, authentication and base path from the URL if present. #1892 #1940
* [BUGFIX] [amtool] Support filtering alerts by receiver. #1915
* [BUGFIX] [api] Fix /api/v2/alerts with multiple receivers. #1948
* [BUGFIX] [PagerDuty] Truncate description to 1024 chars for PagerDuty v1. #1922
* [BUGFIX] [ui] Add filtering based off of "active" query param. #1879


## 0.17.0 / 2019-05-02

This release includes changes to amtool which are not fully backwards
compatible with the previous amtool version (#1798) related to backup and
import of silences. If a backup of silences is created using a previous
version of amtool (v0.16.1 or earlier), it is possible that not all silences
can be correctly imported using a later version of amtool.

Additionally, the groups endpoint that was dropped from api v1 has been added
to api v2. The default for viewing alerts in the UI now consumes from this
endpoint and displays alerts grouped according to the groups defined in the
running configuration. Custom grouping is still supported.

This release has added two new flags that may need to be tweaked. For people
running with a lot of concurrent requests, consider increasing the value of
`--web.get-concurrency`. An increase in 503 errors indicates that the request
rate is exceeding the number of currently available workers. The other new
flag, --web.timeout, limits the time a request is allowed to run. The default
behavior is to not use a timeout.

* [CHANGE] Modify the self-inhibition prevention semantics (#1873)
* [CHANGE] Make api/v2/status.cluster.{name,peers} properties optional for Alertmanager with disabled clustering (#1728)
* [FEATURE] Add groups endpoint to v2 api (#1791)
* [FEATURE] Optional timeout for HTTP requests (#1743)
* [ENHANCEMENT] Set HTTP headers to prevent asset caching (#1817)
* [ENHANCEMENT] API returns current silenced/inhibited state of alerts (#1733)
* [ENHANCEMENT] Configurable concurrency limit for GET requests (#1743)
* [ENHANCEMENT] Pushover notifier: support HTML, URL title and custom sounds (#1634)
* [ENHANCEMENT] Support adding custom fields to VictorOps notifications (#1420)
* [ENHANCEMENT] Migrate amtool CLI to API v2 (#1798)
* [ENHANCEMENT][ui] Default alert list view grouped by configured alert groups (#1864)
* [ENHANCEMENT][ui] Remove superfluous inhibited/silenced text, show inhibited status (#1698, #1862)
* [ENHANCEMENT][ui] Silence preview now shows already-muted alerts (#1776)
* [ENHANCEMENT][ui] Sort silences from api/v2 similarly to api/v1 (#1786)
* [BUGFIX] Trim PagerDuty message summary to 1024 chars (#1701)
* [BUGFIX] Add fix for race causing alerts to be dropped (#1843)
* [BUGFIX][ui] Correctly construct filter query string for api (#1869)
* [BUGFIX][ui] Do not display GroupByAll and GroupBy in marshaled config (#1665)
* [BUGFIX][ui] Respect regex setting when creating silences (#1697)

## 0.16.2 / 2019-04-03

Updating to v0.16.2 is recommended for all users using the Slack, Pagerduty,
Hipchat, Wechat, VictorOps and Pushover notifier, as connection errors could
leak secrets embedded in the notifier's URL to stdout.

* [BUGFIX] Redact notifier URL from logs to not leak secrets embedded in the URL (#1822, #1825)
* [BUGFIX] Allow sending of unauthenticated SMTP requests when `smtp_auth_username` is not supplied (#1739)

## 0.16.1 / 2019-01-31

* [BUGFIX] Do not populate cluster info if clustering is disabled in API v2 (#1726)

## 0.16.0 / 2019-01-17

This release introduces a new API v2, fully generated via the OpenAPI project
[1]. At the same time with this release the previous API v1 is being
deprecated. API v1 will be removed with Alertmanager release v0.18.0.

* [CHANGE] Deprecate API v1
* [CHANGE] Remove `api/v1/alerts/groups` GET endpoint (#1508 & #1525)
* [CHANGE] Revert Alertmanager working directory changes in Docker image back to `/alertmanager` (#1435)
* [CHANGE] Using the recommended label syntax for maintainer in Dockerfile (#1533)
* [CHANGE] Change `alertmanager_notifications_total` to count attempted notifications, not only successful ones (#1578)
* [CHANGE] Run as nobody inside container (#1586)
* [CHANGE] Support `w` for weeks when creating silences, remove `y` for year (#1620)
* [FEATURE] Introduce OpenAPI generated API v2 (#1352)
* [FEATURE] Lookup parts in strings using regexp.MatchString in templates (#1452)
* [FEATURE] Support image/thumb url in attachment in Slack notifier (#1506)
* [FEATURE] Support custom TLS certificates for the email notifier (#1528)
* [FEATURE] Add support for images and links in the PagerDuty notification config (#1559)
* [FEATURE] Add support for grouping by all labels (#1588)
* [FEATURE] [amtool] Add timeout support to amtool commands (#1471)
* [FEATURE] [amtool] Added `config routes` tools for visualization and testing routes (#1511)
* [FEATURE] [amtool] Support adding alerts using amtool (#1461)
* [ENHANCEMENT] Add support for --log.format (#1658)
* [ENHANCEMENT] Add CORS support to API v2 (#1667)
* [ENHANCEMENT] Support HTML, URL title and custom sounds for Pushover (#1634)
* [ENHANCEMENT] Update Alert compact view (#1698)
* [ENHANCEMENT] Support adding custom fields to VictorOps notifications (#1420)
* [ENHANCEMENT] Add help link in UI to Alertmanager documentation (#1522)
* [ENHANCEMENT] Enforce HTTP or HTTPS URLs in Alertmanager config (#1567)
* [ENHANCEMENT] Make OpsGenie API Key a templated string (#1594)
* [ENHANCEMENT] Add name, value and SlackConfirmationField to action in Slack notifier (#1557)
* [ENHANCEMENT] Show more alert information on silence form and silence view pages (#1601)
* [ENHANCEMENT] Add cluster peers DNS refresh job (#1428)
* [BUGFIX] Fix unmarshaling of secret URLs in config (#1663)
* [BUGFIX] Do not write groupbyall and groupby when marshaling config (#1665)
* [BUGFIX] Make a copy of firing alerts with EndsAt=0 when flushing (#1686)
* [BUGFIX] Respect regex matchers when recreating silences in UI (#1697)
* [BUGFIX] Change DefaultGlobalConfig to a function in Alertmanager configuration (#1656)
* [BUGFIX] Fix email template typo in alert-warning style (#1421)
* [BUGFIX] Fix silence redirect on silence creation UI page (#1548)
* [BUGFIX] Add missing `callback_id` parameter in Slack notifier (#1592)
* [BUGFIX] Throw error if no auth mechanism matches in email notifier (#1608)
* [BUGFIX] Use quoted-printable transfer encoding for the email notifier (#1609)
* [BUGFIX] Do not merge expired gossip messages (#1631)
* [BUGFIX] Fix "PLAIN" auth during notification via smtp-over-tls on port 465 (#1591)
* [BUGFIX] [amtool] Support for assuming first label is alertname in silence add and query (#1693)
* [BUGFIX] [amtool] Support assuming first label is alertname in alert query with matchers (#1575)
* [BUGFIX] [amtool] Fix config path check in amtool (#1538)
* [BUGFIX] [amtool] Fix rfc3339 example texts (#1526)
* [BUGFIX] [amtool] Fixed issue with loading path of a default configs (#1529)

[1] https://github.com/prometheus/alertmanager#api

## 0.15.3 / 2018-11-09

* [BUGFIX] Fix alert merging supporting both empty and set EndsAt property for firing alerts send by Prometheus (#1611)

## 0.15.2 / 2018-08-14

* [ENHANCEMENT] [amtool] Add support for stdin to check-config (#1431)
* [ENHANCEMENT] Log PagerDuty v1 response on BadRequest (#1481)
* [BUGFIX] Correctly encode query strings in notifiers (#1516)
* [BUGFIX] Add cache control headers to the API responses to avoid IE caching (#1500)
* [BUGFIX] Avoid listener blocking on unsubscribe (#1482)
* [BUGFIX] Fix a bunch of unhandled errors (#1501)
* [BUGFIX] Update PagerDuty API V2 to send full details on resolve (#1483)
* [BUGFIX] Validate URLs at config load time (#1468)
* [BUGFIX] Fix Settle() interval (#1478)
* [BUGFIX] Fix email to be green if only none firing (#1475)
* [BUGFIX] Handle errors in notify (#1474)
* [BUGFIX] Fix templating of hipchat room id (#1463)

## 0.15.1 / 2018-07-10

* [BUGFIX] Fix email template typo in alert-warning style (#1421)
* [BUGFIX] Fix regression in Pager Duty config (#1455)
* [BUGFIX] Catch templating errors in Wechat Notify (#1436)
* [BUGFIX] Fail when no private address can be found for cluster (#1437)
* [BUGFIX] Make sure we don't miss the first pushPull when joining cluster (#1456)
* [BUGFIX] Fix concurrent read and write group error in dispatch (#1447)

## 0.15.0 / 2018-06-22

* [CHANGE] [amtool] Update silence add and update flags (#1298)
* [CHANGE] Replace deprecated InstrumentHandler() (#1302)
* [CHANGE] Validate Slack field config and only allow the necessary input (#1334)
* [CHANGE] Remove legacy alert ingest endpoint (#1362)
* [CHANGE] Move to memberlist as underlying gossip protocol including cluster flag changes from --mesh.xxx to --cluster.xxx (#1232)
* [CHANGE] Move Alertmanager working directory in Docker image to /etc/alertmanager (#1313)
* [BUGFIX/CHANGE] The default group by is no labels. (#1287)
* [FEATURE] [amtool] Filter alerts by receiver (#1402)
* [FEATURE] Wait for mesh to settle before sending alerts (#1209)
* [FEATURE] [amtool] Support basic auth in alertmanager url (#1279)
* [FEATURE] Make HTTP clients used for integrations configurable
* [ENHANCEMENT] Support receiving alerts with end time and zero start time
* [ENHANCEMENT] Sort dispatched alerts by job+instance (#1234)
* [ENHANCEMENT] Support alert query filters `active` and `unprocessed` (#1366)
* [ENHANCEMENT] [amtool] Expose alert query flags --active and --unprocessed (#1370)
* [ENHANCEMENT] Add Slack actions to notifications (#1355)
* [BUGFIX] Register nflog snapShotSize metric
* [BUGFIX] Sort alerts in correct order before flushing to notifiers (#1349)
* [BUGFIX] Don't reset initial wait timer if flush is in-progress (#1301)
* [BUGFIX] Fix resolved alerts still inhibiting (#1331)
* [BUGFIX] Template wechat config fields (#1356)
* [BUGFIX] Notify resolved alerts properly (#1408)
* [BUGFIX] Fix parsing for label values with commas (#1395)
* [BUGFIX] Hide sensitive Wechat configuration (#1253)
* [BUGFIX] Prepopulate matchers when recreating a silence (#1270)
* [BUGFIX] Fix wechat panic (#1293)
* [BUGFIX] Allow empty matchers in silences/filtering (#1289)
* [BUGFIX] Properly configure HTTP client for Wechat integration

## 0.14.0 / 2018-02-12

* [ENHANCEMENT] [amtool] Silence update support dwy suffixes to expire flag (#1197)
* [ENHANCEMENT] Allow templating PagerDuty receiver severity (#1214)
* [ENHANCEMENT] Include receiver name in failed notifications log messages (#1207)
* [ENHANCEMENT] Allow global opsgenie api key (#1208)
* [ENHANCEMENT] Add mesh metrics (#1225)
* [ENHANCEMENT] Add Class field to PagerDuty; add templating to PagerDuty-CEF fields (#1231)
* [BUGFIX] Don't notify of resolved alerts if none were reported firing (#1198)
* [BUGFIX] Notify only when new firing alerts are added (#1205)
* [BUGFIX] [mesh] Fix pending connections never set to established (#1204)
* [BUGFIX] Allow OpsGenie notifier to have empty team fields (#1224)
* [BUGFIX] Don't count alerts with EndTime in the future as resolved (#1233)
* [BUGFIX] Speed up re-rendering of Silence UI (#1235)
* [BUGFIX] Forbid 0 value for group_interval and repeat_interval (#1230)
* [BUGFIX] Fix WeChat agentid issue (#1229)

## 0.13.0 / 2018-01-12

* [CHANGE] Switch cmd/alertmanager to kingpin (#974)
* [CHANGE] [amtool] Switch amtool to kingpin (#976)
* [CHANGE] [amtool] silence query: --expired flag only shows expired silences (#1190)
* [CHANGE] Return config reload result from reload endpoint (#1180)
* [FEATURE] UI silence form is populated from location bar (#1148)
* [FEATURE] Add /-/healthy endpoint (#1159)
* [ENHANCEMENT] Instrument and log snapshot sizes on maintenance (#1155)
* [ENHANCEMENT] Make alertGC interval configurable (#1151)
* [ENHANCEMENT] Display mesh connections in the Status page (#1164)
* [BUGFIX] Template service keys for pagerduty notifier (#1182)
* [BUGFIX] Fix expire buttons on the silences page (#1171)
* [BUGFIX] Fix JavaScript error in MSIE due to endswith() usage (#1172)
* [BUGFIX] Correctly format UI error output (#1167)

## 0.12.0 / 2017-12-15

* [FEATURE] package amtool in docker container (#1127)
* [FEATURE] Add notify support for Chinese User wechat (#1059)
* [FEATURE] [amtool] Add a new `silence import` command (#1082)
* [FEATURE] [amtool] Add new command to update silence (#1123)
* [FEATURE] [amtool] Add ability to query for silences that will expire soon (#1120)
* [ENHANCEMENT] Template source field in PagerDuty alert payload (#1117)
* [ENHANCEMENT] Add footer field for slack messages (#1141)
* [ENHANCEMENT] Add Slack additional "fields" to notifications (#1135)
* [ENHANCEMENT] Adding check for webhook's URL formatting (#1129)
* [ENHANCEMENT] Let the browser remember the creator of a silence (#1112)
* [BUGFIX] Fix race in stopping inhibitor (#1118)
* [BUGFIX] Fix browser UI when entering negative duration (#1132)

## 0.11.0 / 2017-11-16

* [CHANGE] Make silence negative filtering consistent with alert filtering (#1095)
* [CHANGE] Change HipChat and OpsGenie api config names (#1087)
* [ENHANCEMENT] amtool: Allow 'd', 'w', 'y' time suffixes when creating silence (#1091)
* [ENHANCEMENT] Support OpsGenie Priority field (#1094)
* [BUGFIX] Fix UI when no silences are present (#1090)
* [BUGFIX] Fix OpsGenie Teams field (#1101)
* [BUGFIX] Fix OpsGenie Tags field (#1108)

## 0.10.0 / 2017-11-09

* [CHANGE] Prevent inhibiting alerts in the source of the inhibition (#1017)
* [ENHANCEMENT] Improve amtool check-config use and description text (#1016)
* [ENHANCEMENT] Add metrics about current silences and alerts (#998)
* [ENHANCEMENT] Sorted silences based on current status (#1015)
* [ENHANCEMENT] Add metric of alertmanager position in mesh (#1024)
* [ENHANCEMENT] Initialise notifications_total and notifications_failed_total (#1011)
* [ENHANCEMENT] Allow selectable matchers on silence view (#1030)
* [ENHANCEMENT] Allow template in victorops message_type field (#1038)
* [ENHANCEMENT] Optionally hide inhibited alerts in API response (#1039)
* [ENHANCEMENT] Toggle silenced and inhibited alerts in UI (#1049)
* [ENHANCEMENT] Fix pushover limits (title, message, url) (#1055)
* [ENHANCEMENT] Add limit to OpsGenie message (#1045)
* [ENHANCEMENT] Upgrade OpsGenie notifier to v2 API. (#1061)
* [ENHANCEMENT] Allow template in victorops routing_key field (#1083)
* [ENHANCEMENT] Add support for PagerDuty API v2 (#1054)
* [BUGFIX] Fix inhibit race (#1032)
* [BUGFIX] Fix segfault on amtool (#1031)
* [BUGFIX] Remove .WasInhibited and .WasSilenced fields of Alert type (#1026)
* [BUGFIX] nflog: Fix Log() crash when gossip is nil (#1064)
* [BUGFIX] Fix notifications for flapping alerts (#1071)
* [BUGFIX] Fix shutdown crash with nil mesh router (#1077)
* [BUGFIX] Fix negative matchers filtering (#1077)

## 0.9.1 / 2017-09-29
* [BUGFIX] Fix -web.external-url regression in ui (#1008)
* [BUGFIX] Fix multipart email implementation (#1009)

## 0.9.0 / 2017-09-28
* [ENHANCEMENT] Add current time to webhook message (#909)
* [ENHANCEMENT] Add link_names to slack notifier (#912)
* [ENHANCEMENT] Make ui labels selectable/highlightable (#932)
* [ENHANCEMENT] Make links in ui annotations selectable (#946)
* [ENHANCEMENT] Expose the alert's "fingerprint" (unique identifier) through API (#786)
* [ENHANCEMENT] Add README information for amtool (#939)
* [ENHANCEMENT] Use user-set logging option consistently throughout alertmanager (#968)
* [ENHANCEMENT] Sort alerts returned from API by their fingerprint (#969)
* [ENHANCEMENT] Add edit/delete silence buttons on silence page view (#970)
* [ENHANCEMENT] Add check-config subcommand to amtool (#978)
* [ENHANCEMENT] Add email notification text content support (#934)
* [ENHANCEMENT] Support passing binary name to make build target (#990)
* [ENHANCEMENT] Show total no. of silenced alerts in preview (#994)
* [ENHANCEMENT] Added confirmation dialog when expiring silences (#993)
* [BUGFIX] Fix crash when no mesh router is configured (#919)
* [BUGFIX] Render status page without mesh (#920)
* [BUGFIX] Exit amtool subcommands with non-zero error code (#938)
* [BUGFIX] Change mktemp invocation in makefile to work for macOS (#971)
* [BUGFIX] Add a mutex to silences.go:gossipData (#984)
* [BUGFIX] silences: avoid deadlock (#995)
* [BUGFIX] Ignore expired silences OnGossip (#999)

## 0.8.0 / 2017-07-20

* [FEATURE] Add ability to filter alerts by receiver in the UI (#890)
* [FEATURE] Add User-Agent for webhook requests (#893)
* [ENHANCEMENT] Add possibility to have a global victorops api_key (#897)
* [ENHANCEMENT] Add EntityDisplayName and improve StateMessage for Victorops
  (#769)
* [ENHANCEMENT] Omit empty config fields and show regex upon re-marshaling to
  elide secrets (#864)
* [ENHANCEMENT] Parse API error messages in UI (#866)
* [ENHANCEMENT] Enable sending mail via smtp port 465 (#704)
* [BUGFIX] Prevent duplicate notifications by sorting matchers (#882)
* [BUGFIX] Remove timeout for UI requests (#890)
* [BUGFIX] Update config file location of CLI in flag usage text (#895)

## 0.7.1 / 2017-06-09

* [BUGFIX] Fix filtering by label on Alert list and Silence list page

## 0.7.0 / 2017-06-08

* [CHANGE] Rewrite UI from scratch improving UX
* [CHANGE] Rename `config` to `configYAML` on `api/v1/status`
* [FEATURE] Add ability to update a silence on `api/v1/silences` POST endpoint (See #765)
* [FEATURE] Return alert status on `api/v1/alerts` GET endpoint
* [FEATURE] Serve silence state on `api/v1/silences` GET endpoint
* [FEATURE] Add ability to specify a route prefix
* [FEATURE] Add option to disable AM listening on mesh port
* [ENHANCEMENT] Add ability to specify `filter` string and `silenced` flag on `api/v1/alerts` GET endpoint
* [ENHANCEMENT] Update `cache-control` to prevent caching for web assets in general.
* [ENHANCEMENT] Serve web assets by alertmanager instead of external CDN (See #846)
* [ENHANCEMENT] Elide secrets in alertmanager config (See #840)
* [ENHANCEMENT] AMTool: Move config file to a more consistent location (See #843)
* [BUGFIX] Enable builds for Solaris/Illumos
* [BUGFIX] Load web assets based on url path (See #323)

## 0.6.2 / 2017-05-09

* [BUGFIX] Correctly link to silences from alert again
* [BUGFIX] Correctly hide silenced/show active alerts in UI again
* [BUGFIX] Fix regression of alerts not being displayed until first processing
* [BUGFIX] Fix internal usage of wrong lock for silence markers
* [BUGFIX] Adapt amtool's API parsing to recent API changes
* [BUGFIX] Correctly marshal regexes in config JSON response
* [CHANGE] Anchor silence regex matchers to be consistent with Prometheus
* [ENHANCEMENT] Error if root route is using `continue` keyword

## 0.6.1 / 2017-04-28

* [BUGFIX] Fix incorrectly serialized hash for notification providers.
* [ENHANCEMENT] Add processing status field to alerts.
* [FEATURE] Add config hash metric.

## 0.6.0 / 2017-04-25

* [BUGFIX] Add `groupKey` to `alerts/groups` endpoint https://github.com/prometheus/alertmanager/pull/576
* [BUGFIX] Only notify on firing alerts https://github.com/prometheus/alertmanager/pull/595
* [BUGFIX] Correctly marshal regex's in config for routing tree https://github.com/prometheus/alertmanager/pull/602
* [BUGFIX] Prevent panic when failing to load config https://github.com/prometheus/alertmanager/pull/607
* [BUGFIX] Prevent panic when alertmanager is started with an empty `-mesh.peer` https://github.com/prometheus/alertmanager/pull/726
* [CHANGE] Rename VictorOps config variables https://github.com/prometheus/alertmanager/pull/667
* [CHANGE] No longer generate releases for openbsd/arm https://github.com/prometheus/alertmanager/pull/732
* [ENHANCEMENT] Add `DELETE` as accepted CORS method https://github.com/prometheus/alertmanager/commit/0ecc59076ca6b4cbb63252fa7720a3d89d1c81d3
* [ENHANCEMENT] Switch to using `gogoproto` for protobuf https://github.com/prometheus/alertmanager/pull/715
* [ENHANCEMENT] Include notifier type in logs and errors https://github.com/prometheus/alertmanager/pull/702
* [FEATURE] Expose mesh peers on status page https://github.com/prometheus/alertmanager/pull/644
* [FEATURE] Add `reReplaceAll` template function https://github.com/prometheus/alertmanager/pull/639
* [FEATURE] Allow label-based filtering alerts/silences through API https://github.com/prometheus/alertmanager/pull/633
* [FEATURE] Add commandline tool for interacting with alertmanager https://github.com/prometheus/alertmanager/pull/636

## 0.5.1 / 2016-11-24

* [BUGFIX] Fix crash caused by race condition in silencing
* [ENHANCEMENT] Improve logging of API errors
* [ENHANCEMENT] Add metrics for the notification log

## 0.5.0 / 2016-11-01

This release requires a storage wipe. It contains fundamental internal
changes that came with implementing the high availability mode.

* [FEATURE] Alertmanager clustering for high availability
* [FEATURE] Garbage collection of old silences and notification logs
* [CHANGE] New storage format
* [CHANGE] Stricter silence semantics for consistent historical view

## 0.4.2 / 2016-09-02

* [BUGFIX] Fix broken regex checkbox in silence form
* [BUGFIX] Simplify inconsistent silence update behavior

## 0.4.1 / 2016-08-31

* [BUGFIX] Wait for silence query to finish instead of showing error
* [BUGFIX] Fix sorting of silences
* [BUGFIX] Provide visual feedback after creating a silence
* [BUGFIX] Fix styling of silences
* [ENHANCEMENT] Provide cleaner API silence interface

## 0.4.0 / 2016-08-23

* [FEATURE] Silences are now paginated in the web ui
* [CHANGE] Failure to start on unparsed flags

## 0.3.0 / 2016-07-07

* [CHANGE] Alerts are purely in memory and no longer persistent across restarts
* [FEATURE] Add SMTP LOGIN authentication mechanism

## 0.2.1 / 2016-06-23

* [ENHANCEMENT] Allow inheritance of route receiver
* [ENHANCEMENT] Add silence cache to silence provider
* [BUGFIX] Fix HipChat room number in integration URL

## 0.2.0 / 2016-06-17

This release uses a new storage backend based on BoltDB. You have to backup
and wipe your former storage path to run it.

* [CHANGE] Use BoltDB as data store.
* [CHANGE] Move SMTP authentication to configuration file
* [FEATURE] add /-/reload HTTP endpoint
* [FEATURE] Filter silenced alerts in web UI
* [ENHANCEMENT] reduce inhibition computation complexity
* [ENHANCEMENT] Add support for teams and tags in OpsGenie integration
* [BUGFIX] Handle OpsGenie responses correctly
* [BUGFIX] Fix Pushover queue length issue
* [BUGFIX] STARTTLS before querying auth mechanism in email integration

## 0.1.1 / 2016-03-15
* [BUGFIX] Fix global database lock issue
* [ENHANCEMENT] Improve SQLite alerts index
* [ENHANCEMENT] Enable debug endpoint

## 0.1.0 / 2016-02-23
This version is a full rewrite of the Alertmanager with a very different
feature set. Thus, there is no meaningful changelog.

Changes with respect to 0.1.0-beta2:
* [CHANGE] Expose same data structure to templates and webhook
* [ENHANCEMENT] Show generator URL in default templates and web UI
* [ENHANCEMENT] Support for Slack icon_emoji field
* [ENHANCEMENT] Expose incident key to templates and webhook data
* [ENHANCEMENT] Allow markdown in Slack 'text' field
* [BUGFIX] Fixed database locking issue

## 0.1.0-beta2 / 2016-02-03
* [BUGFIX] Properly set timeout for incoming alerts with fixed start time
* [ENHANCEMENT] Send source field in OpsGenie integration
* [ENHANCEMENT] Improved routing configuration validation
* [FEATURE] Basic instrumentation added

## 0.1.0-beta1 / 2016-01-08
* [BUGFIX] Send full alert group state on each update. Fixes erroneous resolved notifications.
* [FEATURE] HipChat integration
* [CHANGE] Slack integration no longer sends resolved notifications by default

## 0.1.0-beta0 / 2015-12-23
This version is a full rewrite of the Alertmanager with a very different
feature set. Thus, there is no meaningful changelog.

## 0.0.4 / 2015-09-09
* [BUGFIX] Fix version info string in startup message.
* [BUGFIX] Fix Pushover notifications by setting the right priority level, as
  well as required retry and expiry intervals.
* [FEATURE] Make it possible to link to individual alerts in the UI.
* [FEATURE] Rearrange alert columns in UI and allow expanding more alert details.
* [FEATURE] Add Amazon SNS notifications.
* [FEATURE] Add OpsGenie Webhook notifications.
* [FEATURE] Add `-web.external-url` flag to control the externally visible
  Alertmanager URL.
* [FEATURE] Add runbook and alertmanager URLs to PagerDuty and email notifications.
* [FEATURE] Add a GET API to /api/alerts which pulls JSON formatted
  AlertAggregates.
* [ENHANCEMENT] Sort alerts consistently in web UI.
* [ENHANCEMENT] Suggest to use email address as silence creator.
* [ENHANCEMENT] Make Slack timeout configurable.
* [ENHANCEMENT] Add channel name to error logging about Slack notifications.
* [ENHANCEMENT] Refactoring and tests for Flowdock notifications.
* [ENHANCEMENT] New Dockerfile using alpine-golang-make-onbuild base image.
* [CLEANUP] Add Docker instructions and other cleanups in README.md.
* [CLEANUP] Update Makefile.COMMON from prometheus/utils.

## 0.0.3 / 2015-06-10
* [BUGFIX] Fix email template body writer being called with parameters in wrong order.

## 0.0.2 / 2015-06-09

* [BUGFIX] Fixed silences.json permissions in Docker image.
* [CHANGE] Changed case of API JSON properties to initial lower letter.
* [CHANGE] Migrated logging to use http://github.com/prometheus/log.
* [FEATURE] Flowdock notification support.
* [FEATURE] Slack notification support.
* [FEATURE] Generic webhook notification support.
* [FEATURE] Support for "@"-mentions in HipChat notifications.
* [FEATURE] Path prefix option to support reverse proxies.
* [ENHANCEMENT] Improved web redirection and 404 behavior.
* [CLEANUP] Updated compiled web assets from source.
* [CLEANUP] Updated fsnotify package to its new source location.
* [CLEANUP] Updates to README.md and AUTHORS.md.
* [CLEANUP] Various smaller cleanups and improvements.
