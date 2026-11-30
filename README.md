# alert-rule-engine

A small alerting engine written against the Go 1.27 standard library only.

It evaluates a subset of Prometheus-like rules against an in-memory time
series store on a caller-driven clock, maintains pending/firing state, emits
at most one notification per group per cycle, and supports inhibition.

The engine starts no goroutines and never sleeps. The caller supplies the
evaluation instant (Unix seconds) to `Evaluate`; storage is whatever the
caller passes in through the `Storage` interface, which returns the series
visible at a given instant.

```go
store := NewInMemoryStore()
e, err := NewEngine(Config{
    Rules: []Rule{{
        Name:     "QueueBacklog",
        Expr:     `avg by (job) (queue_depth{env=~"prod|stage"}) > 100`,
        Duration: 30 * time.Second,
        GroupBy:  []string{"job"},
    }},
}, store)

store.Set([]Series{{Labels: map[string]string{"__name__": "queue_depth", "job": "api", "env": "prod"}, Value: 150}})
res, _ := e.Evaluate(0)   // pending
_, _ = e.Evaluate(30)     // firing
```

`Evaluate` returns a `CycleResult` with per-rule firing/pending counts, the
notifications emitted this cycle, and the number of alerts suppressed by
inhibition. `Alerts(name)` snapshots the current alert instances.

## Expression subset

A rule expression is:

```
[agg[(by (label, ...))]] selector <comparison>
```

* **Selector** — an optional metric name plus matchers, e.g.
  `queue_depth{env="prod", region!="eu"}`. A bare metric name is shorthand
  for `__name__="queue_depth"`.
* **Aggregation** — one of `sum`, `avg`, `max`, `min`, `count`, optionally
  with `by (labels)`. Without `by`, the aggregation produces a single,
  label-less series.
* **Comparison** — `>`, `>=`, `<`, `<=` against a number.

Matching semantics:

* Matchers support `=`, `!=`, `=~` (regex match) and `!~` (regex
  non-match). **Regexes are always anchored to the whole string**: `env=~"prod"`
  does not match `preprod`, and `prod|stage` is grouped before anchoring so it
  is not reduced to prefix/suffix anchors.
* A **missing label is the empty string**. `env!="prod"` and `env=""` both
  match a series that has no `env` label. `env!~"prod"` likewise matches it.
* The comparison **filters**: rows whose value does not satisfy it are
  absent from the result. `x > 100` returns only rows over 100.
* Aggregating an empty set yields **no series**, not a zero row. `count(...)`
  of nothing is nothing, never `0`.

Parse errors (bad syntax, invalid regex, unknown aggregation, non-numeric
threshold) are reported when the rule is loaded, and the message carries the
rule name and the byte position inside the expression. **A broken rule does
not block its siblings**: `NewEngine` loads the valid rules, returns an
engine that is usable, and reports the rejected rules as a `RuleErrors`
error (inspect with `errors.As`). `ReloadRules` is stricter — a parse error
aborts the whole reload and leaves the currently running rules untouched.

## Timing: when does `duration` fire?

This is the part implementations disagree on, so it is specified exactly.

* Each evaluation is stamped with the caller's instant `at`.
* When a series **first appears** in a rule's result it becomes **pending**
  with `activeAt = at`.
* It becomes **firing** at the first evaluation where
  `at - activeAt >= duration`. With `duration = 30s` and `activeAt = 0`,
  that is the evaluation at **30s**, not 15s or 45s. With `duration = 0` it
  fires the moment it first appears.
* If a series is **absent** from any evaluation's result — whether because
  its value fell back or because its data vanished — its state is cleared
  immediately, including `activeAt`. When it reappears it starts over at
  that evaluation.

A worked example with `duration = 30s` and `threshold > 100`, sampled every
15s:

| t (s) | value | result |
|------:|------:|--------|
| 0     | 120   | pending (activeAt=0) |
| 15    | 130   | pending |
| 30    | 140   | **firing** |
| 45    | 90    | resolved (cleared) |
| 60    | 110   | pending (activeAt=60) |
| 75    | —     | cleared (no data) |
| 90    | 130   | pending (activeAt=90) |
| 105   | 140   | pending |
| 120   | 150   | **firing** |

The state file writes every alert's rule name, label set, `activeAt` and the
rule's last evaluation time.

## Design note: clearing pending state on missing data

When a series disappears from a rule's result the engine clears its pending
(or firing) state *immediately*; it does not tolerate a few missing cycles.

**Why not tolerate gaps?** The rule promises "the condition held
continuously for `duration`". If a sample is missing the engine cannot
prove the condition held across that instant. Tolerating gaps would mean
asserting continuity the engine cannot observe, and the tolerance window
becomes an invisible tuning knob that shifts every firing time. Clearing
immediately makes the guarantee honest: a firing alert means the condition
was observed at every evaluation since `activeAt`.

**Consequences on flapping data.** A series that oscillates around the
threshold and dips out even for a single evaluation resets its timer. A
value that repeatedly crosses the threshold can therefore stay pending
indefinitely and never fire, and it will produce a trigger/recovery pair in
notifications on each cycle it appears and disappears. This is the intended
trade-off: the engine prefers to under-fire on genuinely flapping input
rather than claim continuity it did not see. Rule authors who want
tolerance should smooth the input (e.g. a longer-window aggregate upstream)
rather than rely on the engine to bridge gaps.

## Inhibition

An inhibition rule has a **source** matcher, a **target** matcher and a set
of **equal** labels. A firing alert `S` suppresses a firing alert `T` when:

* `S` matches the source and `T` matches the target;
* every equal label has the same value on `S` and `T`. A label missing on
  **both** counts as equal; missing on only one side is not equal;
* `S` and `T` are different alerts — an alert never suppresses itself even
  if it matches both source and target.

Only **firing** alerts can act as sources. A pending alert cannot suppress
anything. A suppressed (inhibited) alert is omitted from a notification's
trigger list.

### Inhibition and recovery notifications

From a receiver's point of view, an inhibited alert is **like a recovery**.
These decisions are deliberate:

* An alert that was reported as a trigger and is now inhibited appears in the
  next notification's recovery list **with reason `inhibited`**.
* An alert that first fires while already inhibited is never reported as a
  trigger at all (it does not "appear then immediately recover").
* Because an inhibited alert is removed from the group's reported trigger
  set, if inhibition later lifts while it is still firing it reappears as a
  **fresh trigger**.
* If the source recovers, the target (still firing) reappears as a trigger,
  exactly as above.

Example: `NodeDown{node="n1", severity="critical"}` is the source;
`severity="warning"` is the target; equal label `node`. With a firing
`PodNotReady{node="n1", severity="warning"}` and another
`PodNotReady{node="n2", severity="warning"}`, the n1 pod is suppressed and
the n2 pod is unaffected.

## Notifications and grouping

Grouping is configured per rule with `GroupBy`. Each rule forms its own
grouping space; alerts of the same rule that share the same values for the
`GroupBy` labels (missing labels count as empty) belong to one group.

At the end of each cycle, a group produces **at most one notification**, and
only if its set of visible (uninhibited) firing alerts differs from the set
it last reported. A notification carries:

* **Triggers** — the full current set of visible firing alerts in the group.
* **Recoveries** — alerts that were triggers in the group's previous
  notification and are no longer triggers, each with reason `resolved` (the
  condition cleared or data vanished) or `inhibited`.

An alert's labels are the series result labels, the rule's static labels and
the alert name, merged in that order. **Rule labels win on conflict**, so a
rule may override a series label or the alert name; otherwise `alertname`
defaults to the rule's name.

## Restart persistence

`SaveState(path)` writes a versioned JSON file (temp file + rename).
`LoadState(path, resumeAt)` restores it:

* If `resumeAt - lastEval <= 300s`, stored `activeAt` values are kept.
* If more than 300s passed, every **pending** window restarts
  (`activeAt = resumeAt`), because no data proves the condition held while
  the engine was down. Alerts that were already firing keep their state.
  (E.g. last eval 105s, `activeAt` 90s: resuming at 120s fires immediately;
  resuming at 500s waits until 530s.)
* A state file with a **higher version** is rejected with a typed
  `*ErrStateVersion` and is **not overwritten**.
* A corrupt file starts from empty state and increments a metric; it is not
  an error.

## Hot reload

`ReloadRules(cfg)` swaps in a new rule set. A rule whose expression source
and duration are unchanged keeps its alert state; a rule whose expression
changed has its state cleared. A parse error aborts the reload and leaves the
running rule set intact.

## Storage errors

If `Storage.List` fails while evaluating a rule, **that rule's state is left
exactly as it was** for the cycle — the failure is not treated as "condition
false" — the storage-error counter increments, and other rules are evaluated
normally.

## Logging and metrics

Via `slog` (standard library) and the in-process `Metrics` counters, the
engine records the rule name, state transitions, per-group alert counts and
per-rule evaluation counts. It never logs series label **values**; only
notification payloads contain label values.
