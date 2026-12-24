# Control evidence

DoD item 7 is *"the §5 controls have run at least once on cadence, with
evidence."* A checklist nobody can point at is not evidence, so this is where
the pointing happens.

Controls split two ways, and the split is the whole point:

| | Who runs it | What "evidence" is |
|---|---|---|
| **Automated** ([release-gate.md](release-gate.md)) | CI, on every push | the run link — the control ran or the merge was blocked |
| **Operator-run** ([operational.md](operational.md), [display-equals-enforcement.md](display-equals-enforcement.md)) | a person, against a live deployment | a dated row in the file, with the output |

[display-equals-enforcement.md](display-equals-enforcement.md) has an
automated half too. Its automated checks run on every release, and the release
carries the report as an asset. Its Runs table is for runs against a
deployment.

Three files here are neither.

[final-audit.md](final-audit.md) is the **last pass over the whole readiness
programme**: what was re-run on one tree and what came back, the one defect the
audit found in the programme's own work, and the open items with an owner
against each. Read it first if you are picking this up cold.

[codeql-triage.md](codeql-triage.md) is a **reviewed
verdict** on every CodeQL result at security severity 7.0 or higher, with the
evidence for each. It exists because the code-scanning check reports a count
and not a rule, and because a verdict recorded in a review UI is keyed to an
alert fingerprint — it evaporates the next time a refactor moves the line. One
of the alerts in that file had already been assessed and dismissed once, and
came back for exactly that reason. A snapshot goes stale: re-read the analysis
from the job log (`scripts/codeql-alert-summary.sh` prints it) before trusting
the list.

[2026-12-24-application-compatibility.md](2026-12-24-application-compatibility.md)
is one trial of ten web applications published through the built-in proxy, and
says what it did not cover.

**Nothing in this directory is pre-filled.** An automated control's evidence
is the CI run that just passed on the commit you are releasing; an
operator-run control has no evidence until someone runs it and writes the
date down. A row with no date has not been done — that is the honest state,
and reading it that way is the point of keeping the file.

## Filing an operator-run control

1. Run it on the deployment (not on a laptop, not on the CI stack).
2. Add a row: the date, who ran it, the outcome, and where the output lives
   (a paste, a ticket, a screenshot path — anything a reader can go and see).
3. Commit it. A control's evidence living only in someone's terminal history
   is the same as no evidence.

## Filing a release

At tag time, copy the CI run URL for the release commit into
[release-gate.md](release-gate.md)'s log. That single link covers every
automated control in one go, because they all ran on that commit — which is
the reason for automating them.

The display = enforcement report needs no copying. Its own run attaches it to
the release as `display-equals-enforcement-vX.Y.Z.md`.
