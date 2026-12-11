# Secrets detection pipeline: judged by revocation speed, not findings

Every secrets scanner the client ran, I beat during their engagement -- that sentence describes most of the assessments where initial access was a credential in a build log, a git history, or a container layer. The tools exist and mostly work; what fails is the operational design around them. My thesis: a secrets detection pipeline is judged not by what it finds but by whether developers keep it unmuted and whether a confirmed leak is dead within minutes. Coverage, false-positive rate, and the revocation runbook are the design decisions. Tool choice is a rounding error, which is awkward for an industry that sells the opposite.

The mental model that organizes everything here is credential half-life. Every secret has a lifetime with two clocks running: time until the defender notices, and time until an attacker harvests. A leaked AWS key's attacker-side half-life is minutes -- harvesters index new pushes within a couple of minutes. The defender-side half-life is whatever scan cadence, triage queue, and revocation latency sum to. When the attacker's clock is 3 minutes and the defender's is 26 hours, the key is functionally the attacker's for its entire remaining validity. Every design decision in a secrets program is a decision about which clock you are trying to beat -- and only push-time prevention beats a 3-minute clock at all.

## Three failure modes cover most deployments

Coverage gaps first: scanning only the working tree misses the three places credentials actually live. Git history is the big one -- the key was committed, "rotated" in code by deleting it, and remains fully retrievable through every commit that ever touched it. CI logs are second: a failed deployment that echoed the whole environment is a confirmed credential with a timestamp attached, and the hit rate there is higher than in source code. Container layers are third: a secret present in layer three survives its deletion in layer five, because layers are additive. False-positive floods are the second failure mode: entropy rules tuned broadly enough that the triage queue becomes noise, the channel gets muted, and the pipeline is dead from that day forward -- permanently, because nobody un-mutes a channel that lied to them. The third failure mode is the missing back half: detections with no revocation runbook, so a confirmed leaked AWS key generates a Jira ticket and is still valid when I test it during the next engagement. The last one is the finding I actually write up, because it proves the program was decorative.

## Coverage, concretely

Scan the full history of every branch and ref, not just the default branch:

```
    gitleaks detect --source . --log-opts="--all" --report-format json
    trivy fs --scanners secret .          # working tree
    trivy image --scanners secret registry/app:tag   # every layer, not the squash
```

Scan CI logs and build output, and check your CI platform's redaction settings, because the defaults frequently mask variables in the summary view but not in the raw log or the failure expand panels. Scan container images layer by layer, not the final filesystem. Scan artifact repositories and package builds, especially where internal packages get published, because a credential in a published tarball has a wider audience than one in a repo. During engagements I check CI job logs first, before repositories, and it is not close: build logs are where an organization's environment-variable discipline is honestly revealed. Past commits, deleted files, and archived repositories round out the picture -- archived does not mean inaccessible, so archived orgs get scanned on the same quarterly schedule as active ones.

## Rule design: exact patterns before entropy

Start with high-confidence exact patterns -- provider-prefixed formats like `AKIA[0-9A-Z]{16}` for AWS, GitHub (`ghp_`, `github_pat_`), Slack (`xoxb-`), and Stripe (`sk_live_`) -- before touching entropy at all. Every rule maps to a named provider and a revocation procedure, because a match that cannot be acted on is noise by definition. Entropy and generic secret-looking strings go in a secondary tier with lower urgency, or they destroy the pipeline's credibility in week one. Baselines are necessary and dangerous: they prevent a flood on day one and guarantee staleness if nothing forces re-triage, so entries need expiry dates. The pipeline's real product is developer trust, spent by every false positive and never rebuilt. Aim for a triage queue a senior developer clears in ten minutes on a bad day; if the queue needs a specialist, the rules are wrong.

## The operator's decision path

Fork one: hunt CI logs or git history first. The tempting option is git history, because `gitleaks --all` over the org is one command producing a satisfying pile of findings. Wrong turn, empirically -- history hits are dominated by test fixtures, placeholders, and keys already rotated. CI logs produce live credentials at a far higher rate, because the log captured a runtime environment rather than an editor buffer. Coverage math backs the instinct: a repo with 5,000 commits yields maybe one live key; a CI system with 200 failed deploys a week yields one in ten failures I sample.

Fork two, on finding a live key during an engagement: validate or stop. The tempting option is the full validation sweep -- every key, every API, every permission. Wrong turn on shared platforms: `sts get-caller-identity` on a leaked AWS key is one cheap CloudTrail event, but a GitHub PAT validation followed by `repo list` enumeration is user-visible on a platform that emails the owner security notices, and a Slack token test generates a workspace audit event. Validate the minimum that proves liveness (usually one authenticated read), enumerate only what the SOW allows, and stop. Ten validated keys is not ten times better than two; it is ten times the cleanup conversation.

Fork three: report the leak or report the pipeline. Where the pipeline already covers the leak location, the finding is a revocation-latency story. Where the pipeline does not cover it -- the CI-log case above -- the finding is a coverage story, and those are the ones that change budgets. Deciding which story you are telling before the debrief is the difference between a fixed rule and a fixed program.

## The arithmetic of keys and queues

Numbers to design against. AWS access keys are 20 characters from a 26-symbol alphabet (AKIA prefix aside) -- roughly 10^28 possibilities, so brute force is irrelevant and *leakage* is the entire threat model; that fact alone justifies spending on detection rather than on longer keys. Entropy rules: a 32-character base64 string carries about 190 bits of entropy, far beyond any guessing concern -- so an entropy rule's job is not to measure strength, it is to *classify shape*, and it should be tuned for that. Queue math drives the trust budget: 15 high-confidence rules across an org of 300 repos producing, say, 5 true findings a week is sustainable; add two broad entropy rules and 200 matches a week lands in the queue, which is 40 minutes of daily triage nobody staffs -- and the mute button gets pressed within a month. Harvest-race math: at a 2-minute attacker latency and a 24-hour defender latency, the ratio is 720:1 against you; push protection collapses it to infinity in your favor by removing the commit from history entirely. That ratio is the whole business case for the prevention gate, and it computes in one line.

## Push-time prevention beats post-hoc discovery

Pre-commit hooks catch only disciplined developers, which is to say they catch nobody who needs catching. Server-side push protection -- GitHub's push protection being the canonical example -- blocks the secret at the ref update, before it enters history at all, which changes the response from forensics to nothing-happened. The mechanism matters: once a secret is in shared history, remediation requires history rewriting (filter-repo or BFG across every clone), credential rotation, and assuming it was already fetched; at push time it requires a deny button. The cost of a leak is nonlinear in time, and the cheapest response is the one that never let the commit land. Post-hoc scanning remains necessary for the repos that predate the control, but the prevention gate is where the program actually earns its keep.

## The revocation runbook is the pipeline

Every high-confidence rule's alert payload should carry: who owns the credential, who can revoke it, expected revocation latency, and whether it grants read, write, or infrastructure control. Rehearse it. A pipeline whose alerts route to a channel with no on-call rotation is a museum exhibit. I test client pipelines during engagements with one question: you received this alert ten minutes ago -- what has happened since? If the answer is "a ticket", the leaked key still works, and in my report it still works too. Rotation speed is the entire difference between an incident and a nonevent, and it can be measured, so measure it. Runbook entries in order of damage: cloud keys (infrastructure control), OAuth and mail credentials (persistence and phishing reach), package registry tokens (supply-chain reach), database connection strings (data at rest). The alert payload that makes those entries actionable is structured, not free text:

```
    rule: github-pat
    confidence: high
    repo: acme/billing-service
    commit: 4f9c1e2
    provider: github
    owner: platform-oncall
    revocation: PAT revoke, <15 min, primary + secondary
    scope: repo (write) -- treat as an infrastructure credential
```

## Leak economics for defenders

Attackers automate secret hunting across public repositories with a latency measured in seconds -- public research has repeatedly shown committed keys get harvested and used within minutes of the push. That changes the defender's clock: by the time a daily-scheduled scan notices, the key is likely already in someone's bot inventory. Push-time prevention is not a nicety in that world; it is the only control fast enough to win the race. Budget and architecture should follow the clock. A useful internal SLA: any high-confidence alert on a production credential is revoked or disabled within fifteen minutes, investigated after the revocation, not before.

## What the pipeline costs, and where its own noise lands

A secrets pipeline has an opsec profile of its own, mostly unnoticed. Scanner runs over full history are read-only and invisible. But automated *validation* of candidate keys writes authentication events to third-party providers under the leaked credential's identity, from your scanner's IP; if the key is real and the provider has anomaly detection, you have told the owner (or the attacker watching the account) that you found it. The loudest step: live validation without allowlisted egress. The quietest: history scanning, which never leaves your infrastructure. Push protection is noise-free by construction -- the block event is the intended signal. And one cost nobody budgets: triage fatigue is a detection exposure in itself, because a muted channel is a blind spot an attacker can measure (leak, wait, retest) and exploit on schedule.

## Failure modes and their tells

The pipeline fails in recognizable states. The scanner that finds nothing, ever, is usually scanning the wrong ref set -- a `gitleaks detect` without `--log-opts="--all"` reads only the checked-out history, and the tell is a tool that has run for months against a repo you *know* leaked. Wrong recovery: trust the clean report; right recovery: run the tool with full refs against a repo with a planted secret and watch it hit. The baseline that never shrinks is the second tell: a baseline absorbing every finding since 2023 means live credentials classified "pre-existing" for years -- expire baseline entries and force re-triage. Revocation that fails silently is the third: the alert fired, someone clicked "revoke", the token endpoint returned an error nobody read, and the credential lives on -- the tell is revocation actions with no confirmation ID stored, and the fix is making the runbook require the confirmation string. And the saddest failure mode: the pipeline works perfectly, finds a key, the key is revoked in 9 minutes -- and the *same team* leaks a sibling key from the same vault next sprint, because revocation fixed the instance and nothing fixed the source. The tell is repeat offenders per repo-owner in the metrics table, and the recovery is a conversation with the team, not a new rule.

## Detection telemetry: what a healthy pipeline leaves behind

The pipeline itself should generate the observability that proves it works:

| Signal | Telemetry source | Meaning | Noise |
|---|---|---|---|
| Push blocked by secret protection | GitHub push-protection block events | control working at the gate | low |
| High-confidence alert with <15 min revocation | alert-to-revoke latency metric | program alive | -- |
| Same secret family re-leaking per team | rule match history by repo owner | process failure, not tool failure | low |
| Entropy-tier matches trending up | triage queue metrics | rule drift toward noise | medium |
| Valid key found in CI log, unrotated at test time | engagement retest | decorative pipeline | none |

One engagement shaped how I build these: the client had an excellent scanner and a perfect triage record -- every alert closed within a day. The breach path was a service-account token in a build log from a job failing for months; the scanner covered repos, CI-log coverage was "planned for next quarter", and the long-lived token worked at the end of the assessment exactly as at the beginning. Their mean-time-to-revocate was excellent and irrelevant, because the pipeline never looked where the leak was. Treat the coverage question as an attacker question: if I were hunting your credentials, where would I look first, and is that path scanned? A pipeline that cannot answer that honestly is a scanner, not a program. Coverage is the whole game, and the places you do not scan are the places I scan first.

## Closing

Secrets programs fail socially before they fail technically: noisy rules get muted, unrevoked credentials get exploited, and the scanner keeps scanning an organization that stopped listening. Design for trust and revocation speed first; the tooling is already good enough.

## The dialectic: the strongest defense is provider-side push protection with automated rotation -- and it has exactly two holes

Provider-side push protection -- the platform refusing the commit before the secret is stored -- beats every scanner-based design because it prevents rather than discovers. First hole, provider coverage: an unrecognized format sails through, and internally-issued credentials are invisible to it by definition. Second hole, human workaround: the developer who hits the block and posts the secret in a ticket, a Slack thread, or a screenshot -- still exposed, just somewhere your repo scanner does not watch. Rotation covers both holes only if it is fast; a key rotated within the hour is a non-event, a key rotated in a sprint is an incident. The attacker's arithmetic is the same: they poll leaked-secret channels continuously and race your rotation. A program that wins that race: short-lived credentials by default, so the race cannot be lost; automated revocation wired to detection with a tested runbook; and the canary channel to measure how fast the adversary actually moves. The uncomfortable residue: both holes are organizational, not technical, and no scanner closes them -- only making the blocked path easier than the workaround does.

## End-to-end trace: one token from keystroke to dead credential

Follow the secret and the machinery at every step. (1) Keystroke -- a developer pastes a live token into a test file; push protection inspects the staged content and rejects the push with a remediation hint. This is the happy path, and it is also where the two holes live: some providers miss the format, and some developers route around the block. (2) Leak -- the token lands in a Slack message; the pipeline's non-repo channel watcher catches the pattern (this file's coverage section) and files the finding with the channel permalink. (3) Validate -- a benign authorized call classifies the captured token live, dead, or restricted; a dead token should not trigger a 2am page. (4) Rotate -- the finding hits the revocation runbook: revoke, issue a replacement through the secret manager, update the consuming service, and record the delta between leak time and dead time -- the program's real SLA. (5) Attribute -- the runbook records which pattern matched and which channel leaked it, feeding the quarterly rule-tuning pass. (6) Verify -- a re-scan confirms nothing live matches, and the canary channel confirms detection latency is inside target. (7) Learn -- a leak that routed around push protection routes to the developer-experience backlog, where the fix actually lives. Six roles for one token; a program that cannot name all six is discovering secrets, not defending them.

## Actor tiers on the same weakness

An opportunistic actor scrapes public repo commit history with a known regex list and validates whatever validates; they are fast, shallow, and entirely defeated by push protection plus history scanning. A targeted adversary monitors your org's public activity -- including employee handles and gist postings -- and pivots from one leaked token to internal services before your rotation fires; their speed is the argument for the measured rotation SLA. A patient intrusion set plants credentials where scanners do not look -- issue templates, wiki pages, commit messages in forks -- and waits; channel coverage breadth is the only countermeasure that touches them.

## Detection artifact: the muted-channel canary

```text
# detection_artifact: muted-channel canary for latency measurement
# intent: measure how fast real adversaries reach leaked secrets
SETUP:    plant canary tokens (live but permissionless) in a private gist,
          a repo issue comment, and a pastebin paste, using the same format
          the rules match on -- one canary per leak venue you claim to watch
MEASURE:  timestamp from canary placement to first access attempt
BASELINE: weekly; access within minutes means the venue is actively scraped
          and your rotation SLA must beat that number, not your target
GAP:      a venue with zero canary hits over months is either unwatched by
          adversaries (deprioritize) or your token format is unmatched (fix)
```

The canary converts an assumption ("they scan pastebin within the hour") into a measured fact, and the measured fact is what sets the rotation SLA.

## What I would hunt next

Two threads. First: leak-venue churn measurement -- adversary scraping attention migrates between venues (gists, pastebins, AI training datasets); a standing canary matrix would show the migration pattern and tell defenders where coverage must move before the numbers say so. Second: rotation-latency distribution as a board metric -- most programs report leak counts, not minutes-to-dead; the tail of that distribution is where actual incidents hide, and reporting the p95 to leadership would reframe the whole program around speed. Both are cheap once the pipeline's timestamps are kept, which they should be anyway.

## Proof of concept

v5-poc/secrets-detection-pipeline-poc.py is the detection half in stdlib: exact provider-prefix rules first (cheap, nearly noiseless), a Shannon-entropy candidate pass second, and a revocation deadline printed with every finding because the pipeline is judged by revocation speed, not findings. The core:

```python
for rule, rx in EXACT_RULES:
    m = rx.search(line)
    if m:
        exact.append((rule, path, lineno, m.group(0)[:16]))
```

Expected output: `[exact ]` lines for the AWS key and Slack token planted in the fixture, each carrying `revoke < 1h`, an `[entropy]` line for the unstructured high-entropy token that only a human can classify, and a `[summary]` line noting the clock starts at detection. The fixture's third string is the point: exact rules cannot name it, entropy flags it, and the runbook -- not the regex -- is what makes it a dead credential.

## The lab

v5-lab/secrets-detection-pipeline-lab.yml runs the scan in a stock python container against v5-lab/secrets-detection-pipeline-fixture/ (all credentials fake), exiting non-zero on any exact match -- the same exit a pre-receive hook uses to push back before the secret lands, which the notes score as strictly cheaper than post-hoc discovery.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
