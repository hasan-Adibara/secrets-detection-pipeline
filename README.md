# Secrets detection pipeline: judged by revocation speed, not findings

Every secrets scanner the client ran, I beat during their engagement -- that sentence describes most of the assessments where initial access was a credential in a build log, a git history, or a container layer. The tools exist and mostly work; what fails is the operational design around them. My thesis: a secrets detection pipeline is judged not by what it finds but by whether developers keep it unmuted and whether a confirmed leak is dead within minutes. Coverage, false-positive rate, and the revocation runbook are the design decisions. Tool choice is a rounding error, which is awkward for an industry that sells the opposite.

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

Start with high-confidence exact patterns -- provider-prefixed key formats like `AKIA[0-9A-Z]{16}` for AWS, the specific token shapes of GitHub (`ghp_`, `github_pat_`), Slack (`xoxb-`), and Stripe (`sk_live_`) -- before touching entropy at all. Every rule must map to a named provider and a revocation procedure, because a match that cannot be acted on is noise by definition. Entropy and generic secret-looking strings go in a secondary tier with lower alerting urgency, or they destroy the pipeline's credibility in week one. Baselines are necessary and dangerous: a baseline of pre-existing findings prevents a flood on day one and guarantees staleness if nothing forces re-triage, so baseline entries need expiry dates. The design point that matters most: the pipeline's real product is developer trust, and trust is spent by every false positive and never rebuilt. Aim for a triage queue a senior developer can clear in ten minutes on a bad day; if the queue needs a specialist, the rules are wrong.

## Push-time prevention beats post-hoc discovery

Pre-commit hooks catch only disciplined developers, which is to say they catch nobody who needs catching. Server-side push protection -- GitHub's push protection being the canonical example -- blocks the secret at the ref update, before it enters history at all, which changes the response from forensics to nothing-happened. The mechanism matters: once a secret is in shared history, remediation requires history rewriting (filter-repo or BFG across every clone), credential rotation, and assuming it was already fetched; at push time it requires a deny button. The cost of a leak is nonlinear in time, and the cheapest response is the one that never let the commit land. Post-hoc scanning remains necessary for the repos that predate the control, but the prevention gate is where the program actually earns its keep.

## The revocation runbook is the pipeline

For every high-confidence rule, the alert payload should carry: who owns the credential, who can revoke it, expected revocation latency, and whether the credential grants read, write, or infrastructure control. Rehearse it. A pipeline whose alerts route to a channel with no on-call rotation is a museum exhibit. I test client pipelines during engagements by asking the simple question: you received this alert ten minutes ago -- what has happened since? If the answer is "a ticket", the leaked key still works, and in my report it still works too. Rotation speed is the entire difference between an incident and a nonevent, and it can be measured, so measure it. The runbook entries that matter most, in order of damage: cloud keys (infrastructure control), OAuth tokens and mail credentials (persistence and phishing reach), package registry tokens (supply-chain reach), and database connection strings (data at rest). The alert payload that makes those entries actionable is structured, not free text:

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

## Detection telemetry: what a healthy pipeline leaves behind

The pipeline itself should generate the observability that proves it works:

| Signal | Telemetry source | Meaning | Noise |
|---|---|---|---|
| Push blocked by secret protection | GitHub push-protection block events | control working at the gate | low |
| High-confidence alert with <15 min revocation | alert-to-revoke latency metric | program alive | -- |
| Same secret family re-leaking per team | rule match history by repo owner | process failure, not tool failure | low |
| Entropy-tier matches trending up | triage queue metrics | rule drift toward noise | medium |
| Valid key found in CI log, unrotated at test time | engagement retest | decorative pipeline | none |

One engagement shaped how I build these: the client had an excellent scanner and a perfect triage record -- every alert closed within a day. The breach path was a service-account token in a build log from a job that had been failing for months; the scanner covered repos, their secret coverage of CI logs was "planned for next quarter", and the token, being a long-lived one, worked at the end of the assessment exactly as it had at the beginning. Their mean-time-to-revocate metric was excellent and irrelevant, because the pipeline never looked where the leak was. I now treat the coverage question as an attacker question: if I were hunting your credentials, where would I look first, and is that path scanned? A pipeline that cannot answer that sentence honestly is a scanner, not a program. Coverage is not a checklist item; it is the whole game, and the places you do not scan are the places I scan first.

## Closing

Secrets programs fail socially before they fail technically: noisy rules get muted, unrevoked credentials get exploited, and the scanner keeps scanning an organization that stopped listening. Design for trust and revocation speed first; the tooling is already good enough.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
