# Secrets Detection Pipeline

Every secrets scanner the client ran, I beat during their engagement -- that sentence describes most of the assessments where the initial access was a credential in a build log, a git history, or a container layer. The tools exist and mostly work; what fails is the operational design around them. My thesis: a secrets detection pipeline is judged not by what it finds but by whether developers keep it unmuted and whether a confirmed leak is dead within minutes. Coverage, false positive rate, and the revocation runbook are the design decisions. Tool choice is a rounding error, which is awkward for an industry that sells the opposite.

## Three failure modes cover most deployments

Coverage gaps first: scanning only the working tree misses the three places credentials actually live. Git history is the big one -- the key was committed, rotated in code by deleting it, and remains fully retrievable through every commit that ever touched it. CI logs are second: a failed deployment that echoed the whole environment is a confirmed credential with a timestamp attached, and the hit rate there is higher than in source code. Container layers are third: a secret present in layer three survives its deletion in layer five, because layers are additive. False positive floods are the second failure mode: entropy rules tuned broadly enough that the triage queue becomes noise, the channel gets muted, and the pipeline is dead from that day forward -- permanently, because nobody un-mutes a channel that lied to them. The third failure mode is the missing back half: detections with no revocation runbook, so a confirmed leaked AWS key generates a Jira ticket and is still valid when I test it during the next engagement. The last one is the finding I actually write up, because it proves the program was decorative.

## Coverage, concretely

Scan the full history of every branch and ref, not just the default branch -- `git log -p` depth or a dedicated history scanner across all refs. Scan CI logs and build output, and check your CI platform's redaction settings, because the defaults frequently mask variables in the summary view but not in the raw log or the failure expand panels. Scan container images layer by layer, not the final filesystem. Scan artifact repositories and package builds, especially where internal packages get published, because a credential in a published tarball has a wider audience than one in a repo. During engagements I check CI job logs first, before repositories, and it is not close: build logs are where the environment variable discipline of an organization is honestly revealed. Past commits, deleted files, and archived repositories round out the picture -- archived does not mean inaccessible.

## Rule design: exact patterns before entropy

Start with high-confidence exact patterns -- provider-prefixed key formats like `AKIA` for AWS, the specific token shapes of GitHub, Slack, and Stripe -- before touching entropy at all. Every rule must map to a named provider and a revocation procedure, because a match that cannot be acted on is noise by definition. Entropy and generic secret-looking strings go in a secondary tier with lower alerting urgency, or they destroy the pipeline's credibility in week one. Baselines are necessary and dangerous: a baseline of pre-existing findings prevents a flood on day one and guarantees staleness if nothing forces re-triage, so baseline entries need expiry dates. The second-order design point: the pipeline's real product is developer trust, and trust is spent by every false positive and never rebuilt.

## Push-time prevention beats post-hoc discovery

Pre-commit hooks catch only disciplined developers, which is to say they catch nobody who needs catching. Server-side push protection -- GitHub's push protection being the canonical example -- blocks the secret at the ref update, before it enters history at all, which changes the response from forensics to nothing-happened. The mechanism matters: once a secret is in shared history, remediation requires history rewriting plus credential rotation plus assuming it was already fetched; at push time it requires a "deny" button. Second-order meaning: the cost of a leak is nonlinear in time, and the cheapest response is the one that never let the commit land. Post-hoc scanning remains necessary for the repos that predate the control, but the prevention gate is where the program actually earns its keep.

## The revocation runbook is the pipeline

For every high-confidence rule, the alert payload should carry: who owns the credential, who can revoke it, expected revocation latency, and whether the credential grants read, write, or infrastructure control. Rehearse it. A pipeline whose alerts route to a channel with no on-call rotation is a museum exhibit. I test client pipelines during engagements by asking the simple question: you received this alert ten minutes ago -- what has happened since? If the answer is "a ticket", the leaked key still works, and in my report it still works too. Rotation speed is the entire difference between an incident and a nonevent, and it can be measured, so measure it.

## Second-order economics for defenders

Attackers automate secret hunting across public repositories with a latency measured in seconds -- public research has repeatedly shown committed keys get harvested and used within minutes. That changes the defender's clock: by the time a daily-scheduled scan notices, the key is likely already in someone's botnet inventory. Push-time prevention is not a nicety in that world; it is the only control fast enough to win the race. Budget and architecture should follow the clock.

## Closing

Secrets programs fail socially before they fail technically: noisy rules get muted, unrevoked credentials get exploited, and the scanner keeps scanning an organization that stopped listening. Design for trust and revocation speed first.

-- A leaked key that takes a day to deactivate is not a detection success -- it is a day of free access with paperwork attached.
