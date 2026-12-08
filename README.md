# Secrets Detection Pipeline

How to build a secrets detection pipeline that developers do not mute: coverage, rule design, baseline handling, and the response side that most deployments skip. The perspective is from pentesting build systems, where I routinely find credentials that every scanner the client ran should have caught - which is exactly why the operational design matters more than the tool choice.

## Where detection deployments fail Three

failure modes cover most of what I see. Coverage gaps: scanning only the working tree, which misses git history (where the credential was committed and then deleted, and is still there), CI logs (which echo environment variables on failure more often than not), and container layers (where a secret in layer three survives removal in layer five). False positive floods: entropy-based rules tuned so broadly that the triage queue becomes noise and the channel gets muted, permanently. And the missing back half: detections without a revocation runbook, so a confirmed leaked AWS key gets a Jira ticket instead of a deactivation, and is still valid when I test it during the next engagement. The last one is the finding I actually report.

## Coverage, concretely Scan the

full history of every branch: `git log -p` depth or a dedicated history scanner across all refs, not just default branches. Scan CI logs and build outputs - check the redaction settings of your CI platform, because the defaults frequently exclude variables from the summary view but not the raw log. Scan container images layer by layer, not just the final filesystem. Scan artifact repositories and package builds where internal packages get published. During engagements I check CI job logs first, before the repos, because the hit rate is higher: a failed deployment that printed the whole environment is a confirmed-credential finding with a timestamp.

## Rules and baselines

Start with high- confidence exact patterns before touching entropy: AWS access key IDs and secret formats, PEM private key blocks, Slack and GitHub token formats, connection strings with embedded passwords. Entropy scanning comes second and is tuned against your own repos, not defaults. Every suppression carries an owner and an expiry; permanent suppressions without expiry are how real secrets hide behind one false positive from 2022. Validation closes the loop: for the providers where it is authorized and safe, check whether a candidate credential is live (an invalid AWS key pair confirms itself with a 403). That single step cuts triage volume by an order of magnitude and converts the pipeline from inventory to risk.

## Prevention and response

Pre-commit hooks are hygiene, not control - developers disable them. The controls that hold are server-side push protection (GitHub secret scanning push protection or the equivalent), CI gates that fail builds on new detections in changed files, and short-lived credentials wherever the platform supports them, because the best detection pipeline is the one with nothing to find. Response needs a runbook per provider: who can revoke, in what system, within what SLA, and what the rotation procedure is for credentials embedded in running workloads. Track mean time to revoke as the headline metric; findings count is a vanity number.

## Reporting

angle When this appears as a finding in an engagement, evidence is a screenshot of the credential working against a benign read-only API call, with the secret masked, plus the location and commit reference. Frame impact by what the credential reaches, not by the fact of hardcoding. For the client's own pipeline, my checklist in the report covers: history depth, CI log coverage, validation step, suppression expiry, revocation SLA.

Scope and authorization. Only scan and validate secrets within the engagement's scope, and confirm in writing whether live validation of discovered credentials is permitted. Never exfiltrate, use, or retain validated credentials beyond the evidence needed for the finding.