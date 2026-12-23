# Ward integrations

- [GitHub PR review and artifacts](ward-pr.yml) uses the **next** Ward Action image.
  Pin both Ward steps to the same reviewed release commit once published. The check
  uses GitHub's proposed merge commit and a separate checkout of the exact base SHA.
  It never executes project scripts. Keep the output directory outside both trees.
- [GitLab CI](gitlab-ci.yml) runs the existing v0.3.3 image and publishes a CycloneDX
  report. Use a runner where the container user can write artifacts.
- [Watch shipped releases](ward-watch.yml) checks the stored SBOMs of your releases every
  day. It needs a Ward release after v0.3.3. See below.
- [Agent skill](skills/ward/SKILL.md) describes the local review workflow for tools
  that support the SKILL.md convention.

## Watch shipped releases

A vulnerability can become exploited long after a release. `ward-watch.yml` scans the
stored SBOM of each release and compares the result with the state a person has assessed.
For each release, commit these files under `releases/`:

| File | Content |
|---|---|
| `NAME.cdx.json` | The SBOM as shipped. Do not regenerate it. |
| `NAME.baseline.json` | The last scan result a person has assessed |
| `NAME.openvex.json` | Optional VEX decisions for this release |
| `NAME.accepted` | Optional: the gaps in the check a person has accepted, see below |

Write the first baseline when you ship. Assess the exploited findings in it before you
commit it: the workflow does not report what the baseline already lists as exploited.

```sh
ward scan releases/router-1.4.cdx.json --enrich euvd --fail-on none \
  --output json=releases/router-1.4.baseline.json
```

The job fails with exit code 1 when a finding is newly exploited (CISA KEV or ENISA EUVD),
and with 2 when a release could not be checked completely or has no baseline. That includes
components that were not looked up or only in part, entries of the SBOM that Ward cannot read,
and an SBOM without components. Some components can never be looked up, such as your own packages
without a package URL, or packages of a distribution OSV does not cover. The scan names them and
the causes. Once a person has assessed them, write the counts the job prints to `NAME.accepted`:

```sh
echo 'components=120 skipped=2 unread=0' > releases/router-1.4.accepted
```

The job fails again when one of these numbers changes. Accepted components are still not checked
by Ward: follow their advisories another way. The job cannot see that a package URL of a type
OSV has no data for, such as `pkg:generic`, was looked up in vain. When EUVD
cannot be reached, the scan only prints a warning, and CISA KEV still counts. The job
summary has the review of each release, and the artifact the scan results. The same finding
is reported every day until a person has assessed it and replaced the baseline with the new
scan result, or added a VEX statement that rules it out. A match means that the vulnerability
is exploited somewhere, not that your product is.

To collect the facts of a finding for that person, download the scan result and write a
draft. Ward sends it nowhere, and it does not say whether something has to be reported.

```sh
ward draft CVE-2021-44228 router-1.4.json > draft.md
```

Keep a release in the folder for as long as you have to handle its vulnerabilities. Check
now and then that the schedule still runs: GitHub can switch it off in an inactive
repository. The SBOMs, results and summaries name your components, so use a private
repository if those names are confidential.

To see what changed between two releases, compare their SBOMs:

```sh
ward sbom diff releases/router-1.3.cdx.json releases/router-1.4.cdx.json --format markdown
```

## Optional sticky PR comment

For a trusted same-repository branch, give the job `pull-requests: write` alongside
`contents: read` and append this step to the PR example. Keep the read-only workflow
for public forks. Do not use `pull_request_target` to run a checkout from a PR.

```yaml
      - name: Update the Ward review
        if: >-
          always() && github.event_name == 'pull_request' &&
          github.event.pull_request.head.repo.full_name == github.repository &&
          github.actor != 'dependabot[bot]' && steps.ward.outputs.findings != ''
        uses: actions/github-script@v8
        with:
          script: |
            const {owner, repo} = context.repo
            const issue_number = context.issue.number
            const marker = '<!-- ward-review -->'
            const body = marker + '\n' + require('node:fs').readFileSync('review.md', 'utf8')
            const comments = await github.paginate(github.rest.issues.listComments,
              {owner, repo, issue_number, per_page: 100})
            const old = comments.find(c => c.user.login === 'github-actions[bot]' &&
              c.body.startsWith(marker))
            if (old) {
              await github.rest.issues.updateComment({owner, repo, comment_id: old.id, body})
            } else {
              await github.rest.issues.createComment({owner, repo, issue_number, body})
            }
```

## Workflow badge

After installing the workflow as `.github/workflows/ward.yml`, replace OWNER and REPO
in this Markdown with the repository coordinates. This badge reports workflow status.

```markdown
[![Ward](https://github.com/OWNER/REPO/actions/workflows/ward.yml/badge.svg)](https://github.com/OWNER/REPO/actions/workflows/ward.yml)
```
