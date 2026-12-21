# Ward integrations

- [GitHub PR review and artifacts](ward-pr.yml) uses the **next** Ward Action image.
  Pin both Ward steps to the same reviewed release commit once published. The check
  uses GitHub's proposed merge commit and a separate checkout of the exact base SHA.
  It never executes project scripts. Keep the output directory outside both trees.
- [GitLab CI](gitlab-ci.yml) runs the existing v0.3.3 image and publishes a CycloneDX
  report. Use a runner where the container user can write artifacts.
- [Agent skill](skills/ward/SKILL.md) describes the local review workflow for tools
  that support the SKILL.md convention.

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
