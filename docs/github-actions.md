# Use in GitHub Actions

[Back to the README](../README.md)

Add this workflow to the repository you want to check. Replace `COMMIT_SHA` with the full SHA of the version you want to use, as explained in [Versions](#versions):

```yaml
name: agent-scan
on: pull_request
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          persist-credentials: false
      - uses: mpalonso/agent-scan@COMMIT_SHA # v0.12.1
        with:
          fail-on: high
```

The report appears in the job summary. Inputs: `path`, `fail-on`, `exclude`, `ignore`, `new-only` and `sarif-file`. The action downloads PyYAML, and tomli if Python is older than 3.11, from PyPI into a separate environment.

Use `pull_request`, not `pull_request_target`: the scanner does not need secrets.

## Only what a pull request adds

If the repository already has findings that you are not going to fix now, `new-only` leaves them out, and the job fails only because of what the pull request adds:

```yaml
      - uses: actions/checkout@v6
        with:
          persist-credentials: false
          fetch-depth: 2 # the pull request and its base; use 0 with a merge queue
      - uses: mpalonso/agent-scan@COMMIT_SHA # v0.12.1
        with:
          fail-on: high
          new-only: true
```

The scanner analyzes the base branch too and compares both results. There is no file with accepted findings, because a pull request could edit it. GitHub says which commit is the base; the pull request cannot choose it. If that commit is not available, the job fails instead of passing.

A finding is left out only if the base has the same one, in the same file and with the same risk or more. When in doubt, it is new:

- Moving a line does not make its finding new. Changing that line does, and so does repeating it.
- Any change to an MCP server, to the source of a plugin or to a hook script that already had a finding makes its findings new, even if the report looks the same.
- An exfiltration path (`EXF-001`) and the files with secrets (`DAT-001`) are new when they gain something: another file, another way out or another source of third-party content. Removing something does not make them new.
- Renaming a file, or a job of a workflow, makes its findings new.
- Files that could not be analyzed always count, even if the base has the same ones. Use `exclude` for those you accept.

It works in `pull_request`, `pull_request_review`, `pull_request_review_comment` and `merge_group`. In any other event, such as `push`, everything is reported. Run it in its own job: an earlier step that runs code from the pull request could alter the result.

With `pull_request`, GitHub uses the workflow file of the pull request itself, so whoever opens it can also remove the scan. Require approval for changes to `.github/` with CODEOWNERS and branch protection.

## Versions

[CHANGELOG.md](../CHANGELOG.md) lists the versions. Each one has a tag, such as `v0.12.1`. A tag can be moved, so pin the SHA of its commit and leave the version in a comment. This command shows the SHA:

```bash
git ls-remote https://github.com/mpalonso/agent-scan 'refs/tags/v0.12.1^{}'
```

Dependabot updates both the SHA and the comment if you enable it for `github-actions`. There is no moving tag such as `v0`. Until 1.0, a new minor version can add rules or change their severity, so it can report findings that the previous one did not; a patch version only fixes errors.
