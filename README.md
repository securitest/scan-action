# SecuriTest Scan for GitHub Actions

Scan your live website with [SecuriTest](https://securitest.web.id) after every deploy, and fail the job when a High or Critical issue is open.

The scan runs on SecuriTest's servers under your account. The action starts it, waits for the result, posts a summary to the run page and sets the job's status. It runs the same checks as the SecuriTest dashboard, with the same ownership verification and plan limits.

**Requires a SecuriTest Pro or Agency plan.**

## Before you start

1. **Verify your site in SecuriTest.** In the dashboard, add the site as a target and verify that you own it (DNS TXT record, `.well-known` file or meta tag). SecuriTest never scans a site that is not verified. [How verification works](https://securitest.web.id/en/verify-domain).
   Keep the verification token in place after you verify. If a deploy removes the file or meta tag, scans will be refused once verification is revoked.
2. **Create an API token.** In the dashboard, go to **Account → CLI & API tokens** and press **Create token**. The token is shown only once.
3. **Store it as a secret.** In your repository, go to **Settings → Secrets and variables → Actions → New repository secret**. Name it `SECURITEST_TOKEN` and paste the token.

## Usage

Run the scan after your deploy step, because SecuriTest scans the deployed site, not your source code.

```yaml
name: Deploy

on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      # ... build and deploy ...

      - name: SecuriTest
        uses: securitest/scan-action@v1
        with:
          token: ${{ secrets.SECURITEST_TOKEN }}
          target: example.com
          fail-on: high
```

### Scan a staging site after it deploys

```yaml
on:
  deployment_status:

jobs:
  securitest:
    if: github.event.deployment_status.state == 'success'
    runs-on: ubuntu-latest
    steps:
      - uses: securitest/scan-action@v1
        with:
          token: ${{ secrets.SECURITEST_TOKEN }}
          target: staging.example.com
```

### Active scan

Active profiles (`quick`, `owasp_top10`, `full`) send real attack payloads. They need two things: the target must be authorized for active scanning in the dashboard, and the workflow must set `authorize-active: true`. Only point active scans at sites you own, and preferably at staging.

```yaml
      - uses: securitest/scan-action@v1
        with:
          token: ${{ secrets.SECURITEST_TOKEN }}
          target: staging.example.com
          profile: owasp_top10
          authorize-active: true
          timeout: 90
```

### Use the results in later steps

```yaml
      - id: securitest
        uses: securitest/scan-action@v1
        with:
          token: ${{ secrets.SECURITEST_TOKEN }}
          target: example.com
          fail-on: none            # report only, never fail the job

      - run: echo "Risk ${{ steps.securitest.outputs.risk }}, see ${{ steps.securitest.outputs.dashboard-url }}"
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `target` | (required) | The target's name, host, base URL or id, as listed in the dashboard. |
| `token` | `$SECURITEST_TOKEN` | API token. Pass it from a secret. |
| `profile` | `passive_only` | `passive_only`, `cve_only`, `quick`, `owasp_top10` or `full`. |
| `fail-on` | `high` | Fail when open findings at this severity or above remain: `critical`, `high`, `medium`, `low` or `none`. Findings you marked fixed do not count. |
| `authorize-active` | `false` | Consent to active testing for this scan. Needed for `quick`, `owasp_top10` and `full`. |
| `wait` | `true` | With `false`, start the scan and return straight away. Nothing is gated. |
| `timeout` | `60` | Minutes to wait. The scan keeps running on SecuriTest if the wait times out. |
| `url` | `https://securitest.web.id` | SecuriTest address. |

## Outputs

`scan-id`, `status`, `risk`, `gate` (`passed` or `failed`), `critical`, `high`, `medium`, `low`, `dashboard-url`, `report-url`.

## When the job fails

| Exit code | Meaning |
|---|---|
| 3 | The gate tripped: open findings at `fail-on` or above. The job summary lists them, with a link to each one. |
| 2 | SecuriTest refused the request: missing or invalid token, plan without CLI access, unknown target, target not verified or not authorized for active scanning, or monthly quota used up. The log shows the reason. |
| 1 | The scan failed or was cancelled, the wait timed out, or SecuriTest could not be reached. |

## Runners

The action needs `bash` and Python 3.8 or later. Both are present on GitHub-hosted Ubuntu, macOS and Windows runners. On a self-hosted runner without Python, add `actions/setup-python` before this step. The action has no other dependencies and installs nothing.

## Security

- The token can do what your SecuriTest account can do, so keep it in a secret. The action masks it in logs. Revoke it in the dashboard if it leaks.
- Pin the action to a release (`@v1` or an exact tag) or to a commit SHA.
- Each scan counts toward your plan's monthly quota. Scans started this way never use scan credits.

## Command line

The same client works in any CI system or terminal: [CLI & GitHub Actions guide](https://securitest.web.id/en/ci-cd).

## License

The action and the CLI in this repository are released under the [MIT License](LICENSE). The SecuriTest service they connect to is a commercial product governed by its [terms](https://securitest.web.id/en/terms).
