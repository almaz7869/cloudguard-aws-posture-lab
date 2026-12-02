# CloudGuard — AWS Posture Lab

CloudGuard is an educational, browser-only cloud security configuration auditor. It reviews AWS-style JSON snippets for a focused set of common risks and provides evidence and remediation guidance.

## Live demo

https://almaz7869.github.io/cloudguard-aws-posture-lab/

## Checks included

- **Amazon S3:** public-access-block settings, public ACL/policy patterns, explicit default-encryption disablement, and logging configuration.
- **Security groups:** internet-wide ingress to SSH/RDP and rules that expose all ports/protocols.
- **IAM policies:** allow statements with wildcard actions and/or resources.
- **AWS CloudTrail:** explicitly stopped logging, single-region coverage, and disabled log-file validation.

The demo starts with a mixed-risk sample. Use the scenario selector to review an IAM-focused case or a hardened baseline. Paste or upload an AWS-style JSON export to run the checks on your own example, filter findings by severity, and download a JSON report.

## Run locally

Open `index.html` in any modern browser, or serve this directory with a static file server. No build step or package installation is needed.

## Privacy and scope

The app parses JSON locally in the browser. It does not connect to AWS, call a cloud API, send configuration to a server, or require credentials. This is a focused educational ruleset, not a complete posture-management tool, compliance certification, or proof that an environment is secure. Provide sanitized configuration exports and review each recommendation in its deployment context.

## Publish on GitHub Pages

The `.github/workflows/pages.yml` workflow deploys this static project when changes reach `main`. Enable GitHub Pages with **Settings → Pages → GitHub Actions** if it is not enabled yet.

## Files

- `index.html` — app layout and sample configurations
- `styles.css` — responsive dashboard styling
- `app.js` — local JSON scanner, findings, filters, and report export
- `.github/workflows/pages.yml` — GitHub Pages publishing workflow
