# Security policy

## Status

HeatMap 360 is published as-is under the MIT license. It is not actively maintained: there is no support promise and no
release schedule. If you deploy it, you own its updates. Follow the "Updates" section of the deployment guide.

## What was checked before release

Every release copy is checked before it is published:

- Secrets: Gitleaks over the whole git history.
- Dependencies: `npm audit` (production packages) and OSV-Scanner; Dependabot raises update pull requests.
- Code: static analysis (Semgrep CE rules for JavaScript and Node).
- Workflows: zizmor for GitHub Actions mistakes.
- Container image: Syft (software bill of materials) and Grype (known vulnerabilities).
- Running app: an OWASP ZAP baseline scan of a deployed copy.
- An independent code review of the server, the bot and the scanner.

"No known vulnerabilities" means none of the checks above found an open issue on the release date. It is not a promise
that none exist.

## Design limits you should know

- Run it on an internal network only. Uploads are anonymous by design and the admin pages show your fleet's weak spots.
- The admin pages need Microsoft Entra sign-in and an active PIM group membership. The local dev mode (no sign-in) only
  answers on 127.0.0.1 / localhost; never publish its port on a network address.
- The scanner and the bot are read-only toward computers. Uploads are treated as untrusted data and validated; nothing
  in an upload is executed or used to build a command, path or URL.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability"). Do not open a
public issue for a security problem. Because the project is not actively maintained, a fix is not guaranteed; reports
are still published as advisories so people running it can act.
