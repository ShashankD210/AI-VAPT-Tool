# Security Policy

## Supported versions

Security fixes are currently provided for the latest 3.0.x release.

| Version | Supported |
| ------- | --------- |
| 3.0.x   | Yes       |
| < 3.0   | No        |

Use the latest supported release when reporting or validating a security issue.
If you are running an older version, upgrade before assuming that a reported
issue is still present.

## Reporting a vulnerability

Please do not report suspected vulnerabilities in public issues, discussions,
or pull requests.

1. If GitHub private vulnerability reporting is enabled for this repository,
   use the **Report a vulnerability** option on the repository's **Security**
   tab to submit a private report.
2. If that option is unavailable, contact the repository maintainer privately
   through their GitHub profile and request a secure channel. Do not include
   exploit details, credentials, tokens, or sensitive target data in a public
   issue.

Please include, where safe and practical:

- The affected release, commit, and component.
- A concise description of the security impact and relevant prerequisites.
- Reproduction steps using a local test environment or systems you are
  explicitly authorized to assess.
- Any suggested mitigation. Redact secrets, personal data, and real target
  identifiers from logs and proof-of-concept material.

## Response and disclosure

The maintainers should acknowledge a private report within 3 business days and
aim to provide an initial assessment within 7 business days. These are response
goals, not guarantees; complex issues may require additional investigation.
Please allow maintainers a reasonable opportunity to validate and address an
issue before any public disclosure.

When a fix is available, the maintainers should publish the affected versions,
the fixed version, and any necessary mitigation guidance. Please coordinate
the timing of public disclosure with the maintainers.

## Scope and safe testing

Only test systems you own or have explicit written permission to assess. Do not
use this project to access, disrupt, or extract data from systems outside an
authorized scope. Reports should demonstrate impact with the minimum testing
necessary and avoid destructive actions.


## SSRF scope and redirects

Web, API, and cloud HTTP probes use the configured exact-match target allowlist.
Wildcard and suffix matches are not accepted. HTTP requests explicitly disable
automatic redirect following; a 3xx response is observed but its Location target
is not requested. Target URLs containing credentials or malformed ports are
rejected.

This is not a substitute for network egress controls or DNS pinning. Operators
who allowlist hostnames should ensure their DNS records are controlled and
should restrict outbound traffic from the scanner host/container to the intended
assessment networks. Private and internal targets remain usable when explicitly
authorized because internal VAPT assessments are a supported use case.
