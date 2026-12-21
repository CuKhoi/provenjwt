# Security policy

This repository exists to find extraction bugs in other people's software, so
disclosure needs care. There are two kinds of report.

## 1. You found a new bypass in a third-party library

This covers a library that lets a corpus case (or a variant of one) escape, when
no public advisory describes that behavior yet.

1. **Do not** open a public issue, pull request or discussion, and do not
   publish results that name the library.
2. Report it privately to the library's maintainers through their own
   `SECURITY.md`, GitHub private vulnerability reporting, or the contact they
   list.
3. Optionally, tell us privately as well (see below) so we can hold back the
   related case or result until the fix or advisory is public.
4. Once an advisory is published, or 90 days after the maintainer was notified,
   send a pull request adding the case with its CVE or GHSA reference.

Published results in this repository only name a library for a technique that
already has a public advisory.

## 2. You found a problem in safe-extract itself

Examples: a payload that targets a real system path, a generator that extracts
something, or a bench that lets a payload leave its container.

Report it privately through GitHub: open the **Security** tab of this
repository and choose **Report a vulnerability**. Please do not open a public
issue.

We aim to reply within 7 days. This is a volunteer community project, so
response times are best effort.

## Supported versions

Only the `main` branch is supported.
