# Security Policy

## Scope

DockerScope is a **defensive, read-only static analyzer** for your own
Dockerfiles and docker-compose files. It never builds images, starts
containers, executes Dockerfile instructions, or contacts registries.

## Reporting a vulnerability

If you find a security issue in DockerScope itself (for example, a crafted
input file that makes the analyzer execute code or write outside the paths
given on the command line), please open a GitHub issue with the label
`security` and a minimal reproducing file, or contact the maintainer through
the GitHub profile [@Sampaio12](https://github.com/Sampaio12).

Please do not include real credentials or third-party data in reports.

## Supported versions

Only the latest release on the `main` branch is supported.
