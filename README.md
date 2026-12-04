# Network Analysis Java

Java-based tcpdump text-log parser, traffic statistics, host-conversation reporting and network-security heuristics.

The application source and scripts are in [tcpdump-log-analyzer](tcpdump-log-analyzer/README.md).

## Quick start

Windows:

    tcpdump-log-analyzer\run.bat capture.log --json analysis.json

Linux/macOS:

    bash tcpdump-log-analyzer/run.sh capture.log --json analysis.json

## Tests

Requires JDK 17 or newer:

    bash tcpdump-log-analyzer/test.sh

GitHub Actions compiles the complete source tree and runs the same test suite for feature branch pushes and pull requests into main.
