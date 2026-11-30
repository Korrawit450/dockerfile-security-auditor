# Dockerfile Security & CIS Benchmark Auditor

A lightweight Python static analysis (IaC) utility that audits `Dockerfile` configurations against container hardening best practices and CIS Docker Benchmark controls.

## Key Features
- **Privilege Escalation Prevention:** Flags containers running as `root` without a non-root `USER` directive (CIS 4.1).
- **Supply Chain & Image Pinning:** Detects unpinned or `:latest` base image tags and insecure `curl | bash` or remote `ADD` patterns.
- **Secret Exposure Detection:** Identifies potential hardcoded credentials inside `ENV` and `ARG` build instructions.
- **Attack Surface Reduction:** Alerts on overly permissive `chmod 777` rules, exposed administrative ports (SSH/Telnet/RDP), and missing `HEALTHCHECK` directives (CIS 4.6).

## Installation
1. Clone the repository:
   ```bash
   git clone [https://github.com/Korrawit450/dockerfile-security-auditor.git](https://github.com/Korrawit450/dockerfile-security-auditor.git)
   cd dockerfile-security-auditor