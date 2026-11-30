import sys
import os
import re
from colorama import Fore, Style, init

init(autoreset=True)

SENSITIVE_ENV_REGEX = re.compile(
    r"(?i)(password|passwd|pwd|secret|api_key|apikey|token|private_key|aws_secret)"
)
RISKY_PORTS = {"22", "23", "3389"}


def format_severity(level: str) -> str:
    colors = {
        "CRITICAL": Fore.RED + Style.BRIGHT,
        "HIGH": Fore.RED,
        "MEDIUM": Fore.YELLOW,
        "LOW": Fore.CYAN,
    }
    return f"{colors.get(level, '')}[{level:<8}]{Style.RESET_ALL}"


def audit_dockerfile(file_path: str):
    if not os.path.isfile(file_path):
        print(f"{Fore.RED}[!] File not found: {file_path}{Style.RESET_ALL}")
        sys.exit(1)

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()

    findings = []
    has_non_root_user = False
    has_healthcheck = False
    last_user = None

    for line_num, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        parts = line.split(None, 1)
        instruction = parts[0].upper()
        args = parts[1].strip() if len(parts) > 1 else ""

        # 1. ตรวจสอบ FROM tag (:latest หรือไม่ระบุ tag)
        if instruction == "FROM":
            image_ref = args.split()[0]
            if image_ref.lower() != "scratch":
                if ":latest" in image_ref.lower():
                    findings.append((
                        line_num, "MEDIUM",
                        f"Base image uses ':latest' tag ({image_ref}). Pin a specific version or SHA256 digest."
                    ))
                elif ":" not in image_ref and "@" not in image_ref:
                    findings.append((
                        line_num, "MEDIUM",
                        f"Base image has no version tag ({image_ref}). Defaults to ':latest' which hurts reproducibility."
                    ))

        # 2. ตรวจสอบคำสั่ง USER
        elif instruction == "USER":
            last_user = args.split(":")[0].strip().lower()
            if last_user not in ("root", "0"):
                has_non_root_user = True

        # 3. ตรวจสอบการฝังความลับใน ENV หรือ ARG
        elif instruction in ("ENV", "ARG"):
            if SENSITIVE_ENV_REGEX.search(args):
                findings.append((
                    line_num, "CRITICAL",
                    f"Potential hardcoded secret detected in {instruction}. Use runtime secrets or Docker BuildKit mounts."
                ))

        # 4. ตรวจสอบการใช้ ADD แทน COPY
        elif instruction == "ADD":
            if re.search(r"https?://", args, re.IGNORECASE):
                findings.append((
                    line_num, "HIGH",
                    "Remote URL used with 'ADD'. Avoid fetching unverified remote files; verify checksums explicitly."
                ))
            else:
                findings.append((
                    line_num, "LOW",
                    "Prefer 'COPY' over 'ADD' for local files unless automatic archive extraction is strictly needed."
                ))

        # 5. ตรวจสอบคำสั่งอันตรายใน RUN
        elif instruction == "RUN":
            if re.search(r"(curl|wget).*\|\s*(sh|bash)", args, re.IGNORECASE):
                findings.append((
                    line_num, "HIGH",
                    "Piping remote script directly into shell ('curl/wget | sh'). Download and verify integrity first."
                ))
            if re.search(r"\bchmod\s+(-R\s+)?777\b", args):
                findings.append((
                    line_num, "HIGH",
                    "Overly permissive file permissions ('chmod 777') detected. Apply least-privilege permissions."
                ))
            if re.search(r"\bsudo\b", args):
                findings.append((
                    line_num, "MEDIUM",
                    "Usage of 'sudo' inside container RUN instruction is discouraged."
                ))

        # 6. ตรวจสอบพอร์ตเสี่ยงใน EXPOSE
        elif instruction == "EXPOSE":
            ports = re.findall(r"\d+", args)
            for p in ports:
                if p in RISKY_PORTS:
                    findings.append((
                        line_num, "HIGH",
                        f"Risky administrative port exposed (Port {p}). Avoid running SSH/Telnet/RDP inside containers."
                    ))

        # 7. ตรวจสอบ HEALTHCHECK
        elif instruction == "HEALTHCHECK":
            has_healthcheck = True

    # ตรวจสอบเงื่อนไขระดับไฟล์ (Global Checks)
    if not has_non_root_user or last_user in ("root", "0"):
        findings.append((
            0, "HIGH",
            "Container runs as 'root' by default. Add a non-root 'USER' instruction (CIS Docker Benchmark 4.1)."
        ))

    if not has_healthcheck:
        findings.append((
            0, "LOW",
            "No 'HEALTHCHECK' instruction found. Adding one improves availability monitoring (CIS 4.6)."
        ))

    # แสดงผลรายงาน
    print(f"\n{Fore.CYAN}=== Dockerfile Security Audit Report ==={Style.RESET_ALL}")
    print(f"Target File: {os.path.abspath(file_path)}\n")

    if not findings:
        print(f"{Fore.GREEN}[+] PASS: No common Dockerfile security issues detected.{Style.RESET_ALL}\n")
        return

    print(f"{'Line':<6} | {'Severity':<10} | {'Finding & Remediation'}")
    print("-" * 88)
    for line_num, severity, message in findings:
        line_label = str(line_num) if line_num > 0 else "GLOBAL"
        print(f"{line_label:<6} | {format_severity(severity)} | {message}")
    print("-" * 88)

    counts = {lvl: sum(1 for f in findings if f[1] == lvl) for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    print(
        f"Summary: "
        f"{Fore.RED}{counts['CRITICAL']} Critical{Style.RESET_ALL}, "
        f"{Fore.RED}{counts['HIGH']} High{Style.RESET_ALL}, "
        f"{Fore.YELLOW}{counts['MEDIUM']} Medium{Style.RESET_ALL}, "
        f"{Fore.CYAN}{counts['LOW']} Low{Style.RESET_ALL}\n"
    )


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python docker_auditor.py <path-to-Dockerfile>")
        sys.exit(1)

    audit_dockerfile(sys.argv[1])