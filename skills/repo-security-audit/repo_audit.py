#!/usr/bin/env python3
"""Read-only security audit for any git repository.

Usage: repo_audit.py [REPO ...] [--report FILE] [--fail-on high|medium|low|never]

Needs git. Uses gitleaks and osv-scanner when installed and says so when they are not.
osv-scanner sends package names and versions to the OSV database.
Secret values are never printed. Nothing in the repository is changed.

Optional: set REPO_AUDIT_TERMS to a file of "kind: value" lines (email, phone, employer, ...)
to find personal details that should not be in the repository.
"""
import argparse
import collections
import datetime
import json
import os
import re
import shutil
import subprocess
import sys

ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
SENSITIVE = re.compile(r"\.(jks|keystore|p12|pfx|pem|p8|mobileprovision)$|(^|/)(id_rsa|id_ed25519)$|upload-key|"
                       r"(^|/)(credentials|service-account)[\w-]*\.json$")
ENV_FILE = re.compile(r"(^|/)\.env(\.(local|production|development))?$")
ENV_SECRET = re.compile(r"(?m)^\s*(export\s+)?\w*(KEY|SECRET|TOKEN|PASSWORD)\w*\s*=\s*\S")
BROAD_RULE = re.compile(r"^Bash$|^Bash\(\*|^Bash\((node|npm|npx|python3?|bash|sh|zsh|cp|mv|rm|curl|wget|sudo|git|gh|ssh)"
                        r"( -)?(:\*)?\)$|^(Read|Write|Edit)\((~|/{1,2}(Users|home)/[^/]+)/\*\*\)$")
AGENT_FILES = re.compile(r"(^|/)(SKILL\.md|AGENTS\.md|CLAUDE\.md|GEMINI\.md|\.cursorrules|[\w-]+\.mdc)$")
RISKY_TEXT = re.compile(r"curl[^\n|]*\|\s*(ba|z)?sh\b|wget[^\n|]*\|\s*sh\b|ignore (all )?(previous|prior) instructions|"
                        r"base64\s+(-d|--decode)[^\n]*\|\s*(ba)?sh", re.I)


class Audit:
    def __init__(self, root):
        self.root = root
        self.findings = []

    def add(self, severity, area, text):
        self.findings.append((severity, area, text))

    def git(self, *args):
        done = subprocess.run(["git", "-C", self.root, *args], capture_output=True, text=True, errors="ignore")
        return done.stdout if done.returncode == 0 else ""

    def read(self, name):
        path = os.path.join(self.root, name)
        try:
            if os.path.islink(path) or os.path.getsize(path) > 2_000_000:
                return ""
            with open(path, errors="ignore") as handle:
                return handle.read()
        except OSError:
            return ""

    def scan_json(self, args):
        """Run a scanner that exits 1 when it finds something. Returns parsed JSON or None."""
        try:
            done = subprocess.run(args, capture_output=True, text=True, timeout=900)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if done.returncode == 128 and "osv-scanner" in args[0]:
            return {}  # no packages in this repository
        if done.returncode not in (0, 1):
            return None
        try:
            return json.loads(done.stdout or "[]")
        except ValueError:
            return None

    def files(self):
        return [name for name in self.git("ls-files", "-z").split("\0") if name]

    def sensitive_files(self):
        for name in self.files():
            if SENSITIVE.search(name) or (ENV_FILE.search(name) and ENV_SECRET.search(self.read(name))):
                self.add("HIGH", "secrets", f"tracked sensitive file {name}")

    def secrets(self):
        if not shutil.which("gitleaks"):
            self.add("MEDIUM", "coverage", "gitleaks is not installed, so history was not scanned for secrets")
            return
        hits = self.scan_json(["gitleaks", "git", "--no-banner", "--redact=100", "--report-format", "json",
                               "--report-path", "-", "--log-level", "error", self.root])
        if hits is None:
            self.add("MEDIUM", "coverage", "gitleaks failed")
            return
        counts = collections.Counter((h.get("RuleID", "?"), h.get("File", "?")) for h in hits)
        for (rule, name), count in sorted(counts.items()):
            # The generic rule often trips on sample strings in documents.
            severity = "LOW" if rule == "generic-api-key" and name.endswith(".md") else "HIGH"
            self.add(severity, "secrets", f"{name}: {count} possible {rule} in history")

    def packages(self):
        if not shutil.which("osv-scanner"):
            self.add("MEDIUM", "coverage", "osv-scanner is not installed, so packages were not checked")
            return
        data = self.scan_json(["osv-scanner", "scan", "source", "--recursive", "--format", "json", self.root])
        if data is None:
            self.add("MEDIUM", "coverage", "osv-scanner failed")
            return
        for result in data.get("results", []):
            for package in result.get("packages", []):
                name = f"{package['package']['name']}@{package['package'].get('version', '?')}"
                ids = [v.get("id", "") for v in package.get("vulnerabilities", [])]
                score = max([float(g["max_severity"]) for g in package.get("groups", []) if g.get("max_severity")],
                            default=0)
                if any(i.startswith("MAL-") for i in ids):
                    self.add("HIGH", "packages", f"MALICIOUS package {name}")
                elif score >= 9:
                    self.add("HIGH", "packages", f"critical vulnerability in {name} ({', '.join(ids[:2])})")
                elif score >= 7:
                    self.add("MEDIUM", "packages", f"high vulnerability in {name} ({', '.join(ids[:2])})")
                else:
                    self.add("LOW", "packages", f"vulnerability in {name}")

    def agent_config(self):
        for name in self.files():
            if re.search(r"(^|/)\.claude/settings(\.local)?\.json$", name):
                try:
                    rules = json.loads(self.read(name) or "{}").get("permissions", {}).get("allow", [])
                except ValueError:
                    continue
                for rule in rules:
                    if BROAD_RULE.search(rule):
                        self.add("HIGH", "agents", f"{name} auto-allows {rule}")
            elif re.search(r"(^|/)(\.mcp|mcp|mcp_config)\.json$", name):
                try:
                    servers = json.loads(self.read(name) or "{}").get("mcpServers", {})
                except ValueError:
                    continue
                for server, config in servers.items():
                    command = " ".join([str(config.get("command", ""))] + [str(a) for a in config.get("args", [])])
                    if re.search(r"\bgit\+https|@latest\b|^npx |^uvx ", command):
                        self.add("MEDIUM", "agents", f"{name}: MCP server {server} may run unpinned remote code")
                    if config.get("autoApprove"):
                        self.add("HIGH", "agents", f"{name}: MCP server {server} is auto-approved")
            elif AGENT_FILES.search(name):
                for number, line in enumerate(self.read(name).splitlines(), 1):
                    if RISKY_TEXT.search(line):
                        self.add("MEDIUM", "agents", f"{name}:{number} has an instruction worth reading before trusting")

    def workflows(self):
        for name in self.files():
            if not re.match(r"\.github/workflows/.+\.ya?ml$", name):
                continue
            text = self.read(name)
            if re.search(r"\bpull_request_target\b", text):
                self.add("HIGH", "ci", f"{name} uses pull_request_target")
            if not re.search(r"(?m)^\s*permissions:", text):
                self.add("LOW", "ci", f"{name} does not limit token permissions")
            unpinned = [ref for ref in re.findall(r"uses:\s*([\w./-]+@[\w./-]+)", text)
                        if not re.search(r"@[0-9a-f]{40}$", ref) and not ref.startswith(("actions/", "github/"))]
            for ref in unpinned:
                self.add("MEDIUM", "ci", f"{name}: third-party action {ref} is not pinned to a commit")

    def personal_details(self):
        path = os.environ.get("REPO_AUDIT_TERMS", "")
        if not path or not os.path.isfile(path):
            return
        with open(path, errors="ignore") as handle:
            pairs = [line.partition(":") for line in handle if not line.startswith("#")]
        terms = [(kind.strip(), value.strip()) for kind, _, value in pairs if len(value.strip()) >= 3]
        found = collections.defaultdict(set)
        for name in self.files():
            text = self.read(name).lower()
            for kind, value in terms:
                if value.lower() in text:
                    found[kind].add(name)
        for kind, names in found.items():
            self.add("MEDIUM", "privacy", f"your {kind} is in {len(names)} file(s), e.g. {', '.join(sorted(names)[:3])}")

    def run(self):
        for check in (self.sensitive_files, self.secrets, self.packages, self.agent_config, self.workflows,
                      self.personal_details):
            try:
                check()
            except Exception as error:  # one broken check must not hide the others
                self.add("MEDIUM", "coverage", f"{check.__name__} failed: {type(error).__name__}")
        self.findings.sort(key=lambda f: (ORDER[f[0]], f[1], f[2]))
        return self.findings


def report_for(root, findings):
    totals = collections.Counter(f[0] for f in findings)
    lines = [f"## {os.path.basename(root)}", "",
             f"High: {totals['HIGH']}, Medium: {totals['MEDIUM']}, Low: {totals['LOW']}", ""]
    lines += [f"- **{severity}** [{area}] {text}" for severity, area, text in findings]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Read-only security audit for git repositories")
    parser.add_argument("repos", nargs="*", default=["."])
    parser.add_argument("--report", help="also write the report to this file")
    parser.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="high")
    options = parser.parse_args()

    sections, worst = [f"# Repository security audit {datetime.date.today().isoformat()}\n"], 3
    for repo in options.repos:
        root = os.path.abspath(repo)
        if subprocess.run(["git", "-C", root, "rev-parse"], capture_output=True).returncode:
            print(f"{repo} is not a git repository", file=sys.stderr)
            return 2
        findings = Audit(root).run()
        worst = min([worst] + [ORDER[f[0]] for f in findings])
        sections.append(report_for(root, findings))
    report = "\n".join(sections)
    print(report)
    if options.report:
        os.makedirs(os.path.dirname(os.path.abspath(options.report)), exist_ok=True)
        with open(options.report, "w") as handle:
            handle.write(report)
    limit = {"high": 0, "medium": 1, "low": 2, "never": -1}[options.fail_on]
    return 1 if worst <= limit else 0


if __name__ == "__main__":
    sys.exit(main())
