#!/usr/bin/env bash
set -euo pipefail

# Checks all integrated upstream frameworks declared in deploy/frameworks.json
# for new releases, registry package versions, or default-branch commits, and
# optionally manages a strict integration-audit GitHub issue.

MANIFEST="${MANIFEST:-deploy/frameworks.json}"
MODE="check"
OUT_JSON=""
OUT_MD=""
SYNC_ISSUE=0
FORCE_ISSUE="${FORCE_ISSUE:-false}"
GITHUB_API="${GITHUB_API:-https://api.github.com}"

usage() {
  cat <<'EOF'
Usage: scripts/check-framework-upstreams.sh [options]

Options:
  --manifest <path>   Path to frameworks manifest (default: deploy/frameworks.json)
  --verify-manifest   Validate manifest schema and pinned-version assertions only
  --out-json <path>   Write structured JSON check report to path
  --out-md <path>     Write Markdown audit report to path
  --sync-issue        Create, update, or close the GitHub tracking issue
  --force-issue       Keep/open issue even if all frameworks are up to date
  -h, --help          Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --manifest)
      MANIFEST="$2"
      shift 2
      ;;
    --verify-manifest)
      MODE="verify"
      shift
      ;;
    --out-json)
      OUT_JSON="$2"
      shift 2
      ;;
    --out-md)
      OUT_MD="$2"
      shift 2
      ;;
    --sync-issue)
      SYNC_ISSUE=1
      shift
      ;;
    --force-issue)
      FORCE_ISSUE="true"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "Missing required tool: python3" >&2
  exit 1
fi

export MANIFEST MODE OUT_JSON OUT_MD SYNC_ISSUE FORCE_ISSUE GITHUB_API

exec python3 - <<'PY'
import datetime
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

MANIFEST = os.environ["MANIFEST"]
MODE = os.environ["MODE"]
OUT_JSON = os.environ.get("OUT_JSON", "")
OUT_MD = os.environ.get("OUT_MD", "")
SYNC_ISSUE = os.environ.get("SYNC_ISSUE", "0") == "1"
FORCE_ISSUE = os.environ.get("FORCE_ISSUE", "false").lower() == "true"
GITHUB_API = os.environ.get("GITHUB_API", "https://api.github.com").rstrip("/")
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
GITHUB_REPOSITORY = os.environ.get("GITHUB_REPOSITORY", "")

ISSUE_MARKER = "<!-- orbitscale-framework-upstream-tracker -->"
ISSUE_LABEL = "framework-update"
ISSUE_TITLE = "Framework upstream update audit"

RISK_RE = re.compile(
    r"(breaking|!:|deprecat|remove|rename|schema|api|cli|auth|docker|sandbox|protocol|migration|flag|config)",
    re.IGNORECASE,
)


def verify_manifest(path: str) -> dict:
    if not os.path.isfile(path):
        sys.exit(f"Manifest not found: {path}")
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("schema_version") != 1:
        sys.exit("Invalid manifest: schema_version must be 1")
    frameworks = data.get("frameworks")
    if not isinstance(frameworks, list) or not frameworks:
        sys.exit("Invalid manifest: frameworks must be a non-empty array")

    failures = []
    seen_ids = set()
    for fw in frameworks:
        fw_id = str(fw.get("id", "")).strip()
        if not fw_id or fw_id in seen_ids:
            failures.append(f"duplicate or empty framework id: {fw_id!r}")
        seen_ids.add(fw_id)
        for field in ("name", "upstream_branch", "pinned_ref"):
            if not str(fw.get(field, "")).strip():
                failures.append(f"[{fw_id}] missing required field: {field}")
        repo = str(fw.get("upstream_repo", ""))
        if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repo):
            failures.append(f"[{fw_id}] invalid upstream_repo: {repo!r}")
        commit = str(fw.get("pinned_commit", ""))
        if not re.match(r"^[0-9a-f]{7,40}$", commit):
            failures.append(f"[{fw_id}] invalid pinned_commit: {commit!r}")
        for arr in ("integration_packages", "contract_surfaces"):
            if not isinstance(fw.get(arr), list) or not fw[arr]:
                failures.append(f"[{fw_id}] {arr} must be a non-empty list")
        for df in fw.get("deploy_files", []):
            if not os.path.isfile(df):
                failures.append(f"[{fw_id}] deploy_file missing: {df}")
        for assertion in fw.get("pin_assertions", []):
            fpath = assertion.get("file", "")
            needle = assertion.get("contains", "")
            if not os.path.isfile(fpath):
                failures.append(f"[{fw_id}] assertion target file missing: {fpath}")
                continue
            with open(fpath, encoding="utf-8", errors="replace") as afh:
                content = afh.read()
            if needle not in content:
                failures.append(f"[{fw_id}] {fpath} missing pinned assertion: {needle}")

    if failures:
        for err in failures:
            print(f"FAIL: {err}", file=sys.stderr)
        sys.exit(f"Manifest verification failed with {len(failures)} error(s).")
    print(f"Manifest OK: {len(frameworks)} framework(s) verified in {path}")
    return data


def http_json(url: str, *, method: str = "GET", body: dict | None = None, gh: bool = False):
    headers = {"User-Agent": "orbitscale-framework-upstream-tracker"}
    if gh:
        headers["Accept"] = "application/vnd.github+json"
        headers["X-GitHub-Api-Version"] = "2022-11-28"
        if GITHUB_TOKEN:
            headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    payload = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=payload, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=25) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw.strip() else {}


def fetch_registry_version(spec: str) -> str:
    if not spec or ":" not in spec:
        return ""
    kind, pkg = spec.split(":", 1)
    try:
        if kind == "npm":
            data = http_json(f"https://registry.npmjs.org/{urllib.parse.quote(pkg, safe='')}/latest")
            return str(data.get("version", ""))
        if kind == "pypi":
            data = http_json(f"https://pypi.org/pypi/{urllib.parse.quote(pkg, safe='')}/json")
            return str((data.get("info") or {}).get("version", ""))
    except Exception:
        return ""
    return ""


def sanitize_md(text: str) -> str:
    first = text.splitlines()[0] if text else ""
    return re.sub(r"[`<>|]", "", first).strip()


def check_framework(fw: dict) -> dict:
    repo = fw["upstream_repo"]
    branch = fw["upstream_branch"]
    pinned_ref = fw["pinned_ref"]
    pinned_commit = fw["pinned_commit"]
    pinned_pkg = fw.get("pinned_package_version", "")
    reg_spec = fw.get("package_registry", "")

    latest_release = ""
    latest_release_url = ""
    try:
        rel = http_json(f"{GITHUB_API}/repos/{repo}/releases/latest", gh=True)
        latest_release = str(rel.get("tag_name", ""))
        latest_release_url = str(rel.get("html_url", ""))
    except Exception:
        pass

    latest_tag = ""
    try:
        tags = http_json(f"{GITHUB_API}/repos/{repo}/tags?per_page=1", gh=True)
        if isinstance(tags, list) and tags:
            latest_tag = str(tags[0].get("name", ""))
    except Exception:
        pass

    latest_pkg = fetch_registry_version(reg_spec)

    head_sha = ""
    head_date = ""
    ahead_by = 0
    compare_url = f"https://github.com/{repo}/compare/{pinned_commit}...{branch}"
    commits = []
    risk_hits = []
    check_error = ""

    try:
        cmp_data = http_json(
            f"{GITHUB_API}/repos/{repo}/compare/{urllib.parse.quote(pinned_commit)}...{urllib.parse.quote(branch, safe='')}",
            gh=True,
        )
        ahead_by = int(cmp_data.get("ahead_by") or 0)
        compare_url = str(cmp_data.get("html_url") or compare_url)
        raw_commits = cmp_data.get("commits") or []
        if raw_commits:
            head_sha = str(raw_commits[-1].get("sha", ""))
            head_date = str(((raw_commits[-1].get("commit") or {}).get("committer") or {}).get("date", ""))
        else:
            base = cmp_data.get("base_commit") or {}
            head_sha = str(base.get("sha", ""))
            head_date = str(((base.get("commit") or {}).get("committer") or {}).get("date", ""))
        for c in reversed(raw_commits[-12:]):
            msg = sanitize_md((c.get("commit") or {}).get("message", ""))
            date = str(((c.get("commit") or {}).get("committer") or {}).get("date", ""))[:10]
            commits.append({"sha": str(c.get("sha", ""))[:8], "date": date, "msg": msg})
        for c in reversed(raw_commits):
            msg = sanitize_md((c.get("commit") or {}).get("message", ""))
            if RISK_RE.search(msg):
                risk_hits.append(msg)
                if len(risk_hits) >= 8:
                    break
    except Exception as exc:
        check_error = f"Failed to compare {repo} ({pinned_commit[:8]}...{branch}): {exc}"

    release_changed = False
    if latest_release and latest_release != pinned_ref and latest_release.lstrip("v") != pinned_ref.lstrip("v"):
        rel_sha = ""
        try:
            rc = http_json(f"{GITHUB_API}/repos/{repo}/commits/{urllib.parse.quote(latest_release, safe='')}", gh=True)
            rel_sha = str(rc.get("sha", ""))
        except Exception:
            pass
        if (not rel_sha or rel_sha != pinned_commit) and (ahead_by > 0 or not rel_sha):
            release_changed = True

    pkg_changed = bool(latest_pkg and pinned_pkg and latest_pkg != pinned_pkg)

    if check_error:
        status = "check_failed"
        needs_action = True
    elif release_changed or pkg_changed:
        status = "release_available"
        needs_action = True
    elif ahead_by > 0:
        status = "commits_ahead"
        needs_action = True
    else:
        status = "up_to_date"
        needs_action = False

    return {
        "id": fw["id"],
        "name": fw["name"],
        "upstream_repo": repo,
        "upstream_branch": branch,
        "pinned_ref": pinned_ref,
        "pinned_commit": pinned_commit,
        "pinned_package_version": pinned_pkg,
        "package_registry": reg_spec,
        "deploy_files": fw.get("deploy_files", []),
        "integration_packages": fw.get("integration_packages", []),
        "contract_surfaces": fw.get("contract_surfaces", []),
        "status": status,
        "needs_action": needs_action,
        "latest_release": latest_release,
        "latest_release_url": latest_release_url,
        "latest_tag": latest_tag,
        "latest_package_version": latest_pkg,
        "head_sha": head_sha,
        "head_date": head_date,
        "ahead_by": ahead_by,
        "compare_url": compare_url,
        "commits": commits,
        "risk_hits": risk_hits,
        "check_error": check_error,
    }


def render_markdown(report: dict) -> str:
    lines = [
        ISSUE_MARKER,
        "",
        f"Automated upstream audit of all **{report['total']}** frameworks integrated into Orbitscale (checked `{report['checked_at']}`).",
        f"**{report['updates_needed']}** framework(s) have upstream changes or check errors requiring review.",
        "",
        "### Summary",
        "",
        "| Framework | Upstream | Pinned | Latest Upstream | Status | Diff |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for fw in report["frameworks"]:
        st = fw["status"]
        if st == "release_available":
            badge = "Release available"
        elif st == "commits_ahead":
            badge = f"Commits ahead (+{fw['ahead_by']})"
        elif st == "check_failed":
            badge = "Check failed"
        else:
            badge = "Up to date"

        if fw["latest_package_version"]:
            latest = f"`{fw['latest_package_version']}` (pkg)"
        elif fw["latest_release"]:
            latest = f"`{fw['latest_release']}`"
        elif fw["latest_tag"]:
            latest = f"`{fw['latest_tag']}`"
        else:
            latest = f"`{fw['head_sha'][:8]}`"
        if fw["ahead_by"] > 0:
            latest += f" · +{fw['ahead_by']} commits"

        diff_col = f"[compare]({fw['compare_url']})" if fw["ahead_by"] > 0 else "—"
        lines.append(
            f"| **{fw['name']}** | [`{fw['upstream_repo']}`](https://github.com/{fw['upstream_repo']}) "
            f"| `{fw['pinned_ref']}` (`{fw['pinned_commit'][:7]}`) | {latest} | {badge} | {diff_col} |"
        )

    pending = [fw for fw in report["frameworks"] if fw["needs_action"]]
    lines.append("")
    if not pending:
        lines.append("All integrated frameworks match their pinned upstream baselines.")
    else:
        lines.append("### Frameworks requiring review")
        lines.append("")
        for fw in pending:
            lines.append(f"#### {fw['name']} (`{fw['upstream_repo']}`)")
            lines.append("")
            if fw["check_error"]:
                lines.append(f"> **Check error:** {fw['check_error']}")
                lines.append("")
            pin_line = f"- **Pinned baseline:** `{fw['pinned_ref']}` (`{fw['pinned_commit']}`)"
            if fw["pinned_package_version"]:
                pin_line += f" · package `{fw['pinned_package_version']}`"
            lines.append(pin_line)

            lat_part = f"release `{fw['latest_release']}`" if fw["latest_release"] else f"branch `{fw['upstream_branch']}`"
            if fw["head_sha"]:
                lat_part += f" (`{fw['head_sha'][:10]}` on `{fw['head_date'][:10]}`)"
            if fw["latest_package_version"]:
                lat_part += f" · registry `{fw['package_registry']}` = `{fw['latest_package_version']}`"
            lat_part += f" · **{fw['ahead_by']}** commit(s) ahead"
            lines.append(f"- **Latest upstream:** {lat_part}")
            lines.append(f"- **Diff:** {fw['compare_url']}")
            pkgs = ", ".join(f"`{p}`" for p in fw["integration_packages"])
            dfiles = ", ".join(f"`{p}`" for p in fw["deploy_files"])
            lines.append(f"- **Orbitscale packages to audit:** {pkgs}")
            lines.append(f"- **Deploy & pin files:** {dfiles}")
            lines.append("- **Contract surfaces to verify:**")
            for cs in fw["contract_surfaces"]:
                lines.append(f"  - {cs}")
            if fw["risk_hits"]:
                lines.append("- **Potentially breaking/API commits detected:**")
                for rh in fw["risk_hits"]:
                    lines.append(f"  - {rh}")
            if fw["commits"]:
                lines.append("")
                lines.append("<details>")
                lines.append("<summary>Recent upstream commits (up to 12)</summary>")
                lines.append("")
                for c in fw["commits"]:
                    lines.append(f"- `{c['sha']}` ({c['date']}) {c['msg']}")
                lines.append("")
                lines.append("</details>")
            lines.append("")

    lines.extend([
        "---",
        "",
        "### Strict integration protocol (required before closing)",
        "",
        "Integrate **one framework per PR** and verify every gate below so nothing regresses:",
        "",
        "- [ ] **Diff & contract audit:** Review the full upstream compare diff against every listed contract surface (REST routes, auth, CLI flags, JSON/JSONL/SSE event formats, finding/asset shapes, usage counters, and local patches such as `deploy/deepsec/patch-cli.py`).",
        "- [ ] **Pin & digest sync:** Update exact tags/SHAs/digests across `deploy/`, `.env.example`, `deploy/README.md`, `THIRD_PARTY_NOTICES.md`, and `deploy/frameworks.json` (never leave default images on unpinned `:latest`).",
        "- [ ] **Manifest verification:** Run `./scripts/check-framework-upstreams.sh --verify-manifest` and confirm zero drift.",
        "- [ ] **Go & Web test gates:** Run `gofmt -l .`, `go vet ./...`, `go test -race -p 1` on affected framework packages + `./internal/api/...`, full `go test -p 1 ./...`, `CGO_ENABLED=0 go build ./...`, and `cd web && npm test && npm run build`.",
        "- [ ] **Container & live lifecycle smoke check:** Rebuild any updated framework Dockerfile, run a real task end-to-end (create → stream/poll events → findings/assets/traces → stop/cancel → cleanup), and confirm orchestrator, trace export, egress proxy, and detection hygiene stay green.",
        "",
    ])
    return "\n".join(lines)


def sync_issue(report: dict, markdown: str) -> None:
    if not GITHUB_REPOSITORY or not GITHUB_TOKEN:
        sys.exit("GITHUB_REPOSITORY and GITHUB_TOKEN are required with --sync-issue")

    existing_number = None
    for page in range(1, 11):
        items = http_json(
            f"{GITHUB_API}/repos/{GITHUB_REPOSITORY}/issues?state=open&per_page=100&page={page}",
            gh=True,
        )
        for item in items:
            if item.get("pull_request") is not None:
                continue
            if ISSUE_MARKER in (item.get("body") or ""):
                existing_number = item["number"]
                break
        if existing_number or len(items) < 100:
            break

    updates_needed = report["updates_needed"]
    if updates_needed == 0 and not FORCE_ISSUE:
        if existing_number:
            http_json(
                f"{GITHUB_API}/repos/{GITHUB_REPOSITORY}/issues/{existing_number}",
                method="PATCH",
                body={"state": "closed", "state_reason": "completed"},
                gh=True,
            )
            print(f"All frameworks up to date; closed issue #{existing_number}")
        else:
            print("All frameworks up to date; no tracker issue opened.")
        return

    label_ok = False
    try:
        http_json(f"{GITHUB_API}/repos/{GITHUB_REPOSITORY}/labels/{urllib.parse.quote(ISSUE_LABEL)}", gh=True)
        label_ok = True
    except Exception:
        try:
            http_json(
                f"{GITHUB_API}/repos/{GITHUB_REPOSITORY}/labels",
                method="POST",
                body={
                    "name": ISSUE_LABEL,
                    "color": "1d76db",
                    "description": "Scheduled upstream framework compatibility & integration audit",
                },
                gh=True,
            )
            label_ok = True
        except Exception:
            label_ok = False

    title = (
        f"{ISSUE_TITLE}: {updates_needed} framework(s) ahead of pinned baseline"
        if updates_needed > 0
        else f"{ISSUE_TITLE}: all frameworks verified up to date"
    )

    if existing_number:
        http_json(
            f"{GITHUB_API}/repos/{GITHUB_REPOSITORY}/issues/{existing_number}",
            method="PATCH",
            body={"title": title, "body": markdown},
            gh=True,
        )
        if label_ok:
            try:
                http_json(
                    f"{GITHUB_API}/repos/{GITHUB_REPOSITORY}/issues/{existing_number}/labels",
                    method="POST",
                    body={"labels": [ISSUE_LABEL]},
                    gh=True,
                )
            except Exception:
                pass
        print(f"Updated framework upstream tracker issue #{existing_number}")
    else:
        payload = {"title": title, "body": markdown}
        if label_ok:
            payload["labels"] = [ISSUE_LABEL]
        res = http_json(
            f"{GITHUB_API}/repos/{GITHUB_REPOSITORY}/issues",
            method="POST",
            body=payload,
            gh=True,
        )
        print(f"Created framework upstream tracker issue #{res.get('number')}")


def main() -> None:
    manifest = verify_manifest(MANIFEST)
    if MODE == "verify":
        return

    checked_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    results = [check_framework(fw) for fw in manifest["frameworks"]]
    report = {
        "checked_at": checked_at,
        "total": len(results),
        "updates_needed": sum(1 for r in results if r["needs_action"]),
        "frameworks": results,
    }
    markdown = render_markdown(report)

    if OUT_JSON:
        with open(OUT_JSON, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
    if OUT_MD:
        with open(OUT_MD, "w", encoding="utf-8") as fh:
            fh.write(markdown)

    print(f"Checked {report['total']} framework(s): {report['updates_needed']} require review.")
    if SYNC_ISSUE:
        sync_issue(report, markdown)
    elif not OUT_MD:
        print(markdown)


if __name__ == "__main__":
    main()
PY
