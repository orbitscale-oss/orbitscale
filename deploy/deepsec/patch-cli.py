#!/usr/bin/env python3
"""Patch the pinned DeepSec CLI for Orbitscale's workspace runtime.

Patches (each idempotent, tracked by its own marker):
1. reasoning-stream-v1: forward Pi thinking_delta as Reasoning lines plus full
   tool arguments so the Orbitscale session transcript shows real review work.
2. reuse-workspace-install-v1: allow `init --skip-install` to reuse a
   prelinked workspace node_modules even on the first setup run. This lets
   every per-task workspace use the installed DeepSec package without copying
   ~1 GB of dependencies.
3. custom-route-no-vercel-link-v1: DeepSec documents custom/direct model routes
   as not needing a Vercel account, but 2.3.16's setup still tries to link a
   Vercel project and demands Sandbox credentials. Custom/direct routes only
   need model-route verification; skip the unrelated Vercel link.
4. skip-vercel-plan-v1: `init --plan` still invokes `vercel whoami`, hanging on
   an interactive login for custom/direct/local routes. Skip that discovery.
5. repair-matcher-examples-v1: ground model-generated matcher specs/examples in
   real repository content before validation.

Run after `npm install --prefix /opt/orbitscale/deepsec deepsec@...`.
"""
from pathlib import Path
import sys

path = Path(sys.argv[1] if len(sys.argv) > 1 else "/opt/orbitscale/deepsec/node_modules/deepsec/dist/cli.mjs")
text = path.read_text()


def apply(marker, label, old, new):
    global text
    if marker in text:
        print(f"already patched: {label}")
        return
    if old not in text:
        raise SystemExit(f"patch target not found: {label}")
    text = text.replace(old, new, 1)
    print(f"patched: {label}")


# 1. Pi reasoning + full tool arguments.
MARKER1 = "/* orbitscale:reasoning-stream-v1 */"
old = '''  const push = (progress) => {
    queue.push(progress);
    wake();
  };
  const unsubscribe = session.subscribe((event) => {'''
new = '''  const push = (progress) => {
    queue.push(progress);
    wake();
  };
  ''' + MARKER1 + '''
  let reasoningBuf = "";
  const flushReasoning = (force = false) => {
    if (!reasoningBuf) return;
    let nl;
    while ((nl = reasoningBuf.indexOf("\\n")) >= 0) {
      const line = reasoningBuf.slice(0, nl).trim();
      reasoningBuf = reasoningBuf.slice(nl + 1);
      if (line) push({ type: "thinking", message: `Reasoning: ${line}` });
    }
    if (force) {
      const line = reasoningBuf.trim();
      reasoningBuf = "";
      if (line) push({ type: "thinking", message: `Reasoning: ${line}` });
    } else if (reasoningBuf.length > 280) {
      let cut = reasoningBuf.lastIndexOf(" ", 240);
      if (cut < 80) cut = 240;
      const line = reasoningBuf.slice(0, cut).trim();
      reasoningBuf = reasoningBuf.slice(cut);
      if (line) push({ type: "thinking", message: `Reasoning: ${line}` });
    }
  };
  const unsubscribe = session.subscribe((event) => {'''
apply(MARKER1, "Pi reasoning stream", old, new)

old = '''      case "tool_execution_start": {
        toolUseCount++;
        const target = shortTarget(e.args);
        if (typeof e.toolCallId === "string") toolTargets.set(e.toolCallId, target);
        push({
          type: "tool_use",
          message: `${e.toolName ?? "tool"}${target ? `: ${target}` : ""}`,
          candidateFile: target
        });
        break;
      }
      case "message_end": {
        const msg = e.message;'''
new = '''      case "tool_execution_start": {
        toolUseCount++;
        const target = shortTarget(e.args);
        if (typeof e.toolCallId === "string") toolTargets.set(e.toolCallId, target);
        const args = e.args && typeof e.args === "object" ? e.args : {};
        const parts = [];
        const pathValue = [args.path, args.filePath, args.file_path].find((v) => typeof v === "string" && v.trim());
        if (pathValue) parts.push(`path=${JSON.stringify(pathValue)}`);
        if (typeof args.pattern === "string" && args.pattern.trim()) parts.push(`pattern=${JSON.stringify(args.pattern)}`);
        if (typeof args.glob === "string" && args.glob.trim()) parts.push(`glob=${JSON.stringify(args.glob)}`);
        if (args.ignoreCase) parts.push("ignoreCase=true");
        if (args.literal) parts.push("literal=true");
        if (args.context) parts.push(`context=${args.context}`);
        if (args.limit) parts.push(`limit=${args.limit}`);
        if (typeof args.query === "string" && args.query.trim()) parts.push(`query=${JSON.stringify(args.query)}`);
        if (typeof args.command === "string" && args.command.trim()) parts.push(`command=${JSON.stringify(args.command)}`);
        let detail = parts.length > 0 ? parts.join(" ") : (target ?? "");
        if (!detail && Object.keys(args).length > 0) {
          try { detail = JSON.stringify(args).slice(0, 1200); } catch {}
        }
        push({
          type: "tool_use",
          message: `${e.toolName ?? "tool"}${detail ? `: ${detail}` : ""}`,
          candidateFile: target
        });
        break;
      }
      case "message_update": {
        const ame = e.assistantMessageEvent;
        if (ame?.type === "thinking_delta" && typeof ame.delta === "string") {
          reasoningBuf += ame.delta;
          flushReasoning(false);
        }
        break;
      }
      case "message_end": {
        flushReasoning(true);
        const msg = e.message;'''
# Only apply bundle if reasoning marker present but tool args patch not yet.
if MARKER1 in text and "const args = e.args && typeof e.args === \"object\"" not in text:
    apply("/* orbitscale:tool-args-v1 */", "Pi full tool args", old, new.replace(old, new))
elif MARKER1 not in text:
    apply("/* orbitscale:tool-args-v1 */", "Pi full tool args", old, new)
else:
    print("already patched: Pi full tool args")

old = '''      case "agent_end":
        if (e.willRetry) {
          push({ type: "thinking", message: "Pi will retry this turn" });
        }
        break;'''
new = '''      case "agent_end":
        flushReasoning(true);
        if (e.willRetry) {
          push({ type: "thinking", message: "Pi will retry this turn" });
        }
        break;'''
if "flushReasoning(true);\n        if (e.willRetry)" not in text:
    apply("/* orbitscale:reasoning-agent-end-v1 */", "Pi reasoning flush on agent_end", old, new)
else:
    print("already patched: Pi reasoning flush on agent_end")

# 2. Reuse prelinked workspace node_modules with init --skip-install.
MARKER2 = "/* orbitscale:reuse-workspace-install-v1 */"
old = '''  const before = probeWorkspaceInstall(workspaceDir);
  if (before.ok && !params.force) {
    return { packageManager, version: before.version, installed: false };
  }
  if (params.skipInstall) {'''
new = '''  const before = probeWorkspaceInstall(workspaceDir);
  ''' + MARKER2 + '''
  if (before.ok && (params.skipInstall || !params.force)) {
    return { packageManager, version: before.version, installed: false };
  }
  if (params.skipInstall) {'''
apply(MARKER2, "reuse workspace install", old, new)

# 3. Custom/direct model routes do not need a Vercel project link.
MARKER3 = "/* orbitscale:custom-route-no-vercel-link-v1 */"
old = '''  const platform2 = await (deps.ensureLink ?? ensureVercelLink)({
    workspaceDir: options.workspaceDir,
    interactive: options.interactive,
    env: env3,
    teamId: options.teamId,
    projectId: options.projectId,
    allowCreate: options.allowCreate,
    projectName: options.projectName,
    runCli: options.runCli,
    onLog: options.onLog
  });'''
new = '''  ''' + MARKER3 + '''
  const routeWithoutVercel = options.modelRoute.mode === "custom" || options.modelRoute.mode === "direct";
  const platform2 = routeWithoutVercel
    ? { method: "model-route", project: { teamId: "local", projectId: "local" } }
    : await (deps.ensureLink ?? ensureVercelLink)({
        workspaceDir: options.workspaceDir,
        interactive: options.interactive,
        env: env3,
        teamId: options.teamId,
        projectId: options.projectId,
        allowCreate: options.allowCreate,
        projectName: options.projectName,
        runCli: options.runCli,
        onLog: options.onLog
      });'''
apply(MARKER3, "custom route without Vercel link", old, new)

old = '''  assertSandboxCredential({ env: env3 });
  const resolvedRoutes = [];'''
new = '''  if (!routeWithoutVercel) assertSandboxCredential({ env: env3 });
  const resolvedRoutes = [];'''
if "if (!routeWithoutVercel) assertSandboxCredential" not in text:
    apply("/* orbitscale:custom-route-skip-sandbox-v1 */", "custom route sandbox credential bypass", old, new)
else:
    print("already patched: custom route sandbox credential bypass")


# 4. Custom/direct model plans do not need Vercel CLI login discovery.
MARKER5 = "/* orbitscale:skip-vercel-plan-v1 */"
old = '''  let cliAuthenticated = false;
  if (!linkCredential && !tokenTriple) {
    const cwd2 = fs25.mkdtempSync(path30.join(os6.tmpdir(), "deepsec-vercel-"));
    try {
      cliAuthenticated = (await (options.runCli ?? runPinnedVercelCli)(["whoami"], cwd2)).exitCode === 0;
    } catch {
    } finally {
      fs25.rmSync(cwd2, { recursive: true, force: true });
    }
  }
  const missingInputs = [];
  const suggestedArgs = [];
  const actions = [];
  if (!linkCredential && !tokenTriple && !cliAuthenticated) {
    missingInputs.push("vercel.authentication");
    actions.push(...vercelAuthRecoveryActions(workspaceDir, link2 !== null));
  } else if (!link2 && !tokenTriple && !options.vercelProjectId && !options.yes) {
    missingInputs.push("vercel.projectCreationApproval");
    suggestedArgs.push("--yes");
  }'''
new = '''  /* orbitscale:skip-vercel-plan-v1 */
  const routeWithoutVercel = options.modelRoute?.mode === "custom" || options.modelRoute?.mode === "direct" || options.modelRoute?.mode === "local";
  let cliAuthenticated = false;
  if (!routeWithoutVercel && !linkCredential && !tokenTriple) {
    const cwd2 = fs25.mkdtempSync(path30.join(os6.tmpdir(), "deepsec-vercel-"));
    try {
      cliAuthenticated = (await (options.runCli ?? runPinnedVercelCli)(["whoami"], cwd2)).exitCode === 0;
    } catch {
    } finally {
      fs25.rmSync(cwd2, { recursive: true, force: true });
    }
  }
  const missingInputs = [];
  const suggestedArgs = [];
  const actions = [];
  if (!routeWithoutVercel && !linkCredential && !tokenTriple && !cliAuthenticated) {
    missingInputs.push("vercel.authentication");
    actions.push(...vercelAuthRecoveryActions(workspaceDir, link2 !== null));
  } else if (!routeWithoutVercel && !link2 && !tokenTriple && !options.vercelProjectId && !options.yes) {
    missingInputs.push("vercel.projectCreationApproval");
    suggestedArgs.push("--yes");
  }'''
apply(MARKER5, "skip Vercel login discovery for custom/direct/local plan", old, new)

# 5. Ground model-generated matcher specs in real repository content.
MARKER4 = "/* orbitscale:repair-matcher-examples-v1 */"
old = r'''async function proposeGeneratedMatchers(options) {
  const uncovered = options.coverage.surfaces.filter((surface) => !surface.passed);
  if (uncovered.length === 0 && options.coverage.languageWarnings.length === 0) {
    return { specs: [], plugins: [] };
  }
  const prompt = `Design narrow, data-only deepsec coverage matchers for the repository. Read files only; do not execute code, use the network, read env files, or install packages.

Return ONLY a JSON array. Each item must have exactly: version:1, slug (kebab-case), description, noiseTier (precise|normal|noisy), filePatterns, optional requires {tech and/or sentinelFiles}, patterns [{source, optional flags i|m|im, label}], optional excludeFilePatterns, examples (each must match a pattern), and closesSurfaceIds.

Only close a surface when the matcher targets its concrete framework/registration primitive. Prefer anchored, framework-specific patterns. Never emit a broad catch-all. Existing slugs must not be reused: ${JSON.stringify(options.existingSlugs)}.

Inventory: ${JSON.stringify(options.inventory)}
Coverage gaps: ${JSON.stringify({ surfaces: uncovered, languages: options.coverage.languageWarnings })}`;
  const runTask = options.runTask ?? runSetupTask;
  let raw = await runTask({
    agentType: options.agentType,
    projectRoot: options.projectRoot,
    prompt,
    config: options.agentConfig,
    signal: options.signal,
    onProgress: options.onProgress
  });
  try {
    const plugins = compileDeclarativeMatchers(extractArray(raw), {
      existingSlugs: options.existingSlugs
    });
    return { specs: plugins.map((plugin) => plugin.declarativeSpec), plugins };
  } catch (error) {
    raw = await runTask({
      agentType: options.agentType,
      projectRoot: options.projectRoot,
      prompt: `${prompt}

The previous output failed validation: ${error instanceof Error ? error.message : String(error)}. Return a corrected JSON array only.`,
      config: options.agentConfig,
      signal: options.signal,
      onProgress: options.onProgress
    });
    const plugins = compileDeclarativeMatchers(extractArray(raw), {
      existingSlugs: options.existingSlugs
    });
    return { specs: plugins.map((plugin) => plugin.declarativeSpec), plugins };
  }
}
'''
new = r'''/* orbitscale:repair-matcher-examples-v1 */
function repairMatcherExamples(specs, projectRoot, options = {}) {
  if (!Array.isArray(specs)) return specs;
  const files = listRepositoryFiles(projectRoot);
  const contentCache = new Map();
  const linesFor = (relative) => {
    if (contentCache.has(relative)) return contentCache.get(relative);
    let lines = [];
    try {
      const absolute = path22.join(projectRoot, relative);
      if (fs15.statSync(absolute).size <= 2 * 1024 * 1024) {
        lines = fs15.readFileSync(absolute, "utf8").split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
      }
    } catch {}
    contentCache.set(relative, lines);
    return lines;
  };
  const asArray = (value) => typeof value === "string" ? [value] : Array.isArray(value) ? value : [];
  const out = [];
  for (const rawSpec of specs) {
    if (!rawSpec || typeof rawSpec !== "object" || Array.isArray(rawSpec)) continue;
    const spec = { ...rawSpec };
    const patterns = [];
    const regexes = [];
    for (const rawPattern of Array.isArray(spec.patterns) ? spec.patterns : []) {
      if (!rawPattern || typeof rawPattern !== "object" || Array.isArray(rawPattern) || typeof rawPattern.source !== "string") continue;
      const pattern = { ...rawPattern };
      if (pattern.flags === "" || pattern.flags === null || pattern.flags === undefined) {
        delete pattern.flags;
      } else if (typeof pattern.flags === "string") {
        const flags = pattern.flags.replace(/[^im]/g, "");
        if (flags) pattern.flags = flags; else delete pattern.flags;
      }
      if (typeof pattern.label !== "string" || !pattern.label.trim()) pattern.label = "generated pattern";
      let regex;
      try { regex = new RegExp(pattern.source, pattern.flags); } catch { continue; }
      patterns.push(pattern);
      regexes.push(regex);
    }
    if (patterns.length === 0) continue;
    if (spec.requires !== undefined) {
      if (!spec.requires || typeof spec.requires !== "object" || Array.isArray(spec.requires)) {
        delete spec.requires;
      } else {
        const req = { ...spec.requires };
        if (req.tech !== undefined) req.tech = asArray(req.tech).filter((x) => typeof x === "string" && x.trim());
        if (req.sentinelFiles !== undefined) req.sentinelFiles = asArray(req.sentinelFiles).filter((x) => typeof x === "string" && x.trim());
        if ((!req.tech || req.tech.length === 0) && (!req.sentinelFiles || req.sentinelFiles.length === 0)) {
          delete spec.requires;
        } else {
          if (!req.tech) delete req.tech;
          if (!req.sentinelFiles) delete req.sentinelFiles;
          spec.requires = req;
        }
      }
    }
    let surfaceIds = asArray(spec.closesSurfaceIds).map((x) => typeof x === "string" ? x.trim() : "").filter((x) => /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(x));
    if (surfaceIds.length === 0) {
      const uncovered = ((options && options.coverage && options.coverage.surfaces) || []).filter((surface) => !surface.passed);
      const globsForMatch = Array.isArray(spec.filePatterns) ? spec.filePatterns : [];
      const matchedSurface = uncovered.find((surface) => {
        const reps = [...(surface.representativeFiles || []), ...(surface.fileGlobs || [])];
        return reps.some((file) => globsForMatch.some((glob) => { try { return minimatch(String(file), String(glob), { dot: true, nonegate: true, nocomment: true }); } catch { return false; } }));
      });
      const chosen = matchedSurface || uncovered[0];
      if (chosen && chosen.id) surfaceIds = [String(chosen.id)];
    }
    if (surfaceIds.length > 0) spec.closesSurfaceIds = [...new Set(surfaceIds)]; else delete spec.closesSurfaceIds;
    if (spec.filePatterns !== undefined) {
      const globsList = asArray(spec.filePatterns).filter((x) => typeof x === "string" && x.trim());
      if (globsList.length > 0) spec.filePatterns = globsList; else delete spec.filePatterns;
    }
    const globs = Array.isArray(spec.filePatterns) ? spec.filePatterns : [];
    const matchedBy = new Set();
    const matches = [];
    for (const relative of files) {
      if (globs.length > 0 && !globs.some((glob) => { try { return minimatch(relative, glob, { dot: true, nonegate: true, nocomment: true }); } catch { return false; } })) continue;
      for (const line of linesFor(relative)) {
        for (let index = 0; index < regexes.length; index++) {
          if (regexes[index].test(line)) {
            matchedBy.add(index);
            if (matches.length < 5) {
              const clipped = line.slice(0, 1000);
              if (!matches.includes(clipped)) matches.push(clipped);
            }
          }
        }
      }
    }
    const keptPatterns = patterns.filter((_, index) => matchedBy.has(index));
    if (keptPatterns.length === 0 || matches.length === 0) continue;
    spec.patterns = keptPatterns;
    spec.examples = matches;
    if (spec.version === undefined) spec.version = 1;
    if (typeof spec.slug !== "string" || !spec.slug.trim()) continue;
    if (typeof spec.description !== "string" || !spec.description.trim()) spec.description = `Generated coverage matcher for ${spec.slug}`;
    if (typeof spec.noiseTier !== "string") spec.noiseTier = "precise";
    out.push(spec);
  }
  return out;
}
async function proposeGeneratedMatchers(options) {
  const uncovered = options.coverage.surfaces.filter((surface) => !surface.passed);
  if (uncovered.length === 0 && options.coverage.languageWarnings.length === 0) {
    return { specs: [], plugins: [] };
  }
  const prompt = `Design narrow, data-only deepsec coverage matchers for the repository. Read files only; do not execute code, use the network, read env files, or install packages.

Return ONLY a JSON array. Each item must have exactly: version:1, slug (kebab-case), description, noiseTier (precise|normal|noisy), filePatterns, optional requires {tech and/or sentinelFiles}, patterns [{source, optional flags i|m|im, label}], optional excludeFilePatterns, examples (each must match a pattern), and closesSurfaceIds.

Only close a surface when the matcher targets its concrete framework/registration primitive. Prefer anchored, framework-specific patterns. Never emit a broad catch-all. Existing slugs must not be reused: ${JSON.stringify(options.existingSlugs)}.

Inventory: ${JSON.stringify(options.inventory)}
Coverage gaps: ${JSON.stringify({ surfaces: uncovered, languages: options.coverage.languageWarnings })}`;
  const runTask = options.runTask ?? runSetupTask;
  let raw = await runTask({
    agentType: options.agentType,
    projectRoot: options.projectRoot,
    prompt,
    config: options.agentConfig,
    signal: options.signal,
    onProgress: options.onProgress
  });
  try {
    const specs = repairMatcherExamples(extractArray(raw), options.projectRoot, options);
    const plugins = compileDeclarativeMatchers(specs, {
      existingSlugs: options.existingSlugs
    });
    return { specs: plugins.map((plugin) => plugin.declarativeSpec), plugins };
  } catch (error) {
    raw = await runTask({
      agentType: options.agentType,
      projectRoot: options.projectRoot,
      prompt: `${prompt}

The previous output failed validation: ${error instanceof Error ? error.message : String(error)}. Return a corrected JSON array only.`,
      config: options.agentConfig,
      signal: options.signal,
      onProgress: options.onProgress
    });
    const repaired = repairMatcherExamples(extractArray(raw), options.projectRoot, options);
    const plugins = compileDeclarativeMatchers(repaired, {
      existingSlugs: options.existingSlugs
    });
    return { specs: plugins.map((plugin) => plugin.declarativeSpec), plugins };
  }
}
'''
apply(MARKER4, "normalize generated matcher proposals", old, new)

path.write_text(text)
print(f"patched {path}")
