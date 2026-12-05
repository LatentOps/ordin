<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/ordin-logo-dark.svg">
    <img src="docs/assets/brand/ordin-logo-light.svg" alt="Ordin" width="360">
  </picture>
</h1>

<p align="center"><strong>Local safety checks for commands and agent tool calls.</strong></p>

<p align="center">
  <a href="https://github.com/LatentOps/ordin/actions/workflows/tests.yml"><img src="https://github.com/LatentOps/ordin/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
  <a href="https://github.com/LatentOps/ordin/releases"><img src="https://img.shields.io/github/v/release/LatentOps/ordin" alt="Latest published release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="Apache 2.0 license"></a>
</p>

Ordin is an open-source Python library and CLI for reviewing shell commands and
agent tool calls before execution. It identifies effects such as file deletion,
network access and privilege changes, then returns `allow`, `warn`, `ask` or
`block`, with reasons. It can also turn a plain-language task into a suggested
shell command.

Core review runs locally with deterministic rules and no required runtime
dependencies. Commands, tool arguments and history stay on your machine.

An open-source project by [LatentOps](https://latentops.space/).

## Documentation

Start with the [documentation index](docs/README.md),
[Python API](docs/python-api.md) or [agent integration guides](#agent-integrations).
For bugs and questions, [open an issue](https://github.com/LatentOps/ordin/issues).
Report vulnerabilities through the [private security process](SECURITY.md).

## Quick start

Use Python 3.10–3.13 and Git. Install the published stable release in a virtual
environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install "git+https://github.com/LatentOps/ordin.git@v0.3.0"
ordin doctor
```

On Windows, activate with `.venv\Scripts\Activate.ps1`. See
[installation](docs/installation.md) for platform-specific instructions.

Review a command:

```bash
ordin check "git status --short"
```

```text
decision: allow
risk: low
- reads source-control state (git status)
```

Review a destructive proposal without executing it:

```bash
ordin check "rm -rf /"
```

```text
decision: block
risk: critical
```

`check` analyzes the quoted command; it never runs it. `doctor` checks the
installed command data, graph and schemas. The [offline quickstart](docs/quickstart.md)
includes local integration fixtures that need no model, account or credentials.

**Release status:** `v0.3.0` is the latest published stable release. The `main`
branch prepares v0.4. For its additional host, Assurance and Swarm features, use
the [verified candidate quickstart](docs/quickstart-0.4.md) and
[v0.4 compatibility guide](docs/public-compatibility-0.4.md). A package version
on `main` does not announce a qualified release.

## Features

### Command discovery

Describe the task instead of remembering a command and its flags:

```bash
ordin what is using port 3000 --limit 1
ordin find files larger than 1gb
ordin search "lookup dns for example.com" --limit 3
```

The port query can suggest `lsof -i :3000`, explain its purpose and report
whether it is available locally. Suggestions are printed for you to review.
Command knowledge is Linux-first where platform metadata says so.

Search uses BM25 ranking over curated command cards. The optional
[semantic reranker](docs/semantic-reranking.md) uses an explicitly supplied local
model; Ordin does not download one automatically.

### Explainable action review

Reviews combine recognized command semantics, resource paths, explicit policy
and bounded history. Supply task intent and execution context when needed:

```bash
ordin review \
  --command "git status --short" \
  --intent "inspect repository state" \
  --cwd "$PWD" \
  --repo-root "$PWD" \
  --json
```

Generic action envelopes also cover tool and MCP calls. Trusted tool semantics
match exact identities; a tool's description does not grant it trusted effects.
Unknown behavior remains uncertain. See [action review](docs/action-review.md)
and [tool adapters](docs/tool-and-mcp-adapters.md).

### Decisions for scripts and agents

The CLI is advisory by default: completing a review can exit successfully even
when the proposal needs attention. Add `--enforce` to use its exit status:

```bash
ordin check "git status --short" --json --enforce
```

| Decision | Meaning | Default `AgentGate` disposition | Enforced exit code |
| --- | --- | --- | --- |
| `allow` | Recognized behavior with no stronger finding | `execute` | `0` |
| `warn` | Known behavior with elevated risk | `escalate` | `10` |
| `ask` | Unknown semantics or required approval | `escalate` | `20` |
| `block` | Critical condition or explicit blocking policy | `deny` | `30` |

Invalid CLI input exits `2`. An explicit `--fail-on` changes the attention
threshold; it does not erase an explicit block. Read the
[enforcement contract](docs/enforcement.md) before wiring decisions into execution.

### Python API

Use the same review engine in your application:

```python
from ordin import AgentGate

gate = AgentGate()
decision = gate.evaluate("git status --short", intent="inspect repository state")

print(decision.disposition)  # execute
print(decision.may_execute)  # True
```

The gate returns a decision and never executes the command. The integrating
runtime owns execution, approval, credentials and sandboxing. It must preserve
the reviewed operation through final dispatch. An `allow` result is not proof
of safety for arbitrary code or permission to widen the task's authority.

Use `ActionEnvelope` with `AgentGate.evaluate_action()` for structured actions.
The [API reference](docs/python-api.md) includes history, observations and adapter
examples.

### Policy, context and audit

From a matching source checkout, review the versioned example requests and an
explicit policy:

```bash
ordin review --stdin --json < examples/review.json
ordin action --stdin --json < examples/action.json
ordin policy validate examples/policy.json
ordin action --stdin --policy examples/policy.json --json < examples/action.json
```

Policies can strengthen review requirements; they cannot weaken a stronger core
finding. [Temporal policies](docs/temporal-policies.md) cover patterns across
actions. Trusted observations can make a later upload a block when an earlier
read exposed a secret. Integrations retain bounded session context; they do not
read transcripts to invent intent or history.

Local audit persistence is optional and off by default. Reviews expose
structured provenance, and the public JSON contracts are in [schemas/](schemas/).
See [policy](docs/policies.md), [sessions](docs/integration-sessions.md),
[audit and provenance](docs/audit-and-provenance.md) and
[execution evidence](docs/execution-evidence.md).

## Agent integrations

The **v0.4 candidate** includes reviewed setup plans and smoke checks. Preview
configuration changes before applying them:

```bash
ordin setup cursor --dry-run
ordin setup cursor
ordin setup smoke cursor
```

Setup preserves existing files. Configuration status is separate from verified
host enablement and execution coverage. The [setup guide](docs/setup.md) covers
trust, status, rollback and existing configurations.

| Integration | Entry point | Guide |
| --- | --- | --- |
| Claude Code | `ordin-claude-hook` | [Hooks and supported tools](docs/claude-code-integration.md) |
| Codex | `ordin-codex-hook` | [Hooks and plugin](docs/codex-integration.md) |
| Cursor · v0.4 candidate | `ordin-cursor-hook` | [Native hooks](docs/cursor-integration.md) |
| Hermes · v0.4 candidate | `ordin-hermes-hook` | [Pinned host contract](docs/hermes-integration.md) |
| MCP stdio | `ordin-mcp-proxy` | [Proxy and tool semantics](docs/mcp-safety-proxy.md) |
| MCP Streamable HTTP | `ordin-mcp-http` | [HTTP proxy](docs/mcp-http-proxy.md) |
| Bash / Zsh | `ordin shell-init`, `orun` | [Shell wrapper](docs/shell-integration.md) |
| Your runtime | Python API / JSON CLI | [Runnable examples](examples/integrations/README.md) |

The MCP proxy reviews `tools/call` before forwarding to its configured server;
unknown tools require approval by default. MCP onboarding follows
**inspect → scaffold → human review → validate → lock → proxy**. Discovery does
not establish trusted semantics or grant execution authority.

For Bash, opt into the reviewed execution wrapper for the current session:

```bash
source <(ordin shell-init bash)
orun 'git status --short'
```

`orun` executes after its review flow permits the action. Proxies launch the
configured server, which executes its tools. These integration processes are
separate from dependency-free core review. Ordin does not edit shell startup
files automatically.

### Optional v0.4 components

- **[Ordin Security](docs/assurance/security-integration.md):** profiles, offline
  scanner imports, diff triage and bounded verification. Verification does not
  create operator approval.
- **[Ordin Runtime](docs/runtime-integration.md):** compiles supported review
  contracts without widening authority and correlates runtime evidence.
- **[Managed tool host](docs/swarm/managed-tool-host.md):** the optional
  `ordin-swarm` Linux host mediates owned reads, governed artifact writes,
  pinned fetch routes and fixed tests, with coordination and shared budgets.
  Ordinary external MCP clients remain outside its confinement boundary.

Use the [candidate artifact quickstart](docs/quickstart-0.4.md) for matching
components and exact source identities. Physical owned-worker protection needs
the supported Linux kernel configuration; portable review does not imply
whole-host containment.

## Development

```bash
git clone https://github.com/LatentOps/ordin.git
cd ordin
python -m pip install -e ".[dev]"
pre-commit install
pre-commit run --all-files
pytest -q
```

Use Python 3.11+ for the pre-commit toolchain. Python 3.10 remains supported for
Ordin and its tests. Read [CONTRIBUTING.md](CONTRIBUTING.md) for the shared local
and CI gates, and [command packs](docs/command-packs.md) to extend command knowledge.

CI covers supported Python/platform combinations, installed artifacts, safety
and regression fixtures, host contracts, CodeQL and workflow security.
[Evaluation reports](docs/integration-evaluation.md) record the tested revision,
workload and limits. Finite fixtures and local timings do not establish arbitrary
program safety or complete live-agent robustness.

For support, start with [compatibility](docs/compatibility.md),
[integration troubleshooting](docs/integration-troubleshooting.md) or the
[feedback intake guide](docs/feedback-intake.md). Release-facing evidence belongs
to its exact candidate; historical results do not qualify a later build.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
