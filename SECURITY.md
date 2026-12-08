# Security Policy

## Authorized testing only

REDZONE is intended for authorized security testing, research and defensive engineering. Use it only on systems, source trees and binaries you own or have explicit written permission to test. You are responsible for complying with the law, program rules and the target owner's scope.

## Non-weaponization policy

REDZONE produces analysis and evidence artifacts. It never emits shellcode, ROP/JOP chains, mitigation bypasses, weaponized exploit payloads or instructions for unauthorized access. Autopsy output is explicitly evidence-only:

- The LAB-ONLY redzone unpoison experiment is marked **NOT DISCLOSABLE**.
- Benchmark canaries (`magma_log`, `__magma_*`) block advisory disclosure.
- Affected versions, CVSS scores and attacker reachability are recorded as unknown unless the operator supplies evidence.

## Built-in self-security controls

| Area | Control |
| --- | --- |
| Git acquisition | URL allowlist (`https`, `http`, `ssh`, `git`, SCP-style `user@host:path`), leading-dash rejection, `--` before URL, `GIT_ALLOW_PROTOCOL`, `core.hooksPath=/dev/null`. |
| Git diff | Ranges reject leading `-` and control characters; `git diff ... --` terminates revisions. |
| Local dashboard | CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`; loopback `Host` validation blocks DNS rebinding. |
| LLM endpoint | Loopback-only by default, resolved-IP loopback verification on every `SocketAddr`, CRLF/control rejection, explicit `--allow-remote` for HTTP LAN endpoints with an optional Bearer key. |
| Agentic harness loop | Pre-compile static safety gate rejects `main()`, process execution, sockets, file removal, permission changes, dynamic loading and inline assembly before compiling or running LLM-proposed C. |
| GDB lab | Breakpoint file paths containing CR, LF, NUL, semicolons, quotes, backticks, whitespace or control characters are rejected. |
| SVG output | All dynamic influence/heap strings are XML-escaped. |
| Build flags | `--no-sanitize` values must match `^[a-z0-9_-]+$`; harness `--cleanup` must be a C identifier; `--jmpbuf` rejects CR/LF/semicolons/control characters. |
| Container | Runtime runs as unprivileged `uid=10001(redzone)`, with `WORKDIR /work`. |

## Data handling

- The local dashboard binds to loopback by default and serves one immutable `Snapshot`. It has no authentication; do not expose it to an untrusted network.
- LLM prompts may include target signatures, type snippets, test examples and failing harness sources. Review the target's sensitivity before enabling a remote LLM endpoint.
- Disclosure bundles are written locally. REDZONE does not upload them.

## Responsible disclosure

1. Validate the finding against a fixed build or control target when possible.
2. Keep the raw report, minimized input, stack hash and environment details.
3. State affected versions and reachability as unknown unless proven.
4. Contact the affected project through its published security channel; do not open a public issue with a weaponized payload.
5. If a benchmark canary is detected, do not disclose the finding; it belongs to a synthetic evaluation.

## Reporting a REDZONE security issue

Report vulnerabilities in REDZONE itself privately to the maintainers. Include the version or commit, a minimal reproduction and the affected invariant or control. Do not include third-party target data you are not authorized to share.
