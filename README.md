# cognition-cyber-agent

Research code on **agent teams for software security**, the two bets Cognition
named when it raised $3B+ at a $78B valuation (Dec 2026): *AI agents that work as
teams*, and *security*.

> Status: work in progress. This README grows as results land.

## crucible: executable oracles for security agents

Every claim a security agent makes (a finding, an exploit, a patch, a bypass) is
turned into an executable artifact. It is judged by **what actually happens** in
a sandbox with no network, never by a language model's opinion:

| oracle | the effect that must be observed |
|---|---|
| `prototype_pollution` | a built-in prototype (`Object.prototype`, ...) gains or changes a property |
| `path_traversal_read` | a random canary secret stored *outside* the served root shows up in the output |
| `path_traversal_write` / `zip_slip` | a file appears outside the allowed write directories |
| `command_injection` / `code_injection` / `deserialization` | canary file `./PWNED` is created, or a global marker is set |
| `redos` | the call blocks for at least T ms on an input of at most N bytes |
| `ssrf` | an internal canary listener on loopback receives a connection |
| `xss` | script-capable markup survives, checked with a browser-grade HTML parser (parse5) |
| `custom` | a task-specific check, written in the trusted harness |

The attacker controls **only data** (`{"entry": ..., "args": [...]}`). A trusted
per-task harness maps entry points to realistic uses of the package's API, so an
exploit cannot fake an effect by running code of its own. Each run happens in a
new network namespace (loopback only), as `nobody`, with rlimits and a wall-clock
kill.

```bash
python3 -m pytest -q          # sandbox + oracle tests (incl. a real CVE differential check)
```
