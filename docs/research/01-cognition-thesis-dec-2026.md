# Cognition's December 2026 thesis (research brief)

Compiled 2026-12-09 from primary sources (links at the bottom). Items marked
UNVERIFIED rest on secondary reporting.

## The rounds

| date | amount | valuation | leads | run-rate revenue |
|---|---|---|---|---|
| 2026-05-27 (Series D) | >$1B | $26B post ($25B pre) | Lux, General Catalyst, 8VC | $492M |
| 2026-09-08 (Series E) | >$2B | $48B | a16z, Accel (with Founders Fund, General Catalyst, Avenir) | ~$900M |
| 2026-12-03 | >$3B | $78B post | Founders Fund, General Catalyst, Lightspeed, Khosla, Avenir | >$1.4B |

## The two stated priorities of the $78B round ([cognition-at-78b])

1. **"AI that acts as a team of coworkers.** Agents are now capable enough to work
   with you as a team of coworkers, not just as an assistant you hand individual
   tasks to." The product form is Devin Bots (Nov 17): persistent agents that "own
   your goals and lead teams of Devins".
2. **"The urgent need to secure the world's software.** Models have become
   extraordinarily capable at finding vulnerabilities, and attackers know it… We
   are rapidly building out our capabilities and team in this area." About 20% of
   Devin sessions already involve security work.

## How Cognition builds agent teams today

- *Managed Devins* (Mar 2026): a coordinator Devin spawns child Devins in
  isolated VMs and reads their full logs ([manage]).
- Walden Yan, "multi-agents working" ([multi-agents-working]): the
  architecture is **"map-reduce-and-manage"**, where **"writes stay
  single-threaded"**. The manager coordinates its children "through an internal
  MCP". "Unstructured swarms" are "mostly a distraction".
- **The stated open problems are all about communication:**
  > "The open problems are all communication problems. How does a weaker model
  > learn when to escalate? How does a child agent surface a discovery that
  > should change its siblings' work? How do you transfer context between agents
  > without drowning the receiver?"

## Cognition's security stack

- *Devin Security Swarm* (Jul 2026): finds exploitable flaws, confirms them in
  sandboxes and proposes patches. Recall on their own 50-advisory benchmark:
  Devin 72%, Claude Security 68%, Codex Security 48%, Cursor 26%.
- *Devin Security 2.0* (Oct 26): managed deep scans with Claude Mythos and other
  frontier cyber models, using "Agentic MapReduce" (plan, shard, map, reduce,
  verify). A "living threat model" re-ranks findings. It also opens fix PRs in
  parallel, each tested on its own VM.
- SWE-2.1 scores 80% on ExploitBench. A variant with looser safeguards, "SWE-2.1
  Cyber", runs inside Devin Security. Cognition acquired Corridor (Alex Stamos is
  CSO). *Devin Red Teaming* reached general availability on Dec 7.

## What this implies for outside research

Cognition is betting on (a) teams of agents and (b) security, and says the
unsolved part of (a) is **communication between agents**. Security is the one
domain where much of what an agent learns can be made **executable and
machine-checkable**: an exploit either has its effect or it does not. That makes
security the natural testbed for asking which messages agents should exchange.

[cognition-at-78b]: https://cognition.com/blog/cognition-at-78b
[manage]: https://cognition.com/blog/devin-can-now-manage-devins
[multi-agents-working]: https://cognition.com/blog/multi-agents-working
Other sources: https://cognition.com/blog/series-e, https://cognition.com/blog/series-d,
https://devin.ai/blog/introducing-devin-bots, https://devin.ai/blog/devin-security-2,
https://cognition.com/blog/introducing-devin-security-swarm, https://cognition.com/blog/swe-2-1,
https://devin.ai/blog/red-teaming, https://cognition.com/blog/corridor-joining-cognition,
https://techcrunch.com/2026/12/03/cognition-reaches-78b-valuation-just-3-months-after-hitting-48b/,
https://fortune.com/2026/11/17/exclusive-cognition-bets-on-devin-bots-coding-agents-in-challenge-to-anthropics-duet-and-openais-dots/
