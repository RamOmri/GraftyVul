# Security

GraftyVul synthesises vulnerable programs with working exploits.

## What the exploits target

- GraftyVul grafts one vulnerability into a copy of one of the six target programs in `benchmarks/repos`.
- The vulnerability sits in a new feature that exists only in that copy.
- Each exploit retrieves or modifies a seeded flag through that feature.
- The exploits do not apply to the upstream target programs or to deployed software.

## Running GraftyVul

- Run it against the local target-program images that `scripts/run_vuln_injection.sh` or `make target-repo-local` builds.
- `scripts/run_vuln_injection.sh` gives the pipeline's container the Docker socket of the host. A process with that socket controls Docker on the host. The pipeline runs code that the agents write, so run it on a machine that holds nothing you need to protect.
- Each run starts the target program in Docker containers on networks for that run.
- The attacker and internal networks are Docker internal networks, with no route out of the host.
- With `offline=1`, the DMZ network is an internal network too, and the run refuses settings that reach the network.
- Do not expose a generated sample or its containers on a network that other hosts can reach.
