# Providers

cloudexpect checks a cloud against an agreement. The agreement, the rules, and the results
(`PASS / TODO / FAIL / ERROR`, exit codes, `--json`, `--junit`) don't depend on the cloud. Only **reading the
cloud** (and, for AWS, building simple networks) does.

| Provider | Status |
| --- | --- |
| **AWS** | implemented (every capability below) |
| GCP, Linode, DigitalOcean, Cloudflare, … | planned. **Contributions welcome**: this page is the guide |

The maintainers implement AWS only. The architecture leaves room for any provider. A contribution can be
one capability of one provider; it doesn't have to be all of them.

---

## Layers

```
expect.toml ──► agreement (neutral) ──► provider adapter: reads the cloud ──► facts (neutral)
                                                                                  │
                         report ◄── rules (neutral): agreement vs facts ◄─────────┘
```

| Layer | Where | Depends on the cloud? |
| --- | --- | --- |
| Agreement | `config.py`, `schema.py` | no (plus a provider's own extra keys, under its name) |
| **Provider adapter** | `providers/<name>/` | **yes**: the only place that calls a cloud API |
| Facts | `providers/facts.py` | no: plain dataclasses |
| Rules | `checks/` | no: they compare the agreement with facts |
| Results | `result.py` | no |

The rules are what the tests and the mutation suite guard (`dev/mutations.toml`). Because they're written
once, a new provider inherits them: an extra firewall rule is FAIL on any cloud, without new code.

## Capabilities

A provider implements the capabilities it has and declares them. A capability it doesn't have is an
`ERROR` naming the provider and the capability ("dns: not implemented for linode"). It's never a
silent PASS. `cloudexpect providers` lists them all.

| Capability | Agreement | Facts the adapter returns | AWS | GCP | Linode | DigitalOcean | Cloudflare |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `identity` | `[target] account` | who is signed in, which account / project | ✅ | ⬜ | ⬜ | ⬜ | ⬜ |
| `network` | `[network.sites]` | private networks, subnets, internet gateway | ✅ | ⬜ global VPC | ⬜ VPC | ⬜ VPC | n/a |
| `firewall` | `ingress` | inbound rules (protocol, ports, source) | ✅ security groups | ⬜ firewall rules | ⬜ Cloud Firewall | ⬜ Cloud Firewall | ⬜ WAF (later) |
| `peering` | `[network.peering]` | links between networks, routes | ✅ | ⬜ | n/a | n/a | n/a |
| `machines` | `[vms.*]` | machines: image, type, zone, state, health, private IP | ✅ EC2 | ⬜ Compute Engine | ⬜ Linodes | ⬜ Droplets | n/a |
| `probe` | `[vms.*.probe]` | output of the fixed probe script per machine | ✅ SSM | ⬜ OS Login / IAP | ⬜ (SSH, later) | ⬜ (SSH, later) | n/a |
| `lb` | `[lb.*]` | load balancer, listeners, targets and their health | ✅ ELBv2 | ⬜ | ⬜ NodeBalancers | ⬜ | ⬜ Load Balancing |
| `dns` | (planned) | zones, records | ◐ Route 53 private zones | ⬜ Cloud DNS | ⬜ | ⬜ | ⬜ **the main use** |
| `certificates` | (planned) | certificates, days left | (via `http`) | ⬜ | n/a | ⬜ | ⬜ edge certificates |
| `leftovers` | tags | everything carrying the agreement's tags / labels | ✅ tagging API | ⬜ labels | ⬜ tags | ⬜ tags | ⬜ |
| `permissions` | `[permissions.*]` | the policy deployed for an identity | ✅ IAM | ⬜ IAM bindings | n/a | n/a | ⬜ API token scopes |
| `build` (plan / apply / destroy) | network | — | ✅ network only | ⬜ via `export terraform` | — | — | — |

`http` needs no provider: it asks URLs from where it runs.

**Several providers in one agreement** (planned). Cloudflare runs no machines, but often holds the DNS
and certificates in front of machines elsewhere:

```toml
[target.aws]          # network, firewall, machines, lb
account = "111111111111"
tags    = { Project = "demo" }

[target.cloudflare]   # dns, certificates
zone = "example.com"

[dns."www.example.com"]
provider = "cloudflare"
proxied  = true
points_to = "lb.web"   # the load balancer of [lb.web]
```

Today `[target] provider = "aws"` is the only form (and stays valid).

## Writing a provider adapter

1. **Facts, not opinions.** The adapter returns what the cloud says, as the dataclasses in
   `providers/facts.py`: `Machine(id, name, image, type, zone, state, health, private_ip, tags)`,
   `InboundRule(proto, from_port, to_port, source)` and so on. It decides nothing: comparing is the
   rules' job.
2. **Errors as results.** Not signed in → `aws.sign-in`-style `ERROR` with the exact login command.
   Refused → `ERROR` naming the action. Not found → empty facts (the rules make it TODO). Never raise
   out of the adapter for an API error.
3. **Read-only.** Checks never change anything. Building is out of scope for a new provider (hand over
   with `export terraform` instead).
4. **Credentials from the environment or the provider's own config**, never from `expect.toml`, e.g.
   `DIGITALOCEAN_TOKEN`, `LINODE_TOKEN`, `CLOUDFLARE_API_TOKEN`, `gcloud` application-default
   credentials.
5. **An optional dependency:** `pip install 'cloudexpect[digitalocean]'`, as `[aws]` brings boto3. Core
   cloudexpect stays dependency-free.
6. **Neutral names in examples and tests:** documentation ranges for IPs (`192.0.2.0/24`,
   `198.51.100.0/24`, `203.0.113.0/24`), `example.com`, account `111111111111`.

## Tests a provider needs

As for AWS (see [TESTING.md](./TESTING.md)):

- **A stateful fake** of the API calls the adapter makes (`tests/fakes/<provider>.py`), close to the real
  behaviour where it matters: pagination, not-found errors, eventual consistency.
- **The shared rule tests run against it.** Given facts, the rules don't know the provider, so a new
  adapter only has to prove it produces the right facts.
- **The three failure paths:** not signed in, refused (naming the action), not found (TODO).
- **A live round trip** documented in the pull request (what was run, against what, the output). A live
  run is never part of CI.

## Status of the code

The layers above are the target design. Today the AWS adapter and the rules still share modules
(`checks/*.py` call boto3 directly). Separating them, without changing behaviour, is the first step on the
roadmap. Until it's done, a new provider should start by opening an issue to agree on the facts it
needs.
