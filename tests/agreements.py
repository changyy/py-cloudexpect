"""Agreements shared by the tests (neutral placeholders only)."""

AGREEMENT = '''
[agreement]
summary = "one lab site, ping and SSH from inside only"
[target]
account = "111111111111"
tags = { Project = "demo", Env = "lab" }
[network.sites.a]
region = "r-a"
cidr = "10.110.0.0/16"
subnets = 2
ingress = [ { proto = "icmp", from = "@sites" }, { proto = "tcp", port = 22, from = "@sites" } ]
'''

TWO_SITES = AGREEMENT + '''
[network.sites.b]
region = "r-b"
cidr = "10.111.0.0/16"
subnets = 2
ingress = [ { proto = "icmp", from = "@sites" }, { proto = "tcp", port = 22, from = "@sites" } ]

[network.peering]
between = ["a", "b"]
private_zone = "lab.internal"
'''
