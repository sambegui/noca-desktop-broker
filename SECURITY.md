# Security Policy

## Reporting a vulnerability

Please do not open a public issue for a security vulnerability in this
repository. Use GitHub's **private vulnerability reporting** for this repository
(Security → Report a vulnerability), including:

- the affected component and version/commit,
- a concise reproduction or proof-of-concept,
- impact and any suggested mitigation.

This project is an independent downstream reference implementation. It is not
affiliated with or endorsed by NVIDIA Corporation. Security issues in
NVIDIA/NOCA itself should be reported through NVIDIA's own vulnerability
disclosure process for the upstream repository.

## Scope and deployer responsibilities

This repository ships hardening examples, not a managed service. Anyone
deploying it is responsible for:

- replacing all placeholders, scoping tailnet/firewall access to the intended
  cell host, and keeping controller/client tokens and TLS private keys out of
  git, chat, and cell workspaces;
- rotating client tokens and controller verifiers before their configured
  expiry, and re-issuing controller certificates after a VM rebuild;
- keeping `BROKER_ALLOW_MUTATIONS=0` and `BROKER_ENABLE_TERMINAL=0` unless the
  deployment explicitly requires them;
- keeping the guest's bootstrap sudo rule removed before taking the golden
  snapshot, and keeping the host-only CA private key off the guest.

See `docs/TRUST_MODEL.md` and `docs/TRADEOFFS.md` for the trust boundaries and
residual risks.
