# Security policy

## This project is deliberately vulnerable

XSSForge Lab is an **intentionally insecure teaching target**. Running it exposes
real XSS, WAF-bypass, LFI and blind-XSS sinks. It is only safe when:

- it is bound to loopback (`127.0.0.1`), and
- you own the machine / are authorized to test it.

**Never deploy it on a public interface, shared host, or production network.**
The Flask development server and `php -S` are not hardened web servers. There is
no authentication by design, so anyone who can reach the port can use it.

## Reporting a problem

This is a lab, so "vulnerabilities" are the point. Please still report:

- accidental remote code execution / host escape that is **not** an intended
  challenge (for example the documented LFI → log-poisoning chain),
- secrets or personal data committed to the repository,
- a bug that makes the lab unsafe to run locally.

Open a private security advisory on GitHub, or contact the maintainer through
the repository profile. Do not include working exploit chains against third
parties.

## Supported versions

Only the current `main` branch is maintained.
