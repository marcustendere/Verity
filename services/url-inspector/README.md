# VERITY isolated URL inspector (worker)

A tiny HTTP service that performs **live** URL inspection on behalf of the main
app, so the main API process never fetches user-supplied URLs.

**Status:** reference implementation, not deployed. Disabled unless the main
app sets `URL_INSPECTOR_ENDPOINT` and `URL_INSPECTOR_SECRET`.

## Required isolation (do not skip)

- Run in its own container/VM/account with **no access** to internal networks,
  databases, secrets or cloud metadata (block 169.254.169.254 and all RFC 1918,
  loopback, link-local, CGNAT and IPv6 ULA ranges at the network layer).
- No application cookies, auth headers or credentials are ever sent to target sites.
- CPU/memory limits, a request budget and a concurrency cap.
- The code re-validates every redirect and DNS resolution (`inspectUrlLive` in
  `@verity/intelligence`), caps redirects (5), time (5 s/hop) and never reads or
  renders page bodies. Network-layer egress rules close the DNS-rebinding window.

## Run locally (for development only)

```bash
URL_INSPECTOR_SECRET=<16+ random chars> pnpm dlx tsx@4 services/url-inspector/server.ts
```
