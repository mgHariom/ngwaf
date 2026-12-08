# Next-Generation Web Application Firewall (NG-WAF)

A containerized Layer 7 Web Application Firewall (WAF) and reverse proxy built with Python, FastAPI, and libinjection. NG-WAF inspects HTTP requests before they reach a deliberately vulnerable DVWA backend, applies layered detection and rate controls, and records blocked activity for security analysis.

> **Educational security project:** Designed for controlled security testing and learning. It is not a drop-in production WAF and does not replace secure application development, authentication, authorization, or infrastructure-level protections.

## Overview

Traditional WAF deployments often rely heavily on static pattern matching. NG-WAF uses a layered request-inspection pipeline that combines canonicalization, semantic SQL injection and XSS analysis, targeted signatures, stateful rate limiting, and backend network exposure reduction.

The project is designed to:

- Detect SQL injection (SQLi) and cross-site scripting (XSS) patterns using libinjection.
- Normalize common encoding and obfuscation techniques before inspection.
- Identify path traversal and command-injection indicators.
- Apply Redis-backed sliding-window rate limiting, strike tracking, and temporary bans.
- Validate Origin/Referer information for state-changing requests.
- Proxy accepted requests to DVWA without exposing the backend's host port.
- Harden response headers and cookie attributes.
- Send structured, ECS-aligned security events to Elasticsearch.

## Architecture

```text
                    Client / Host
                         |
                   http://localhost:8080
                         |
                 +-------v--------+
                 |      NG-WAF    |
                 | FastAPI / ASGI |
                 | Request checks |
                 | Detection      |
                 | Reverse proxy  |
                 +-------+--------+
                         |
                 Docker bridge network
                     secure-net
             __________|___________
            |          |           |
        +---v---+  +---v---+  +----v-----------+
        | DVWA  |  | Redis |  | Elasticsearch  |
        | :80   |  | :6379 |  | :9200          |
        +-------+  +-------+  +----------------+
```

Only the WAF publishes a host port (`8080:8000`). DVWA, Redis, and Elasticsearch are reachable by service name from within the Docker network and do not publish ports to the host.

The Compose file currently defines `secure-net` as a bridge network. Review and harden the network configuration before using this stack outside a local lab.

## Request Processing

The WAF processes incoming requests through a staged pipeline:

1. **Client IP resolution** — Uses the socket peer by default; proxy headers should only be trusted from configured proxy infrastructure.
2. **Rate and ban check** — Checks Redis state and applies sliding-window limits and strike-based bans.
3. **Request validation** — Enforces allowed methods and request size/shape limits.
4. **Origin validation** — Checks Origin/Referer for state-changing methods.
5. **Normalization** — Repeatedly decodes URL and HTML entities, handles hex/Unicode escapes, applies Unicode NFKC normalization, removes control characters, and inspects duplicate parameters.
6. **Signature inspection** — Checks a curated set of indicators such as command-injection patterns, traversal strings, and webshell indicators.
7. **Semantic inspection** — Uses libinjection to analyze normalized values for SQLi and XSS.
8. **Reverse proxy** — Forwards accepted requests to the configured backend using `httpx`.
9. **Response hardening and audit** — Adds security headers, hardens cookies, and emits audit events.

Blocked requests are not forwarded to the backend.

## Detection Coverage

| Threat / behavior | Detection approach |
|---|---|
| SQL injection (SQLi) | Normalization and libinjection SQL analysis |
| Cross-site scripting (XSS) | Normalization and libinjection XSS analysis |
| Encoding-based evasion | Multi-pass URL, HTML, hex, and Unicode normalization |
| HTTP Parameter Pollution (HPP) | Inspection of repeated parameter values and joined forms |
| Path traversal / LFI indicators | Detection after canonicalization |
| Command injection indicators | Curated signature checks |
| Webshell / suspicious upload indicators | Signature checks on relevant multipart metadata and text-like content |
| Automated scanning and brute force | Redis rate limiting, strikes, and temporary bans |
| Cross-origin state-changing requests | Origin/Referer validation |

Detection is heuristic and may produce false positives or miss novel payloads. It should be evaluated against both malicious and benign test cases.

## Technology Stack

| Component | Technology |
|---|---|
| Runtime | Python 3.11+ |
| Web framework / ASGI server | FastAPI, Uvicorn |
| Reverse proxy client | `httpx` |
| SQLi / XSS semantic analysis | libinjection Python bindings |
| Rate limiting and client state | Redis |
| Audit logging and search | Elasticsearch |
| Containerization | Docker, Docker Compose |
| Target application | DVWA |
| Testing | pytest, httpx |

## Getting Started

### Prerequisites

- Docker Engine
- Docker Compose v2
- Git
- Recommended for the full stack: 8 GB RAM minimum; 16 GB is preferable when running Elasticsearch alongside the other containers.

### 1. Clone the repository

```bash
git clone https://github.com/mgHariom/ngwaf.git
cd ngwaf
```

### 2. Build and start the stack

```bash
docker compose up --build -d
```

This builds the WAF image and starts the WAF, DVWA, Redis, and Elasticsearch services.

### 3. Check service status

```bash
docker compose ps
```

View logs:

```bash
docker compose logs -f waf
```

### 4. Access the protected application

Open:

```text
http://localhost:8080
```

The WAF forwards accepted requests to DVWA inside the Docker network.

### 5. Check WAF health

The container health check uses the internal endpoint:

```text
http://localhost:8000/__waf/health
```

From the host, you can check it through the published WAF port:

```bash
curl http://localhost:8080/__waf/health
```

The health endpoint is intended for service health checks and is not a user dashboard.

## Configuration

The Compose stack configures the WAF using environment variables. The following settings are defined in the project architecture and Compose configuration:

| Variable | Purpose |
|---|---|
| `BACKEND_URL` | Upstream application URL; Compose uses `http://dvwa:80` |
| `REDIS_URL` | Redis connection URL |
| `ELASTICSEARCH_URL` | Elasticsearch connection URL |
| `ALLOWED_ORIGINS` | Allowed Origin values for browser requests |
| `RATE_LIMIT_RPS` | Rate-limit threshold parameter |
| `RATE_LIMIT_WINDOW_SEC` | Sliding-window duration |
| `STRIKE_THRESHOLD` | Number of strikes before a ban |
| `BAN_TTL_SEC` | Duration of a temporary ban |
| `TRUSTED_PROXIES` | Trusted proxy CIDRs for forwarded client IP handling |
| `MAX_BODY_BYTES` | Maximum request body size |
| `MAX_HEADER_BYTES` | Maximum aggregate header size |
| `MAX_URL_LEN` | Maximum URL length |
| `MAX_DECODE_PASSES` | Maximum normalization passes |
| `PARAM_ALLOWLIST` | Per-parameter inspection exemptions |

The Compose file provides example values for the rate limit, strike threshold, ban duration, and allowed origin. Review the configuration in `docker-compose.yml` and `waf/` before changing deployment behavior.

**Important:** Do not trust `X-Forwarded-For` from arbitrary clients. Configure `TRUSTED_PROXIES` only for proxy infrastructure you control.

## Testing

Run the project's test suite from the repository root:

```bash
pytest
```

If dependencies are not installed in your local environment, create a virtual environment and install the WAF requirements:

```bash
python -m venv .venv
```

Activate it:

**Linux / macOS**
```bash
source .venv/bin/activate
```

**Windows PowerShell**
```powershell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r waf/requirements.txt
```

Then run:

```bash
pytest
```

Use only the included test environment or systems you own or have explicit permission to test. Do not send attack payloads to public websites or third-party services without authorization.

## Project Structure

```text
ngwaf/
├── docker-compose.yml
├── architecture.md.txt
├── waf/
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── main.py
│   ├── proxy.py
│   ├── rate_limiter.py
│   ├── logger.py
│   ├── config.py
│   └── detection/
│       ├── normalizer.py
│       ├── semantic.py
│       └── signatures.py
└── tests/
```

The WAF modules are organized by responsibility:

- `main.py` — ASGI application and request pipeline orchestration.
- `proxy.py` — Upstream forwarding and response hardening.
- `rate_limiter.py` — Redis-backed rate limiting, strikes, and bans.
- `logger.py` — Structured security event logging.
- `config.py` — Environment-based configuration.
- `detection/normalizer.py` — Canonicalization and request input preparation.
- `detection/semantic.py` — libinjection-based SQLi/XSS analysis.
- `detection/signatures.py` — Curated signature checks.

## Limitations

NG-WAF is a learning and testing project with the following limitations:

- It does not provide native TLS termination. Terminate HTTPS at a properly configured ingress or reverse proxy.
- It does not provide hardware-level or distributed L3/L4 DDoS mitigation.
- Detection depends on normalization, signatures, and libinjection; false positives and bypasses are possible.
- IP-based rate limiting can affect users sharing a public IP and may not stop distributed attacks.
- Origin/Referer checks are not a replacement for application-level CSRF tokens.
- It does not replace secure coding, authentication, authorization, input validation, or backend patching.
- The included DVWA target is intentionally vulnerable and must remain isolated.
- Elasticsearch security settings in the local Compose stack are intended for development; do not expose this configuration to untrusted networks.

## Future Improvements

Potential areas for further development include:

- Response-body inspection and data-leak detection.
- Anomaly scoring across multiple weak signals.
- Hot-reloadable security rules.
- Prometheus metrics and a security analytics dashboard.
- TLS termination and mutual TLS between internal services.
- Expanded benign and adversarial regression datasets.

## Project Team

Developed as a B.Sc. Computer Science (Cyber Security) micro project at REVA University.

- Hariom M G
- Shubha Shree M
- I Ritish
- Thanushree S

Project guide: Prof. Jesla Joseph

## Repository

[GitHub: mgHariom/ngwaf](https://github.com/mgHariom/ngwaf)

## License

A license file was not confirmed in the repository during README preparation. Check the repository's `LICENSE` file or add an appropriate license before redistributing the project.
