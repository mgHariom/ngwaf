# Next-Generation Web Application Firewall (NG-WAF)

A containerized **Layer 7 Web Application Firewall (WAF)** and reverse proxy built with Python, FastAPI, and libinjection. NG-WAF inspects HTTP requests before they reach an intentionally vulnerable DVWA backend, applies layered detection and rate controls, and records security activity for analysis.

> **Educational security project:** NG-WAF is intended for controlled security testing and learning. It is not a drop-in production WAF and does not replace secure application development, authentication, authorization, or infrastructure-level protections.

## Overview

NG-WAF combines request canonicalization, semantic SQL injection and cross-site scripting analysis, targeted signatures, stateful rate limiting, and backend exposure reduction.

### Key features

- **SQL injection (SQLi) detection** using normalized input and libinjection.
- **Cross-site scripting (XSS) detection** using libinjection's XSS analysis.
- **Multi-pass normalization** for common URL, HTML entity, hexadecimal, and Unicode encoding techniques.
- **Path traversal and command-injection indicators** detected through canonicalization and curated signatures.
- **HTTP Parameter Pollution (HPP) inspection** for repeated parameter values.
- **Redis-backed rate limiting** with strike tracking and temporary IP bans.
- **Origin/Referer validation** for state-changing requests.
- **Reverse proxying** to DVWA without publishing the backend's host port.
- **Response hardening** through security headers and cookie attribute updates.
- **Structured audit events** sent to Elasticsearch for security analysis.

Detection is heuristic. False positives and missed or novel payloads are possible.

## Architecture

```text
                       Client / Host
                            |
                     http://localhost:8080
                            |
                    +-------v--------+
                    |     NG-WAF     |
                    | FastAPI / ASGI|
                    | Request checks|
                    | Detection     |
                    | Reverse proxy |
                    +-------+--------+
                            |
                     Docker bridge
                        secure-net
              ____________|____________
             |            |            |
         +---v---+    +---v---+    +---v-----------+
         | DVWA  |    | Redis |    | Elasticsearch |
         | :80   |    | :6379 |    | :9200         |
         +-------+    +-------+    +---------------+
```

The WAF is the only service publishing a host port (`8080:8000`). DVWA, Redis, and Elasticsearch are reachable by service name from the Compose network and do not publish host ports.

**Network security note:** The current Compose file defines `secure-net` as a regular bridge network; it does not set Docker's `internal: true` option. Backend services are not host-port-published, but the network should be reviewed and hardened before use beyond a local lab.

## Request Processing Pipeline

Accepted requests pass through the following stages:

1. **Client IP resolution** — Uses the socket peer by default; forwarded client IP headers should only be trusted from configured proxy infrastructure.
2. **Rate and ban check** — Checks Redis state and applies sliding-window rate limits, strike tracking, and temporary bans.
3. **Request validation** — Checks allowed methods and request structure and size limits.
4. **Origin validation** — Validates Origin/Referer information for state-changing methods.
5. **Normalization** — Repeatedly decodes URL and HTML entities, handles hex and Unicode escapes, applies Unicode NFKC normalization, removes selected control characters, and inspects duplicate parameters.
6. **Signature inspection** — Checks curated indicators such as command-injection patterns, traversal strings, and webshell indicators.
7. **Semantic inspection** — Uses libinjection to analyze normalized values for SQLi and XSS.
8. **Reverse proxy** — Forwards accepted requests to the configured backend using `httpx`.
9. **Response hardening and audit** — Adds security headers, hardens cookies, and emits audit events.

Blocked requests are not forwarded to the backend.

## Detection Coverage

| Threat / behavior | Detection approach |
|---|---|
| SQL injection (SQLi) | Normalization and libinjection SQL analysis |
| Cross-site scripting (XSS) | Normalization and libinjection XSS analysis |
| Encoding-based evasion | Multi-pass URL, HTML, hexadecimal, and Unicode normalization |
| HTTP Parameter Pollution (HPP) | Inspection of repeated parameter values and joined forms |
| Path traversal / LFI indicators | Detection after canonicalization |
| Command injection indicators | Curated signature checks |
| Webshell / suspicious upload indicators | Signature checks on relevant multipart metadata and text-like content |
| Automated scanning and brute force | Redis rate limiting, strikes, and temporary bans |
| Cross-origin state-changing requests | Origin/Referer validation |

## Technology Stack

| Component | Technology |
|---|---|
| Runtime | Python 3.11+ |
| Web framework / ASGI server | FastAPI, Uvicorn |
| Reverse proxy client | `httpx` |
| SQLi / XSS semantic analysis | libinjection Python bindings |
| Rate limiting and client state | Redis |
| Audit logging and search | Elasticsearch |
| Containerization | Docker, Docker Compose v2 |
| Target application | DVWA |
| Testing | pytest, httpx |

## Getting Started

### Prerequisites

- Git
- Docker Engine
- Docker Compose v2
- Recommended for the full stack: **8 GB RAM minimum**; **16 GB is preferable** when running Elasticsearch with the other containers.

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

Follow the WAF logs:

```bash
docker compose logs -f waf
```

### 4. Access the protected application

Open the following URL in your browser:

```text
http://localhost:8080
```

The WAF forwards accepted requests to DVWA over the Docker network.

### 5. Check WAF health

The WAF container health check uses this internal endpoint:

```text
http://localhost:8000/__waf/health
```

From the host, use the published WAF port:

```bash
curl http://localhost:8080/__waf/health
```

The health endpoint is for service health checks; it is not an administrative dashboard.

## Configuration

The Compose stack configures the WAF through environment variables. The current `docker-compose.yml` defines the following values:

| Variable | Purpose | Compose value |
|---|---|---|
| `BACKEND_URL` | Upstream application URL | `http://dvwa:80` |
| `REDIS_URL` | Redis connection URL | `redis://redis:6379/0` |
| `ELASTICSEARCH_URL` | Elasticsearch connection URL | `http://elasticsearch:9200` |
| `ALLOWED_ORIGINS` | Allowed browser Origin values | `http://localhost:8080,http://127.0.0.1:8080` |
| `RATE_LIMIT_RPS` | Rate-limit threshold parameter | `50` |
| `RATE_LIMIT_WINDOW_SEC` | Sliding-window duration | `60` |
| `STRIKE_THRESHOLD` | Strikes before a ban | `5` |
| `BAN_TTL_SEC` | Temporary ban duration | `600` |

The application configuration also defines these settings:

| Variable | Purpose |
|---|---|
| `TRUSTED_PROXIES` | Trusted proxy CIDRs for forwarded client IP handling |
| `MAX_BODY_BYTES` | Maximum request body size |
| `MAX_HEADER_BYTES` | Maximum aggregate header size |
| `MAX_URL_LEN` | Maximum URL length |
| `MAX_DECODE_PASSES` | Maximum normalization passes |
| `PARAM_ALLOWLIST` | Per-parameter inspection exemptions |

Review `docker-compose.yml`, `waf/`, and the project's configuration before changing deployment behavior.

> **Important:** Do not trust `X-Forwarded-For` from arbitrary clients. Configure `TRUSTED_PROXIES` only for proxy infrastructure you control.

## Testing

Run the project's tests from the repository root:

```bash
pytest
```

To run tests in a local Python environment, create and activate a virtual environment.

```bash
python -m venv .venv
```

**Linux / macOS**

```bash
source .venv/bin/activate
```

**Windows PowerShell**

```powershell
.venv\Scripts\Activate.ps1
```

Install the WAF dependencies:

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

### Core modules

| Module | Responsibility |
|---|---|
| `waf/main.py` | ASGI application and request pipeline orchestration |
| `waf/proxy.py` | Upstream forwarding and response hardening |
| `waf/rate_limiter.py` | Redis-backed rate limiting, strikes, and bans |
| `waf/logger.py` | Structured security event logging |
| `waf/config.py` | Environment-based configuration |
| `waf/detection/normalizer.py` | Canonicalization and request input preparation |
| `waf/detection/semantic.py` | libinjection-based SQLi/XSS analysis |
| `waf/detection/signatures.py` | Curated signature checks |
| `tests/` | Automated test suite |

## Limitations and Security Considerations

- Native TLS termination is not provided. Terminate HTTPS at a properly configured ingress or reverse proxy.
- Hardware-level or distributed Layer 3/4 DDoS mitigation is outside the project's scope.
- Detection depends on normalization, signatures, and libinjection; false positives and bypasses are possible.
- IP-based rate limiting can affect users sharing a public IP and may not stop distributed attacks.
- Origin/Referer checks do not replace application-level CSRF tokens.
- NG-WAF does not replace secure coding, authentication, authorization, input validation, or backend patching.
- DVWA is intentionally vulnerable and must remain isolated.
- Elasticsearch security settings in the local Compose stack are intended for development. Do not expose this configuration to untrusted networks.
- Review and harden the Docker network configuration before using the stack outside a local lab.

## Future Improvements

Potential areas for further development include:

- Response-body inspection and data-leak detection.
- Anomaly scoring across multiple weak signals.
- Hot-reloadable security rules.
- Prometheus metrics and a security analytics dashboard.
- TLS termination and mutual TLS between internal services.
- Expanded benign and adversarial regression datasets.

## Project Team

Developed as a B.Sc. Computer Science (Cyber Security) micro project at **REVA University**.

- Hariom M G
- Shubha Shree M
- I Ritish
- Thanushree S

**Project guide:** Prof. Jesla Joseph

## Repository

[GitHub — mgHariom/ngwaf](https://github.com/mgHariom/ngwaf)

## License

A license file was not confirmed in the repository during README preparation. Check the repository's `LICENSE` file or add an appropriate license before redistributing the project.
