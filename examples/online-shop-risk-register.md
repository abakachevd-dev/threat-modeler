# Risk register: Online shop

30 threats: 10 critical, 11 high, 8 medium, 1 low.

| ID | Level | Score | Element | STRIDE | Threat | Mitigation | Status |
|---|---|---|---|---|---|---|---|
| T-004 | Critical | 25 | Web App | Tampering | Input tampering and injection | Validate and encode input, use parameterized queries, add a WAF. | Open |
| T-023 | Critical | 25 | Web App to Orders DB | Information disclosure | Sensitive data sent in cleartext | Enable TLS (or an equivalent) on this flow. | Open |
| T-003 | Critical | 20 | Web App | Spoofing | Spoofed caller or stolen credentials | Authenticate every request, enforce MFA, use short-lived tokens. | Open |
| T-008 | Critical | 20 | Web App | Elevation of privilege | Privilege escalation | Server-side authorization checks, least privilege. | Open |
| T-017 | Critical | 20 | Customer to Web App | Tampering | Tampering in transit | TLS with certificate validation, message signing. | Open |
| T-018 | Critical | 20 | Customer to Web App | Information disclosure | Eavesdropping on the data flow | TLS, minimize sensitive data in transit. | Open |
| T-020 | Critical | 20 | Web App to Orders DB | Tampering | Tampering in transit | TLS with certificate validation, message signing. | Open |
| T-021 | Critical | 20 | Web App to Orders DB | Information disclosure | Eavesdropping on the data flow | TLS, minimize sensitive data in transit. | Open |
| T-024 | Critical | 20 | Web App to Payment Provider | Tampering | Tampering in transit | TLS with certificate validation, message signing. | Open |
| T-025 | Critical | 20 | Web App to Payment Provider | Information disclosure | Eavesdropping on the data flow | TLS, minimize sensitive data in transit. | Open |
| T-006 | High | 16 | Web App | Information disclosure | Information leakage via errors or logs | Generic error messages, scrub secrets from logs. | Open |
| T-007 | High | 16 | Web App | Denial of service | Resource exhaustion | Rate limiting, request size limits, autoscaling. | Open |
| T-013 | High | 16 | Payment Provider | Spoofing | Identity spoofing | Strong authentication (MFA), signed tokens, out-of-band verification. | Open |
| T-011 | High | 15 | Orders DB | Information disclosure | Data breach from storage | Encrypt at rest, restrict network access, manage keys properly. | Open |
| T-001 | High | 12 | Customer | Spoofing | Identity spoofing | Strong authentication (MFA), signed tokens, out-of-band verification. | Open |
| T-005 | High | 12 | Web App | Repudiation | Insufficient audit logging | Centralized, append-only logging of security events. | Open |
| T-019 | High | 12 | Customer to Web App | Denial of service | Flow disruption | Timeouts, retries, redundancy. | Open |
| T-026 | High | 12 | Web App to Payment Provider | Denial of service | Flow disruption | Timeouts, retries, redundancy. | Open |
| T-027 | High | 12 | Admin to Web App | Tampering | Tampering in transit | TLS with certificate validation, message signing. | Open |
| T-028 | High | 12 | Admin to Web App | Information disclosure | Eavesdropping on the data flow | TLS, minimize sensitive data in transit. | Open |
| T-030 | High | 12 | Admin to Web App | Spoofing | Unauthenticated sender | Require mutual authentication or signed requests. | Open |
| T-009 | Medium | 10 | Orders DB | Tampering | Unauthorized data modification | Least-privilege accounts, integrity checks, backups. | Open |
| T-012 | Medium | 10 | Orders DB | Denial of service | Data loss or unavailability | Tested backups, replication, restricted delete rights. | Open |
| T-014 | Medium | 9 | Payment Provider | Repudiation | Repudiation of actions | Tamper-resistant audit logs recording who, what, and when. | Open |
| T-015 | Medium | 9 | Admin | Spoofing | Identity spoofing | Strong authentication (MFA), signed tokens, out-of-band verification. | Open |
| T-010 | Medium | 8 | Orders DB | Repudiation | Untracked data changes | Database audit logging. | Open |
| T-022 | Medium | 8 | Web App to Orders DB | Denial of service | Flow disruption | Timeouts, retries, redundancy. | Open |
| T-002 | Medium | 6 | Customer | Repudiation | Repudiation of actions | Tamper-resistant audit logs recording who, what, and when. | Open |
| T-029 | Medium | 6 | Admin to Web App | Denial of service | Flow disruption | Timeouts, retries, redundancy. | Open |
| T-016 | Low | 4 | Admin | Repudiation | Repudiation of actions | Tamper-resistant audit logs recording who, what, and when. | Open |
