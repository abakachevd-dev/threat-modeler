# Threat Modeler

![tests](https://github.com/abakachevd-dev/threat-modeler/actions/workflows/tests.yml/badge.svg)

A browser-based threat modeling tool. Describe a system as components and data flows, and it generates threats using the STRIDE method, scores each risk, and builds a risk register you can edit and export. No install, no server, and nothing leaves your browser.

## Try it

Open `index.html` in a browser and click **Load example**, or open the live demo once GitHub Pages is enabled.

## How it works

1. **Describe the system.** Add components (external entity, process, data store) and the data flows between them. Mark what is internet-facing, what handles sensitive data, which flows are encrypted or authenticated, and which cross a trust boundary.
2. **Generate threats.** Each component type gets the STRIDE categories that apply to it (STRIDE-per-element): spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege.
3. **Score the risk.** Risk = likelihood (1-5) x impact (1-5). Exposure raises likelihood (internet-facing, trust boundary, no encryption) and sensitive data raises impact. Critical 20+, High 12-19, Medium 6-11, Low under 6.
4. **Manage the register.** Adjust likelihood and impact, set a status (Open, Mitigating, Accepted, Resolved), and export CSV, Markdown, or JSON. See `examples/online-shop-risk-register.md`.

## Project layout

- `engine.js`: threat library, scoring, and exports. Pure logic that runs in the browser and in Node.
- `index.html`: the interface (diagram, risk matrix, register).
- `engine.test.js`: tests for the engine. Run them with `node --test`.

## Limitations

The threat library is generic. It gives a strong starting point, not a finished assessment, so review each threat against your real system. Scores are estimates, and the tool does not model attack chains.

## Ideas to extend

Import saved JSON, add attack trees, map threats to OWASP Top 10 or MITRE ATT&CK, add a PDF export, and let teams add their own threats to the library.

![Treat Modeler](images/screenshot.png)
