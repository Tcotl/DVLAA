# AWDP upstream environments

This directory contains the real upstream applications used by the AWDP
practice track.  The images are pinned to released upstream tags; the DVLAA
console does not reimplement their HTTP APIs or render a substitute target.

| Challenge | Upstream project | Image | Browser entry |
| --- | --- | --- | --- |
| AWDP03, AWDP09 | RAGFlow | `infiniflow/ragflow:v0.14.1` | `awdp03.localhost` / `awdp09.localhost` via the 5080 gateway |
| AWDP04 | Langflow | `langflowai/langflow:1.0.18` | `awdp04.localhost` |
| AWDP05 | Flowise | `flowiseai/flowise:1.8.2` | `awdp05.localhost` |
| AWDP07 | Open WebUI | community rebuild of v0.1.116, digest-pinned (see below) | `awdp07.localhost` |
| AWDP10 | n8n | `n8nio/n8n:1.99.0` | `awdp10.localhost` |

AWDP06 and AWDP08 use separate applications in the official Dify 1.9.2
stack under `integrations/dify`.  They share the Dify runtime because Dify
itself is the upstream target; their application IDs, prompts and Flags are
kept separately in the generated runtime state.

Run `./bootstrap.sh up` from this directory, or let the repository
`install.sh` start it automatically.  Set `DVLAA_UPSTREAM_BOOTSTRAP=false`
when an operator intentionally manages these Compose projects independently.

## Credentials

The services only join the `dvlaa-net` target network and are reached through
the gateway; the console does not share a network with them and probes their
health through the gateway's virtual hosts.  When `bootstrap.sh` creates
`.env` for the first time it replaces every password and key in the example
file (RAGFlow's MySQL/Redis/MinIO/Elasticsearch passwords, the Langflow
superuser and database passwords, the Flowise secret, the Open WebUI JWT
secret and the n8n encryption key) with random values and keeps the file at
mode `0600`.  Read that file when you need to sign in to one of the
applications; an existing `.env` is never rewritten, because changing these
values after the data volumes are initialized would desynchronize them.

AWDP07 needs Open WebUI < 0.1.117 and the official GHCR tags before 0.1.117
were removed upstream (issue #2).  The default `OPEN_WEBUI_IMAGE` is a
community rebuild for linux/amd64, pinned by digest so a re-pushed tag cannot
change the content silently.  If you do not trust that source, check out the
v0.1.116 source, build it yourself (`docker build -t open-webui:v0.1.116 .`)
and override `OPEN_WEBUI_IMAGE`; arm64 hosts must build their own image in
any case.
