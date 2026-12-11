# squatscope

SquatScope watches a brand for lookalike domains. It guesses typos, checks public certificate logs, and looks the names up in DNS and RDAP. Each registered domain gets a score from 0 to 100 with the reasons written out. The next run compares that snapshot with the previous one.

The change it is built to catch is a domain that was parked and then picks up a certificate and mail servers. A certificate makes a site look legitimate. MX means it can send mail. That pair is the usual shape of a phishing domain getting ready to be used.

It does not visit the suspect sites. The only lookups are DNS-over-HTTPS (Cloudflare), RDAP (`rdap.org`) and crt.sh.

## The disk

The older project stored brands and findings in DynamoDB and ran the scan as Lambdas, a queue and a Step Functions workflow. This one keeps the same scan and puts the memory on a single Archil disk: snapshots, diffs, triage reports and notes.

The scan steps run with serverless exec (`disk.exec` in the `archil` Python package). One call per step per run, for every brand and every domain in that step. The disk is mounted at `/mnt/archil` for the call. crt.sh, DNS and RDAP are reached from there. A free sandbox cannot open those hosts. Exec can, and exec is what this uses.

Nothing mounts the disk outside Archil. The command line uses the object API to read and write files, and exec to run the steps. It does not create sandboxes, set a network policy, or request a larger VM. A network policy is rejected on the free plan. A larger VM is too, and it would count as more than one tool call.

The free plan allows 5 disks, up to 10 GB each, 1,000 serverless calls a month, and an hour of sandbox compute that this project does not spend. If the account already has 5 disks and none is named `squatscope`, the tool stops rather than creating another. `seed` and `history` do not use a tool call. A full `run` with a report is four calls (generate, enrich, diff, report).

## Layout

```
brands.json                         brands to watch
candidates/<brand>/<date>.json      names considered for that run
snapshots/<brand>/<date>.json       what the lookups found
diffs/<brand>/<date>.json           today compared with the previous snapshot
reports/<date>.md                   triage write-up
notes/                              notes kept next to the scans
_code/                              a copy of this package, so exec can import it
```

`_code/` is runtime, not history. File listings skip it. Dates are UTC `YYYY-MM-DD`.

A snapshot is the registered domains only. A name that is NXDOMAIN is left out. If DNS fails for a domain that was in yesterday's snapshot, yesterday's row is carried forward and marked `stale`, so a blip does not look like the domain disappeared. RDAP is asked up to three times, and only four of those lookups run at once. A 403 or 404 is not retried. When the date still doesn't come back, `registered_at` is empty and `rdap_error` says why.

The diff records domains that are new, dropped, or changed. The change strings are plain: `gained a certificate`, `gained mail servers`, `now points to a server`, `risk rose from 45 to 90`.

## Triage

After the diff is on the disk, a short tool-calling loop reads it and writes `reports/<date>.md`. The model is any OpenAI-compatible chat endpoint. The prompt includes a short summary of the diffs. The model can still call tools, and those tools read and write the store. On an Archil run the store is the disk, mounted in the exec.

The tools are `list_files`, `read_file` and `write_file`. Writes are only allowed under `reports/` and `notes/`. The report is supposed to defang domains (`acrne[.]com`) so it is safe to forward, and to say so when the files are marked demo.

DeepSeek is the endpoint this was tested with. The key goes in `SQUATSCOPE_LLM_API_KEY`.

```
export SQUATSCOPE_LLM_BASE_URL=https://api.deepseek.com
export SQUATSCOPE_LLM_API_KEY=your-key
export SQUATSCOPE_LLM_MODEL=deepseek-chat
```

GitHub Models is the same three variables (`https://models.github.ai/inference`, a token, and a model name). If the API key is unset and `GITHUB_TOKEN` is set, the token is used and the base URL defaults to GitHub Models. The model name is still required.

An OpenRouter-style endpoint is the same three variables with a different base URL, for example `https://openrouter.ai/api/v1` and a model such as `openrouter/free`.

A slow free model can sit until the exec hits its five-minute limit. The triage step stops after a few minutes and writes a plain summary of the diffs to `reports/<date>.md` instead.

The report step is the only exec that receives those variables. Generate, enrich and diff do not. If they are unset, `squatscope run` still writes the snapshot and the diff and skips the report.

## Run it locally

No Archil account is required. The default backend is a directory.

```
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
python3 -m unittest discover -s tests -t .

squatscope seed
squatscope history acme
```

`seed` writes two days for the brand `acme`. The files are marked `"demo": true`, and `notes/demo.txt` says the same thing. `acrne.com` is parked on the first day. On the second day it has a certificate, MX records and an address, and the score goes from 45 to 90. `acme-login.com` is in both days and does not change. This is made-up history, not a live lookalike.

Files go in `./data`, or `SQUATSCOPE_DATA`, or `--root`.

To watch a brand for real:

```
squatscope brands acmebank
squatscope run --no-report
squatscope history acmebank
squatscope report
```

`run` calls crt.sh, Cloudflare DNS and rdap.org. crt.sh is often slow. A failure is stored on the candidate file and the typo list still runs. At most 80 names per brand are checked. DNS is parallel; RDAP is capped so a slow registration server doesn't push the enrich exec past five minutes.

`report` needs the model variables above. `run` writes a report too, unless you pass `--no-report`.

## Run it on Archil

```
export SQUATSCOPE_BACKEND=archil
export ARCHIL_API_KEY=key-...
export ARCHIL_REGION=us-east-1

squatscope seed
squatscope history acme
squatscope run
```

`ARCHIL_REGION` is the region the exec runs in. `us-east-1`, `us-west-2` and `eu-west-1` are sent to the SDK as `aws-us-east-1`, `aws-us-west-2` and `aws-eu-west-1`. The SDK's own names work too. `ARCHIL_DISK_NAME` defaults to `squatscope`.

`seed` writes the demo files with the object API. `run` copies this package to `_code/` on the disk, then runs generate, enrich, diff and report. The image is `python:3.12-slim`. The first exec with that image waits while Archil prepares it. Later ones reuse it. The VM stays at the default size (2 vCPU, 4096 MiB).

`history` and `brands` only read or write objects. They do not exec.

`.github/workflows/scan.yml` is `workflow_dispatch` only. The daily schedule is commented out so a timer does not spend the monthly calls. Put `ARCHIL_API_KEY` and `ARCHIL_REGION` in repository secrets. Add the three `SQUATSCOPE_LLM_*` secrets if the run should write a report. `ARCHIL_DISK_NAME` can be a repository variable. The workflow runs the unit tests first, then `squatscope run`.

## Environment

| Variable | Purpose |
|---|---|
| `SQUATSCOPE_BACKEND` | `local` (default) or `archil` |
| `SQUATSCOPE_DATA` | directory for the local backend (default `./data`) |
| `ARCHIL_API_KEY` | API key from the Archil console |
| `ARCHIL_REGION` | AWS region the disk and exec live in |
| `ARCHIL_DISK_NAME` | disk name, default `squatscope` |
| `SQUATSCOPE_LLM_BASE_URL` | chat completions base URL, without `/chat/completions` |
| `SQUATSCOPE_LLM_API_KEY` | bearer token for that endpoint |
| `SQUATSCOPE_LLM_MODEL` | model name |
| `GITHUB_TOKEN` | used as the key, and selects GitHub Models, when the API key is unset |

## What is new

This is the holiday-hackathon version of [squatscope](https://github.com/PrethamMuthappa/squatscope). The scan is the old one: the same typo tricks, the same crt.sh search, the same DNS and RDAP checks, the same 0-100 score. The new work is where it runs and what happens after the score.

- One Archil disk replaces DynamoDB. The old `store.py` was the only DynamoDB-specific file. It is now a small interface with a directory backend and a disk backend.
- Lambda, SQS, Step Functions, Cognito, Terraform and the alert email are gone. Each step is one `disk.exec`.
- The day-over-day diff is a file under `diffs/`, not a status column on a row. A certificate that was not there yesterday is a change of its own. The old enricher only used certificate logs as a source of names, and treated mail and DNS as the changes.
- The triage pass reads the diff and the snapshots with disk tools and writes `reports/<date>.md`.
- The same code runs against a local directory, which is what the tests use.

## Not checked against a live disk

There is no Archil key in this checkout, so the disk path is written from the `archil` 0.27.0 SDK and the docs. The tests use a stand-in disk. They check that a run is one exec per step, that the call does not set a network policy or a custom VM size, and that a sixth disk is refused.

Not seen from here:

- a real `disk.exec`, including the `python:3.12-slim` image
- whether `env` on a streamed exec replaces the image environment or is merged into it (the report step sends `PATH` as well as the model key, in case it replaces)
- crt.sh, RDAP, or a model endpoint
- creating a disk, or the 409 the API returns if the name appears between the list and the create
