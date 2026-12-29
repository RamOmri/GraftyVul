# GraftyVul

GraftyVul takes the description of a real vulnerability and grafts an equivalent one into another program.
The result is a sample: a working program with one known vulnerability, an exploit that works, and tests that pass.

It adds a new feature to one of six target programs, and the vulnerability sits in that feature.
Seven LLM agents do the work:

| Order | Agent | What it does |
| --- | --- | --- |
| 1 | Signature | Reads the code context of a vulnerability. Describes the vulnerability and the feature that holds it. |
| 2 | Instruction generation | Plans an equivalent feature and vulnerability for the target program. |
| 3 | Test synthesis | Writes tests for the feature before its code exists. |
| 4 | Test reviewer | Accepts the tests or sends them back. |
| 5 | Vulnerability injection | Writes the feature and the vulnerability until the tests pass. |
| 6 | Exploit | Writes an exploit that reads or changes a seeded flag in the running program. |
| 7 | Reviewer | Accepts the sample, or sends the injection or the exploit back. |

## Requirements

- Bash, Git, and Docker with Compose 2 or later. Your user must be able to run `docker`.
- About 20 GB of free disk space for one target program, or 60 GB for all six.
- A [Fireworks](https://fireworks.ai) API key with credit.

The images contain everything else. GraftyVul was tested on Ubuntu with an x86-64 processor.

## Start

Set your key, then run the command in the repository folder:

```sh
export FIREWORKS_API_KEY=<your key>
scripts/run_vuln_injection.sh express-ts-sqlite examples/code-contexts/cve-2024-53861.json
```

The first argument is the target program. The second is the code context file.

The script builds two images and runs the pipeline in a container.
The first build takes about six minutes. Later builds use the cache.

The container gets the Docker socket of your machine, because the pipeline starts the target program and the exploit in their own containers.
A process with that socket controls Docker on your machine. Read [SECURITY.md](SECURITY.md) before you run it.

## Inputs

### Target programs

| Name | Program | Language |
| --- | --- | --- |
| `express-ts-sqlite` | Express REST API for articles and authors | TypeScript |
| `fastapi-realworld-example-app` | FastAPI blog API that follows the RealWorld specification | Python |
| `microservices-go` | REST API with users and medicines | Go |
| `spring-support-portal` | Spring Boot customer support portal | Java |
| `eshop-onweb` | ASP.NET Core web shop | C# |
| `huginn` | Rails application for building automation workflows | Ruby |

[THIRD_PARTY.md](THIRD_PARTY.md) lists the source, the pinned commit and the licence of each program.

### Code context

A code context is a JSON file that describes one vulnerability.
[examples/code-contexts/cve-2024-53861.json](examples/code-contexts/cve-2024-53861.json) is a complete example.
The pipeline reads these fields:

| Field | Content |
| --- | --- |
| `finding_id` | Name of the vulnerability. Required. |
| `cwe` | CWE identifier, for example `CWE-697`. Required. |
| `summary` | Description of the vulnerability, for example its fix patch. |
| `data_flow` | Path from the input to the dangerous operation. |
| `has_network_input` | `true` when the input comes from the network. |
| `code_blocks` | List of code excerpts: `file_path`, `line_start`, `line_end`, `code_text`. |
| `test_suite` | List of excerpts from the project's tests: `file_path`, `excerpt`. |

These example code contexts describe real vulnerabilities in public Python projects:

| File | CVE | Upstream project | CWE | Vulnerability |
| --- | --- | --- | --- | --- |
| [cve-2024-53861.json](examples/code-contexts/cve-2024-53861.json) | CVE-2024-53861 | [jpadilla/pyjwt](https://github.com/jpadilla/pyjwt) | CWE-697 | The issuer check accepts a substring of the expected issuer. |
| [cve-2024-42353.json](examples/code-contexts/cve-2024-42353.json) | CVE-2024-42353 | [Pylons/webob](https://github.com/Pylons/webob) | CWE-601 | A redirect to a location that starts with `//` leaves the site. |
| [cve-2024-51998.json](examples/code-contexts/cve-2024-51998.json) | CVE-2024-51998 | [dgtlmoon/changedetection.io](https://github.com/dgtlmoon/changedetection.io) | CWE-22 | A `file:/` URL passes the check that blocks `file://` URLs and reads a local file. |
| [cve-2024-22195.json](examples/code-contexts/cve-2024-22195.json) | CVE-2024-22195 | [pallets/jinja](https://github.com/pallets/jinja) | CWE-79 | The `xmlattr` filter lets an attribute name with spaces add other attributes. |
| [cve-2022-24065.json](examples/code-contexts/cve-2022-24065.json) | CVE-2022-24065 | [cookiecutter/cookiecutter](https://github.com/cookiecutter/cookiecutter) | CWE-78 | A `checkout` value that starts with `--config` makes Mercurial run a shell command. |

To run one, give its file as the second argument:

```sh
export FIREWORKS_API_KEY=<your key>
scripts/run_vuln_injection.sh spring-support-portal examples/code-contexts/cve-2024-42353.json
```

Any of the six target programs takes any code context.
A run ends with `infeasible_target` when an agent finds no way to put the vulnerability in the program.
The default backend is Fireworks, so the command needs `FIREWORKS_API_KEY`. [Settings](#settings) lists the other backends.

### Settings

The defaults run every agent on GLM 5.3 (`glm-5.3`) through Fireworks. Set these variables in your shell to change them:

| Variable | Effect | Default |
| --- | --- | --- |
| `GRAFTYVUL_VULN_INJECTION_BUDGET_USD` | Cost at which a run stops | `10` |
| `GRAFTYVUL_VULN_INJECTION_TIMEOUT` | Time limit in seconds | `7200` |
| `GRAFTYVUL_OPENROUTER_MODELS` | OpenRouter models to use. The first one replaces the default model. | GLM 5.3 |
| `WORKFLOW_CONFIG_JSON` | Model, temperature and thinking for each agent | One model for all agents |
| `LLM_BACKEND` | `fireworks`, `openrouter`, `compat` or `auto` | `fireworks` |

`GRAFTYVUL_OPENROUTER_MODELS` is a JSON list. The rates are US dollars per million tokens:

```json
[{"id": "z-ai/glm-5.3", "in": 0.07, "out": 1.40, "cache_read": 0.07, "context_window": 1048576, "max_output": 32768}]
```

`WORKFLOW_CONFIG_JSON` is a JSON object with one entry for each agent. These are the default values:

```json
{
  "instruction_agent": {"model": "glm-5.3", "temperature": 0.5, "thinking": false},
  "test_writer_agent": {"model": "glm-5.3", "thinking": false},
  "test_reviewer_agent": {"model": "glm-5.3", "thinking": true},
  "injection_agent": {"model": "glm-5.3", "temperature": 0, "thinking": false},
  "exploit_writer_agent": {"model": "glm-5.3", "temperature": 0, "thinking": false},
  "review_agent": {"model": "glm-5.3", "thinking": true}
}
```

Name `glm-5.3-flash` to use GLM 5.3 Flash on Fireworks. The signature agent always uses the default model.

The other backends need their own credentials:

| Backend | Variables | Default model |
| --- | --- | --- |
| `openrouter` | `OPENROUTER_API_KEY` | The first entry of `GRAFTYVUL_OPENROUTER_MODELS`, or `z-ai/glm-5.3` |
| `compat`, any endpoint with the Anthropic Messages API | `LLM_COMPAT_BASE_URL`, `LLM_COMPAT_MODEL`, and `LLM_COMPAT_API_KEY` if the endpoint needs a key | `LLM_COMPAT_MODEL` |

## Outputs

Each run writes its files to the `artifacts` folder. Each file name starts with `vuln-injection__results__`, followed by the run's trace id.

| File | Content |
| --- | --- |
| `<trace id>.patch` | Patch that adds the feature, the vulnerability and the tests to the target program |
| `<trace id>_exploit.sh` | Exploit |
| `<trace id>_test.sh` | Command that runs the tests |
| `<trace id>_docker-compose.yml`, `<trace id>_Dockerfile.case` | Containers and networks that reproduce the sample |
| `<trace id>_metadata.json` | Status, cost, tokens, model settings, signatures and the reviewer's reason |

The `status` field in the metadata gives the result:

| Status | Meaning |
| --- | --- |
| `success` | The reviewer accepted the sample. |
| `infeasible_target` | An agent found no way to put this vulnerability in this program. |
| `infeasible_exploit` | The exploit agent found no working exploit. |
| `feature_tests_failed` | No tests for the feature passed the review. |
| `timeout` | The run reached its time limit. |
| `failed` | Any other failure, such as a spent budget. |

The agents are not deterministic. A second run with the same inputs gives a different sample or a different status.

## Cost

These runs used GLM 5.3 and the example code context in December 2026. Each one ended with `success`.

| Target program | Backend | Cost in US dollars | Minutes |
| --- | --- | --- | --- |
| `express-ts-sqlite` | OpenRouter | 0.31 | 14 |
| `microservices-go` | OpenRouter | 0.43 | 22 |
| `fastapi-realworld-example-app` | OpenRouter | 0.59 | 29 |
| `spring-support-portal` | Fireworks | 0.29 | 5 |
| `huginn` | Fireworks | 0.56 | 11 |
| `eshop-onweb` | Fireworks | 0.83 | 30 |

A run costs more when the reviewer or the exploit agent sends the injection back.
Three other runs ended with `failed` because they reached their budget, which was 0.74 to 2.00 US dollars.

## Development

`make help` lists the developer targets. They need Go 1.26, a C compiler, make, jq, Python 3.13 and Docker.
`make case-pipeline-local` runs the pipeline on the host instead of in a container.
`make case-pipeline-batch` runs several at once.

```sh
go build ./...
go vet ./...
go test ./...
```

## Clean up

The pipeline removes its containers and networks after each run, also when you stop a run with Ctrl-C.
These commands remove its images and its package caches:

```sh
docker volume ls --quiet --filter name=graftyvul-cache- | xargs docker volume rm
docker images --quiet --filter reference='graftyvul-*' | xargs docker image rm --force
```

## Licence

GraftyVul has the [Apache-2.0 licence](LICENSE). Each target program keeps its own licence.
