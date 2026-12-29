# Third-party software

GraftyVul grafts each vulnerability into a copy of one of six target programs.
Their sources are vendored under `benchmarks/repos/<program>/repo`.
Each program keeps its own licence. The Apache-2.0 licence in `LICENSE` does not cover them.

| Program | Upstream | Pinned commit | Licence | Licence file | Changes from upstream |
| --- | --- | --- | --- | --- | --- |
| fastapi-realworld-example-app | https://github.com/adr1enbe4udou1n/fastapi-realworld-example-app | `df1edfee86582121ea94d8c2b635da309a0a1805` | MIT | `benchmarks/repos/fastapi-realworld-example-app/repo/README.md`, section "License" | `app/seed.py`, `tests/conftest.py` and four files in `tests/api/users` changed; `.vscode/` removed |
| express-ts-sqlite | https://github.com/lattexi/express-ts-sqlite | `ec16111dcc5ebd973de08559cf5147b53cad028d` | Apache-2.0 | `benchmarks/repos/express-ts-sqlite/repo/LICENSE` | Comment lines changed in `src/app.ts` and `apidoc-template/src/send_sample_request.js` |
| microservices-go | https://github.com/gbrayhan/microservices-go | `b63ba3de1132c6461359ac70ebbbec64e99bf128` | MIT | `benchmarks/repos/microservices-go/repo/LICENSE` | `src/application/usecases/auth/auth_test.go` removed; seven test files changed |
| huginn | https://github.com/huginn/huginn | `2b1eb20cb657b86ca52378c75fc4176a3815c524` | MIT | `benchmarks/repos/huginn/repo/LICENSE` | None |
| eshop-onweb | https://github.com/dotnet-architecture/eShopOnWeb | `4da8212117e87d808d4bbc7da6286fd2147ce606` | MIT | `benchmarks/repos/eshop-onweb/repo/LICENSE` | Listed in `benchmarks/repos/eshop-onweb/UPSTREAM.md` |
| spring-support-portal | None; written for GraftyVul | None | MIT | `benchmarks/repos/spring-support-portal/repo/LICENSE` | Not applicable |

The Go modules in `go.mod` and the Python packages in `hyperdrive/pyproject.toml` are not vendored.
A build downloads them, and each keeps its own licence.

The example code contexts in `examples/code-contexts` quote source lines, test lines and fix patches from these projects.
Each excerpt keeps the licence of its project. The Apache-2.0 licence in `LICENSE` does not cover them.
The licence file is in the upstream repository at the quoted commit.

| Code context | Upstream | Quoted commit | Licence | Licence file |
| --- | --- | --- | --- | --- |
| `cve-2024-53861.json` | https://github.com/jpadilla/pyjwt | `783f324e5d2155462515ced45718fc164dd04db2` | MIT | `LICENSE` |
| `cve-2024-42353.json` | https://github.com/Pylons/webob | `7bf29f1f9a0e90e1fee3cc4110c1a37d942101f2` | MIT | `docs/license.txt` |
| `cve-2024-51998.json` | https://github.com/dgtlmoon/changedetection.io | `e0abf0b50507a8a3d0c1d8522ab23519b3e4cdf4` | Apache-2.0 | `LICENSE` |
| `cve-2024-22195.json` | https://github.com/pallets/jinja | `d84a1743e4158733222105ff3b9c9d5da108868f` | BSD-3-Clause | `LICENSE.rst` |
| `cve-2022-24065.json` | https://github.com/cookiecutter/cookiecutter | `94036d0324d09cd6a4eb5e2a5707062c1e409cd1` | BSD-3-Clause | `LICENSE` |
