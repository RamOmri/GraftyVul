# microservices-go — vendored target repo

Source: https://github.com/gbrayhan/microservices-go
Pinned commit: `b63ba3de1132c6461359ac70ebbbec64e99bf128` (2025-07-02)
Licence: MIT, see `repo/LICENSE`
Language/toolchain: Go (see `repo/go.mod`)

## Modifications vs upstream

No application code changed. `src/application/usecases/auth/auth_test.go` is
removed. The email addresses, a password or a comment changed in these seven
test files:

- `Test/integration/steps.go`
- `src/application/usecases/user/user_test.go`
- `src/domain/user/user_test.go`
- `src/infrastructure/repository/psql/user/user_test.go`
- `src/infrastructure/rest/controllers/BindTools_test.go`
- `src/infrastructure/rest/controllers/auth/Auth_test.go`
- `src/infrastructure/rest/controllers/user/User_test.go`
