## What does this PR do?

<!-- Brief description of the change -->

## Why?

<!-- Motivation: bug fix, feature, refactor, etc. -->

## How to test

<!-- Steps to verify this change works -->

## Checklist

- [ ] Tested on: macOS / Windows / Linux (say which, and what was not tested)
- [ ] `npm test` and `npm run build` in `frontend/`, then `gofmt -l .`, `go vet ./...` and `go test ./...` pass
- [ ] Bindings regenerated with wails3 v3.1.0 (if a bound Go API changed)
- [ ] New UI strings added to all five locales in `frontend/src/i18n/`
- [ ] Relevant code comments added (if non-obvious logic)
