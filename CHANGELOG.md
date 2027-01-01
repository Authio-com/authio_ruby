# Changelog

## [0.5.0] — 2027-01-01

### Breaking

- Token verification requires `project_id`. With `project_id` unset (and no `AUTHIO_PROJECT_ID`), `Authio::Client#verify_token` raises `Authio::Error` with code `project_id_required` instead of warning and accepting tokens from any Authio project. Set `AUTHIO_PROJECT_ID` or `config.project_id`. To opt out on purpose, set `config.allow_any_project = true`.
