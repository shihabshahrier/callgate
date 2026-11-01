### Changed

- CI no longer runs for draft pull requests or on a nightly schedule; macOS and Windows runs, the packaging build and the fuzz workflow run only when dispatched by hand, and Dependabot checks monthly, so the private repository stays within its Actions quota. The dev box runs the same checks locally.
