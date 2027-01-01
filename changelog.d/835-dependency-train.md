### Changed

- tokio 1.55.0. When a command's runtime cannot start its worker threads
  (the OS refuses a thread, as under an address-space limit), its build
  now fails with an error instead of a panic: `serve` and `doctor` end
  with status 1 and one line, `cannot start the async runtime`, with the
  OS's reason, where they ended with 101; `tools` and `replay` fail with
  their `cannot start a runtime` error, and `init` writes no lock file
  and says so, where each of them panicked (DX-001, #835).
