### Security

- On macOS, `callgate serve` re-execs itself once without its `CALLGATE_SECRET_*` variables
  and takes their values over a pipe, so another process of the user cannot read them from
  its exec-time environment (#111). If the re-exec fails, `serve` refuses to start.
