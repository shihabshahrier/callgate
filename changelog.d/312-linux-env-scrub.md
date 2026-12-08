### Security

- On Linux, `env`-backend secrets no longer stay in callgate's exec-time environment, where
  any process of the same user, a downstream server included, could read them from
  `/proc/<pid>/environ` (#312). `serve`, `doctor` and `tools`, the commands that start
  servers, now re-exec themselves without their `CALLGATE_SECRET_*` variables on every unix,
  as `serve` did on macOS (#111), take the values over a pipe they close after reading, and
  on Linux refuse to start if `/proc/self/environ` still names one. `doctor`'s secrets check
  reports it (`details.environment`).
