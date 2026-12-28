### Changed

- `callgate-journal`'s `test-hooks` feature, which only tests build, has one more checkpoint
  stage, `task_late`: while a test holds it, the checkpoint task counts a reader's last event as
  younger than `TASK_LATE`, and the test's release stands for that wait. Two JRN-001 tests use it
  in place of a timed wait, so they no longer fail on a loaded machine. Builds without
  `test-hooks` are unchanged (#460, #461).
