### Fixed

- A stdio server's leader process is reaped only after its process group's last signal, so
  its pid, the group's id, cannot go to another process while callgate may still signal the
  group. The stop counts the group's live members (from `/proc` on Linux, libproc on macOS) to
  end its waits early, and always sends the final SIGKILL, so a member the count cannot see
  still ends (#152).
