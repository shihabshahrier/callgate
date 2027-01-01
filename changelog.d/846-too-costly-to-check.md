### Added

- A call is refused with the new code `arguments_too_costly` when checking its arguments for
  protected paths costs more than one call may. The check counts its own work, so the answer is
  the same on every machine, and ordinary text up to a call's size limit is not refused
  (GAT-002, #846).
