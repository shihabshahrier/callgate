### Fixed

- A stored script run that is resumed now has the `approval` record of each request a person
  answered in its journal once, before the run's end, however the run ends (APP-006, #427). A run
  whose script diverged before the call that asked, or whose tool was no longer listed, used to
  end with no record of the answer.
