### Fixed

- A plan whose client approved it by a `requestState` retry to the same `serve` runs under its
  approval there, whatever the order of the retry's store and the plan's wait (APP-005, #851).
  Before, a wait that read the stored answer before the retry marked it as taken here ended as
  answered elsewhere, and the script did not run under the plan. The retry's store is announced
  to the wait before it starts, the wait keeps its registration while the store is in flight
  (for `suspending_wait` at most), and the store and its end run in a task of their own, so an
  answer whose retry is dropped in the middle of its store is stored all the same. An answer
  another `serve` stored still ends the wait as elsewhere, and the retry there runs the plan.
