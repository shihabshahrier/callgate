### Changed

- The test that tears down a deep syntax tree now holds a 50,000-level tree in every field the
  plan takes apart without recursion that a script can make deep: the children of each
  statement, expression and pattern, and each part of a parameter list, a type parameter list,
  a call's arguments and a comprehension. A change that frees one of them by recursion fails
  it (#501).
