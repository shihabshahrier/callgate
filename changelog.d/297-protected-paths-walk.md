### Fixed

- The protected paths' directory rule also resolves each reading one step at a time as one
  path, so a path is refused behind any character, with the same character inside a folder
  name that a later `..` takes off: `--path=/p/a,b/../state`, `src=/p/a,b/../state;dst=x/..`
  and `rm<U+001C>/p/n/../state` are refused from any working directory, and from inside a
  protected directory every relative reading is. A name that only begins like a protected
  directory (`/p/state-old`, `/p/state@x`, or one with a combining mark or the joiner
  U+200C or U+200D after it) stays free; a name after `@`, or next to `+` or to punctuation
  other than `.`, `-`, `_`, `~` and `\` (`$state`, `user@state`, `/p/state+x`), is now refused.
  With the home inside a protected directory, the home itself is refused, as in `ls ~&`
  (#297).
