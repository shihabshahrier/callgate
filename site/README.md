# The documentation site

The site is built from the README and `docs/` by one command (DX-003, #693):

```sh
cargo install mdbook --version 0.5.4 --locked   # once
cargo xtask site build                          # target/site/book
cargo xtask site check                          # the checks CI runs
```

- **The pages** are the ones `SUMMARY.md` lists. A page is the repository's own file at that path (`README.md`, `docs/…`), or else this directory's (`notices.md`). `cargo xtask site build` copies them into `target/site/src` at the repository's paths, so a relative link in a page of the repository means the same file in the site as in the repository. A page of this directory is copied to the site's root, so its links are written from there, and it links to a repository file by its address on `main`. A link to a repository file that is not a page becomes a link to that file on `main`. A link to a path that does not exist stops the build.
- **The theme** in `theme/` is the site's own. It is written from mdBook's documented template variables (`language`, `title`, `content`, `path_to_root`, `previous`, `next`, `{{#toc}}`, `{{ resource }}`), not adapted from mdBook's theme files, and the check refuses a line of 40 characters or more that is also a line of mdBook's default theme. mdBook writes a file for each theme name it knows, so the theme has one for each, empty where the site needs none (no highlighting, no web fonts).
- **Every page** carries one Content-Security-Policy, the first element of its `head`, and the check refuses a page that loads anything from another host, an inline script and a file that is not the theme's or the docs' own. `notices.md` lists what the site is made of.
- **The not-found page** is left out: its links would resolve only at the site's root, and a `<base>` is refused.
