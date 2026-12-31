//! EXE-005, criterion 5 (#251; the architect's ruling 8032422003): the
//! Phase 1 end-to-end scripts, in one list. Each end-to-end flow takes its
//! script from here, so no script is in a flow and outside the corpus, and
//! `typecheck::exe_005_the_corpus_passes_the_check` checks every one against
//! the test kit's servers it was written for. The dogfood corpus is checked
//! by the bench suite (`bench/tests/test_exe_005_dogfood_corpus.py`).

/// `meta_tools::exp_002_execute_code_runs_a_script_that_calls_two_tools`:
/// the scripted model's script, on the test kit's `repo` and `crm`.
pub(crate) const TWO_TOOLS: &str = "\
issues = repo.list_issues(owner=\"acme\", repo=\"site\")
customer = crm.get_customer(id=\"c_77\")
print(len(issues[\"issues\"]), customer[\"name\"])
";

/// `replay::jrn_005_the_test_kit_reads_a_recorded_run_back`: the recorded
/// Phase 1 flow on the test kit's `repo` server, which that test serves as
/// `module`.
pub(crate) fn recorded_run(module: &str) -> String {
    format!(
        "issues = {module}.list_issues(owner='acme', repo='site')['issues']\n\
         issue = {module}.get_issue(owner='acme', repo='site', number=issues[1]['number'])\n\
         env = {module}.read_file(owner='acme', repo='site', path='.env')\n\
         print(len(issues), issue['title'])\n\
         print(env.splitlines()[0])\n"
    )
}

/// The scripts written for the type check's own corpus test (#228), on the
/// test kit's `repo` and `crm` and two servers offering `lookup`, `alpha`
/// and `beta`.
pub(crate) const CHECKED: &[&str] = &[
    "print(repo.list_issues(owner=\"acme\", repo=\"docs\"))\n",
    "issues = repo.list_issues(owner=\"acme\", repo=\"docs\")\nfor issue in issues:\n    print(issue)\n",
    "files = [repo.read_file(owner=\"acme\", repo=\"docs\", path=p) for p in [\"a.md\", \"b.md\"]]\nprint(len(files))\n",
    "def get(path):\n    return repo.read_file(owner=\"acme\", repo=\"docs\", path=path)\n\nprint(get(\"README.md\"))\n",
    "try:\n    crm.get_customer(id=\"c1\")\nexcept Exception as e:\n    print(\"failed\", e)\n",
    "rows = crm.list_customers(limit=5)\nprint(sorted(str(r) for r in [rows]))\n",
    "crm.list_customers()\n",
    "crm.update_customer(id=\"c1\", fields={\"name\": \"Rahima\"})\n",
    "args = {\"owner\": \"acme\", \"repo\": \"docs\"}\nprint(repo.list_issues(**args))\n",
    "title = f\"Sync {1 + 1}\"\nrepo.create_pull_request(owner=\"acme\", repo=\"docs\", title=title, head=\"h\", base=\"main\", body=\"\")\n",
    "print(tools.repo.list_issues(owner=\"acme\", repo=\"docs\"))\n",
    "x = alpha.lookup(key=\"k\")\ny = beta.lookup(key=\"k\")\nprint(x == y)\n",
    "result = callgate.read_output(\"out_00000000000000000000000000\", offset=0)\n",
    "n = 0\nwhile n < 3:\n    n += 1\nprint(n)\n",
];

/// Every script of the corpus, each written for the test kit's `repo`
/// server under the name `repo`, as `typecheck.rs`'s project serves it.
pub(crate) fn all() -> Vec<String> {
    let mut all = vec![TWO_TOOLS.to_owned(), recorded_run("repo")];
    all.extend(CHECKED.iter().map(|script| (*script).to_owned()));
    all
}
