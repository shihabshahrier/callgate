//! Snapshot layer placeholder (insta). Replace it with the first real snapshot
//! test; the committed `.snap` file shows the review flow (`cargo insta review`).

#[test]
fn layer_snapshot_placeholder() {
    let tools = [
        "github.get_issue",
        "github.create_pull_request",
        "linear.get_issue",
    ];
    let listing: Vec<String> = tools
        .iter()
        .filter_map(|name| name.split_once('.'))
        .map(|(server, tool)| format!("{server:<8} {tool}"))
        .collect();

    insta::assert_snapshot!(listing.join("\n"));
}
