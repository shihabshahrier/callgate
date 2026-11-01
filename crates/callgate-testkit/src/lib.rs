//! Test kit: instrumented mock MCP servers, scripted fake model and fixtures. Not published.

#[cfg(test)]
mod tests {
    use rstest::rstest;

    /// Unit layer placeholder (inline `mod tests`, rstest). Replace it with the
    /// first real unit test in this crate. Tools are addressed as
    /// `server.tool`, split at the first dot.
    #[rstest]
    #[case("github.get_issue", Some(("github", "get_issue")))]
    #[case("admin.users.list", Some(("admin", "users.list")))]
    #[case("no_server", None)]
    fn layer_unit_placeholder(#[case] name: &str, #[case] expected: Option<(&str, &str)>) {
        assert_eq!(name.split_once('.'), expected);
    }
}
