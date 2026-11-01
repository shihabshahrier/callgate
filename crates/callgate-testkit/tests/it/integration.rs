//! Integration layer placeholder: the crate used from outside, with a real
//! collaborator (the file system). Replace it with the first real integration
//! test, for example a client against the in-process mock MCP server.

#[test]
fn layer_integration_placeholder() {
    let dir = std::env::temp_dir().join(format!("callgate-testkit-it-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create a directory");
    let path = dir.join("fixture.json");

    std::fs::write(&path, r#"{"tool": "github.get_issue"}"#).expect("write");
    let read = std::fs::read_to_string(&path).expect("read");
    std::fs::remove_dir_all(&dir).expect("clean up");

    assert_eq!(read, r#"{"tool": "github.get_issue"}"#);
}
