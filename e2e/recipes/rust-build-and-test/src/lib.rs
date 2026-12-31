pub fn one() -> String {
    itoa::Buffer::new().format(1).to_string()
}

#[test]
fn it_is_one() {
    assert_eq!(one(), "1");
}
