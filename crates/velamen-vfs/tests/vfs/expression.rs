//! NT expression matching against values read from `RtlIsNameInExpression`.

use velamen_testkit::utf16;
use velamen_vfs::Expression;

#[test]
fn matches_rtl_is_name_in_expression() {
    let data = include_str!("../data/name_in_expression.tsv");
    let mut checked = 0;
    for line in data.lines().filter(|line| !line.starts_with('#')) {
        let mut fields = line.split('\t');
        let (expression, name, expected) = (
            fields.next().unwrap(),
            fields.next().unwrap(),
            fields.next().unwrap(),
        );
        let matched = Expression::nt(&utf16(expression))
            .unwrap()
            .matches(&utf16(name));
        assert_eq!(matched, expected == "1", "{expression:?} {name:?}");
        checked += 1;
    }
    assert_eq!(checked, 1700);
}
